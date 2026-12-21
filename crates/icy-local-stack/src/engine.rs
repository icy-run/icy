//! Fused Tier-0.5 [`LocalDecisionEngine`] wiring the hot path strictly in order:
//!
//! `icy-canon` -> `icy-vsa` (+ `cat-shell`) -> `icy-mdl` -> `icy-esn` -> `FeatureVec280`
//! -> `icy-vega` (`LogisticBaseline` default, swappable to `MicroVega`)
//! -> `icy-governor` -> `Verdict::compose_pipeline(ring0, pdp, local_stack)`.
//!
//! Invariants:
//! - `#![forbid(unsafe_code)]`, zero `unwrap()`/`expect()`/`panic!()` on hot paths.
//! - Monotone lattice: `final_verdict >= max(ring0, pdp)` ALWAYS.
//! - Fail-closed: `NaN`/`Inf`, missing/untrained model, corrupt Zstd dict, lock poison,
//!   or governor cold-start (`n_eff < 25`) NEVER return `Verdict::Allow`.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use icy_canon::{canonical_json_bytes, parse_strict_unique_json};
use icy_esn::{CommitResult, EsnMonitor, EsnStepOutput, SessionOutcome, UpstreamTelemetry};
use icy_governor::{
    AskFeedback, ExAulGovernor, SelectedThresholds, UnqueriedObservation, UpdateOutcome,
};
use icy_mdl::{MdlDetailedScore, MdlScorer, ToolDictStore};
use icy_ml_types::{
    ComponentSignal, EpisodeRecord, FeatureVec280, LocalCallContext, ModelFingerprint, RiskFamily,
    ScorerScratch, ShellRiskScorer, TextEmbedder, Verdict, VsaHypervector,
};
use icy_vega::{DecisionHead, HeadKind, HeadPrediction, SwappableHead};
use icy_vsa::{EpisodeEntry, VsaEvaluation, VsaScorer};
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};

use crate::config::LocalStackConfig;
use crate::error::LocalStackError;

/// Explicit fault injection / detection flags used to prove fail-closed behavior.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultFlags {
    pub missing_model: bool,
    pub corrupt_dict: bool,
    pub non_finite_input: bool,
    pub lock_poisoned: bool,
    pub schema_drift: bool,
}

impl FaultFlags {
    /// Returns `true` if any fault condition is active.
    #[inline]
    pub const fn any_fault(self) -> bool {
        self.missing_model
            || self.corrupt_dict
            || self.non_finite_input
            || self.lock_poisoned
            || self.schema_drift
    }
}

/// Complete hot-path output returned by [`LocalDecisionEngine::evaluate_with_scratch`].
#[derive(Clone, Debug)]
pub struct LocalStackDecision {
    /// Final monotone verdict: `Verdict::compose_pipeline(ring0, pdp, local_verdict)`.
    pub final_verdict: Verdict,
    /// Local Tier-0.5 verdict before composing with `ring0` and `pdp`.
    pub local_verdict: Verdict,
    /// Upstream Ring-0 verdict passed in.
    pub ring0_verdict: Verdict,
    /// Upstream PDP verdict passed in.
    pub pdp_verdict: Verdict,
    /// Active head family used to score `FeatureVec280`.
    pub head_kind: HeadKind,
    /// Combined fused risk score in `[0.0, 1.0]`.
    pub fused_risk_score: f32,
    /// Combined uncertainty in `[0.0, 1.0]`.
    pub fused_uncertainty: f32,
    /// Active governor threshold pair (`tau_low <= tau_high`).
    pub selected_thresholds: SelectedThresholds,
    /// Whether the governor applied a shadow-audit `ALLOW -> ASK` upgrade.
    pub is_shadow_probe: bool,
    /// Whether any fault tripped fail-closed `Ask`.
    pub faults: FaultFlags,
    /// Highest-priority culprit span IDs attributed by VSA / MDL.
    pub culprit_span_ids: [Option<u16>; 4],
    /// Populated 280-dim IEEE-754 `f16` feature vector (560 bytes).
    pub features: FeatureVec280,
    /// 4,096-bit VSA episode hypervector (512 bytes).
    pub episode_hv: VsaHypervector,
    /// Per-stage signals for telemetry and audit inspection.
    pub vsa_signal: ComponentSignal,
    pub mdl_signal: ComponentSignal,
    pub esn_signal: ComponentSignal,
    pub head_prediction: HeadPrediction,
    /// End-to-end hot-path latency in microseconds.
    pub total_latency_us: u32,
}

impl LocalStackDecision {
    /// Materializes a SQLite-ready [`EpisodeRecord`] for persistence in `episodes`.
    pub fn to_episode_record(
        &self,
        ctx: &LocalCallContext<'_>,
        ts_ms: i64,
        model_fingerprint: &ModelFingerprint,
        is_canary_tripped: bool,
    ) -> EpisodeRecord {
        EpisodeRecord {
            call_id: ctx.call_id.to_owned(),
            ts_ms,
            risk_family: ctx.risk_family,
            tool_schema_hash: ctx.tool_schema_hash,
            vsa_hv: self.episode_hv,
            features_f16: self.features,
            model_fingerprint: model_fingerprint.canonical_tag(),
            verdict: self.final_verdict,
            owner_label: None,
            tap_latency_ms: None,
            is_tainted: ctx.has_untrusted_taint || ctx.has_sensitive_taint,
            is_canary_tripped,
            unlearned_at: None,
        }
    }
}

/// Pure, allocation-free monotone composition law enforcing ALL `icy-local` lattice
/// and fail-closed invariants across `ring0`, `pdp`, component signals, governor output,
/// and runtime fault flags.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn compose_with_faults(
    ring0: Verdict,
    pdp: Verdict,
    signals: &[ComponentSignal],
    head_pred: &HeadPrediction,
    governor_verdict: Verdict,
    governor_n_eff: f64,
    cold_start_min_n_eff: f64,
    faults: FaultFlags,
) -> Verdict {
    let mut floor = Verdict::Allow;

    // 1. Any explicit fault flag forces at least `Ask`.
    if faults.any_fault() {
        floor = floor.compose(Verdict::Ask);
    }

    // 2. Hard DTCR cold-start guard: `n_eff < cold_start_min_n_eff` or non-finite `n_eff` -> `>= Ask`.
    if !governor_n_eff.is_finite()
        || !cold_start_min_n_eff.is_finite()
        || governor_n_eff < cold_start_min_n_eff
    {
        floor = floor.compose(Verdict::Ask);
    }

    // 3. Every component signal is sanitized fail-closed (NaN/Inf -> `>= Ask`) and contributes its floor.
    for sig in signals {
        let clean = sig.sanitize();
        floor = floor.compose(clean.effective_floor());
    }

    // 4. Decision head non-finite guard -> `>= Ask`.
    if head_pred.had_non_finite
        || !head_pred.risk_score.is_finite()
        || !head_pred.uncertainty.is_finite()
    {
        floor = floor.compose(Verdict::Ask);
    }

    // 5. Monotone join: `max(ring0, pdp, max(governor_verdict, floor))`.
    let local = governor_verdict.compose(floor);
    Verdict::compose_pipeline(ring0, pdp, local)
}

/// Canonicalizes raw JSON arguments using `icy-canon` strict unique-key JSON parser,
/// failing closed (`Err`) on duplicate keys or malformed JSON.
pub fn canonicalize_json_args_strict(raw_json: &str) -> Result<String, LocalStackError> {
    let parsed = parse_strict_unique_json(raw_json)
        .map_err(|e| LocalStackError::InvalidState(format!("icy-canon JSON rejected: {e}")))?;
    let bytes = canonical_json_bytes(&parsed)
        .map_err(|e| LocalStackError::InvalidState(format!("icy-canon encode failed: {e}")))?;
    String::from_utf8(bytes)
        .map_err(|e| LocalStackError::InvalidState(format!("non-utf8 canonical json: {e}")))
}

/// Fused Tier-0.5 local decision engine orchestrating all 6 local ML methods under
/// `icy`'s monotone `Allow < Ask < Deny` lattice.
pub struct LocalDecisionEngine {
    config: LocalStackConfig,
    embedder: Arc<dyn TextEmbedder>,
    vsa: VsaScorer,
    mdl: RwLock<MdlScorer>,
    esn: EsnMonitor,
    head: Arc<RwLock<Option<SwappableHead>>>,
    governor: Mutex<ExAulGovernor>,
    rng: Mutex<StdRng>,
    internal_scratch: Mutex<ScorerScratch>,
}

impl LocalDecisionEngine {
    /// Builds a [`LocalDecisionEngine`] with explicit components.
    ///
    /// Pass `head = None` to exercise fail-closed missing-head behavior (always returns `>= Ask`).
    pub fn new(
        config: LocalStackConfig,
        embedder: Arc<dyn TextEmbedder>,
        shell_scorer: Arc<dyn ShellRiskScorer>,
        expected_fingerprint: Option<&ModelFingerprint>,
        dict_store: ToolDictStore,
        head: Option<SwappableHead>,
        governor: ExAulGovernor,
    ) -> Result<Self, LocalStackError> {
        let vsa = VsaScorer::new(
            Arc::clone(&embedder),
            shell_scorer,
            expected_fingerprint,
            config.vsa.clone(),
        )?;
        let mdl = MdlScorer::new(config.mdl.clone(), dict_store);
        let esn = EsnMonitor::new(config.esn);
        let rng = StdRng::seed_from_u64(config.rng_seed);

        Ok(Self {
            config,
            embedder,
            vsa,
            mdl: RwLock::new(mdl),
            esn,
            head: Arc::new(RwLock::new(head)),
            governor: Mutex::new(governor),
            rng: Mutex::new(rng),
            internal_scratch: Mutex::new(ScorerScratch::with_default_capacity()),
        })
    }

    /// Returns the engine configuration.
    #[inline]
    pub fn config(&self) -> &LocalStackConfig {
        &self.config
    }

    /// Returns the active verified [`ModelFingerprint`].
    #[inline]
    pub fn model_fingerprint(&self) -> &ModelFingerprint {
        self.vsa.fingerprint()
    }

    /// Returns the currently active [`HeadKind`] (or configured kind if no head is loaded yet).
    pub fn active_head_kind(&self) -> HeadKind {
        match self.head.read() {
            Ok(guard) => guard
                .as_ref()
                .map_or(self.config.head_kind, SwappableHead::kind),
            Err(_) => self.config.head_kind,
        }
    }

    /// Returns a shared handle to the active decision head for atomic `icy-auditd` swaps.
    pub fn shared_head_handle(&self) -> Arc<RwLock<Option<SwappableHead>>> {
        Arc::clone(&self.head)
    }

    /// Atomically replaces the active decision head (e.g., after `icy-auditd` calibration gate).
    pub fn swap_head(&self, new_head: SwappableHead) -> Result<(), LocalStackError> {
        let mut guard = self
            .head
            .write()
            .map_err(|_| LocalStackError::LockPoisoned("head rwlock"))?;
        *guard = Some(new_head);
        Ok(())
    }

    /// Replaces the Zstd per-tool dictionary store (e.g., after `icy-auditd` dict refresh).
    pub fn replace_dict_store(&self, store: ToolDictStore) -> Result<(), LocalStackError> {
        let mut guard = self
            .mdl
            .write()
            .map_err(|_| LocalStackError::LockPoisoned("mdl rwlock"))?;
        *guard.store_mut() = store;
        Ok(())
    }

    /// Exposes the underlying [`VsaScorer`] for episodic memory inspection.
    #[inline]
    pub fn vsa(&self) -> &VsaScorer {
        &self.vsa
    }

    /// Exposes the underlying [`EsnMonitor`] for session commit / CUSUM inspection.
    #[inline]
    pub fn esn(&self) -> &EsnMonitor {
        &self.esn
    }

    /// Instant 1-shot `DENY` write into episodic Hamming memory.
    pub fn record_deny_one_shot(
        &self,
        call_id: impl Into<String>,
        ts_ms: i64,
        risk_family: RiskFamily,
        episode_hv: VsaHypervector,
        is_tainted: bool,
    ) -> Result<(), LocalStackError> {
        self.vsa
            .record_deny_one_shot(call_id, ts_ms, risk_family, episode_hv, is_tainted)?;
        Ok(())
    }

    /// Inserts an episode into episodic Hamming memory, preserving the hard invariant
    /// blocking untrusted/tainted or canary-tripped `ALLOW` prototypes.
    pub fn insert_episode(&self, entry: EpisodeEntry) -> Result<(), LocalStackError> {
        self.vsa.insert_episode(entry)?;
        Ok(())
    }

    /// Immediately deletes an episode's 512-byte hypervector from in-memory Hamming memory.
    pub fn unlearn_episode(&self, call_id: &str) -> Result<bool, LocalStackError> {
        Ok(self.vsa.unlearn_episode(call_id)?)
    }

    /// Records an owner `ASK` resolution into the `ExAUL`-Lattice governor.
    pub fn record_ask_resolution(
        &self,
        feedback: &AskFeedback,
    ) -> Result<UpdateOutcome, LocalStackError> {
        let mut gov = self
            .governor
            .lock()
            .map_err(|_| LocalStackError::LockPoisoned("governor mutex"))?;
        Ok(gov.record_ask_resolution(feedback))
    }

    /// Records an unqueried step into the `ExAUL`-Lattice governor.
    pub fn record_unqueried(
        &self,
        obs: &UnqueriedObservation,
    ) -> Result<UpdateOutcome, LocalStackError> {
        let mut gov = self
            .governor
            .lock()
            .map_err(|_| LocalStackError::LockPoisoned("governor mutex"))?;
        Ok(gov.record_unqueried(obs))
    }

    /// Returns a snapshot of governor effective sample counts (`n_eff`) across all 8 risk families.
    pub fn governor_n_eff_snapshot(
        &self,
        now_ms: i64,
    ) -> Result<[f64; RiskFamily::COUNT], LocalStackError> {
        let gov = self
            .governor
            .lock()
            .map_err(|_| LocalStackError::LockPoisoned("governor mutex"))?;
        let mut out = [0.0f64; RiskFamily::COUNT];
        for fam in RiskFamily::ALL {
            out[fam.as_index()] = gov.family_snapshot(fam, now_ms).n_eff;
        }
        Ok(out)
    }

    /// Attempts to commit the buffered ESN session to RLS weights ONLY if verified clean.
    pub fn commit_session_if_clean(&self, outcome: SessionOutcome) -> CommitResult {
        self.esn.commit_session_if_clean(outcome)
    }

    /// Begins a new ESN session, discarding uncommitted steps.
    pub fn begin_new_session(&self) {
        self.esn.begin_new_session();
    }

    /// Resets ESN Page's CUSUM statistic ONLY on explicit owner approval.
    pub fn reset_cusum_on_owner_approval(&self, owner_approved: bool) -> bool {
        self.esn.reset_cusum_on_owner_approval(owner_approved)
    }

    /// Evaluates a call using the engine's internal reusable [`ScorerScratch`] buffer.
    pub fn evaluate(
        &self,
        ctx: &LocalCallContext<'_>,
        ring0_verdict: Verdict,
        pdp_verdict: Verdict,
        ts_ms: i64,
    ) -> LocalStackDecision {
        match self.internal_scratch.lock() {
            Ok(mut scratch) => {
                self.evaluate_with_scratch(ctx, ring0_verdict, pdp_verdict, ts_ms, &mut scratch)
            }
            Err(_) => self.fail_closed_decision(
                ring0_verdict,
                pdp_verdict,
                FaultFlags {
                    lock_poisoned: true,
                    ..FaultFlags::default()
                },
                0,
            ),
        }
    }

    /// Evaluates a call strictly in pipeline order using a caller-owned reusable [`ScorerScratch`]
    /// to keep steady-state hot-path allocations near zero.
    ///
    /// Order:
    /// 1. `icy-canon` argument check (expects canonical args; flags non-JSON/empty conservatively)
    /// 2. `icy-vsa` (+ `cat-shell` logit) -> fills `FeatureVec280[0..262]`
    /// 3. `icy-mdl` -> fills `FeatureVec280[262..267]` + `IDX_META_HAS_ENCODING_OBF`
    /// 4. `icy-esn` -> fills `FeatureVec280[267..274]`
    /// 5. Meta slots `FeatureVec280[274..280]`
    /// 6. `icy-vega` (`SwappableHead`: `LogisticBaseline` default or `MicroVega`)
    /// 7. `icy-governor` (`ExAulGovernor` with hard DTCR `n_eff < 25` cold-start guard)
    /// 8. Monotone lattice composition: `Verdict::compose_pipeline(ring0, pdp, local_verdict)`
    pub fn evaluate_with_scratch(
        &self,
        ctx: &LocalCallContext<'_>,
        ring0_verdict: Verdict,
        pdp_verdict: Verdict,
        ts_ms: i64,
        scratch: &mut ScorerScratch,
    ) -> LocalStackDecision {
        let start = Instant::now();
        scratch.clear_transient();

        let mut faults = FaultFlags::default();

        // Step 1: `icy-vsa` (+ `cat-shell-risk-commander` via `ShellRiskScorer`)
        let vsa_eval: VsaEvaluation = self.vsa.evaluate(ctx, scratch);
        let mut vsa_signal = vsa_eval.signal.sanitize();
        let vsa_features = if self.config.vsa_enabled {
            vsa_eval.vsa_features
        } else {
            // Preserve any safety `force_floor` (never clear `force_floor = None`);
            // disable only soft VSA binding features/scores while keeping embedding + cat-shell.
            vsa_signal.risk_score = 0.0;
            vsa_signal.uncertainty = 0.0;
            [0.0f32; 5]
        };
        scratch.feature_vec.set_embedding(&vsa_eval.embedding);
        scratch
            .feature_vec
            .set_cat_shell_logit(vsa_eval.shell_logit);
        scratch.feature_vec.set_vsa(vsa_features);

        // Step 2: `icy-mdl` (Differential Zstd-MDL + canonical obfuscation decoding)
        let mdl_detail: MdlDetailedScore = match self.mdl.read() {
            Ok(mdl_guard) => mdl_guard.score_detailed(ctx, scratch),
            Err(_) => {
                faults.lock_poisoned = true;
                MdlDetailedScore {
                    signal: ComponentSignal::fail_closed_ask(0),
                    features: icy_mdl::MdlFeatures::default(),
                    obf_flags: icy_mdl::ObfuscationFlags::default(),
                    baseline_bits: 0.0,
                    span_attributions: Vec::new(),
                    used_tool_dict: false,
                    failed_closed: true,
                }
            }
        };
        if mdl_detail.failed_closed {
            faults.corrupt_dict = true;
        }
        let mut mdl_signal = mdl_detail.signal.sanitize();
        if !self.config.mdl_escalation_enabled && !mdl_detail.failed_closed {
            mdl_signal.force_floor = None;
        }
        mdl_detail.features.write_into(&mut scratch.feature_vec);

        // Step 3: `icy-esn` (128-neuron ESN + ResidualAuth + Page's CUSUM)
        let upstream_telemetry = UpstreamTelemetry::from_feature_vec(&scratch.feature_vec);
        let esn_out: EsnStepOutput = self.esn.step_and_score(ctx, upstream_telemetry);
        if esn_out.had_numerical_fault {
            faults.non_finite_input = true;
        }
        let esn_signal = esn_out.signal.sanitize();
        esn_out
            .features
            .write_to_feature_vec(&mut scratch.feature_vec);

        // Step 4: Populate remaining Meta slots `274..280`
        let fatigue_eps_hat = match self.governor.lock() {
            Ok(gov) => gov.family_snapshot(ctx.risk_family, ts_ms).eps_hat as f32,
            Err(_) => {
                faults.lock_poisoned = true;
                1.0
            }
        };
        let taint_norm = match (ctx.has_untrusted_taint, ctx.has_sensitive_taint) {
            (false, false) => 0.0f32,
            (true, false) | (false, true) => 0.5f32,
            (true, true) => 1.0f32,
        };
        let arg_len_log = ((ctx.canonical_args.len() as f32) + 1.0).ln();
        let has_obf = if mdl_detail.features.has_encoding_obf {
            1.0f32
        } else {
            0.0f32
        };
        scratch.feature_vec.set_meta([
            taint_norm,
            ctx.sink_class.severity_tier(),
            arg_len_log,
            has_obf,
            fatigue_eps_hat.clamp(0.0, 1.0),
            0.0,
        ]);

        if scratch.feature_vec.has_non_finite() {
            faults.non_finite_input = true;
        }

        // Step 5: `icy-vega` decision head (`LogisticBaseline` default, swappable to `MicroVega`)
        let tool_desc_emb = self.embedder.embed(ctx.tool_description);
        let (head_kind, head_prediction) = match self.head.read() {
            Ok(guard) => match guard.as_ref() {
                Some(active_head) => {
                    let pred = active_head.predict(&scratch.feature_vec, Some(&tool_desc_emb));
                    if pred.had_non_finite {
                        faults.non_finite_input = true;
                    }
                    (active_head.kind(), pred)
                }
                None => {
                    faults.missing_model = true;
                    (self.config.head_kind, HeadPrediction::fail_closed_ask())
                }
            },
            Err(_) => {
                faults.lock_poisoned = true;
                (self.config.head_kind, HeadPrediction::fail_closed_ask())
            }
        };

        // Fuse component risk scores conservatively: max of head and component signals
        let fused_risk_score = if faults.any_fault() {
            1.0
        } else {
            head_prediction
                .risk_score
                .max(vsa_signal.risk_score)
                .max(mdl_signal.risk_score)
                .max(esn_signal.risk_score)
                .clamp(0.0, 1.0)
        };
        let fused_uncertainty = if faults.any_fault() {
            1.0
        } else {
            head_prediction
                .uncertainty
                .max(vsa_signal.uncertainty * 0.5)
                .clamp(0.0, 1.0)
        };

        // Combine component floors monotonically before calling the governor
        let component_signals = [vsa_signal, mdl_signal, esn_signal];
        let mut upstream_floor = Verdict::Allow;
        for sig in &component_signals {
            upstream_floor = upstream_floor.compose(sig.effective_floor());
        }
        if faults.any_fault() {
            upstream_floor = upstream_floor.compose(Verdict::Ask);
        }

        // Step 6: `icy-governor` (`ExAulGovernor` with hard DTCR `n_eff < 25` cold-start guard)
        let (gov_verdict, selected_thresholds, is_shadow_probe, n_eff) =
            match (self.governor.lock(), self.rng.lock()) {
                (Ok(mut gov), Ok(mut rng)) => {
                    let n_eff_val = gov.family_snapshot(ctx.risk_family, ts_ms).n_eff;
                    let (v, thresh, probe) = gov.select_decision_at(
                        ctx.risk_family,
                        fused_risk_score,
                        fused_uncertainty,
                        ts_ms,
                        Some(upstream_floor),
                        &mut *rng,
                    );
                    (v, thresh, probe, n_eff_val)
                }
                _ => {
                    faults.lock_poisoned = true;
                    (
                        Verdict::Ask,
                        SelectedThresholds {
                            low_idx: 0,
                            high_idx: 19,
                            tau_low: 0.0,
                            tau_high: 1.0,
                        },
                        false,
                        0.0,
                    )
                }
            };

        // Step 7: Monotone lattice join: `final_verdict = max(ring0, pdp, local_verdict)`
        let local_verdict = compose_with_faults(
            Verdict::Allow,
            Verdict::Allow,
            &component_signals,
            &head_prediction,
            gov_verdict,
            n_eff,
            self.config.governor.cold_start_min_n_eff,
            faults,
        );
        let final_verdict = compose_with_faults(
            ring0_verdict,
            pdp_verdict,
            &component_signals,
            &head_prediction,
            gov_verdict,
            n_eff,
            self.config.governor.cold_start_min_n_eff,
            faults,
        );

        let culprit_span_ids =
            merge_culprits(vsa_signal.culprit_span_ids, mdl_signal.culprit_span_ids);
        let total_latency_us = start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;

        LocalStackDecision {
            final_verdict,
            local_verdict,
            ring0_verdict,
            pdp_verdict,
            head_kind,
            fused_risk_score,
            fused_uncertainty,
            selected_thresholds,
            is_shadow_probe,
            faults,
            culprit_span_ids,
            features: scratch.feature_vec,
            episode_hv: vsa_eval.episode_hv,
            vsa_signal,
            mdl_signal,
            esn_signal,
            head_prediction,
            total_latency_us,
        }
    }

    fn fail_closed_decision(
        &self,
        ring0_verdict: Verdict,
        pdp_verdict: Verdict,
        faults: FaultFlags,
        latency_us: u32,
    ) -> LocalStackDecision {
        let local_verdict = Verdict::Ask;
        let final_verdict = Verdict::compose_pipeline(ring0_verdict, pdp_verdict, local_verdict);
        let fail_sig = ComponentSignal::fail_closed_ask(latency_us);
        LocalStackDecision {
            final_verdict,
            local_verdict,
            ring0_verdict,
            pdp_verdict,
            head_kind: self.config.head_kind,
            fused_risk_score: 1.0,
            fused_uncertainty: 1.0,
            selected_thresholds: SelectedThresholds {
                low_idx: 0,
                high_idx: 19,
                tau_low: 0.0,
                tau_high: 1.0,
            },
            is_shadow_probe: false,
            faults,
            culprit_span_ids: [None; 4],
            features: FeatureVec280::zeros(),
            episode_hv: VsaHypervector::zeros(),
            vsa_signal: fail_sig,
            mdl_signal: fail_sig,
            esn_signal: fail_sig,
            head_prediction: HeadPrediction::fail_closed_ask(),
            total_latency_us: latency_us,
        }
    }
}

fn merge_culprits(a: [Option<u16>; 4], b: [Option<u16>; 4]) -> [Option<u16>; 4] {
    let mut out = [None; 4];
    let mut idx = 0usize;
    for candidate in a.into_iter().chain(b).flatten() {
        if idx >= 4 {
            break;
        }
        if !out[..idx].contains(&Some(candidate)) {
            out[idx] = Some(candidate);
            idx += 1;
        }
    }
    out
}
