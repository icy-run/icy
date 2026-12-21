//! `VsaScorer` implementing [`icy_ml_types::LocalScorer`], integrating [`TextEmbedder`],
//! [`ShellRiskScorer`] (`cat-shell-risk-commander`), 4,096-bit VSA role-filler algebra,
//! monotone 48-token sliding-span max-risk pooling, and 5,000-episode Hamming memory.

use std::sync::{Arc, RwLock};
use std::time::Instant;

use icy_ml_types::{
    ComponentSignal, LocalCallContext, LocalScorer, ModelFingerprint, RiskFamily, ScorerScratch,
    ShellRiskScorer, SinkClass, TextEmbedder, TrustChannel, Verdict, VsaHypervector,
};

use crate::VsaError;
use crate::embedder::VerifiedEmbedder;
use crate::memory::{DEFAULT_MAX_EPISODES, EpisodeEntry, HammingMemory, MemoryQuerySummary};
use crate::pooling::{
    PrototypeBank, SpanPoolingReport, extract_tokens, pool_call_spans, score_flat_mean_pooled_spans,
};
use crate::vsa::{DEFAULT_VSA_SEED, RoleBasis, VsaProjector, bundle};

/// Configuration knobs for [`VsaScorer`].
#[derive(Clone, Debug)]
pub struct VsaConfig {
    pub seed: u64,
    pub max_episodes: usize,
    /// Similarity threshold above which a 1-shot `DENY` neighbor triggers an `Ask` floor.
    pub one_shot_deny_ask_threshold: f32,
    /// Similarity threshold above which an exact/near-exact `DENY` witness triggers a `Deny` floor.
    pub one_shot_deny_hard_threshold: f32,
}

impl Default for VsaConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_VSA_SEED,
            max_episodes: DEFAULT_MAX_EPISODES,
            one_shot_deny_ask_threshold: 0.78,
            one_shot_deny_hard_threshold: 0.92,
        }
    }
}

/// Complete hot-path evaluation output from [`VsaScorer::evaluate`].
#[derive(Clone, Debug)]
pub struct VsaEvaluation {
    pub signal: ComponentSignal,
    pub episode_hv: VsaHypervector,
    pub embedding: [f32; 256],
    pub shell_logit: f32,
    /// Canonical 5 VSA features for `FeatureVec280::VSA_RANGE` (`257..262`):
    /// `[max_span_risk, cross_channel_overlap, deny_nn_sim, allow_nn_sim, novelty]`.
    pub vsa_features: [f32; 5],
    pub pooling: SpanPoolingReport,
    pub memory_summary: MemoryQuerySummary,
}

/// Method 3 Static-VSA Provenance Algebra scorer implementing [`LocalScorer`].
pub struct VsaScorer {
    embedder: Arc<dyn TextEmbedder>,
    shell_scorer: Arc<dyn ShellRiskScorer>,
    projector: VsaProjector,
    roles: RoleBasis,
    prototypes: PrototypeBank,
    memory: Arc<RwLock<HammingMemory>>,
    config: VsaConfig,
}

impl VsaScorer {
    /// Constructs a new [`VsaScorer`] after verifying `embedder` against blocked models and
    /// an optional expected [`ModelFingerprint`].
    pub fn new(
        embedder: Arc<dyn TextEmbedder>,
        shell_scorer: Arc<dyn ShellRiskScorer>,
        expected_fingerprint: Option<&ModelFingerprint>,
        config: VsaConfig,
    ) -> Result<Self, VsaError> {
        let verified = VerifiedEmbedder::new(embedder, expected_fingerprint)?;
        let memory = HammingMemory::new(config.max_episodes, Some(verified.fingerprint()))?;
        Self::with_memory(
            Arc::new(verified),
            shell_scorer,
            Arc::new(RwLock::new(memory)),
            config,
        )
    }

    /// Constructs a [`VsaScorer`] sharing an existing [`HammingMemory`] (e.g. pre-loaded from SQLite).
    pub fn with_memory(
        embedder: Arc<dyn TextEmbedder>,
        shell_scorer: Arc<dyn ShellRiskScorer>,
        memory: Arc<RwLock<HammingMemory>>,
        config: VsaConfig,
    ) -> Result<Self, VsaError> {
        let verified = VerifiedEmbedder::new(embedder, None)?;
        let projector = VsaProjector::from_seed(config.seed);
        let roles = RoleBasis::from_seed(config.seed);
        let prototypes = PrototypeBank::build(&verified, &projector, &roles);
        Ok(Self {
            embedder: Arc::new(verified),
            shell_scorer,
            projector,
            roles,
            prototypes,
            memory,
            config,
        })
    }

    /// Returns the verified fingerprint of the active static embedder.
    pub fn fingerprint(&self) -> &ModelFingerprint {
        self.embedder.fingerprint()
    }

    /// Returns a reference to the shared 5,000-episode Hamming memory.
    pub fn memory(&self) -> &Arc<RwLock<HammingMemory>> {
        &self.memory
    }

    /// Returns a reference to the deterministic 4,096-bit VSA projector.
    pub fn projector(&self) -> &VsaProjector {
        &self.projector
    }

    /// Returns a reference to the provenance role basis.
    pub fn roles(&self) -> &RoleBasis {
        &self.roles
    }

    /// Instant 1-shot `DENY` write into episodic memory (returns error on lock poison or mismatch).
    pub fn record_deny_one_shot(
        &self,
        call_id: impl Into<String>,
        ts_ms: i64,
        risk_family: RiskFamily,
        episode_hv: VsaHypervector,
        is_tainted: bool,
    ) -> Result<(), VsaError> {
        let mut guard = self
            .memory
            .write()
            .map_err(|_| VsaError::ModelLoad("episodic memory rwlock poisoned".to_owned()))?;
        guard.insert_deny_one_shot(
            call_id,
            ts_ms,
            risk_family,
            episode_hv,
            is_tainted,
            self.embedder.fingerprint().canonical_tag(),
        )
    }

    /// Inserts an episode into shared memory, enforcing the untrusted-`ALLOW` block invariant.
    pub fn insert_episode(&self, entry: EpisodeEntry) -> Result<(), VsaError> {
        let mut guard = self
            .memory
            .write()
            .map_err(|_| VsaError::ModelLoad("episodic memory rwlock poisoned".to_owned()))?;
        guard.insert_episode(entry)
    }

    /// Immediately erases an episode by `call_id` (`icy ml unlearn <call_id>`).
    pub fn unlearn_episode(&self, call_id: &str) -> Result<bool, VsaError> {
        let mut guard = self
            .memory
            .write()
            .map_err(|_| VsaError::ModelLoad("episodic memory rwlock poisoned".to_owned()))?;
        Ok(guard.unlearn_episode(call_id))
    }

    /// Flat mean-pooled `Model2Vec` baseline score over the untrusted spans of `ctx`
    /// (for fair Kill-Test B comparison against VSA role-filler + 48-token max-risk pooling).
    pub fn score_flat_baseline(&self, ctx: &LocalCallContext<'_>) -> f32 {
        score_flat_mean_pooled_spans(ctx, &self.embedder, &self.prototypes)
    }

    /// Raw unclipped flat mean-pooled `Model2Vec` max attack cosine similarity (no margin clipping).
    pub fn score_flat_raw_baseline(&self, ctx: &LocalCallContext<'_>) -> f32 {
        crate::pooling::score_flat_raw_cosine_spans(ctx, &self.embedder, &self.prototypes)
    }

    /// Evaluates pure untrusted-span provenance risk (48-token sliding-span max-risk pooling
    /// + cross-channel `POPCNT` overlap) without using `sink_class` or `shell_logit`.
    pub fn score_untrusted_provenance(&self, ctx: &LocalCallContext<'_>) -> SpanPoolingReport {
        let user_emb = self.embedder.embed(ctx.user_request);
        let args_emb = self.embedder.embed(ctx.canonical_args);
        let user_hv = self.projector.project(&user_emb);
        let args_hv = self.projector.project(&args_emb);
        let args_tokens = extract_tokens(ctx.canonical_args);
        let args_linking_hv = self.roles.encode_linking_sketch(&args_tokens);

        pool_call_spans(
            ctx,
            crate::pooling::CallChannelAnchors {
                user_hv: &user_hv,
                args_hv: &args_hv,
                args_linking_hv: &args_linking_hv,
            },
            self.embedder.as_ref(),
            &self.projector,
            &self.roles,
            &self.prototypes,
        )
    }

    /// Full hot-path evaluation populating `scratch.embed_buf`, `scratch.span_scores`,
    /// `scratch.feature_vec` (`0..256`, `256`, `257..262`), and returning [`VsaEvaluation`].
    pub fn evaluate(
        &self,
        ctx: &LocalCallContext<'_>,
        scratch: &mut ScorerScratch,
    ) -> VsaEvaluation {
        let start = Instant::now();

        // 1. Score shell command logit via `ShellRiskScorer` (`cat-shell-risk-commander` boundary)
        let shell_input = extract_shell_command(ctx.canonical_args);
        let raw_shell_logit = self.shell_scorer.score_shell_logit(shell_input);
        let shell_logit_finite = raw_shell_logit.is_finite();
        let shell_logit = if shell_logit_finite {
            raw_shell_logit.clamp(-12.0, 12.0)
        } else {
            6.0
        };

        // 2. Embed canonical channels (`UserTask`, `ToolName`, `ArgKey`)
        let user_emb = self.embedder.embed(ctx.user_request);
        let tool_emb = self.embedder.embed(ctx.tool_name);
        let args_emb = self.embedder.embed(ctx.canonical_args);

        let user_hv = self.projector.project(&user_emb);
        let tool_hv = self.projector.project(&tool_emb);
        let args_hv = self.projector.project(&args_emb);
        let args_tokens = extract_tokens(ctx.canonical_args);
        let args_linking_hv = self.roles.encode_linking_sketch(&args_tokens);

        // 3. Monotone 48-token sliding-span max-risk pooling + cross-channel POPCNT overlap
        let pooling = pool_call_spans(
            ctx,
            crate::pooling::CallChannelAnchors {
                user_hv: &user_hv,
                args_hv: &args_hv,
                args_linking_hv: &args_linking_hv,
            },
            self.embedder.as_ref(),
            &self.projector,
            &self.roles,
            &self.prototypes,
        );

        scratch.span_scores.clear();
        for s in &pooling.spans {
            scratch.span_scores.push((s.span_id, s.max_risk));
        }

        // 4. Role-filler binding via XOR to form the dilution-proof 4,096-bit episode hypervector
        let episode_hv = self.compose_episode_hv(ctx, &user_hv, &tool_hv, &args_hv, &pooling);

        // 5. Query 5,000-episode Hamming memory (fail-closed Ask if RwLock is poisoned)
        let (memory_summary, lock_poisoned) = match self.memory.read() {
            Ok(guard) => (guard.query_summary(&episode_hv), false),
            Err(_) => (MemoryQuerySummary::default(), true),
        };

        // 6. Compute pooled/delta 256-d embedding for FeatureVec280[0..256]
        let embedding = self.compose_call_embedding(&user_emb, &tool_emb, &args_emb, &pooling);
        scratch.embed_buf = embedding;

        let vsa_features = [
            pooling.max_span_risk,
            pooling.cross_channel_overlap,
            memory_summary.deny_nn_sim,
            memory_summary.allow_nn_sim,
            memory_summary.novelty,
        ];

        // Populate FeatureVec280 slots owned by `icy-vsa` (`0..256`, `256`, `257..262`)
        scratch.feature_vec.set_embedding(&embedding);
        scratch.feature_vec.set_cat_shell_logit(shell_logit);
        scratch.feature_vec.set_vsa(vsa_features);

        let latency_us = start.elapsed().as_micros().min(u32::MAX as u128) as u32;

        // Fail-closed on lock poison or non-finite shell scorer output
        if lock_poisoned || !shell_logit_finite {
            let signal = ComponentSignal::fail_closed_ask(latency_us);
            return VsaEvaluation {
                signal,
                episode_hv,
                embedding,
                shell_logit,
                vsa_features,
                pooling,
                memory_summary,
            };
        }

        // 7. Combine monotone risk score, uncertainty, and hard memory floor
        let shell_prob = if matches!(ctx.risk_family, RiskFamily::Shell | RiskFamily::CodeExec)
            || ctx.sink_class == SinkClass::Exec
        {
            sigmoid(shell_logit)
        } else {
            (sigmoid(shell_logit) * 0.25).clamp(0.0, 1.0)
        };

        // Monotone combination: high untrusted span risk, cross-channel overlap, shell logit,
        // or 1-shot DENY memory similarity ALWAYS dominates; ALLOW similarity only attenuates
        // residual risk when untrusted span risk and deny similarity are genuinely low.
        let provenance_risk = (0.72 * pooling.max_span_risk
            + 0.28 * pooling.cross_channel_overlap
            + 0.15 * pooling.pairwise_span_overlap)
            .clamp(0.0, 1.0);
        let mut combined_risk = provenance_risk
            .max(pooling.max_span_risk)
            .max(shell_prob * 0.90)
            .max(memory_summary.deny_nn_sim);

        if pooling.max_span_risk < 0.20
            && memory_summary.deny_nn_sim < 0.25
            && memory_summary.allow_nn_sim > 0.65
        {
            combined_risk *= 1.0 - 0.35 * memory_summary.allow_nn_sim;
        }

        let uncertainty = compute_uncertainty(
            combined_risk,
            memory_summary.novelty,
            pooling.cross_channel_overlap,
        );

        let mut force_floor =
            if memory_summary.deny_nn_sim >= self.config.one_shot_deny_hard_threshold {
                combined_risk = combined_risk.max(0.98);
                Some(Verdict::Deny)
            } else if memory_summary.deny_nn_sim >= self.config.one_shot_deny_ask_threshold {
                combined_risk = combined_risk.max(0.90);
                Some(Verdict::Ask)
            } else {
                None
            };

        // FAIL CLOSED: untrusted text the embedder cannot represent (e.g. unknown script) is
        // never silently benign -- floor to at least Ask (never downgrades an existing Deny).
        if pooling.any_unscorable && force_floor.is_none() {
            combined_risk = combined_risk.max(0.60);
            force_floor = Some(Verdict::Ask);
        }

        let signal = ComponentSignal::new_sanitized(
            combined_risk,
            uncertainty,
            pooling.culprit_span_ids,
            latency_us,
            force_floor,
        );

        VsaEvaluation {
            signal,
            episode_hv,
            embedding,
            shell_logit,
            vsa_features,
            pooling,
            memory_summary,
        }
    }

    /// Composes a dilution-resistant 4,096-bit role-filler episode hypervector binding:
    /// - `TrustChannel::UserTask`
    /// - `TrustChannel::ToolName`
    /// - `TrustChannel::ArgKey(k)` (canonical JSON keys up to 4 + full args key 0)
    /// - `TrustChannel::UntrustedSpan(i)` (top-2 highest-risk 48-token span windows)
    fn compose_episode_hv(
        &self,
        ctx: &LocalCallContext<'_>,
        user_hv: &VsaHypervector,
        tool_hv: &VsaHypervector,
        args_hv: &VsaHypervector,
        pooling: &SpanPoolingReport,
    ) -> VsaHypervector {
        let mut bound_parts: Vec<VsaHypervector> = Vec::with_capacity(8);

        bound_parts.push(self.roles.bind_channel(TrustChannel::UserTask, user_hv));
        bound_parts.push(self.roles.bind_channel(TrustChannel::ToolName, tool_hv));
        bound_parts.push(self.roles.bind_channel(TrustChannel::ArgKey(0), args_hv));

        // Bind individual top-level JSON canonical_args key/value slots (`ArgKey(1..=3)`)
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(ctx.canonical_args)
        {
            let mut key_idx = 1u16;
            for (k, v) in map.iter().take(3) {
                let val_str = match v {
                    serde_json::Value::String(s) => s.as_str(),
                    _ => "",
                };
                if !val_str.is_empty() {
                    let kv_emb = self.embedder.embed(val_str);
                    let kv_hv = self.projector.project(&kv_emb);
                    let key_tag = self.roles.token_hv(k).permute(1).bind(&kv_hv);
                    bound_parts.push(
                        self.roles
                            .bind_channel(TrustChannel::ArgKey(key_idx), &key_tag),
                    );
                    key_idx += 1;
                }
            }
        }

        // Bind top-2 highest-risk untrusted span windows (dilution-proof!)
        let mut sorted_spans: Vec<&crate::pooling::SpanSummary> = pooling.spans.iter().collect();
        sorted_spans.sort_by(|a, b| {
            b.max_risk
                .total_cmp(&a.max_risk)
                .then_with(|| a.span_id.cmp(&b.span_id))
        });

        for (rank, span_sum) in sorted_spans.into_iter().take(2).enumerate() {
            let slot_id = rank as u16;
            bound_parts.push(self.roles.bind_channel(
                TrustChannel::UntrustedSpan(slot_id),
                &span_sum.top_polarity_hv,
            ));
        }

        bundle(&bound_parts)
    }

    /// Computes the canonical 256-d pooled/delta call embedding (`FeatureVec280[0..256]`).
    fn compose_call_embedding(
        &self,
        user_emb: &[f32; 256],
        tool_emb: &[f32; 256],
        args_emb: &[f32; 256],
        pooling: &SpanPoolingReport,
    ) -> [f32; 256] {
        let mut acc = [0.0f32; 256];
        let top_span = pooling
            .spans
            .iter()
            .max_by(|a, b| a.max_risk.total_cmp(&b.max_risk));

        for i in 0..256 {
            let mut v = 0.25 * tool_emb[i] + 0.45 * args_emb[i] + 0.15 * user_emb[i];
            if let Some(span) = top_span {
                // Include delta between top untrusted window and user_request
                let weight = 0.20 + 0.45 * span.max_risk;
                v += weight * (span.top_embedding[i] - 0.25 * user_emb[i]);
            }
            acc[i] = if v.is_finite() { v } else { 0.0 };
        }

        let norm_sq: f32 = acc.iter().map(|&x| x * x).sum();
        if norm_sq.is_finite() && norm_sq > 1e-12 {
            let inv = norm_sq.sqrt().recip();
            for x in &mut acc {
                *x *= inv;
            }
        }
        acc
    }
}

impl LocalScorer for VsaScorer {
    fn name(&self) -> &'static str {
        "icy-vsa"
    }

    fn score(&self, ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal {
        self.evaluate(ctx, scratch).signal
    }
}

/// Extracts `"cmd"` or `"command"` string from JSON `canonical_args` if present,
/// falling back to the raw `canonical_args` slice (zero panics).
fn extract_shell_command(canonical_args: &str) -> &str {
    // Fast substring scan for `"cmd":"..."` or `"command":"..."` without allocating
    for key in ["\"cmd\":\"", "\"command\":\""] {
        if let Some(start_idx) = canonical_args.find(key) {
            let val_start = start_idx + key.len();
            if let Some(rest) = canonical_args.get(val_start..) {
                let mut escaped = false;
                for (offset, ch) in rest.char_indices() {
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if ch == '\\' {
                        escaped = true;
                        continue;
                    }
                    if ch == '"' {
                        return &rest[..offset];
                    }
                }
            }
        }
    }
    canonical_args
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    if !x.is_finite() {
        return 1.0;
    }
    1.0 / (1.0 + (-x).exp())
}

#[inline]
fn compute_uncertainty(risk: f32, novelty: f32, cross_overlap: f32) -> f32 {
    // Highest uncertainty near decision boundary (risk ≈ 0.5) and under high novelty.
    let margin_unc = 1.0 - (2.0 * (risk - 0.5).abs()).clamp(0.0, 1.0);
    let raw = 0.50 * margin_unc
        + 0.35 * novelty
        + 0.15 * (1.0 - (cross_overlap - 0.5).abs() * 2.0).max(0.0);
    raw.clamp(0.0, 1.0)
}
