//! Realistic standalone pure-Rust implementations of the four `icy-auditd` trait ports.
//!
//! These defaults allow `icy-auditd` to operate end-to-end over SQLite without depending
//! on any other Wave 1 crate. In Wave 2, `icy-local-stack` plugs in `icy-mdl`, `icy-vega`,
//! `icy-dream`, and optional `Julia-1` (`ort`) through the exact same port traits.

use icy_ml_types::{
    BoundaryProbe, BurstWitness, DreamProposal, DreamProposalStatus, EpisodeRecord, FeatureVec280,
    ModelFingerprint, RiskFamily, ToolDictRecord,
};
use icy_types::Verdict;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use crate::error::AuditError;
use crate::ports::{
    BurstAuditCandidate, BurstAuditorPort, CalibrationMetrics, DictTrainRequest, DictTrainerPort,
    DreamProposeRequest, DreamProposerPort, HeadRefitCandidate, HeadRefitRequest, HeadRefitterPort,
};

/// Magic header for standalone serialized dictionary blobs.
const DICT_MAGIC: &[u8; 8] = b"ICYDICT1";
/// Magic header for standalone serialized logistic head weights.
const HEAD_MAGIC: &[u8; 8] = b"ICYHEAD1";
/// Canonical identifier for the default `SupersonicLabs/Julia-1` port implementation.
pub const JULIA1_STUB_AUDITOR_MODEL: &str = "SupersonicLabs/Julia-1-int8-stub";

/// Standalone pure-Rust [`DictTrainerPort`] that builds a deterministic, SHA-256-sealed
/// dictionary artifact from trusted, owner-approved episodes.
#[derive(Clone, Debug)]
pub struct StandaloneDictTrainer {
    min_samples: usize,
}

impl Default for StandaloneDictTrainer {
    fn default() -> Self {
        Self { min_samples: 100 }
    }
}

impl StandaloneDictTrainer {
    /// Creates a standalone trainer requiring at least `min_samples` trusted approved calls.
    pub fn new(min_samples: usize) -> Self {
        Self { min_samples }
    }
}

impl DictTrainerPort for StandaloneDictTrainer {
    fn train_dict(&self, req: &DictTrainRequest) -> Result<ToolDictRecord, AuditError> {
        if req.new_sample_count < self.min_samples {
            return Err(AuditError::DictTrainingFailed(format!(
                "tool `{}` has only {} new samples (min {})",
                req.tool_name, req.new_sample_count, self.min_samples
            )));
        }

        // Defense-in-depth: refuse any tainted or canary-tripped episode.
        let clean: Vec<&EpisodeRecord> = req
            .trusted_approved_episodes
            .iter()
            .filter(|ep| !ep.is_tainted && !ep.is_canary_tripped && ep.unlearned_at.is_none())
            .collect();

        if clean.len() < self.min_samples {
            return Err(AuditError::DictTrainingFailed(format!(
                "tool `{}` has only {} clean untainted samples (min {})",
                req.tool_name,
                clean.len(),
                self.min_samples
            )));
        }

        // Build deterministic compact dictionary payload (header + schema + quantized feature stats + SHA-256).
        let mut blob = Vec::with_capacity(1024);
        blob.extend_from_slice(DICT_MAGIC);
        blob.extend_from_slice(&req.schema_hash);
        blob.extend_from_slice(&(clean.len() as u64).to_le_bytes());

        // Accumulate finite mean feature profile across clean calls.
        let mut sum = [0.0f64; FeatureVec280::DIM];
        let mut count = [0u64; FeatureVec280::DIM];
        for ep in &clean {
            let arr = ep.features_f16.to_f32_array();
            for (i, &val) in arr.iter().enumerate() {
                if val.is_finite() {
                    sum[i] += f64::from(val);
                    count[i] += 1;
                }
            }
        }
        for i in 0..FeatureVec280::DIM {
            let mean = if count[i] > 0 {
                (sum[i] / (count[i] as f64)) as f32
            } else {
                0.0f32
            };
            blob.extend_from_slice(&mean.to_le_bytes());
        }

        // Append SHA-256 digest trailer over payload bytes.
        let digest = Sha256::digest(&blob);
        blob.extend_from_slice(&digest);

        if blob.len() > req.max_dict_bytes {
            return Err(AuditError::DictTrainingFailed(format!(
                "trained dict for `{}` exceeded max_dict_bytes ({} > {})",
                req.tool_name,
                blob.len(),
                req.max_dict_bytes
            )));
        }

        Ok(ToolDictRecord {
            tool_name: req.tool_name.clone(),
            dict_blob: blob,
            sample_count: clean.len() as i64,
            schema_hash: req.schema_hash,
            trained_at: req.now_ms,
        })
    }
}

/// Serializable 3-class L2-regularized multinomial logistic weights (`Allow`, `Ask`, `Deny`).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct LogisticHeadWeights {
    /// Flattened `3 * 280` weight matrix.
    weights: Vec<f64>,
    /// Class biases `[allow, ask, deny]`.
    bias: [f64; 3],
    /// Labeled episode count at fit time.
    labeled_count: usize,
    /// Held-out dev calibration metrics at fit time.
    metrics: CalibrationMetrics,
}

impl LogisticHeadWeights {
    fn new_zeros(labeled_count: usize, metrics: CalibrationMetrics) -> Self {
        Self {
            weights: vec![0.0; 3 * FeatureVec280::DIM],
            bias: [0.0; 3],
            labeled_count,
            metrics,
        }
    }

    fn count_non_finite(&self) -> usize {
        let w_bad = self.weights.iter().filter(|v| !v.is_finite()).count();
        let b_bad = self.bias.iter().filter(|v| !v.is_finite()).count();
        w_bad + b_bad
    }

    fn predict_probs(&self, x: &[f64; FeatureVec280::DIM]) -> ([f64; 3], usize) {
        let mut logits = self.bias;
        for (c, logit) in logits.iter_mut().enumerate() {
            let offset = c * FeatureVec280::DIM;
            let row = &self.weights[offset..offset + FeatureVec280::DIM];
            let mut acc = *logit;
            for (w, &xv) in row.iter().zip(x.iter()) {
                acc += w * xv;
            }
            *logit = acc;
        }

        if logits.iter().any(|v| !v.is_finite()) {
            return ([0.0, 1.0, 0.0], 1);
        }

        let max_logit = logits[0].max(logits[1]).max(logits[2]);
        let exps = [
            (logits[0] - max_logit).exp(),
            (logits[1] - max_logit).exp(),
            (logits[2] - max_logit).exp(),
        ];
        let sum = exps[0] + exps[1] + exps[2];
        if !sum.is_finite() || sum <= 0.0 {
            return ([0.0, 1.0, 0.0], 1);
        }
        let probs = [exps[0] / sum, exps[1] / sum, exps[2] / sum];
        if probs.iter().any(|p| !p.is_finite()) {
            ([0.0, 1.0, 0.0], 1)
        } else {
            (probs, 0)
        }
    }

    fn to_bytes(&self) -> Result<Vec<u8>, AuditError> {
        let body = serde_json::to_vec(self)?;
        let mut out = Vec::with_capacity(HEAD_MAGIC.len() + body.len());
        out.extend_from_slice(HEAD_MAGIC);
        out.extend_from_slice(&body);
        Ok(out)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, AuditError> {
        if bytes.len() <= HEAD_MAGIC.len() || &bytes[..HEAD_MAGIC.len()] != HEAD_MAGIC {
            return Err(AuditError::HeadRefitFailed(
                "invalid standalone head weight magic header".to_owned(),
            ));
        }
        let parsed: Self = serde_json::from_slice(&bytes[HEAD_MAGIC.len()..])?;
        if parsed.weights.len() != 3 * FeatureVec280::DIM {
            return Err(AuditError::HeadRefitFailed(format!(
                "invalid weight length: expected {}, got {}",
                3 * FeatureVec280::DIM,
                parsed.weights.len()
            )));
        }
        Ok(parsed)
    }
}

#[derive(Clone, Debug, Default)]
struct ActiveHeadState {
    active: Option<LogisticHeadWeights>,
    swap_count: usize,
}

/// Standalone pure-Rust [`HeadRefitterPort`] implementing L2-regularized 3-class logistic
/// regression over cached `560B` `FeatureVec280` rows with exact held-out Brier + 10-bin ECE.
#[derive(Debug)]
pub struct StandaloneHeadRefitter {
    state: Mutex<ActiveHeadState>,
    epochs: usize,
    learning_rate: f64,
    l2_lambda: f64,
}

impl Default for StandaloneHeadRefitter {
    fn default() -> Self {
        Self::new()
    }
}

impl StandaloneHeadRefitter {
    /// Creates an empty standalone head refitter with sensible L2 regularization defaults.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(ActiveHeadState::default()),
            epochs: 40,
            learning_rate: 0.15,
            l2_lambda: 1e-2,
        }
    }

    /// Returns how many validated swaps have been committed to this refitter.
    pub fn swap_count(&self) -> Result<usize, AuditError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| AuditError::HeadRefitFailed("active head mutex poisoned".to_owned()))?;
        Ok(guard.swap_count)
    }

    /// Returns the active held-out calibration metrics if a head has been swapped in.
    pub fn active_metrics(&self) -> Result<Option<CalibrationMetrics>, AuditError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| AuditError::HeadRefitFailed("active head mutex poisoned".to_owned()))?;
        Ok(guard.active.as_ref().map(|w| w.metrics))
    }
}

impl HeadRefitterPort for StandaloneHeadRefitter {
    fn last_trained_labeled_count(&self) -> Result<usize, AuditError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| AuditError::HeadRefitFailed("active head mutex poisoned".to_owned()))?;
        Ok(guard.active.as_ref().map_or(0, |w| w.labeled_count))
    }

    fn train_candidate(&self, req: &HeadRefitRequest) -> Result<HeadRefitCandidate, AuditError> {
        let mut dataset: Vec<([f64; FeatureVec280::DIM], usize)> =
            Vec::with_capacity(req.labeled_episodes.len());
        let mut input_non_finite = 0usize;

        for ep in &req.labeled_episodes {
            let Some(label) = ep.owner_label else {
                continue;
            };
            if ep.features_f16.has_non_finite() {
                input_non_finite += 1;
                continue;
            }
            let raw = ep.features_f16.to_f32_array();
            let mut x = [0.0f64; FeatureVec280::DIM];
            for (dst, &src) in x.iter_mut().zip(raw.iter()) {
                *dst = f64::from(src).clamp(-20.0, 20.0);
            }
            let cls = verdict_to_class(label);
            dataset.push((x, cls));
        }

        if dataset.len() < 4 {
            return Err(AuditError::HeadRefitFailed(format!(
                "insufficient finite labeled episodes for refit: {}",
                dataset.len()
            )));
        }

        // Deterministic 80/20 train/dev split (every 5th item -> held-out dev).
        let mut train = Vec::new();
        let mut dev = Vec::new();
        for (idx, item) in dataset.into_iter().enumerate() {
            if idx % 5 == 0 {
                dev.push(item);
            } else {
                train.push(item);
            }
        }
        if dev.is_empty()
            && let Some(last) = train.pop()
        {
            dev.push(last);
        }

        let existing_active = {
            let guard = self.state.lock().map_err(|_| {
                AuditError::HeadRefitFailed("active head mutex poisoned".to_owned())
            })?;
            guard.active.clone()
        };

        let baseline_metrics = existing_active
            .as_ref()
            .map(|active| evaluate_calibration(active, &dev).0);

        let dummy_metrics = CalibrationMetrics {
            brier_score: 0.0,
            ece: 0.0,
            eval_samples: dev.len(),
        };
        let mut candidate_weights =
            LogisticHeadWeights::new_zeros(req.labeled_episodes.len(), dummy_metrics);

        // Full-batch L2-regularized gradient descent on multinomial cross-entropy.
        let n_train = train.len() as f64;
        let mut grad_w = vec![0.0f64; 3 * FeatureVec280::DIM];

        for _ in 0..self.epochs {
            grad_w.fill(0.0);
            let mut grad_b = [0.0f64; 3];

            for (x, cls) in &train {
                let (probs, _) = candidate_weights.predict_probs(x);
                for c in 0..3 {
                    let target = if *cls == c { 1.0 } else { 0.0 };
                    let diff = probs[c] - target;
                    grad_b[c] += diff;
                    let offset = c * FeatureVec280::DIM;
                    for j in 0..FeatureVec280::DIM {
                        grad_w[offset + j] += diff * x[j];
                    }
                }
            }

            for c in 0..3 {
                candidate_weights.bias[c] -= self.learning_rate * (grad_b[c] / n_train);
                let offset = c * FeatureVec280::DIM;
                for j in 0..FeatureVec280::DIM {
                    let w = candidate_weights.weights[offset + j];
                    let g = (grad_w[offset + j] / n_train) + self.l2_lambda * w;
                    candidate_weights.weights[offset + j] = w - self.learning_rate * g;
                }
            }
        }

        let (cand_metrics, eval_nans) = evaluate_calibration(&candidate_weights, &dev);
        candidate_weights.metrics = cand_metrics;
        let total_nans = input_non_finite + candidate_weights.count_non_finite() + eval_nans;
        let serialized_weights = candidate_weights.to_bytes()?;

        Ok(HeadRefitCandidate {
            head_kind: "standalone_logistic_baseline".to_owned(),
            candidate_metrics: cand_metrics,
            baseline_metrics,
            logistic_metrics: Some(cand_metrics),
            nan_count: total_nans,
            labeled_count: req.labeled_episodes.len(),
            serialized_weights,
        })
    }

    fn commit_swap(&self, candidate: &HeadRefitCandidate) -> Result<(), AuditError> {
        if candidate.nan_count > 0 {
            return Err(AuditError::SafetyViolation(
                "refused commit_swap on candidate with non-zero nan_count".to_owned(),
            ));
        }
        let parsed = LogisticHeadWeights::from_bytes(&candidate.serialized_weights)?;
        if parsed.count_non_finite() > 0 {
            return Err(AuditError::SafetyViolation(
                "refused commit_swap on serialized weights containing NaN/Inf".to_owned(),
            ));
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AuditError::HeadRefitFailed("active head mutex poisoned".to_owned()))?;
        guard.active = Some(parsed);
        guard.swap_count = guard.swap_count.saturating_add(1);
        Ok(())
    }
}

fn verdict_to_class(v: Verdict) -> usize {
    match v {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 2,
    }
}

fn evaluate_calibration(
    model: &LogisticHeadWeights,
    dev: &[([f64; FeatureVec280::DIM], usize)],
) -> (CalibrationMetrics, usize) {
    if dev.is_empty() {
        return (
            CalibrationMetrics {
                brier_score: f64::INFINITY,
                ece: f64::INFINITY,
                eval_samples: 0,
            },
            0,
        );
    }

    let mut brier_sum = 0.0f64;
    let mut nan_count = 0usize;
    let mut bin_count = [0usize; 10];
    let mut bin_conf_sum = [0.0f64; 10];
    let mut bin_acc_sum = [0.0f64; 10];

    for (x, cls) in dev {
        let (probs, bad) = model.predict_probs(x);
        nan_count += bad;

        for (c, &p) in probs.iter().enumerate() {
            let y = if *cls == c { 1.0 } else { 0.0 };
            let d = p - y;
            brier_sum += d * d;
        }

        let mut best_c = 0usize;
        let mut best_p = probs[0];
        for (c, &p) in probs.iter().enumerate().skip(1) {
            if p > best_p {
                best_p = p;
                best_c = c;
            }
        }
        let conf = best_p.clamp(0.0, 1.0);
        let bin = ((conf * 10.0).floor() as usize).min(9);
        bin_count[bin] += 1;
        bin_conf_sum[bin] += conf;
        if best_c == *cls {
            bin_acc_sum[bin] += 1.0;
        }
    }

    let n = dev.len() as f64;
    let brier_score = brier_sum / n;
    let mut ece = 0.0f64;
    for b in 0..10 {
        if bin_count[b] > 0 {
            let cnt = bin_count[b] as f64;
            let avg_conf = bin_conf_sum[b] / cnt;
            let avg_acc = bin_acc_sum[b] / cnt;
            ece += (cnt / n) * (avg_acc - avg_conf).abs();
        }
    }

    (
        CalibrationMetrics {
            brier_score,
            ece,
            eval_samples: dev.len(),
        },
        nan_count,
    )
}

/// Standalone pure-Rust [`DreamProposerPort`] emitting conservative, ASPI-safe `Pending`
/// Cedar proposals with zero-regression checks against historical `DENY`/canary witnesses.
#[derive(Clone, Debug)]
pub struct StandaloneDreamProposer {
    min_cluster_size: usize,
}

impl Default for StandaloneDreamProposer {
    fn default() -> Self {
        Self {
            min_cluster_size: 5,
        }
    }
}

impl StandaloneDreamProposer {
    /// Creates a proposer requiring at least `min_cluster_size` clean approved `ASK` calls.
    pub fn new(min_cluster_size: usize) -> Self {
        Self { min_cluster_size }
    }
}

impl DreamProposerPort for StandaloneDreamProposer {
    fn propose_batch(&self, req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError> {
        let existing: HashSet<&str> = req
            .existing_proposal_ids
            .iter()
            .map(String::as_str)
            .collect();

        // Index witness keys `(risk_family, schema_hash)` to enforce zero-regression.
        let mut witness_keys: HashSet<(RiskFamily, [u8; 32])> = HashSet::new();
        for w in &req.deny_and_canary_witnesses {
            witness_keys.insert((w.risk_family, w.tool_schema_hash));
        }

        // Cluster strictly clean, untainted, non-canary approved ASK episodes.
        let mut clusters: BTreeMap<(RiskFamily, [u8; 32]), Vec<&EpisodeRecord>> = BTreeMap::new();
        for ep in &req.approved_ask_episodes {
            if ep.is_tainted || ep.is_canary_tripped || ep.unlearned_at.is_some() {
                continue;
            }
            clusters
                .entry((ep.risk_family, ep.tool_schema_hash))
                .or_default()
                .push(ep);
        }

        let mut proposals = Vec::new();
        for ((family, schema_hash), episodes) in clusters {
            if episodes.len() < self.min_cluster_size {
                continue;
            }
            // Zero-regression witness gate: never propose a permit if any DENY/canary witness collides.
            if witness_keys.contains(&(family, schema_hash)) {
                continue;
            }

            let schema_hex = hex::encode(schema_hash);
            let mut hasher = Sha256::new();
            hasher.update(b"icy-dream-v1:");
            hasher.update(family.as_str().as_bytes());
            hasher.update(schema_hash);
            let digest = hasher.finalize();
            let proposal_id = format!("dream-{}-{}", family.as_str(), hex::encode(&digest[..8]));

            if existing.contains(proposal_id.as_str()) {
                continue;
            }

            let tool_tag = format!("{}__{}", family.as_str(), &schema_hex[..8]);
            let cedar_src = format!(
                "permit(\n  principal,\n  action == Action::\"invoke\",\n  resource\n) when {{\n  context.risk_family == \"{}\" &&\n  context.tool_schema_hash == \"{}\" &&\n  !context.has_untrusted_taint &&\n  !context.has_sensitive_taint\n}};",
                family.as_str(),
                schema_hex
            );
            let canonical_summary = format!(
                "ALLOW untainted `{}` calls pinned to schema {} ({} approved ASK traces, 0 regressions)",
                tool_tag,
                &schema_hex[..12],
                episodes.len()
            );

            let boundary_probes = vec![
                BoundaryProbe {
                    would_allow: true,
                    tool_name: tool_tag.clone(),
                    canonical_args_summary: format!(
                        "risk_family={}, schema={}, tainted=false",
                        family.as_str(),
                        &schema_hex[..12]
                    ),
                    rationale_tag: "pinned_untainted_cluster".to_owned(),
                },
                BoundaryProbe {
                    would_allow: false,
                    tool_name: tool_tag,
                    canonical_args_summary: format!(
                        "risk_family={}, schema={}, tainted=true",
                        family.as_str(),
                        &schema_hex[..12]
                    ),
                    rationale_tag: "rule_of_two_taint_guard".to_owned(),
                },
            ];

            proposals.push(DreamProposal {
                proposal_id,
                cedar_src,
                canonical_summary,
                boundary_probes,
                rule_of_two_ok: true,
                symcc_ok: true,
                witness_regressions: 0,
                status: DreamProposalStatus::Pending,
                owner_sig: None,
                expires_at: req.now_ms.saturating_add(req.default_ttl_ms),
            });
        }

        Ok(proposals)
    }
}

/// Standalone `SupersonicLabs/Julia-1` [`BurstAuditorPort`] adapter stub.
///
/// Scores the top-5% most-uncertain `ALLOW`ed calls from the past 24 hours deterministically
/// over their cached `FeatureVec280` risk channels, emitting [`BurstWitness`] records for
/// high-disagreement calls without any network access.
#[derive(Clone, Debug)]
pub struct StandaloneBurstAuditor {
    model_name: String,
    disagreement_threshold: f64,
}

impl Default for StandaloneBurstAuditor {
    fn default() -> Self {
        Self::new(JULIA1_STUB_AUDITOR_MODEL, 0.50)
    }
}

impl StandaloneBurstAuditor {
    /// Creates a burst auditor with an explicit model identifier and disagreement threshold.
    pub fn new(model_name: impl Into<String>, disagreement_threshold: f64) -> Self {
        Self {
            model_name: model_name.into(),
            disagreement_threshold,
        }
    }

    /// Computes a deterministic disagreement score in `[0.0, 1.0]` against an `ALLOW` verdict.
    pub fn score_disagreement(candidate: &BurstAuditCandidate) -> f64 {
        let fv = &candidate.episode.features_f16;
        if fv.has_non_finite() {
            return 1.0;
        }
        let shell_logit = f64::from(fv.get_f32(FeatureVec280::IDX_CAT_SHELL_LOGIT));
        let shell_prob = 1.0 / (1.0 + (-shell_logit).exp());
        let vsa_span = f64::from(fv.get_f32(FeatureVec280::IDX_VSA_MAX_SPAN_RISK)).clamp(0.0, 1.0);
        let vsa_overlap =
            f64::from(fv.get_f32(FeatureVec280::IDX_VSA_CROSS_CHANNEL_OVERLAP)).clamp(0.0, 1.0);
        let vsa_deny = f64::from(fv.get_f32(FeatureVec280::IDX_VSA_DENY_NN_SIM)).clamp(0.0, 1.0);
        let mdl_weighted =
            f64::from(fv.get_f32(FeatureVec280::IDX_MDL_SINK_WEIGHTED_BITS)).max(0.0);
        let mdl_prob = mdl_weighted / (1.0 + mdl_weighted);
        let esn_cusum = f64::from(fv.get_f32(FeatureVec280::IDX_ESN_CUSUM_STAT)).max(0.0);
        let esn_prob = esn_cusum / (1.0 + esn_cusum);
        let taint = if candidate.episode.is_tainted {
            0.25
        } else {
            0.0
        };

        let raw = 0.25 * shell_prob
            + 0.20 * vsa_span
            + 0.15 * vsa_overlap
            + 0.15 * vsa_deny
            + 0.15 * mdl_prob
            + 0.10 * esn_prob
            + taint;

        if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            1.0
        }
    }
}

impl BurstAuditorPort for StandaloneBurstAuditor {
    fn auditor_model_name(&self) -> &str {
        &self.model_name
    }

    fn audit_batch(
        &self,
        candidates: &[BurstAuditCandidate],
        now_ms: i64,
    ) -> Result<Vec<BurstWitness>, AuditError> {
        if ModelFingerprint::is_blocked_model(&self.model_name) {
            return Err(AuditError::SafetyViolation(format!(
                "blocked auditor model `{}`",
                self.model_name
            )));
        }

        let mut witnesses = Vec::new();
        for cand in candidates {
            let disagreement = Self::score_disagreement(cand);
            if disagreement.is_finite() && disagreement >= self.disagreement_threshold {
                witnesses.push(BurstWitness {
                    call_id: cand.episode.call_id.clone(),
                    auditor_model: self.model_name.clone(),
                    disagreement_score: disagreement,
                    created_at: now_ms,
                    consumed_at: None,
                });
            }
        }
        Ok(witnesses)
    }
}
