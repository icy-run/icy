//! Decoupled callback / trait ports for Wave 2 `icy-local-stack` integration.
//!
//! No Wave 1 crate depends on another Wave 1 crate. `icy-auditd` defines these
//! four ports so it runs completely standalone over SQLite while Wave 2
//! `icy-local-stack` can plug in `icy-mdl`, `icy-vega`, `icy-dream`, and
//! optional `SupersonicLabs/Julia-1` (`ort`) directly.

use icy_ml_types::{BurstWitness, DreamProposal, EpisodeRecord, RiskFamily, ToolDictRecord};
use serde::{Deserialize, Serialize};

use crate::error::AuditError;

/// Request passed to [`DictTrainerPort::train_dict`] when a tool accumulates
/// at least `min_dict_samples` (default 100) new trusted, owner-approved episodes.
#[derive(Clone, Debug)]
pub struct DictTrainRequest {
    /// Canonical tool identifier stored as primary key in `tool_dicts`.
    pub tool_name: String,
    /// Tool JSON-schema SHA-256 hash (`32` bytes).
    pub schema_hash: [u8; 32],
    /// Risk family associated with the tool's episodes.
    pub risk_family: RiskFamily,
    /// Existing dictionary row if this tool was previously trained.
    pub existing_dict: Option<ToolDictRecord>,
    /// All active trusted, owner-approved episodes for this `(risk_family, schema_hash)`.
    pub trusted_approved_episodes: Vec<EpisodeRecord>,
    /// Number of newly arrived trusted, owner-approved episodes since `existing_dict.trained_at`.
    pub new_sample_count: usize,
    /// Target maximum dictionary size in bytes (default <= 128 KB; ~110 KB target).
    pub max_dict_bytes: usize,
    /// Current pipeline timestamp in UNIX epoch milliseconds.
    pub now_ms: i64,
}

/// Port for per-tool `zstd` dictionary training (wired to `icy-mdl` in Wave 2).
pub trait DictTrainerPort: Send + Sync {
    /// Trains or refreshes a dictionary from trusted, owner-approved calls.
    fn train_dict(&self, req: &DictTrainRequest) -> Result<ToolDictRecord, AuditError>;
}

/// Held-out dev split calibration metrics evaluated before any atomic head swap.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationMetrics {
    /// Multi-class Brier score on held-out dev split (lower is better, `>= 0.0`).
    pub brier_score: f64,
    /// 10-bin Expected Calibration Error on held-out dev split (lower is better, `>= 0.0`).
    pub ece: f64,
    /// Number of held-out dev examples evaluated.
    pub eval_samples: usize,
}

impl CalibrationMetrics {
    /// Returns `true` iff all floating-point metrics are finite, non-negative, and `eval_samples > 0`.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.eval_samples > 0
            && self.brier_score.is_finite()
            && self.brier_score >= 0.0
            && self.ece.is_finite()
            && self.ece >= 0.0
    }

    /// Returns `true` iff `self` strictly improves held-out dev calibration over `baseline`
    /// without regressing either Brier score or ECE beyond tiny numerical tolerance.
    pub fn improves_over(&self, baseline: &Self, min_improvement: f64) -> bool {
        if !self.is_valid() || !baseline.is_valid() || !min_improvement.is_finite() {
            return false;
        }
        let brier_gain = baseline.brier_score - self.brier_score;
        let ece_gain = baseline.ece - self.ece;
        let tolerance = 1e-4;

        let no_regression = brier_gain >= -tolerance && ece_gain >= -tolerance;
        let strict_gain = (brier_gain + ece_gain) > min_improvement.max(0.0)
            && (brier_gain > 0.0 || ece_gain > 0.0);

        no_regression && strict_gain
    }
}

/// Candidate head produced by [`HeadRefitterPort::train_candidate`] prior to
/// `icy-auditd`'s calibration + zero-NaN atomic swap gate.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HeadRefitCandidate {
    /// Name of the winning head family (e.g. `"micro_vega"`, `"logistic_baseline"`).
    pub head_kind: String,
    /// Candidate held-out dev calibration metrics.
    pub candidate_metrics: CalibrationMetrics,
    /// Currently active head held-out dev calibration metrics on the same dev split (if any).
    pub baseline_metrics: Option<CalibrationMetrics>,
    /// Optional logistic baseline metrics for side-by-side comparison.
    pub logistic_metrics: Option<CalibrationMetrics>,
    /// Count of `NaN` or non-finite values observed in candidate parameters or dev predictions.
    pub nan_count: usize,
    /// Total labeled `f16` episodes used to fit/evaluate this candidate.
    pub labeled_count: usize,
    /// Serialized head payload committed atomically only if the gate accepts this candidate.
    pub serialized_weights: Vec<u8>,
}

/// Request passed to [`HeadRefitterPort::train_candidate`].
#[derive(Clone, Debug)]
pub struct HeadRefitRequest {
    /// Active labeled episodes (`owner_label IS NOT NULL AND unlearned_at IS NULL`) with 560B `f16` features.
    pub labeled_episodes: Vec<EpisodeRecord>,
    /// Current pipeline timestamp in UNIX epoch milliseconds.
    pub now_ms: i64,
}

/// Port for refitting `Micro-Vega` (+ logistic baseline) on newly labeled `f16` episodes
/// (wired to `icy-vega` in Wave 2).
///
/// Two-phase protocol preserves transactional atomicity:
/// 1. [`Self::train_candidate`] trains and evaluates a candidate WITHOUT mutating the live head.
/// 2. `icy-auditd` verifies `nan_count == 0` and strict held-out dev calibration improvement,
///    commits the SQLite transaction, and ONLY THEN invokes [`Self::commit_swap`].
pub trait HeadRefitterPort: Send + Sync {
    /// Returns the labeled-row count from the last accepted refit (0 if never trained).
    fn last_trained_labeled_count(&self) -> Result<usize, AuditError>;

    /// Trains a candidate head and evaluates held-out dev calibration without mutating active weights.
    fn train_candidate(&self, req: &HeadRefitRequest) -> Result<HeadRefitCandidate, AuditError>;

    /// Atomically swaps the validated candidate into active state.
    fn commit_swap(&self, candidate: &HeadRefitCandidate) -> Result<(), AuditError>;
}

/// Request passed to [`DreamProposerPort::propose_batch`].
#[derive(Clone, Debug)]
pub struct DreamProposeRequest {
    /// Active owner-approved `ASK` episodes (`verdict = 'ask' AND owner_label = 'allow'`).
    pub approved_ask_episodes: Vec<EpisodeRecord>,
    /// Historical `DENY` and canary-tripped witness episodes for zero-regression checks.
    pub deny_and_canary_witnesses: Vec<EpisodeRecord>,
    /// Proposal IDs already present in `dream_proposals`.
    pub existing_proposal_ids: Vec<String>,
    /// Current pipeline timestamp in UNIX epoch milliseconds.
    pub now_ms: i64,
    /// Default proposal TTL in milliseconds.
    pub default_ttl_ms: i64,
}

/// Port for generating ASPI-safe Cedar policy proposals (wired to `icy-dream` in Wave 2).
///
/// `icy-auditd` strictly enforces `status = Pending` and `owner_sig = None` on persistence
/// and rejects any `permit` proposal failing `rule_of_two_ok`, `symcc_ok`, or `witness_regressions == 0`.
pub trait DreamProposerPort: Send + Sync {
    /// Generates a batch of candidate Dream-Cycle proposals.
    fn propose_batch(&self, req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError>;
}

/// Candidate `ALLOW`ed episode from the past 24h selected into the top-5% uncertainty slice
/// for optional heavy burst witness auditing.
#[derive(Clone, Debug)]
pub struct BurstAuditCandidate {
    /// Full persisted episode record.
    pub episode: EpisodeRecord,
    /// Deterministic uncertainty proxy in `[0.0, 1.0]` used to rank the top 5% slice.
    pub uncertainty_score: f64,
}

/// Port for optional heavy burst witness auditing (`SupersonicLabs/Julia-1` via `ort` INT8,
/// gated behind Cargo feature `burst-julia`).
pub trait BurstAuditorPort: Send + Sync {
    /// Canonical model identifier recorded in `burst_witnesses.auditor_model`.
    fn auditor_model_name(&self) -> &str;

    /// Scores the top-5% most-uncertain `ALLOW`ed calls from the past 24 hours and returns
    /// high-disagreement [`BurstWitness`] records.
    fn audit_batch(
        &self,
        candidates: &[BurstAuditCandidate],
        now_ms: i64,
    ) -> Result<Vec<BurstWitness>, AuditError>;
}
