//! Structured telemetry report emitted by [`crate::run_once`] before ephemeral subprocess exit.

use serde::{Deserialize, Serialize};

use crate::guard::GuardDecision;
use crate::ports::CalibrationMetrics;

/// Summary of Step 1 (`tool_dicts` refresh).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictRefreshSummary {
    /// Number of `(risk_family, schema_hash)` tool groups inspected.
    pub tools_evaluated: usize,
    /// Number of tool dictionaries trained and persisted atomically.
    pub dicts_refreshed: usize,
    /// Canonical names of tools whose dictionaries were refreshed.
    pub refreshed_tools: Vec<String>,
    /// Total bytes stored across all rows in `tool_dicts` after refresh.
    pub total_dict_bytes: usize,
}

/// Outcome of Step 2 (`Micro-Vega` + logistic head refit & calibration gate).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadRefitStatus {
    /// Skipped because the resource gate refused the run.
    #[default]
    NotRun,
    /// Skipped because labeled episode count did not grow or was below minimum threshold.
    SkippedNoNewLabels,
    /// Candidate rejected due to `NaN`/non-finite weights or predictions.
    RejectedNonFinite,
    /// Candidate rejected because held-out dev calibration did not improve.
    RejectedCalibrationRegressed,
    /// Candidate passed zero-NaN and calibration gates and was atomically swapped.
    Swapped,
}

/// Summary of Step 2 (`HeadRefitterPort` evaluation and atomic swap decision).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HeadRefitSummary {
    pub status: HeadRefitStatus,
    pub labeled_count: usize,
    pub previous_labeled_count: usize,
    pub candidate_head_kind: Option<String>,
    pub candidate_metrics: Option<CalibrationMetrics>,
    pub baseline_metrics: Option<CalibrationMetrics>,
    pub logistic_metrics: Option<CalibrationMetrics>,
    /// `baseline_brier - candidate_brier` (positive means improvement).
    pub brier_delta: Option<f64>,
    /// `baseline_ece - candidate_ece` (positive means improvement).
    pub ece_delta: Option<f64>,
    pub nan_count: usize,
    pub swapped: bool,
}

/// Summary of Step 3 (`DreamProposerPort` batch generation and `Pending` persistence).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamBatchSummary {
    pub approved_ask_count: usize,
    pub witness_count: usize,
    pub proposals_generated: usize,
    pub proposals_persisted: usize,
    pub proposals_rejected_unsafe: usize,
    pub persisted_proposal_ids: Vec<String>,
}

/// Outcome of Step 4 (optional `burst-julia` witness-and-replay runner).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BurstAuditStatus {
    /// Skipped because the resource gate refused the run.
    #[default]
    NotRun,
    /// Skipped cleanly because Cargo feature `burst-julia` is OFF (default).
    FeatureDisabled,
    /// Feature `burst-julia` is ON, but there were no eligible `ALLOW`ed calls in the past 24h.
    SkippedNoCandidates { auditor_model: String },
    /// Feature `burst-julia` executed against the top 5% most-uncertain `ALLOW`ed calls.
    Executed {
        auditor_model: String,
        candidates_scanned: usize,
        candidates_audited: usize,
        witnesses_written: usize,
    },
}

/// Complete structured summary returned by one ephemeral `icy-auditd` run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditRunReport {
    /// Unique identifier for this one-shot run.
    pub run_id: String,
    /// Run start timestamp in UNIX epoch milliseconds.
    pub started_at_ms: i64,
    /// Total wall-clock duration of the one-shot run in milliseconds.
    pub duration_ms: u64,
    /// Result of evaluating the fail-closed resource-safety gate.
    pub guard_decision: GuardDecision,
    /// `true` iff the pipeline executed (gate passed and transaction committed).
    pub executed: bool,
    /// Step 1 telemetry.
    pub dicts: DictRefreshSummary,
    /// Step 2 telemetry.
    pub head_refit: HeadRefitSummary,
    /// Step 3 telemetry.
    pub dream: DreamBatchSummary,
    /// Step 4 telemetry.
    pub burst: BurstAuditStatus,
    /// Process exit code suitable for ephemeral CLI subprocesses (`0` on clean run or safe skip).
    pub exit_code: i32,
}
