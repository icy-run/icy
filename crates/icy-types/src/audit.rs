//! Immutable audit record capturing every stage verdict and taint state.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CanaryEvent, TaintState, Verdict};

/// Explicit evaluation outcome status distinguishing live enforcement, dry-run simulation,
/// and fail-closed errors in audit logs and UI telemetry.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    /// Call was explicitly permitted by policy and forwarded.
    AllowedPolicy,
    /// Call was denied by Ring-0, Cedar PDP, freeze latch, canary, or human reviewer.
    Denied,
    /// Call was staged for human approval (`Ask`) or defaulted fail-closed to staged.
    #[default]
    Staged,
    /// Call was allowed by live policy, while a `dry_run = true` rule would have denied it.
    DryRunWouldDeny,
    /// Call was allowed by live policy, while a `dry_run = true` rule would have staged (`Ask`) it.
    DryRunWouldAsk,
    /// Evaluation encountered an internal or upstream error and failed closed.
    ErroredFailClosed,
}

impl DecisionStatus {
    /// Maps a live [`Verdict`] onto its canonical live [`DecisionStatus`].
    #[inline]
    #[must_use]
    pub const fn from_verdict(verdict: Verdict) -> Self {
        match verdict {
            Verdict::Allow => Self::AllowedPolicy,
            Verdict::Ask => Self::Staged,
            Verdict::Deny => Self::Denied,
        }
    }

    /// Returns the canonical snake_case string representation used in SQLite and JSON.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowedPolicy => "allowed_policy",
            Self::Denied => "denied",
            Self::Staged => "staged",
            Self::DryRunWouldDeny => "dry_run_would_deny",
            Self::DryRunWouldAsk => "dry_run_would_ask",
            Self::ErroredFailClosed => "errored_fail_closed",
        }
    }
}

impl fmt::Display for DecisionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DecisionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allowed_policy" => Ok(Self::AllowedPolicy),
            "denied" => Ok(Self::Denied),
            "staged" => Ok(Self::Staged),
            "dry_run_would_deny" => Ok(Self::DryRunWouldDeny),
            "dry_run_would_ask" => Ok(Self::DryRunWouldAsk),
            "errored_fail_closed" => Ok(Self::ErroredFailClosed),
            other => Err(format!("invalid decision_status '{other}'")),
        }
    }
}

/// Append-only audit log entry persisted locally and batched to `icy-cloud`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditRow {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub task_id: Option<String>,
    pub namespaced_tool: String,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub canonical_args_sha256: [u8; 32],
    pub ring0_verdict: Verdict,
    pub pdp_verdict: Verdict,
    pub jev_probs: Option<BTreeMap<String, f64>>,
    pub second_judge_verdict: Option<Verdict>,
    pub final_verdict: Verdict,
    #[serde(default)]
    pub decision_status: DecisionStatus,
    pub taint_state: TaintState,
    pub latency_ms: u64,
    pub approved_by: Option<String>,
    #[serde(default)]
    pub sealed_handles_count: u32,
    #[serde(default)]
    pub canary_tripped: Option<CanaryEvent>,
    pub created_at: DateTime<Utc>,
}

impl AuditRow {
    /// Verifies that `final_verdict` never downgrades `ring0_verdict`, `pdp_verdict`,
    /// or `second_judge_verdict` on the monotone verdict lattice.
    pub fn verify_monotonicity(&self) -> bool {
        let floor = Verdict::compose_pipeline(
            self.ring0_verdict,
            self.pdp_verdict,
            self.second_judge_verdict.unwrap_or(Verdict::Allow),
        );
        self.final_verdict >= floor
    }
}
