//! ASPI-safe approval contracts rendered solely from canonicalized call diffs and raw provenance.
//!
//! By design, none of these structs carry agent-written summaries or justification prose.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CanonicalPath, CanonicalUrl, MoneyAmount, SensitivityLevel, TaintState, TrustLevel};

/// Canonicalized action diff presented to human approvers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanonicalDiff {
    pub namespaced_tool: String,
    pub upstream: String,
    pub tool: String,
    pub canonical_args: serde_json::Value,
    pub resolved_paths: Vec<CanonicalPath>,
    pub resolved_urls: Vec<CanonicalUrl>,
    pub money: Option<MoneyAmount>,
}

/// Raw provenance ledger entry explaining where call inputs originated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceEntry {
    pub source_id: String,
    pub kind: String,
    pub trust: TrustLevel,
    pub sens: SensitivityLevel,
    pub observed_at: DateTime<Utc>,
}

/// Approval request dispatched over the relay to `app.icy.run`, Discord, or SMS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalEvent {
    pub call_id: Uuid,
    pub canonical_diff: CanonicalDiff,
    pub provenance: Vec<ProvenanceEntry>,
    pub taint_state: TaintState,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub body_sha256: [u8; 32],
    pub expires_at: DateTime<Utc>,
}

/// Scope governing how a reusable human-issued [`ApprovalGrant`] applies to subsequent calls.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantScope {
    /// Applies to invocations of `namespaced_tool`.
    Tool,
    /// Applies to invocations of `namespaced_tool` matching `target_pattern`.
    ToolAndTarget,
    /// Applies to invocations bound to a specific `task_id`.
    Task,
    /// Applies across the current session.
    Session,
}

/// Optional scoped approval grant cryptographically committed to by `ApprovalDecision.cloud_sig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApprovalGrant {
    pub grant_id: Uuid,
    pub scope: GrantScope,
    pub namespaced_tool: String,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub target_pattern: Option<String>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub auth_strength: crate::AuthStrength,
    pub expires_at: DateTime<Utc>,
}
