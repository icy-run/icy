//! Wave H0 hardening & usability wire contracts.
//!
//! All input/wire structs enforce `#[serde(deny_unknown_fields)]` and derive `JsonSchema`.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CanonicalCall, CanonicalDiff, ProvenanceEntry, TaintState};

/// Verified authentication channel strength attached by `icy-cloud` to every
/// signed `ApprovalDecision`, `ApprovalGrant`, and `PinApprovalDecision`.
///
/// Defaults fail-closed to [`AuthStrength::Sms`] (lowest assurance; cannot mint leases or approve
/// remote MCP pin updates).
#[derive(
    Copy,
    Clone,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuthStrength {
    #[default]
    Sms = 0,
    Discord = 1,
    Totp = 2,
    Passkey = 3,
}

impl AuthStrength {
    /// SMS may NEVER mint multi-use scoped leases. Discord is rejected when
    /// `require_passkey_for_leases` is enabled.
    #[inline]
    #[must_use]
    pub const fn can_mint_lease(self, allow_totp: bool, allow_discord: bool) -> bool {
        match self {
            Self::Passkey => true,
            Self::Totp => allow_totp,
            Self::Discord => allow_discord,
            Self::Sms => false,
        }
    }

    /// Remote MCP tool-schema pin updates require WebAuthn Passkey or TOTP.
    #[inline]
    #[must_use]
    pub const fn can_approve_pin(self) -> bool {
        matches!(self, Self::Passkey | Self::Totp)
    }

    /// Canonical lowercase snake_case string used in SQLite, Postgres, and signing bytes.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sms => "sms",
            Self::Discord => "discord",
            Self::Totp => "totp",
            Self::Passkey => "passkey",
        }
    }
}

impl fmt::Display for AuthStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthStrength {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "sms" => Ok(Self::Sms),
            "discord" => Ok(Self::Discord),
            "totp" => Ok(Self::Totp),
            "passkey" => Ok(Self::Passkey),
            other => Err(format!("invalid auth_strength '{other}'")),
        }
    }
}

/// How Rule-of-Two escalations behave when a session holds both Sensitive and Untrusted taint.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleOfTwoMode {
    /// Hold synchronously for live phone approval (strict interactive mode).
    Ask,
    /// Queue asynchronously in the Morning Outbox (`STAGE`) to avoid 3 AM fatigue lockouts.
    #[default]
    Stage,
}

/// Delivery mode for `Verdict::Ask` escalations.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskMode {
    /// Hold synchronously waiting for live human approval (`ASK`).
    #[default]
    Live,
    /// Queue asynchronously into the Morning Outbox (`STAGE`) without incrementing live fatigue.
    Stage,
}

/// Action taken when a synchronous `ASK` hits `approval_timeout_secs`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AskTimeoutBehavior {
    /// Fail closed immediately (strict default).
    #[default]
    Deny,
    /// Demote timed-out call into the Morning Outbox (`STAGE`) for non-STAGE-aware clients.
    Stage,
}

/// Verified local caller identity derived strictly from a constant-time bearer token
/// lookup or Unix socket `SO_PEERCRED`—never from unverified request headers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    pub agent_id: String,
    /// Only trusted harnesses (`icy-harness`, verified runners) may rotate `X-Icy-Task`.
    pub trusted_harness: bool,
}

/// Kind of state precondition captured when an action is `STAGE`d.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StatePreconditionKind {
    GitHead,
    FileSha256,
    ThreadCount,
}

/// Precondition snapshot captured when an action is `STAGE`d and re-verified
/// immediately before `ReleaseStaged` ("Ship" / "Ship All") executes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatePrecondition {
    pub kind: StatePreconditionKind,
    /// Repo path, canonical file path, or thread/object identifier.
    pub target: String,
    /// Hex-encoded SHA-256, git commit OID, or canonical count digest.
    pub expected_hash: String,
}

/// Lifecycle state of a Morning Outbox [`StagedAction`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum StagedActionStatus {
    #[default]
    Pending,
    Released,
    RejectedByStaleState,
    RejectedByUser,
    Expired,
}

impl StagedActionStatus {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Released => "released",
            Self::RejectedByStaleState => "rejected_by_stale_state",
            Self::RejectedByUser => "rejected_by_user",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for StagedActionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StagedActionStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "released" => Ok(Self::Released),
            "rejected_by_stale_state" => Ok(Self::RejectedByStaleState),
            "rejected_by_user" => Ok(Self::RejectedByUser),
            "expired" => Ok(Self::Expired),
            other => Err(format!("invalid staged_action status '{other}'")),
        }
    }
}

/// Morning Outbox action staged for asynchronous review and stale-state-guarded release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StagedAction {
    pub stage_id: Uuid,
    pub call_id: Uuid,
    pub canonical_call: CanonicalCall,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub body_sha256: [u8; 32],
    #[serde(default)]
    pub status: StagedActionStatus,
    pub staged_at: DateTime<Utc>,
    /// Optional state precondition re-verified before `ReleaseStaged` executes.
    #[serde(default)]
    pub state_precondition: Option<StatePrecondition>,
}

/// Canonical, ASPI-safe diff entry for a single MCP tool schema change.
/// Contains zero agent-authored prose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ToolSchemaDiff {
    pub namespaced_tool: String,
    #[serde(default, with = "crate::codec::hex32_opt")]
    #[schemars(schema_with = "crate::codec::hex32_opt_schema")]
    pub previous_sha256: Option<[u8; 32]>,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub new_sha256: [u8; 32],
    /// Canonical JSON diff of `(description, inputSchema)` rendered by `icy-canon`.
    pub canonical_schema_diff: serde_json::Value,
}

/// Device → Cloud request emitted when an upstream MCP server changes its pinned tool catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PinDiffRequest {
    pub pin_request_id: Uuid,
    pub upstream: String,
    pub added_tools: Vec<ToolSchemaDiff>,
    pub removed_tools: Vec<String>,
    pub changed_schemas: Vec<ToolSchemaDiff>,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub new_bundle_sha256: [u8; 32],
    pub expires_at: DateTime<Utc>,
}

/// Cloud → Device signed decision authorizing or rejecting a remote MCP pin update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PinApprovalDecision {
    pub pin_request_id: Uuid,
    pub upstream: String,
    pub approved: bool,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub new_bundle_sha256: [u8; 32],
    pub auth_strength: AuthStrength,
    pub decided_by: String,
    pub decided_at: DateTime<Utc>,
    #[serde(with = "crate::codec::hex64")]
    #[schemars(schema_with = "crate::codec::hex64_schema")]
    pub cloud_sig: [u8; 64],
}

/// Device → Cloud: an action icy holds until the owner answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldAction {
    pub stage_id: Uuid,
    pub agent_id: String,
    /// The request as the owner sees it. Hidden values are replaced with `{"redacted": true}`.
    pub canonical_diff: CanonicalDiff,
    /// JSONPath of each hidden value.
    pub masked_fields: Vec<String>,
    pub provenance: Vec<ProvenanceEntry>,
    pub taint_state: TaintState,
    /// Fingerprint of every other field in this message.
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub body_sha256: [u8; 32],
    /// Last moment icy accepts an answer.
    pub expires_at: DateTime<Utc>,
}

/// Cloud → Device: the owner's signed answer to a [`HeldAction`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldActionDecision {
    pub stage_id: Uuid,
    /// The [`HeldAction::body_sha256`] the owner saw.
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub body_sha256: [u8; 32],
    pub approved: bool,
    pub auth_strength: AuthStrength,
    pub decided_by: String,
    pub decided_at: DateTime<Utc>,
    /// When a yes stops working. icy also ends it 15 minutes after `decided_at`.
    pub expires_at: DateTime<Utc>,
    #[serde(with = "crate::codec::hex64")]
    #[schemars(schema_with = "crate::codec::hex64_schema")]
    pub cloud_sig: [u8; 64],
}

/// Where a held action stands.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeldActionStatus {
    /// The owner hasn't answered.
    Waiting,
    /// The owner said yes and the call hasn't been repeated yet.
    Approved,
    /// The owner said no.
    Rejected,
    /// The question or the yes ran out.
    Expired,
    /// Closed without being sent.
    NotSent,
    /// Sent, and the tool didn't report an error.
    Sent,
    /// Sent, and the tool reported an error.
    ToolError,
    /// It may have been sent. Check before trying again.
    Unknown,
}

/// Device → Cloud: what happened to a held action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeldActionResult {
    pub stage_id: Uuid,
    pub status: HeldActionStatus,
    pub reported_at: DateTime<Utc>,
}
