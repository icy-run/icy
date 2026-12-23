//! WebSocket relay protocol frames exchanged between `icy-local` and `icy-cloud`.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ApprovalEvent, ApprovalGrant, AuditRow, AuthStrength, HeldAction, HeldActionDecision,
    HeldActionResult, PinApprovalDecision, PinDiffRequest, Verdict,
};

/// Target scope of a signed freeze/thaw command pushed from `icy-cloud`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FreezeScope {
    Global,
    Device { device_id: String },
    Agent { agent_id: String },
    Session { session_id: String },
}

/// Frames sent from `icy-local` to `icy-cloud`.
#[allow(clippy::large_enum_variant)] // Keep unboxed ApprovalRequest(ApprovalEvent) per frozen Section 3.1 contract.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum DeviceToCloud {
    AuthChallengeResponse {
        device_id: String,
        #[serde(with = "crate::codec::hex32")]
        #[schemars(schema_with = "crate::codec::hex32_schema")]
        nonce: [u8; 32],
        #[serde(with = "crate::codec::hex64")]
        #[schemars(schema_with = "crate::codec::hex64_schema")]
        device_sig: [u8; 64],
    },
    Heartbeat {
        device_id: String,
        sent_at: DateTime<Utc>,
    },
    ApprovalRequest(ApprovalEvent),
    AuditBatch(Vec<AuditRow>),
    SessionPaused {
        session_id: String,
        reason: String,
    },
    PinDiffRequest(PinDiffRequest),
    HeldAction(HeldAction),
    HeldActionResult(HeldActionResult),
}

/// Frames sent from `icy-cloud` to `icy-local`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "type",
    content = "payload",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CloudToDevice {
    AuthChallenge {
        #[serde(with = "crate::codec::hex32")]
        #[schemars(schema_with = "crate::codec::hex32_schema")]
        nonce: [u8; 32],
    },
    ApprovalDecision {
        call_id: Uuid,
        verdict: Verdict,
        #[serde(with = "crate::codec::hex32")]
        #[schemars(schema_with = "crate::codec::hex32_schema")]
        body_sha256: [u8; 32],
        #[serde(default)]
        auth_strength: AuthStrength,
        decided_by: String,
        decided_at: DateTime<Utc>,
        #[serde(default)]
        grant: Option<ApprovalGrant>,
        #[serde(with = "crate::codec::hex64")]
        #[schemars(schema_with = "crate::codec::hex64_schema")]
        cloud_sig: [u8; 64],
    },
    FreezeCommand {
        scope: FreezeScope,
        active: bool,
        issued_at: DateTime<Utc>,
        #[serde(with = "crate::codec::hex64")]
        #[schemars(schema_with = "crate::codec::hex64_schema")]
        cloud_sig: [u8; 64],
    },
    PolicySync {
        policy_id: Uuid,
        toml_patch: String,
        #[serde(with = "crate::codec::hex32")]
        #[schemars(schema_with = "crate::codec::hex32_schema")]
        body_sha256: [u8; 32],
        issued_at: DateTime<Utc>,
        #[serde(with = "crate::codec::hex64")]
        #[schemars(schema_with = "crate::codec::hex64_schema")]
        cloud_sig: [u8; 64],
    },
    PinApprovalDecision(PinApprovalDecision),
    HeldActionDecision(HeldActionDecision),
}

/// Top-level bidirectional relay frame envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "direction",
    content = "frame",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RelayFrame {
    DeviceToCloud(DeviceToCloud),
    CloudToDevice(CloudToDevice),
}
