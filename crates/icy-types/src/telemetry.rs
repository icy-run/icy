//! Shared agent authentication, UDS peer process identity, and redacted telemetry contracts.

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{AuditRow, TaintState, Verdict};

/// Enforcement mode for per-agent bearer token authentication (`[gateway.auth].mode`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentAuthMode {
    /// Legacy/shadow mode: allows unauthenticated requests to resolve identity from headers/body,
    /// while still validating any explicitly presented bearer token fail-closed.
    #[default]
    Permissive,
    /// Fail-closed mode: requires a valid per-agent `Authorization: Bearer <token>` on every
    /// `/mcp` and `/v1/check` request (never falls back to self-asserted headers).
    Required,
}

/// Verified OS process credentials obtained from a localhost Unix Domain Socket peer
/// (`SO_PEERCRED` on Linux / `LOCAL_PEERCRED` on macOS).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PeerProcessInfo {
    /// Peer process ID (`SO_PEERCRED` PID), if available on the platform.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Verified effective user ID of the connecting local process.
    pub uid: u32,
    /// Verified effective group ID of the connecting local process.
    pub gid: u32,
    /// Best-effort resolved executable path (e.g. `/proc/<pid>/exe` on Linux).
    #[serde(default)]
    pub exe_path: Option<String>,
}

/// Strictly redacted audit log record exported to out-of-band OTLP/HTTP and SIEM webhook sinks.
///
/// **Redaction Invariant (Spec 2 Section 4):**
/// Contains ONLY these 12 fields — NEVER raw tool arguments, secrets, canary plaintext,
/// bearer tokens, or internal classifier traces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RedactedAuditEvent {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub namespaced_tool: String,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub canonical_args_sha256: [u8; 32],
    pub ring0_verdict: Verdict,
    pub pdp_verdict: Verdict,
    pub final_verdict: Verdict,
    pub taint_state: TaintState,
    pub latency_ms: u64,
    pub approved_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<&AuditRow> for RedactedAuditEvent {
    fn from(row: &AuditRow) -> Self {
        Self {
            call_id: row.call_id,
            session_id: row.session_id.clone(),
            agent_id: row.agent_id.clone(),
            namespaced_tool: row.namespaced_tool.clone(),
            canonical_args_sha256: row.canonical_args_sha256,
            ring0_verdict: row.ring0_verdict,
            pdp_verdict: row.pdp_verdict,
            final_verdict: row.final_verdict,
            taint_state: row.taint_state.clone(),
            latency_ms: row.latency_ms,
            approved_by: row.approved_by.clone(),
            created_at: row.created_at,
        }
    }
}
