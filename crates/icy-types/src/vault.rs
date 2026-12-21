//! Vault sealing handle and canary tripwire contracts.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Opaque handle referencing a secret sealed in `icy-vault` for a given session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedHandle {
    pub handle: String,
    pub kind: String,
    pub session_id: String,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub value_sha256: [u8; 32],
}

/// Audit event recorded when an outbound tool call matches a planted canary token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanaryEvent {
    pub canary_id: String,
    pub session_id: String,
    pub namespaced_tool: String,
    /// Encoding in which the canary token matched (`"raw"`, `"base64"`, or `"hex"`).
    pub encoding_matched: String,
}
