//! Ring-0 canonicalized call representation and value types.

use chrono::{DateTime, Utc};
use iso_currency::Currency;
use rust_decimal::Decimal;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Splits an absolute path in canonical form into its drive and the rest, which starts with `/`.
///
/// The drive is empty except on Windows, where canonical paths look like `C:/work/notes.txt`.
/// Returns `None` if `path` is not absolute.
#[must_use]
pub fn split_canonical_root(path: &str) -> Option<(&str, &str)> {
    if path.starts_with('/') {
        return Some(("", path));
    }
    let bytes = path.as_bytes();
    (cfg!(windows)
        && bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/')
        .then(|| path.split_at(2))
}

/// Canonicalized filesystem path bound to an allowed root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanonicalPath {
    pub original: String,
    pub canonical: String,
    pub root: String,
    pub verified_beneath_root: bool,
}

/// Canonicalized URL normalized to ASCII Punycode with connect-time resolved IPs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanonicalUrl {
    pub original: String,
    pub normalized: String,
    pub scheme: String,
    pub host_ascii: String,
    pub registrable_domain: Option<String>,
    pub port: u16,
    pub resolved_ips: Vec<String>,
}

/// Exact monetary amount serialized strictly as a base-10 string with an ISO-4217 currency code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoneyAmount {
    #[serde(with = "rust_decimal::serde::str")]
    #[schemars(schema_with = "crate::codec::decimal_str_schema")]
    pub amount: Decimal,
    pub currency: Currency,
}

/// Canonicalized MCP tool call produced by `icy-canon` before PDP evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CanonicalCall {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    #[serde(default)]
    pub task_id: Option<String>,
    pub upstream: String,
    pub tool: String,
    pub namespaced_tool: String,
    pub canonical_args: serde_json::Value,
    #[serde(with = "crate::codec::hex32")]
    #[schemars(schema_with = "crate::codec::hex32_schema")]
    pub canonical_args_sha256: [u8; 32],
    pub resolved_paths: Vec<CanonicalPath>,
    pub resolved_urls: Vec<CanonicalUrl>,
    pub money: Option<MoneyAmount>,
    pub scope_verified: bool,
    pub received_at: DateTime<Utc>,
}
