//! Ring-0 JSON-RPC single-request enforcement, duplicate-key rejection, canonical sorted-key
//! JSON hashing, and MCP tool schema SHA-256 pinning (rug-pull defense).
//!
//! Security invariants:
//! - Rejects JSON-RPC batch arrays (`[...]`), non-object payloads, trailing garbage, excessive
//!   nesting, duplicate JSON object keys at ANY nesting depth, and unknown fields on typed
//!   envelopes (e.g. `bypass_check=true`).
//! - Pins canonical sorted-key SHA-256 hashes of every upstream tool's schema/description at
//!   registration and emits fail-closed `Verdict::Deny` on any v1→v2 rug pull.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use icy_types::Verdict;
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::{CanonError, sha256_bytes};

const MAX_JSON_DEPTH: usize = 64;

/// Strictly parses a raw JSON string into a [`serde_json::Value`], rejecting:
/// - Duplicate keys in ANY JSON object at ANY nesting depth
/// - Trailing tokens after the top-level JSON value
/// - Nesting deeper than 64 levels
///
/// All JSON object keys in the returned [`Value`] are deterministically sorted lexicographically.
pub fn parse_strict_unique_json(raw: &str) -> Result<Value, CanonError> {
    if raw.trim().is_empty() {
        return Err(CanonError::InvalidJsonRpc("empty JSON payload".to_owned()));
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let value = UniqueJsonSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| CanonError::InvalidJsonRpc(e.to_string()))?;
    de.end()
        .map_err(|e| CanonError::InvalidJsonRpc(format!("trailing data after JSON value: {e}")))?;

    Ok(value)
}

/// Recursively sorts all JSON object keys in `value` so serialization is canonical and order-independent.
#[must_use]
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Serializes `value` into deterministic compact canonical JSON bytes with recursively sorted keys.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, CanonError> {
    let sorted = canonicalize_json_value(value);
    Ok(serde_json::to_vec(&sorted)?)
}

/// Computes the SHA-256 digest of the canonical sorted-key JSON representation of `value`.
pub fn canonical_json_sha256(value: &Value) -> Result<[u8; 32], CanonError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(sha256_bytes(&bytes))
}

/// Formats a 32-byte digest as a 64-character lowercase hexadecimal string.
#[must_use]
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly parses a raw JSON object string into typed envelope `T`, enforcing:
/// - Single JSON object (rejects batch arrays `[...]` and primitives)
/// - Zero duplicate keys at any nesting depth
/// - Typed serde constraints on `T` (including `#[serde(deny_unknown_fields)]`)
pub fn parse_strict_envelope<T: DeserializeOwned>(raw: &str) -> Result<T, CanonError> {
    let value = parse_strict_unique_json(raw)?;
    match &value {
        Value::Array(_) => {
            return Err(CanonError::InvalidJsonRpc(
                "JSON-RPC batch arrays ([...]) are forbidden".to_owned(),
            ));
        }
        Value::Object(_) => {}
        _ => {
            return Err(CanonError::InvalidJsonRpc(
                "payload must be a single JSON object".to_owned(),
            ));
        }
    }

    serde_json::from_value(value).map_err(|e| CanonError::InvalidJsonRpc(e.to_string()))
}

/// Valid JSON-RPC 2.0 request identifier (integer or string; rejects floats, objects, arrays, booleans).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Int(i64),
    Str(String),
}

/// Strict typed JSON-RPC 2.0 single-request envelope rejecting unknown fields (e.g. `bypass_check`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcRequestEnvelope {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<JsonRpcId>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// The `_meta` block of an MCP `tools/call`.
///
/// Clients put notes for themselves here. A note under a name that is known to come from a client
/// is dropped, so it can't change a verdict and never reaches a tool server. Any other name (e.g.
/// `bypass_check` or `task_epoch_id`) is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Map<String, Value>")]
pub struct McpCallMeta {
    #[serde(rename = "progressToken", skip_serializing_if = "Option::is_none")]
    pub progress_token: Option<JsonRpcId>,
}

/// Names without a client's prefix that Codex puts in `_meta`.
const CODEX_META_KEYS: &[&str] = &[
    "callId",
    "itemId",
    "plugin_id",
    "sessionId",
    "threadId",
    "windowId",
    "x-codex-turn-metadata",
];

/// Prefixes that clients put before their own names in `_meta`, as in `claudecode/toolUseId`.
const CLIENT_META_PREFIXES: &[&str] = &["claudecode/", "codex/", "openai/", "vscode."];

fn is_client_meta_key(key: &str) -> bool {
    CODEX_META_KEYS.contains(&key)
        || CLIENT_META_PREFIXES
            .iter()
            .any(|prefix| key.len() > prefix.len() && key.starts_with(prefix))
}

impl TryFrom<Map<String, Value>> for McpCallMeta {
    type Error = String;

    fn try_from(meta: Map<String, Value>) -> Result<Self, Self::Error> {
        let mut progress_token = None;
        for (key, value) in meta {
            if key == "progressToken" {
                progress_token = serde_json::from_value(value)
                    .map_err(|e| format!("invalid progressToken: {e}"))?;
            } else if !is_client_meta_key(&key) {
                return Err(format!("unknown field `{key}` in _meta"));
            }
        }
        Ok(Self { progress_token })
    }
}

/// Strict typed MCP `tools/call` params rejecting unknown fields (e.g. `bypass_check=true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolCallParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Map<String, Value>,
    #[serde(rename = "_meta", default)]
    pub meta: Option<McpCallMeta>,
}

/// Validated, canonicalized single JSON-RPC 2.0 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedJsonRpcFrame {
    pub envelope: JsonRpcRequestEnvelope,
    pub tool_call: Option<McpToolCallParams>,
    pub canonical_value: Value,
    pub frame_sha256: [u8; 32],
}

/// Validates a raw JSON-RPC 2.0 wire frame fail-closed.
///
/// Rejects:
/// - JSON-RPC batch arrays (`[...]`)
/// - Non-object payloads
/// - Duplicate JSON object keys at any nesting depth
/// - Unknown fields on `JsonRpcRequestEnvelope` or `McpToolCallParams` (e.g. `bypass_check=true`)
/// - Missing or non-`"2.0"` `jsonrpc` version
/// - Empty `method`, null `id`, or malformed `tools/call` parameters
pub fn validate_jsonrpc_frame(raw: &str) -> Result<ValidatedJsonRpcFrame, CanonError> {
    let canonical_value = parse_strict_unique_json(raw)?;

    let obj = match &canonical_value {
        Value::Array(_) => {
            return Err(CanonError::InvalidJsonRpc(
                "JSON-RPC batch arrays ([...]) are forbidden".to_owned(),
            ));
        }
        Value::Object(map) => map,
        _ => {
            return Err(CanonError::InvalidJsonRpc(
                "JSON-RPC frame must be a single JSON object".to_owned(),
            ));
        }
    };

    // Reject explicit `"id": null` on JSON-RPC requests.
    if let Some(id_val) = obj.get("id")
        && id_val.is_null()
    {
        return Err(CanonError::InvalidJsonRpc(
            "JSON-RPC 'id' cannot be null".to_owned(),
        ));
    }

    let envelope: JsonRpcRequestEnvelope = serde_json::from_value(canonical_value.clone())
        .map_err(|e| CanonError::InvalidJsonRpc(e.to_string()))?;

    if envelope.jsonrpc != "2.0" {
        return Err(CanonError::InvalidJsonRpc(format!(
            "unsupported jsonrpc version '{}'; expected '2.0'",
            envelope.jsonrpc
        )));
    }

    if envelope.method.trim().is_empty() {
        return Err(CanonError::InvalidJsonRpc(
            "JSON-RPC 'method' cannot be empty".to_owned(),
        ));
    }

    let tool_call = if envelope.method == "tools/call" {
        if envelope.id.is_none() {
            return Err(CanonError::InvalidJsonRpc(
                "MCP 'tools/call' requires a non-null JSON-RPC 'id'".to_owned(),
            ));
        }
        let params_val = envelope.params.as_ref().ok_or_else(|| {
            CanonError::InvalidJsonRpc("MCP 'tools/call' requires 'params' object".to_owned())
        })?;
        if !params_val.is_object() {
            return Err(CanonError::InvalidJsonRpc(
                "MCP 'tools/call' params must be a JSON object".to_owned(),
            ));
        }
        let parsed_params: McpToolCallParams = serde_json::from_value(params_val.clone())
            .map_err(|e| CanonError::InvalidJsonRpc(format!("invalid tools/call params: {e}")))?;
        if parsed_params.name.trim().is_empty() {
            return Err(CanonError::InvalidJsonRpc(
                "MCP 'tools/call' tool name cannot be empty".to_owned(),
            ));
        }
        Some(parsed_params)
    } else {
        None
    };

    let frame_sha256 = canonical_json_sha256(&canonical_value)?;

    Ok(ValidatedJsonRpcFrame {
        envelope,
        tool_call,
        canonical_value,
        frame_sha256,
    })
}

/// Static upstream MCP tool definition pinned at registration time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    pub upstream: String,
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl ToolDefinition {
    /// Returns the canonical namespaced tool identifier (`upstream__tool`).
    #[must_use]
    pub fn namespaced_tool(&self) -> String {
        format!("{}__{}", self.upstream, self.name)
    }

    /// Produces the canonical sorted-key JSON string and SHA-256 hash covering `upstream`,
    /// `name`, `description`, and `input_schema`.
    pub fn canonical_pin_digest(&self) -> Result<(String, [u8; 32]), CanonError> {
        if self.upstream.trim().is_empty() || self.name.trim().is_empty() {
            return Err(CanonError::InvalidConfig(
                "tool upstream and name cannot be empty".to_owned(),
            ));
        }
        let mut obj = Map::new();
        obj.insert(
            "description".to_owned(),
            Value::String(self.description.clone()),
        );
        obj.insert(
            "input_schema".to_owned(),
            canonicalize_json_value(&self.input_schema),
        );
        obj.insert("name".to_owned(), Value::String(self.name.clone()));
        obj.insert("upstream".to_owned(), Value::String(self.upstream.clone()));

        let canonical_value = Value::Object(obj);
        let canonical_bytes = canonical_json_bytes(&canonical_value)?;
        let digest = sha256_bytes(&canonical_bytes);
        let canonical_json = String::from_utf8(canonical_bytes)
            .map_err(|e| CanonError::InvalidJsonRpc(e.to_string()))?;
        Ok((canonical_json, digest))
    }
}

/// Recorded SHA-256 pin of an upstream MCP tool's schema and description.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSchemaPin {
    pub upstream: String,
    pub name: String,
    pub namespaced_tool: String,
    pub sha256: [u8; 32],
    pub canonical_schema_json: String,
    pub pinned_at: DateTime<Utc>,
    pub definition: ToolDefinition,
}

impl ToolSchemaPin {
    /// Returns the lowercase 64-character hex string of `self.sha256`.
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex_encode_32(&self.sha256)
    }
}

/// Outcome of verifying an upstream tool definition against [`ToolPinRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinVerification {
    /// Schema and description match the pinned SHA-256 digest identically.
    Matched(ToolSchemaPin),
    /// Tool has never been registered/pinned (fail-closed `Ask`).
    Unpinned { namespaced_tool: String },
    /// Tool schema or description mutated after registration (v1→v2 rug pull: fail-closed `Deny`).
    RugPull {
        namespaced_tool: String,
        expected_sha256: [u8; 32],
        actual_sha256: [u8; 32],
    },
}

impl PinVerification {
    /// Maps pin verification result onto the monotone Ring-0 verdict lattice.
    #[must_use]
    pub const fn verdict(&self) -> Verdict {
        match self {
            Self::Matched(_) => Verdict::Allow,
            Self::Unpinned { .. } => Verdict::Ask,
            Self::RugPull { .. } => Verdict::Deny,
        }
    }
}

/// Registry of pinned upstream MCP tool schemas protecting against v1→v2 rug-pull mutations.
#[derive(Clone, Debug, Default)]
pub struct ToolPinRegistry {
    pins: BTreeMap<String, ToolSchemaPin>,
}

impl ToolPinRegistry {
    /// Creates an empty pin registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers and pins `def` at `now`.
    ///
    /// - If the tool is not yet pinned, records its canonical JSON SHA-256 pin and returns it.
    /// - If the tool is already pinned with an identical digest, returns the existing pin.
    /// - If the tool is already pinned with a DIFFERENT digest (v1→v2 rug pull), fails closed
    ///   with [`CanonError::ToolSchemaRugPull`] without modifying the existing pin.
    pub fn register(
        &mut self,
        def: ToolDefinition,
        now: DateTime<Utc>,
    ) -> Result<ToolSchemaPin, CanonError> {
        let namespaced_tool = def.namespaced_tool();
        let (canonical_schema_json, sha256) = def.canonical_pin_digest()?;

        if let Some(existing) = self.pins.get(&namespaced_tool) {
            if existing.sha256 == sha256 {
                return Ok(existing.clone());
            }
            tracing::warn!(
                tool = %namespaced_tool,
                expected = %hex_encode_32(&existing.sha256),
                actual = %hex_encode_32(&sha256),
                "Ring-0 detected MCP tool schema rug pull during registration"
            );
            return Err(CanonError::ToolSchemaRugPull {
                namespaced_tool,
                expected: hex_encode_32(&existing.sha256),
                actual: hex_encode_32(&sha256),
            });
        }

        let pin = ToolSchemaPin {
            upstream: def.upstream.clone(),
            name: def.name.clone(),
            namespaced_tool: namespaced_tool.clone(),
            sha256,
            canonical_schema_json,
            pinned_at: now,
            definition: def,
        };
        self.pins.insert(namespaced_tool, pin.clone());
        Ok(pin)
    }

    /// Explicitly refreshes/rotates a tool pin (operator-authorized `icy pin refresh`).
    pub fn refresh_pin(
        &mut self,
        def: ToolDefinition,
        now: DateTime<Utc>,
    ) -> Result<ToolSchemaPin, CanonError> {
        let namespaced_tool = def.namespaced_tool();
        let (canonical_schema_json, sha256) = def.canonical_pin_digest()?;
        let pin = ToolSchemaPin {
            upstream: def.upstream.clone(),
            name: def.name.clone(),
            namespaced_tool: namespaced_tool.clone(),
            sha256,
            canonical_schema_json,
            pinned_at: now,
            definition: def,
        };
        self.pins.insert(namespaced_tool, pin.clone());
        Ok(pin)
    }

    /// Verifies `def` against the pinned digest.
    ///
    /// Any change to `description` or `input_schema` (v1→v2 rug pull) returns
    /// [`PinVerification::RugPull`] (`Verdict::Deny`).
    pub fn verify(&self, def: &ToolDefinition) -> Result<PinVerification, CanonError> {
        let namespaced_tool = def.namespaced_tool();
        let (_canonical_json, actual_sha256) = def.canonical_pin_digest()?;

        match self.pins.get(&namespaced_tool) {
            None => Ok(PinVerification::Unpinned { namespaced_tool }),
            Some(existing) if existing.sha256 == actual_sha256 => {
                Ok(PinVerification::Matched(existing.clone()))
            }
            Some(existing) => {
                tracing::warn!(
                    tool = %namespaced_tool,
                    expected = %hex_encode_32(&existing.sha256),
                    actual = %hex_encode_32(&actual_sha256),
                    "Ring-0 detected MCP tool schema rug pull"
                );
                Ok(PinVerification::RugPull {
                    namespaced_tool,
                    expected_sha256: existing.sha256,
                    actual_sha256,
                })
            }
        }
    }

    /// Looks up a pinned tool by its namespaced name (`upstream__tool`).
    #[must_use]
    pub fn get(&self, namespaced_tool: &str) -> Option<&ToolSchemaPin> {
        self.pins.get(namespaced_tool)
    }

    /// Number of pinned tools in the registry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Returns `true` if no tools are pinned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// Validates tool call `arguments` recursively against the pinned JSON Schema for
    /// `namespaced_tool`.
    ///
    /// Fail-closed:
    /// - Rejects any unknown key when `"additionalProperties": false` (even when `"properties"`
    ///   is omitted for zero-argument tools).
    /// - Rejects any unknown key when `"properties"` is declared and `"additionalProperties"` is
    ///   not explicitly `true`.
    /// - Recursively enforces `"required"`, `"properties"`, `"additionalProperties"`, and array
    ///   `"items"` object schemas at arbitrary nesting depth (up to `MAX_JSON_DEPTH`).
    pub fn validate_call_arguments(
        &self,
        namespaced_tool: &str,
        args: &Value,
    ) -> Result<(), CanonError> {
        let Some(pin) = self.pins.get(namespaced_tool) else {
            return Ok(());
        };

        if !pin.definition.input_schema.is_object() {
            return Ok(());
        }

        if !args.is_object() {
            return Err(CanonError::ToolSchemaViolation {
                namespaced_tool: namespaced_tool.to_owned(),
                reason: "tool arguments must be a JSON object".to_owned(),
            });
        }

        validate_value_against_schema(namespaced_tool, &pin.definition.input_schema, args, "$", 0)
    }
}

fn type_matches(expected_type: &str, value: &Value) -> bool {
    match expected_type {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => true,
    }
}

fn validate_value_against_schema(
    namespaced_tool: &str,
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), CanonError> {
    if depth > MAX_JSON_DEPTH {
        return Err(CanonError::ToolSchemaViolation {
            namespaced_tool: namespaced_tool.to_owned(),
            reason: format!("argument nesting depth exceeds maximum of {MAX_JSON_DEPTH} at {path}"),
        });
    }

    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    let expected_types: Vec<&str> = match schema_obj.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !expected_types.is_empty() && !expected_types.iter().any(|t| type_matches(t, value)) {
        return Err(CanonError::ToolSchemaViolation {
            namespaced_tool: namespaced_tool.to_owned(),
            reason: format!("expected type '{}' at {path}", expected_types.join("|")),
        });
    }

    // Value bounds. `manifest` treats a text field as bounded only because these are enforced.
    let enum_ok = schema_obj
        .get("enum")
        .and_then(Value::as_array)
        .is_none_or(|allowed| allowed.contains(value));
    let const_ok = schema_obj.get("const").is_none_or(|c| c == value);
    let max_len_ok = match (
        value.as_str(),
        schema_obj.get("maxLength").and_then(Value::as_u64),
    ) {
        (Some(s), Some(max)) => s.chars().count() as u64 <= max,
        _ => true,
    };
    if !(enum_ok && const_ok && max_len_ok) {
        return Err(CanonError::ToolSchemaViolation {
            namespaced_tool: namespaced_tool.to_owned(),
            reason: format!("value outside the pinned enum/const/maxLength bound at {path}"),
        });
    }

    for union in ["anyOf", "oneOf"] {
        if let Some(branches) = schema_obj.get(union).and_then(Value::as_array)
            && !branches.iter().any(|branch| {
                validate_value_against_schema(namespaced_tool, branch, value, path, depth + 1)
                    .is_ok()
            })
        {
            return Err(CanonError::ToolSchemaViolation {
                namespaced_tool: namespaced_tool.to_owned(),
                reason: format!("value matches no '{union}' branch at {path}"),
            });
        }
    }

    if let Some(args_obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req_key in required.iter().filter_map(Value::as_str) {
                if !args_obj.contains_key(req_key) {
                    return Err(CanonError::ToolSchemaViolation {
                        namespaced_tool: namespaced_tool.to_owned(),
                        reason: format!("missing required argument '{req_key}' at {path}"),
                    });
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let addl_prop_val = schema_obj.get("additionalProperties");
        let allows_additional = matches!(addl_prop_val, Some(Value::Bool(true)));
        let forbids_additional = matches!(addl_prop_val, Some(Value::Bool(false)));
        let addl_prop_schema = addl_prop_val.filter(|v| v.is_object());

        for (key, child_val) in args_obj {
            let child_path = format!("{path}.{key}");
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_value_against_schema(
                    namespaced_tool,
                    prop_schema,
                    child_val,
                    &child_path,
                    depth + 1,
                )?;
            } else if let Some(extra_schema) = addl_prop_schema {
                validate_value_against_schema(
                    namespaced_tool,
                    extra_schema,
                    child_val,
                    &child_path,
                    depth + 1,
                )?;
            } else if forbids_additional || (!allows_additional && props.is_some()) {
                return Err(CanonError::ToolSchemaViolation {
                    namespaced_tool: namespaced_tool.to_owned(),
                    reason: format!(
                        "unknown argument field '{key}' at {path} rejected (fail-closed)"
                    ),
                });
            }
        }
    } else if let Some(arr) = value.as_array()
        && let Some(items_schema) = schema_obj.get("items")
        && items_schema.is_object()
    {
        for (idx, elem) in arr.iter().enumerate() {
            let elem_path = format!("{path}[{idx}]");
            validate_value_against_schema(
                namespaced_tool,
                items_schema,
                elem,
                &elem_path,
                depth + 1,
            )?;
        }
    }

    Ok(())
}

struct UniqueJsonSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for UniqueJsonSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_JSON_DEPTH {
            return Err(de::Error::custom(format!(
                "JSON nesting depth exceeds maximum of {MAX_JSON_DEPTH}"
            )));
        }
        deserializer.deserialize_any(UniqueJsonVisitor { depth: self.depth })
    }
}

struct UniqueJsonVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for UniqueJsonVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid JSON value with no duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON float rejected"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(UniqueJsonSeed {
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if sorted.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            let val = map.next_value_seed(UniqueJsonSeed {
                depth: self.depth + 1,
            })?;
            sorted.insert(key, val);
        }
        let mut out = Map::with_capacity(sorted.len());
        for (k, v) in sorted {
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}
