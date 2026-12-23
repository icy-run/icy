//! Fail-closed canonical diff field redaction before `ApprovalEvent` leaves `icy-local`.
//!
//! Replaces sensitive argument fields configured in `redact_fields` (for example,
//! `"gmail__send.body"`, `"files__write.content"`, `"*.password"`, or nested paths such as
//! `"api__request.headers.authorization"`) with deterministic
//! `{{ICY_REF:redacted:<hash_prefix>}}` tokens plus `byte_len` and `sha256` metadata previews.
//! `sha256` is an HMAC under a key that stays on this device, because a plain hash of a short value
//! can be guessed.
//!
//! Security invariants:
//! - Zero plaintext secret or payload bytes survive in redacted [`CanonicalDiff`] JSON.
//! - Nested JSON objects, arrays, and dotted-key smuggling (`{"a.b": "secret"}`) are handled
//!   cleanly and fail closed.
//! - Malformed redaction rules return [`VaultError::InvalidRedactionPattern`] rather than
//!   silently failing to redact.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use icy_types::CanonicalDiff;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::Sha256;

use crate::sealed::{SealedVault, VaultError};

/// Prefix of every deterministic diff redaction token.
pub const REDACTED_TOKEN_PREFIX: &str = "{{ICY_REF:redacted:";

/// Device-only key for the hashes shown in place of hidden values.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactionKey([u8; 32]);

impl RedactionKey {
    /// Wraps 32 secret bytes.
    #[must_use]
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    fn hash(&self, value: &[u8]) -> [u8; 32] {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0)
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(value);
        mac.finalize().into_bytes().into()
    }
}

impl std::fmt::Debug for RedactionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedactionKey(<REDACTED>)")
    }
}

/// Controls how matched sensitive fields are represented inside `CanonicalDiff.canonical_args`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    /// Replaces the matched value with a structured JSON preview object containing:
    /// `{ "redacted": true, "token": "{{ICY_REF:redacted:<16hex>}}", "byte_len": <n>, "sha256": "<64hex>" }`.
    #[default]
    StructuredPreview,
    /// Replaces the matched value directly with the deterministic string token
    /// `"{{ICY_REF:redacted:<16hex>}}"`. Metadata (`byte_len`, `sha256`) is still recorded in
    /// [`RedactedField`].
    TokenOnly,
}

/// Audit/preview metadata describing a single redacted argument field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedField {
    /// Concrete JSONPath within `canonical_args` (e.g., `$.body`, `$.items[0].password`).
    pub json_path: String,
    /// Original `redact_fields` pattern that matched this field.
    pub matched_rule: String,
    /// Deterministic `{{ICY_REF:redacted:<16hex>}}` placeholder token.
    pub token: String,
    /// Exact UTF-8 / canonical JSON byte length of the redacted plaintext value.
    pub byte_len: usize,
    /// Lowercase hex HMAC-SHA256 of the redacted plaintext bytes under the [`RedactionKey`].
    pub sha256: String,
}

/// Output of canonical diff redaction: the sanitized [`CanonicalDiff`] plus structured metadata
/// for every redacted field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedDiff {
    pub diff: CanonicalDiff,
    pub redactions: Vec<RedactedField>,
}

impl RedactedDiff {
    /// Returns `true` if at least one field was redacted.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        !self.redactions.is_empty()
    }

    /// Returns the number of redacted field occurrences.
    #[must_use]
    pub fn redacted_count(&self) -> usize {
        self.redactions.len()
    }

    /// Consumes this wrapper and returns the redacted [`CanonicalDiff`].
    #[must_use]
    pub fn into_diff(self) -> CanonicalDiff {
        self.diff
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledRule {
    raw: String,
    /// `None` means bare field rule (matches any tool at any depth).
    tool_pattern: Option<String>,
    /// Normalized field path segments (lowercase ASCII, `[]` stripped, `$.` stripped).
    field_segments: Vec<String>,
    /// When `true` (bare field or `*.single_field`), matches at any object nesting depth.
    match_any_depth: bool,
}

impl CompiledRule {
    fn parse(raw: &str) -> Result<Self, VaultError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed != raw {
            return Err(VaultError::InvalidRedactionPattern {
                pattern: raw.to_owned(),
                reason: "pattern must be non-empty without leading or trailing whitespace"
                    .to_owned(),
            });
        }
        if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(VaultError::InvalidRedactionPattern {
                pattern: raw.to_owned(),
                reason: "pattern must not contain whitespace or control characters".to_owned(),
            });
        }
        if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
            return Err(VaultError::InvalidRedactionPattern {
                pattern: raw.to_owned(),
                reason: "pattern contains empty dot-separated segment".to_owned(),
            });
        }

        // Normalize optional JSONPath root prefix (`$.foo.bar` -> bare path `foo.bar`,
        // `tool.$.foo` -> `tool.foo`).
        let normalized = raw.strip_prefix("$.").unwrap_or(raw);
        let parts: Vec<&str> = normalized.split('.').collect();
        if parts.is_empty() || parts.iter().any(|s| s.is_empty()) {
            return Err(VaultError::InvalidRedactionPattern {
                pattern: raw.to_owned(),
                reason: "pattern contains empty segment".to_owned(),
            });
        }

        // Bare field name (e.g., `"password"`, `"body"`, or `"$.password"`): matches any tool at any depth.
        if raw.starts_with("$.") || parts.len() == 1 {
            let mut field_segments = Vec::with_capacity(parts.len());
            for part in parts {
                let seg = normalize_field_segment(part, raw)?;
                field_segments.push(seg);
            }
            if field_segments.len() == 1 && field_segments[0] == "*" {
                return Err(VaultError::InvalidRedactionPattern {
                    pattern: raw.to_owned(),
                    reason: "bare '*' is ambiguous; use '*.*' or specify a field name".to_owned(),
                });
            }
            return Ok(Self {
                raw: raw.to_owned(),
                tool_pattern: None,
                match_any_depth: field_segments.len() == 1,
                field_segments,
            });
        }

        // Qualified `tool_pattern.field[.nested...]`
        let tool_part = parts[0];
        let mut field_slice = &parts[1..];
        if field_slice.first().copied() == Some("$") {
            field_slice = &field_slice[1..];
        }
        if field_slice.is_empty() {
            return Err(VaultError::InvalidRedactionPattern {
                pattern: raw.to_owned(),
                reason: "pattern must specify at least one field segment after tool name"
                    .to_owned(),
            });
        }

        let mut field_segments = Vec::with_capacity(field_slice.len());
        for part in field_slice {
            let seg = normalize_field_segment(part, raw)?;
            field_segments.push(seg);
        }

        let tool_lower = tool_part.to_ascii_lowercase();
        let match_any_depth = tool_lower == "*"
            && field_segments.len() == 1
            && field_segments[0] != "*"
            && field_segments[0] != "**";

        Ok(Self {
            raw: raw.to_owned(),
            tool_pattern: Some(tool_lower),
            field_segments,
            match_any_depth,
        })
    }

    fn matches(&self, namespaced_tool: &str, logical_path: &[String]) -> bool {
        if let Some(tool_pat) = &self.tool_pattern
            && !glob_match_ascii_ci(tool_pat, namespaced_tool)
        {
            return false;
        }
        if logical_path.is_empty() {
            return false;
        }

        if self.match_any_depth {
            // Single-segment bare or `*.field` rule matches that key at any nesting depth.
            return logical_path
                .last()
                .is_some_and(|leaf| glob_match_ascii_ci(&self.field_segments[0], leaf));
        }

        if segments_match(&self.field_segments, logical_path) {
            return true;
        }

        // For wildcard-tool multi-segment rules like `*.headers.authorization`, also match
        // suffix paths inside nested wrapper objects (e.g., `payload.headers.authorization`).
        if self.tool_pattern.as_deref().is_none_or(|t| t == "*")
            && logical_path.len() > self.field_segments.len()
        {
            for start in 1..logical_path.len() {
                if segments_match(&self.field_segments, &logical_path[start..]) {
                    return true;
                }
            }
        }

        false
    }
}

fn normalize_field_segment(raw_seg: &str, full_pattern: &str) -> Result<String, VaultError> {
    let stripped = raw_seg.strip_suffix("[]").unwrap_or(raw_seg);
    if stripped.is_empty() {
        return Err(VaultError::InvalidRedactionPattern {
            pattern: full_pattern.to_owned(),
            reason: format!("empty field segment '{raw_seg}'"),
        });
    }
    Ok(stripped.to_ascii_lowercase())
}

/// Wildcard glob matcher (`*` matches 0+ chars) using ASCII case-insensitive comparison.
fn glob_match_ascii_ci(pattern: &str, candidate: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let s: Vec<u8> = candidate.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Segment-sequence matcher supporting `*` (any single segment) and `**` (zero or more segments).
fn segments_match(pattern: &[String], candidate: &[String]) -> bool {
    fn rec(p: &[String], c: &[String]) -> bool {
        match (p.first(), c.first()) {
            (None, None) => true,
            (Some(ps), _) if ps == "**" => rec(&p[1..], c) || (!c.is_empty() && rec(p, &c[1..])),
            (Some(ps), Some(cs)) => {
                (ps == "*" || glob_match_ascii_ci(ps, cs)) && rec(&p[1..], &c[1..])
            }
            _ => false,
        }
    }
    rec(pattern, candidate)
}

/// Compiled, reusable canonical diff field redactor driven by `redact_fields`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffRedactor {
    rules: Vec<CompiledRule>,
    key: RedactionKey,
    mode: RedactionMode,
}

impl DiffRedactor {
    /// Compiles `redact_fields` into a [`DiffRedactor`] using [`RedactionMode::StructuredPreview`].
    ///
    /// Fails closed with [`VaultError::InvalidRedactionPattern`] if any pattern is empty or
    /// syntactically invalid.
    pub fn new<I, S>(redact_fields: I, key: RedactionKey) -> Result<Self, VaultError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules = Vec::new();
        for pat in redact_fields {
            rules.push(CompiledRule::parse(pat.as_ref())?);
        }
        Ok(Self {
            rules,
            key,
            mode: RedactionMode::StructuredPreview,
        })
    }

    /// Sets the [`RedactionMode`] used to replace matched field values.
    #[must_use]
    pub fn with_mode(mut self, mode: RedactionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Returns the active [`RedactionMode`].
    #[must_use]
    pub const fn mode(&self) -> RedactionMode {
        self.mode
    }

    /// Returns `true` if no redaction rules are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Redacts all configured sensitive fields inside `diff.canonical_args`, returning a fresh
    /// [`RedactedDiff`] containing zero plaintext bytes from any matched field.
    #[must_use]
    pub fn redact_diff(&self, diff: &CanonicalDiff) -> RedactedDiff {
        let (canonical_args, redactions) =
            self.redact_args(&diff.namespaced_tool, &diff.canonical_args);
        let mut redacted = diff.clone();
        redacted.canonical_args = canonical_args;
        if !redactions.is_empty() {
            // These repeat values from the arguments. Keep the ones that are still shown there.
            let args = &redacted.canonical_args;
            redacted
                .resolved_paths
                .retain(|path| shows(args, &path.original));
            redacted
                .resolved_urls
                .retain(|url| shows(args, &url.original));
        }
        RedactedDiff {
            diff: redacted,
            redactions,
        }
    }

    /// Redacts matched fields in `args` for `namespaced_tool` and returns the sanitized JSON value
    /// along with [`RedactedField`] metadata entries.
    #[must_use]
    pub fn redact_args(&self, namespaced_tool: &str, args: &Value) -> (Value, Vec<RedactedField>) {
        let mut out = args.clone();
        if self.rules.is_empty() {
            return (out, Vec::new());
        }
        let mut redactions = Vec::new();
        let mut logical_path = Vec::new();
        self.walk_value(
            namespaced_tool,
            "$",
            &mut logical_path,
            &mut out,
            &mut redactions,
        );
        (out, redactions)
    }

    /// Redacts matched fields inside `diff` AND seals any remaining unconfigured secrets in
    /// untouched fields via [`SealedVault::seal_json_value`].
    #[must_use]
    pub fn redact_diff_with_vault(
        &self,
        diff: &CanonicalDiff,
        vault: &SealedVault,
        session_id: &str,
    ) -> RedactedDiff {
        let mut result = self.redact_diff(diff);
        let _sealed_handles = vault.seal_json_value(session_id, &mut result.diff.canonical_args);
        result
    }

    fn matching_rule(
        &self,
        namespaced_tool: &str,
        logical_path: &[String],
    ) -> Option<&CompiledRule> {
        self.rules
            .iter()
            .find(|rule| rule.matches(namespaced_tool, logical_path))
    }

    fn walk_value(
        &self,
        namespaced_tool: &str,
        json_path: &str,
        logical_path: &mut Vec<String>,
        value: &mut Value,
        redactions: &mut Vec<RedactedField>,
    ) {
        match value {
            Value::Object(map) => {
                // Collect keys so deterministic traversal order is preserved.
                let keys: Vec<String> = map.keys().cloned().collect();
                for key in keys {
                    let child_json_path = format_child_json_path(json_path, &key);

                    // Split dotted keys into logical segments so `{"message.body": "secret"}`
                    // cannot bypass a rule for `message.body` or `*.body`.
                    let pushed_count = push_key_segments(logical_path, &key);

                    if let Some(child_val) = map.get_mut(&key) {
                        if let Some(rule) = self.matching_rule(namespaced_tool, logical_path) {
                            if !is_already_redacted(child_val) {
                                let (replacement, meta) = build_redaction_replacement(
                                    child_val,
                                    &child_json_path,
                                    &rule.raw,
                                    self.mode,
                                    &self.key,
                                );
                                *child_val = replacement;
                                redactions.push(meta);
                            }
                        } else {
                            self.walk_value(
                                namespaced_tool,
                                &child_json_path,
                                logical_path,
                                child_val,
                                redactions,
                            );
                        }
                    }

                    for _ in 0..pushed_count {
                        logical_path.pop();
                    }
                }
            }
            Value::Array(items) => {
                for (idx, item) in items.iter_mut().enumerate() {
                    let elem_json_path = format!("{json_path}[{idx}]");
                    self.walk_value(
                        namespaced_tool,
                        &elem_json_path,
                        logical_path,
                        item,
                        redactions,
                    );
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

/// Convenience function to redact a [`CanonicalDiff`] using `redact_fields` and
/// [`RedactionMode::StructuredPreview`].
///
/// Fails closed if any pattern in `redact_fields` is malformed.
pub fn redact_canonical_diff(
    diff: &CanonicalDiff,
    redact_fields: &[String],
    key: &RedactionKey,
) -> Result<RedactedDiff, VaultError> {
    let redactor = DiffRedactor::new(redact_fields, key.clone())?;
    Ok(redactor.redact_diff(diff))
}

/// Convenience function to redact a [`CanonicalDiff`] using `redact_fields` and additionally seal
/// any remaining credential patterns via [`SealedVault`].
pub fn redact_canonical_diff_with_vault(
    diff: &CanonicalDiff,
    redact_fields: &[String],
    key: &RedactionKey,
    vault: &SealedVault,
    session_id: &str,
) -> Result<RedactedDiff, VaultError> {
    let redactor = DiffRedactor::new(redact_fields, key.clone())?;
    Ok(redactor.redact_diff_with_vault(diff, vault, session_id))
}

fn push_key_segments(logical_path: &mut Vec<String>, key: &str) -> usize {
    if key.contains('.') {
        let mut count = 0usize;
        for part in key.split('.').filter(|s| !s.is_empty()) {
            logical_path.push(part.to_ascii_lowercase());
            count += 1;
        }
        if count > 0 {
            return count;
        }
    }
    logical_path.push(key.to_ascii_lowercase());
    1
}

fn format_child_json_path(parent: &str, key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        format!("{parent}.{key}")
    } else {
        let escaped = key.replace('\\', "\\\\").replace('\'', "\\'");
        format!("{parent}['{escaped}']")
    }
}

/// Exactly what [`build_redaction_replacement`] makes, so that nothing extra is left unhidden.
fn is_already_redacted(val: &Value) -> bool {
    let is_hex = |text: &str, len: usize| {
        text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let is_token = |text: &str| {
        text.strip_prefix(REDACTED_TOKEN_PREFIX)
            .and_then(|rest| rest.strip_suffix("}}"))
            .is_some_and(|hash| is_hex(hash, 16))
    };
    let text = |map: &Map<String, Value>, key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    match val {
        Value::String(s) => is_token(s),
        Value::Object(map) => {
            map.len() == 4
                && map.get("redacted") == Some(&Value::Bool(true))
                && is_token(&text(map, "token"))
                && map.get("byte_len").is_some_and(Value::is_u64)
                && is_hex(&text(map, "sha256"), 64)
        }
        _ => false,
    }
}

/// Whether `text` appears as a whole word in what is left of the arguments.
fn shows(value: &Value, text: &str) -> bool {
    let joins = |c: char| c.is_alphanumeric() || "-_./\\".contains(c);
    match value {
        hidden if is_already_redacted(hidden) => false,
        Value::String(shown) => shown.match_indices(text).any(|(at, _)| {
            !shown[..at].ends_with(joins) && !shown[at + text.len()..].starts_with(joins)
        }),
        Value::Array(items) => items.iter().any(|item| shows(item, text)),
        Value::Object(map) => map.values().any(|item| shows(item, text)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn build_redaction_replacement(
    original: &Value,
    json_path: &str,
    matched_rule: &str,
    mode: RedactionMode,
    key: &RedactionKey,
) -> (Value, RedactedField) {
    let raw_bytes = canonical_value_bytes(original);
    let byte_len = raw_bytes.len();
    let sha256 = hex::encode(key.hash(&raw_bytes));
    let prefix = &sha256[..16];
    let token = format!("{REDACTED_TOKEN_PREFIX}{prefix}}}}}");

    let replacement = match mode {
        RedactionMode::StructuredPreview => {
            let mut obj = Map::new();
            obj.insert("byte_len".to_owned(), Value::from(byte_len as u64));
            obj.insert("redacted".to_owned(), Value::Bool(true));
            obj.insert("sha256".to_owned(), Value::String(sha256.clone()));
            obj.insert("token".to_owned(), Value::String(token.clone()));
            Value::Object(obj)
        }
        RedactionMode::TokenOnly => Value::String(token.clone()),
    };

    let meta = RedactedField {
        json_path: json_path.to_owned(),
        matched_rule: matched_rule.to_owned(),
        token,
        byte_len,
        sha256,
    };

    (replacement, meta)
}

/// Computes deterministic bytes for hashing and byte-length previews.
///
/// String values use their raw UTF-8 bytes directly; structured values (objects, arrays, numbers,
/// booleans, null) use sorted-key canonical JSON bytes so digests are deterministic regardless of
/// object insertion order.
fn canonical_value_bytes(value: &Value) -> Vec<u8> {
    match value {
        Value::String(s) => s.as_bytes().to_vec(),
        other => {
            let sorted = sort_json_value(other);
            serde_json::to_vec(&sorted).unwrap_or_default()
        }
    }
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, sort_json_value(v))).collect();
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}
