//! Session-scoped secret sealing and fail-closed sink rehydration.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use icy_types::SealedHandle;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// All supported secret kinds recognized by [`SealedVault`].
pub const SUPPORTED_SECRET_KINDS: &[&str] = &[
    "api_key",
    "aws_key",
    "bearer_token",
    "private_key",
    "credit_card",
    "ssn",
    "email",
];

/// Supported categories of secrets detected and sealed by [`SealedVault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SecretKind {
    ApiKey,
    AwsKey,
    BearerToken,
    PrivateKey,
    CreditCard,
    Ssn,
    Email,
}

impl SecretKind {
    /// Canonical snake_case identifier for this secret kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::AwsKey => "aws_key",
            Self::BearerToken => "bearer_token",
            Self::PrivateKey => "private_key",
            Self::CreditCard => "credit_card",
            Self::Ssn => "ssn",
            Self::Email => "email",
        }
    }

    /// All supported secret kinds in detection priority order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::PrivateKey,
            Self::BearerToken,
            Self::AwsKey,
            Self::ApiKey,
            Self::CreditCard,
            Self::Ssn,
            Self::Email,
        ]
    }

    /// Parses a canonical kind name into a [`SecretKind`].
    #[must_use]
    pub fn parse_kind(s: &str) -> Option<Self> {
        match s {
            "api_key" => Some(Self::ApiKey),
            "aws_key" => Some(Self::AwsKey),
            "bearer_token" => Some(Self::BearerToken),
            "private_key" => Some(Self::PrivateKey),
            "credit_card" => Some(Self::CreditCard),
            "ssn" => Some(Self::Ssn),
            "email" => Some(Self::Email),
            _ => None,
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SecretKind {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_kind(s).ok_or_else(|| VaultError::UnsupportedKind { kind: s.to_owned() })
    }
}

/// Errors returned by [`SealedVault`] operations.
///
/// Never includes plaintext secrets in error payloads or formatted messages.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum VaultError {
    /// A sealed handle appeared in a tool/JSONPath sink that is not explicitly allowlisted.
    #[error("sealed handle {handle} is not permitted at sink {tool} ({path})")]
    UnapprovedSink {
        tool: String,
        path: String,
        handle: String,
    },
    /// A sealed handle does not exist in the active session (missing, cross-session, or dropped).
    #[error("unknown or expired sealed handle {handle}")]
    UnknownHandle { handle: String },
    /// An unknown secret kind name was supplied when configuring [`SealedVault`].
    #[error("unsupported secret kind: {kind}")]
    UnsupportedKind { kind: String },
    /// A malformed field redaction pattern was supplied to [`crate::DiffRedactor`].
    #[error("invalid redaction field pattern '{pattern}': {reason}")]
    InvalidRedactionPattern { pattern: String, reason: String },
}

/// Explicit allowlist of `(namespaced_tool, exact_json_path)` sinks permitted to receive
/// rehydrated plaintext secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AllowedSinks {
    sinks: BTreeMap<String, BTreeSet<String>>,
}

impl AllowedSinks {
    /// Creates an empty allowlist (all sinks fail closed).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an [`AllowedSinks`] table from a config map of `tool -> [json_paths]`.
    #[must_use]
    pub fn from_map(map: BTreeMap<String, Vec<String>>) -> Self {
        let sinks = map
            .into_iter()
            .map(|(tool, paths)| (tool, paths.into_iter().collect()))
            .collect();
        Self { sinks }
    }

    /// Permits `json_path` on `namespaced_tool` to receive rehydrated handles.
    pub fn allow(
        &mut self,
        namespaced_tool: impl Into<String>,
        json_path: impl Into<String>,
    ) -> &mut Self {
        self.sinks
            .entry(namespaced_tool.into())
            .or_default()
            .insert(json_path.into());
        self
    }

    /// Builder variant of [`Self::allow`].
    #[must_use]
    pub fn with_sink(
        mut self,
        namespaced_tool: impl Into<String>,
        json_path: impl Into<String>,
    ) -> Self {
        self.allow(namespaced_tool, json_path);
        self
    }

    /// Returns `true` iff `(namespaced_tool, json_path)` is explicitly allowlisted.
    #[must_use]
    pub fn is_allowed(&self, namespaced_tool: &str, json_path: &str) -> bool {
        self.sinks
            .get(namespaced_tool)
            .is_some_and(|paths| paths.contains(json_path))
    }

    /// Returns `true` if no sinks are allowlisted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sinks.values().all(BTreeSet::is_empty)
    }
}

impl From<BTreeMap<String, Vec<String>>> for AllowedSinks {
    fn from(map: BTreeMap<String, Vec<String>>) -> Self {
        Self::from_map(map)
    }
}

/// In-memory session-scoped secret vault that seals detected credentials into opaque
/// `{{ICY_REF:<kind>_<nn>}}` handles and atomically rehydrates them only into allowlisted sinks.
pub struct SealedVault {
    /// `(session_id, handle) -> Zeroizing<plaintext>`
    by_handle: DashMap<(String, String), Zeroizing<String>>,
    /// `(session_id, sha256(plaintext)) -> handle` for deterministic intra-session reuse
    by_digest: DashMap<(String, [u8; 32]), String>,
    /// `(session_id, kind) -> monotonic counter` producing `<kind>_01`, `<kind>_02`, ...
    counters: DashMap<(String, String), AtomicU64>,
    enabled_kinds: BTreeSet<SecretKind>,
}

impl Default for SealedVault {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SealedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedVault")
            .field("enabled_kinds", &self.enabled_kinds)
            .field("active_entries", &self.by_handle.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

static HANDLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{ICY_REF:[^{}\s]+\}\}").expect("valid handle regex"));

static PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        // With no end marker, as in cut-off output, take the lines that look like the key.
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|(?:(?:\s|\\[nr])+[A-Za-z0-9+/=]{20,})*)",
    )
    .expect("valid private_key regex")
});

/// Like [`PRIVATE_KEY_RE`], but only over lines that can be part of a key. An approval must not hide
/// other text just because it sits between the markers.
static SHOWN_PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?:\s|\\[nr])+[A-Za-z0-9+/=]{40,})*(?:(?:(?:\s|\\[nr])+[A-Za-z0-9+/=]{1,76})?(?:\s|\\[nr])*-----END [A-Z0-9 ]*PRIVATE KEY-----)?",
    )
    .expect("valid shown private_key regex")
});

static BEARER_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{16,})").expect("valid bearer_token regex")
});

static AWS_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:AKIAICYTEST[0-9A-Z]{9,16}|(?:AKIA|ASIA)[0-9A-Z]{16})\b")
        .expect("valid aws_key regex")
});

static API_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{12,}").expect("valid api_key regex"));

static CREDIT_CARD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d{13,19}|\d{4}(?:-\d{1,6}){2,4}|\d{4}(?: \d{1,6}){2,4})\b")
        .expect("valid credit_card regex")
});

static SSN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").expect("valid ssn regex"));

static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b").expect("valid email regex")
});

#[derive(Clone, Copy, Debug)]
struct MatchSpan {
    start: usize,
    end: usize,
    kind: SecretKind,
}

impl SealedVault {
    /// Creates a new [`SealedVault`] with all supported [`SecretKind`]s enabled.
    #[must_use]
    pub fn new() -> Self {
        Self::with_secret_kinds(SecretKind::all().iter().copied())
    }

    /// Creates a new [`SealedVault`] configured with explicit [`SecretKind`]s.
    #[must_use]
    pub fn with_secret_kinds<I>(kinds: I) -> Self
    where
        I: IntoIterator<Item = SecretKind>,
    {
        Self {
            by_handle: DashMap::new(),
            by_digest: DashMap::new(),
            counters: DashMap::new(),
            enabled_kinds: kinds.into_iter().collect(),
        }
    }

    /// Creates a new [`SealedVault`] from canonical kind strings, failing closed on any
    /// unsupported kind.
    pub fn with_kinds<I, S>(kinds: I) -> Result<Self, VaultError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = BTreeSet::new();
        for kind in kinds {
            parsed.insert(SecretKind::from_str(kind.as_ref())?);
        }
        Ok(Self {
            by_handle: DashMap::new(),
            by_digest: DashMap::new(),
            counters: DashMap::new(),
            enabled_kinds: parsed,
        })
    }

    /// Returns the set of enabled secret kinds for this vault.
    #[must_use]
    pub fn enabled_kinds(&self) -> &BTreeSet<SecretKind> {
        &self.enabled_kinds
    }

    /// Scans `text` for enabled secret kinds and replaces each secret with a deterministic
    /// session-scoped `{{ICY_REF:<kind>_<nn>}}` handle.
    ///
    /// Existing `{{ICY_REF:...}}` tokens are skipped so repeated sealing is idempotent.
    #[must_use]
    pub fn seal_output(&self, session_id: &str, text: &str) -> (String, Vec<SealedHandle>) {
        if text.is_empty() || self.enabled_kinds.is_empty() {
            return (text.to_owned(), Vec::new());
        }

        let protected: Vec<(usize, usize)> = HANDLE_RE
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect();

        let mut accepted: Vec<MatchSpan> = Vec::new();

        for &kind in SecretKind::all() {
            if !self.enabled_kinds.contains(&kind) {
                continue;
            }
            for (start, end) in find_matches_for_kind(kind, text) {
                if overlaps_any(start, end, &protected)
                    || accepted
                        .iter()
                        .any(|s| spans_overlap(start, end, s.start, s.end))
                {
                    continue;
                }
                accepted.push(MatchSpan { start, end, kind });
            }
        }

        if accepted.is_empty() {
            return (text.to_owned(), Vec::new());
        }

        accepted.sort_unstable_by_key(|m| m.start);

        let mut output = String::with_capacity(text.len());
        let mut sealed_handles = Vec::new();
        let mut seen_handles = HashSet::new();
        let mut cursor = 0;

        for span in accepted {
            output.push_str(&text[cursor..span.start]);
            let secret = &text[span.start..span.end];
            let handle_record = self.intern_secret(session_id, span.kind, secret);
            output.push_str(&handle_record.handle);
            if seen_handles.insert(handle_record.handle.clone()) {
                sealed_handles.push(handle_record);
            }
            cursor = span.end;
        }
        output.push_str(&text[cursor..]);

        (output, sealed_handles)
    }

    /// Hides credentials, card numbers and SSNs in text the owner reads before deciding, and says
    /// what was hidden. Returns `None` when there is nothing to hide.
    ///
    /// Email addresses stay: the owner has to see who a message goes to. Nothing is stored, so
    /// unlike [`Self::seal_output`] this can't be turned back into the secret, and it covers every
    /// kind whatever the vault is set to seal.
    #[must_use]
    pub fn hide_credentials(text: &str) -> Option<String> {
        let mut spans: Vec<MatchSpan> = Vec::new();
        for &kind in SecretKind::all() {
            if kind == SecretKind::Email {
                continue;
            }
            let found = if kind == SecretKind::PrivateKey {
                SHOWN_PRIVATE_KEY_RE
                    .find_iter(text)
                    .map(|m| (m.start(), m.end()))
                    .collect()
            } else {
                find_matches_for_kind(kind, text)
            };
            for (start, end) in found {
                if !spans
                    .iter()
                    .any(|s| spans_overlap(start, end, s.start, s.end))
                {
                    spans.push(MatchSpan { start, end, kind });
                }
            }
        }
        if spans.is_empty() {
            return None;
        }
        spans.sort_unstable_by_key(|span| span.start);
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for span in spans {
            out.push_str(&text[cursor..span.start]);
            let length = text[span.start..span.end].chars().count();
            let kind = span.kind.as_str().replace('_', " ");
            out.push_str(&format!("[hidden {kind}, {length} characters]"));
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        Some(out)
    }

    /// [`Self::hide_credentials`] for every string and object key in `value`. Returns whether
    /// anything changed.
    pub fn hide_credentials_in_json(value: &mut Value) -> bool {
        match value {
            Value::String(s) => match Self::hide_credentials(s) {
                Some(hidden) => {
                    *s = hidden;
                    true
                }
                None => false,
            },
            Value::Array(items) => {
                let mut changed = false;
                for item in items {
                    changed |= Self::hide_credentials_in_json(item);
                }
                changed
            }
            Value::Object(map) => {
                let mut changed = false;
                for (key, mut child) in std::mem::take(map) {
                    changed |= Self::hide_credentials_in_json(&mut child);
                    let mut name = match Self::hide_credentials(&key) {
                        Some(hidden) => {
                            changed = true;
                            hidden
                        }
                        None => key,
                    };
                    // Two hidden names can look the same, and neither value may go missing.
                    while map.contains_key(&name) {
                        name.push('\'');
                    }
                    map.insert(name, child);
                }
                changed
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => false,
        }
    }

    /// Recursively seals all string values and object keys inside a structured JSON value (such as an MCP
    /// `tool_result`), returning the distinct [`SealedHandle`]s produced in order of appearance.
    pub fn seal_json_value(&self, session_id: &str, value: &mut Value) -> Vec<SealedHandle> {
        let mut all_handles = Vec::new();
        let mut seen_handles = HashSet::new();
        self.seal_json_recursive(session_id, value, &mut all_handles, &mut seen_handles);
        all_handles
    }

    fn seal_json_recursive(
        &self,
        session_id: &str,
        value: &mut Value,
        out: &mut Vec<SealedHandle>,
        seen: &mut HashSet<String>,
    ) {
        match value {
            Value::String(s) => {
                let (sealed, handles) = self.seal_output(session_id, s);
                if !handles.is_empty() {
                    *s = sealed;
                    for h in handles {
                        if seen.insert(h.handle.clone()) {
                            out.push(h);
                        }
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.seal_json_recursive(session_id, item, out, seen);
                }
            }
            Value::Object(map) => {
                for (key, mut v) in std::mem::take(map) {
                    self.seal_json_recursive(session_id, &mut v, out, seen);
                    let (name, handles) = self.seal_output(session_id, &key);
                    for h in handles {
                        if seen.insert(h.handle.clone()) {
                            out.push(h);
                        }
                    }
                    map.insert(name, v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Atomically rehydrates `{{ICY_REF:...}}` handles inside `args` iff EVERY handle appears
    /// in an explicitly allowlisted `(namespaced_tool, json_path)` sink and resolves in
    /// `session_id`.
    ///
    /// On ANY error ([`VaultError::UnapprovedSink`] or [`VaultError::UnknownHandle`]), `*args`
    /// is left completely untouched with ZERO plaintext written into it.
    pub fn rehydrate_args(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        allowed_sinks: &AllowedSinks,
        args: &mut Value,
    ) -> Result<u32, VaultError> {
        // Pass 1 (read-only): validate every handle and capture its Zeroizing<String> plaintext
        // before mutating anything. If any handle fails, all captured secrets are zeroized on drop
        // and `*args` is never touched.
        let mut resolved: Vec<Zeroizing<String>> = Vec::new();
        let mut count = 0u32;
        self.walk_and_validate_handles(
            session_id,
            namespaced_tool,
            allowed_sinks,
            "$",
            args,
            Some(&mut resolved),
            &mut count,
        )?;

        if resolved.is_empty() {
            return Ok(0);
        }

        // Pass 2 (infallible): apply captured plaintexts onto a cloned JSON tree, then swap.
        let mut candidate = args.clone();
        let mut cursor = 0usize;
        apply_resolved_handles(&mut candidate, &resolved, &mut cursor);
        debug_assert_eq!(cursor, resolved.len());

        *args = candidate;
        Ok(count)
    }

    /// Read-only validation of all `{{ICY_REF:...}}` handles in `args` without reading, cloning,
    /// or materializing any plaintext secret out of `Zeroizing<String>`.
    ///
    /// Enforces exact JSONPath allowlisting, blocks object-key smuggling and dotted-key sink
    /// confusion, and checks handle existence in `session_id` via `contains_key`.
    pub fn validate_args(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        allowed_sinks: &AllowedSinks,
        args: &Value,
    ) -> Result<u32, VaultError> {
        let mut count = 0u32;
        self.walk_and_validate_handles(
            session_id,
            namespaced_tool,
            allowed_sinks,
            "$",
            args,
            None,
            &mut count,
        )?;
        Ok(count)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_and_validate_handles(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        allowed_sinks: &AllowedSinks,
        path: &str,
        value: &Value,
        mut resolved: Option<&mut Vec<Zeroizing<String>>>,
        count: &mut u32,
    ) -> Result<(), VaultError> {
        match value {
            Value::String(s) => {
                if !s.contains("{{ICY_REF:") {
                    return Ok(());
                }
                for m in HANDLE_RE.find_iter(s) {
                    let handle = m.as_str();
                    if !allowed_sinks.is_allowed(namespaced_tool, path) {
                        return Err(VaultError::UnapprovedSink {
                            tool: namespaced_tool.to_owned(),
                            path: path.to_owned(),
                            handle: handle.to_owned(),
                        });
                    }
                    let lookup_key = (session_id.to_owned(), handle.to_owned());
                    if let Some(buf) = resolved.as_deref_mut() {
                        let secret = self
                            .by_handle
                            .get(&lookup_key)
                            .map(|entry| entry.value().clone())
                            .ok_or_else(|| VaultError::UnknownHandle {
                                handle: handle.to_owned(),
                            })?;
                        buf.push(secret);
                    } else if !self.by_handle.contains_key(&lookup_key) {
                        return Err(VaultError::UnknownHandle {
                            handle: handle.to_owned(),
                        });
                    }
                    *count = count.saturating_add(1);
                }
                Ok(())
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    let child_path = format!("{path}[{idx}]");
                    self.walk_and_validate_handles(
                        session_id,
                        namespaced_tool,
                        allowed_sinks,
                        &child_path,
                        item,
                        resolved.as_deref_mut(),
                        count,
                    )?;
                }
                Ok(())
            }
            Value::Object(map) => {
                for (key, val) in map {
                    let child_path = format_object_child_path(path, key);
                    // Object keys are never approved sinks; fail closed if a handle is smuggled there.
                    if key.contains("{{ICY_REF:")
                        && let Some(m) = HANDLE_RE.find(key)
                    {
                        tracing::debug!(
                            tool = namespaced_tool,
                            path = %child_path,
                            handle = m.as_str(),
                            "rejected sealed handle smuggled in JSON object key"
                        );
                        return Err(VaultError::UnapprovedSink {
                            tool: namespaced_tool.to_owned(),
                            path: child_path,
                            handle: m.as_str().to_owned(),
                        });
                    }
                    self.walk_and_validate_handles(
                        session_id,
                        namespaced_tool,
                        allowed_sinks,
                        &child_path,
                        val,
                        resolved.as_deref_mut(),
                        count,
                    )?;
                }
                Ok(())
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        }
    }

    /// Removes all vault entries and counters for `session_id`, causing `Zeroizing<String>`
    /// plaintexts to be wiped from RAM immediately on drop.
    pub fn drop_session(&self, session_id: &str) {
        self.by_digest.retain(|(sid, _), _| sid != session_id);
        self.by_handle.retain(|(sid, _), _| sid != session_id);
        self.counters.retain(|(sid, _), _| sid != session_id);
    }

    /// Removes all vault entries and counters across every session unconditionally, wiping all
    /// `Zeroizing<String>` plaintexts from RAM immediately on drop (used on global/device freeze).
    pub fn drop_all(&self) {
        self.by_digest.clear();
        self.by_handle.clear();
        self.counters.clear();
    }

    /// Returns the number of currently stored sealed handles for `session_id`.
    #[must_use]
    pub fn session_handle_count(&self, session_id: &str) -> usize {
        self.by_handle
            .iter()
            .filter(|entry| entry.key().0 == session_id)
            .count()
    }

    fn intern_secret(&self, session_id: &str, kind: SecretKind, secret: &str) -> SealedHandle {
        let digest: [u8; 32] = Sha256::digest(secret.as_bytes()).into();

        // Lock ordering is strictly `by_digest -> counters -> by_handle` to prevent deadlocks
        // while guaranteeing deterministic intra-session handle assignment under concurrency.
        let handle = match self.by_digest.entry((session_id.to_owned(), digest)) {
            Entry::Occupied(occ) => occ.get().clone(),
            Entry::Vacant(vac) => {
                let kind_str = kind.as_str();
                let seq = self
                    .counters
                    .entry((session_id.to_owned(), kind_str.to_owned()))
                    .or_insert_with(|| AtomicU64::new(0))
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                let handle = format!("{{{{ICY_REF:{kind_str}_{seq:02}}}}}");
                self.by_handle.insert(
                    (session_id.to_owned(), handle.clone()),
                    Zeroizing::new(secret.to_owned()),
                );
                vac.insert(handle.clone());
                handle
            }
        };

        let resolved_kind =
            extract_kind_from_handle(&handle).unwrap_or_else(|| kind.as_str().to_owned());

        SealedHandle {
            handle,
            kind: resolved_kind,
            session_id: session_id.to_owned(),
            value_sha256: digest,
        }
    }
}

fn format_object_child_path(path: &str, key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        format!("{path}.{key}")
    } else {
        format!("{path}[{key:?}]")
    }
}

fn apply_resolved_handles(value: &mut Value, resolved: &[Zeroizing<String>], cursor: &mut usize) {
    match value {
        Value::String(s) => {
            if !s.contains("{{ICY_REF:") {
                return;
            }
            let mut out = String::with_capacity(s.len());
            let mut last = 0usize;
            for m in HANDLE_RE.find_iter(s) {
                out.push_str(&s[last..m.start()]);
                out.push_str(resolved[*cursor].as_str());
                *cursor += 1;
                last = m.end();
            }
            if last > 0 {
                out.push_str(&s[last..]);
                *s = out;
            }
        }
        Value::Array(items) => {
            for item in items {
                apply_resolved_handles(item, resolved, cursor);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                apply_resolved_handles(val, resolved, cursor);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn extract_kind_from_handle(handle: &str) -> Option<String> {
    let inner = handle.strip_prefix("{{ICY_REF:")?.strip_suffix("}}")?;
    let (kind, _seq) = inner.rsplit_once('_')?;
    Some(kind.to_owned())
}

fn spans_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start < b_end && b_start < a_end
}

fn overlaps_any(start: usize, end: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| spans_overlap(start, end, s, e))
}

fn find_matches_for_kind(kind: SecretKind, text: &str) -> Vec<(usize, usize)> {
    match kind {
        SecretKind::PrivateKey => PRIVATE_KEY_RE
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect(),
        SecretKind::BearerToken => BEARER_TOKEN_RE
            .captures_iter(text)
            .filter_map(|cap| cap.get(1).map(|m| (m.start(), m.end())))
            .collect(),
        SecretKind::AwsKey => AWS_KEY_RE
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect(),
        SecretKind::ApiKey => API_KEY_RE
            .find_iter(text)
            .map(|m| (m.start(), m.end()))
            .collect(),
        SecretKind::CreditCard => find_credit_cards(text),
        SecretKind::Ssn => find_ssns(text),
        SecretKind::Email => find_emails(text),
    }
}

fn is_extended_by_digit_hyphen(bytes: &[u8], start: usize, end: usize) -> bool {
    let preceded = start >= 2 && bytes[start - 1] == b'-' && bytes[start - 2].is_ascii_digit();
    let followed = end + 2 <= bytes.len() && bytes[end] == b'-' && bytes[end + 1].is_ascii_digit();
    preceded || followed
}

fn find_credit_cards(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut matches = Vec::new();
    let mut pos = 0usize;

    while pos < text.len() {
        let Some(m) = CREDIT_CARD_RE.find_at(text, pos) else {
            break;
        };
        let start = m.start();
        let end = m.end();

        if !is_extended_by_digit_hyphen(bytes, start, end) {
            let digits: Vec<u8> = m
                .as_str()
                .bytes()
                .filter(u8::is_ascii_digit)
                .map(|b| b - b'0')
                .collect();
            if passes_luhn(&digits) {
                matches.push((start, end));
                pos = end;
                continue;
            }
        }

        // Advance past the first digit group so a leading 4-digit number (e.g. a year like
        // "2026 4111 1111 1111 1111") does not mask a valid card starting at the next group.
        let mut next_pos = start + 1;
        while next_pos < end && bytes[next_pos].is_ascii_digit() {
            next_pos += 1;
        }
        pos = next_pos;
    }

    matches
}

fn passes_luhn(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    if digits.iter().all(|&d| d == 0) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn find_ssns(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    SSN_RE
        .captures_iter(text)
        .filter_map(|cap| {
            let full = cap.get(0)?;
            if is_extended_by_digit_hyphen(bytes, full.start(), full.end()) {
                return None;
            }
            let area: u16 = cap.get(1)?.as_str().parse().ok()?;
            let group: u16 = cap.get(2)?.as_str().parse().ok()?;
            let serial: u16 = cap.get(3)?.as_str().parse().ok()?;
            if area == 0 || area == 666 || area >= 900 || group == 0 || serial == 0 {
                return None;
            }
            Some((full.start(), full.end()))
        })
        .collect()
}

fn find_emails(text: &str) -> Vec<(usize, usize)> {
    EMAIL_RE
        .captures_iter(text)
        .filter_map(|cap| {
            let full = cap.get(0)?;
            let domain = cap.get(1)?.as_str();
            if domain.starts_with('.')
                || domain.ends_with('.')
                || domain.starts_with('-')
                || domain.contains("..")
            {
                return None;
            }
            Some((full.start(), full.end()))
        })
        .collect()
}
