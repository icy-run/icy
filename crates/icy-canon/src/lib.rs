#![forbid(unsafe_code)]

//! Ring-0 deterministic canonicalizer for `icy`.
//!
//! Responsible for:
//! - Filesystem confinement (`openat2` on Linux / component-wise `statat(AT_SYMLINK_NOFOLLOW)`
//!   + `openat(O_NOFOLLOW)` walk on macOS & non-Linux targets; zero lexical `Path::starts_with`).
//! - URL + UTS-46 Punycode + Mozilla PSL + connect-time IP/CIDR validation & DNS rebinding defense.
//! - Exact `Decimal` + ISO-4217 money parsing & sliding-window cumulative spend quotas.
//! - JSON-RPC single-request enforcement, duplicate-key rejection, and MCP tool schema SHA-256 pinning.
//! - Owner-scope allowlist verification (`__pycache__`, `build/`, `dist/`, own branch, own email).
//! - Unified [`Ring0Canonicalizer::canonicalize_call`] producing [`CanonicalCall`] + monotone [`Verdict`].

pub mod confinement;
pub mod fs;
pub mod fs_exec;
pub mod manifest;
pub mod mcp;
pub mod money;
pub mod scope;
pub mod shell_ast;
mod shell_limits;
pub mod url_guard;
#[cfg(windows)]
mod win_fs;

use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Utc};
pub use icy_types::{CanonicalCall, CanonicalPath, CanonicalUrl, MoneyAmount, Verdict};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use crate::confinement::{
    ChildConfinementBuilder, ChildConfinementKind, ChildConfinementPolicy,
    build_confinement_from_roots, build_shell_sandbox_profile, build_stdio_mcp_sandbox_profile,
};
pub use crate::fs::{AllowedRoot, FsConfinement, ResolvedPathHandle, validate_leaf_name};
pub use crate::fs_exec::{
    ConfinedFileExecutor, ConfinedReadFile, ConfinedWriteFile, DEFAULT_MAX_READ_BYTES,
};
pub use crate::manifest::{
    MAX_BOUNDED_TEXT_CHARS, ToolManifestAnnotation, annotate_tool_manifest,
    undeclared_optional_text,
};
pub use crate::mcp::{
    JsonRpcId, JsonRpcRequestEnvelope, McpCallMeta, McpToolCallParams, PinVerification,
    ToolDefinition, ToolPinRegistry, ToolSchemaPin, ValidatedJsonRpcFrame, canonical_json_bytes,
    canonical_json_sha256, canonicalize_json_value, hex_encode_32, parse_strict_envelope,
    parse_strict_unique_json, validate_jsonrpc_frame,
};
pub use crate::money::{
    SpendCheckOutcome, SpendPolicy, SpendRequest, SpendViolation, SpendWindowTracker,
    parse_money_amount_json, parse_money_amount_str, validate_money_amount,
    validate_money_amount_value,
};
pub use crate::scope::{OwnerScopePolicy, OwnerScopeVerifier};
pub use crate::shell_ast::{
    ShellAstAnalysis, ShellBraceExpansion, ShellCommandInvocation, ShellFinding, ShellPipeline,
    ShellRedirect, ShellRedirectKind, ShellRisk, ShellSubstitution, SubstitutionKind,
    analyze_shell_command, analyze_shell_tool_call, extract_shell_command_from_args,
    is_sensitive_path, is_shell_tool, is_startup_path,
};
pub use crate::url_guard::{
    DnsLookup, NormalizedUrl, SafeDnsResolver, SystemDnsLookup, UrlGuard, UrlGuardPolicy,
    build_safe_http_client, check_forbidden_ip, normalize_domain_ascii,
};

/// Errors produced by Ring-0 canonicalization and fail-closed validation.
#[derive(Debug, thiserror::Error)]
pub enum CanonError {
    /// Filesystem confinement or I/O failure.
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    /// Allowed roots list is empty (fail-closed).
    #[error("no allowed filesystem roots configured")]
    EmptyAllowedRoots,
    /// Invalid filesystem path (empty, null byte, or invalid component).
    #[error("invalid path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },
    /// Path traversal (`..`) attempted.
    #[error("path traversal rejected: {path}")]
    PathTraversal { path: String },
    /// Symlink or magiclink encountered during confinement resolution.
    #[error("symlink traversal rejected: {path}")]
    SymlinkNotAllowed { path: String },
    /// Path falls outside all configured allowed roots.
    #[error("path outside allowed roots: {path}")]
    OutsideAllowedRoots { path: String },
    /// Concurrent filesystem mutation (TOCTOU race) detected.
    #[error("TOCTOU filesystem race detected for path: {path}")]
    ToctouDetected { path: String },
    /// URL parsing failure.
    #[error("invalid url: {0}")]
    Url(#[from] url::ParseError),
    /// URL security policy violation (scheme, authority split, userinfo, obfuscated IP, IDNA, etc.).
    #[error("url rejected ({reason}): {url}")]
    UrlRejected { url: String, reason: String },
    /// Public Suffix List boundary violation (e.g. `*.github.io` wildcard or bare public suffix).
    #[error("PSL boundary violation for '{host}': {reason}")]
    PublicSuffixBoundaryViolation { host: String, reason: String },
    /// Resolved or literal IP address is in a forbidden/non-public range.
    #[error("forbidden IP address {ip} for host '{host}' ({range})")]
    ForbiddenIp {
        host: String,
        ip: IpAddr,
        range: &'static str,
    },
    /// DNS lookup failed or returned no usable addresses.
    #[error("DNS resolution failed for '{host}': {reason}")]
    DnsResolutionFailed { host: String, reason: String },
    /// Domain not allowed by configured egress allowlist.
    #[error("domain not allowed by egress policy: {host}")]
    DomainNotAllowed { host: String },
    /// HTTP client construction or egress failure.
    #[error("http client error: {0}")]
    Http(#[from] reqwest::Error),
    /// Strict monetary amount parsing or validation failure.
    #[error("invalid money amount: {0}")]
    InvalidMoney(String),
    /// Negative monetary amount rejected.
    #[error("negative money amount rejected: {0}")]
    NegativeMoneyAmount(String),
    /// Spend policy error.
    #[error("spend policy error: {0}")]
    SpendPolicyError(String),
    /// JSON-RPC frame or strict JSON validation error (batch, duplicate key, unknown field, etc.).
    #[error("invalid JSON-RPC/JSON payload: {0}")]
    InvalidJsonRpc(String),
    /// Tool schema rug pull detected (pinned SHA-256 mismatch).
    #[error(
        "MCP tool schema rug pull detected for '{namespaced_tool}': expected {expected}, got {actual}"
    )]
    ToolSchemaRugPull {
        namespaced_tool: String,
        expected: String,
        actual: String,
    },
    /// Tool call arguments violate the pinned JSON schema.
    #[error("tool argument schema violation for '{namespaced_tool}': {reason}")]
    ToolSchemaViolation {
        namespaced_tool: String,
        reason: String,
    },
    /// Internal canonical JSON serialization error.
    #[error("canonical serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid configuration.
    #[error("invalid canon configuration: {0}")]
    InvalidConfig(String),
}

/// Computes a raw SHA-256 digest over `input`.
#[must_use]
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

/// Returns the registrable domain according to the Mozilla Public Suffix List.
#[must_use]
pub fn registrable_domain(host: &str) -> Option<&str> {
    psl::domain_str(host)
}

/// Structured Ring-0 decision reason attached to a [`CanonOutcome`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonReason {
    pub stage: &'static str,
    pub verdict: Verdict,
    pub code: String,
    pub detail: String,
}

impl CanonReason {
    fn new(
        stage: &'static str,
        verdict: Verdict,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            verdict,
            code: code.into(),
            detail: detail.into(),
        }
    }
}

/// Input payload for [`Ring0Canonicalizer::canonicalize_call`].
#[derive(Clone, Debug)]
pub struct CanonRequest {
    pub call_id: Option<Uuid>,
    pub session_id: String,
    pub agent_id: String,
    pub user_id: Option<String>,
    pub upstream: String,
    pub tool: String,
    /// Optional raw JSON-RPC 2.0 frame string (validated via [`validate_jsonrpc_frame`]).
    pub raw_jsonrpc_frame: Option<String>,
    /// Optional raw JSON arguments string (validated for duplicate keys & sorted for SHA-256).
    /// If omitted when `raw_jsonrpc_frame` is a `tools/call`, arguments are extracted from it.
    pub raw_args_json: Option<String>,
    /// Optional upstream tool definition to verify against [`ToolPinRegistry`].
    pub tool_definition: Option<ToolDefinition>,
    /// Candidate filesystem paths referenced by the tool call.
    pub candidate_paths: Vec<String>,
    /// Candidate URLs referenced by the tool call.
    pub candidate_urls: Vec<String>,
    /// Optional raw JSON money payload (strictly validated as `MoneyAmount`).
    pub raw_money_json: Option<String>,
    /// Payee identifier required when `raw_money_json` is present.
    pub spend_payee: Option<String>,
    /// Idempotency key required when `raw_money_json` is present.
    pub spend_idempotency_key: Option<String>,
    /// Optional git branch target (evaluated by [`OwnerScopeVerifier`]).
    pub git_branch: Option<String>,
    /// Optional email recipient targets (evaluated by [`OwnerScopeVerifier`]).
    pub email_recipients: Vec<String>,
    /// Optional timestamp override (defaults to `Utc::now()`).
    pub received_at: Option<DateTime<Utc>>,
    /// The agent runs this tool itself (its own shell or file tools), so there is no tool server
    /// and no schema to pin. Every other check still applies.
    pub agent_builtin: bool,
}

impl CanonRequest {
    /// Constructs a minimal request with required identifiers and raw JSON arguments.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        upstream: impl Into<String>,
        tool: impl Into<String>,
        raw_args_json: impl Into<String>,
    ) -> Self {
        Self {
            call_id: None,
            session_id: session_id.into(),
            agent_id: agent_id.into(),
            user_id: None,
            upstream: upstream.into(),
            tool: tool.into(),
            raw_jsonrpc_frame: None,
            raw_args_json: Some(raw_args_json.into()),
            tool_definition: None,
            candidate_paths: Vec::new(),
            candidate_urls: Vec::new(),
            raw_money_json: None,
            spend_payee: None,
            spend_idempotency_key: None,
            git_branch: None,
            email_recipients: Vec::new(),
            received_at: None,
            agent_builtin: false,
        }
    }
}

/// Output of [`Ring0Canonicalizer::canonicalize_call`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonOutcome {
    pub call: CanonicalCall,
    pub verdict: Verdict,
    pub reasons: Vec<CanonReason>,
}

/// Builder / unified Ring-0 canonicalizer combining filesystem confinement, URL/SSRF guard,
/// strict money & spend window tracker, JSON-RPC / MCP schema pinning, and owner-scope verifier.
#[derive(Debug)]
pub struct Ring0Canonicalizer {
    fs: Option<FsConfinement>,
    url_guard: Arc<UrlGuard>,
    spend_tracker: Option<Mutex<SpendWindowTracker>>,
    tool_pins: RwLock<ToolPinRegistry>,
    owner_scope: Option<OwnerScopeVerifier>,
    require_pinned_tools: bool,
}

impl Ring0Canonicalizer {
    /// Creates a new builder for [`Ring0Canonicalizer`].
    #[must_use]
    pub fn builder() -> Ring0CanonicalizerBuilder {
        Ring0CanonicalizerBuilder::default()
    }

    /// Registers and pins an upstream MCP tool schema in the internal [`ToolPinRegistry`].
    pub fn register_tool_pin(
        &self,
        def: ToolDefinition,
        now: DateTime<Utc>,
    ) -> Result<ToolSchemaPin, CanonError> {
        let mut guard = self
            .tool_pins
            .write()
            .map_err(|_| CanonError::InvalidConfig("tool_pins lock poisoned".to_owned()))?;
        guard.register(def, now)
    }

    /// Explicitly refreshes an existing MCP tool pin (`icy pin refresh`).
    pub fn refresh_tool_pin(
        &self,
        def: ToolDefinition,
        now: DateTime<Utc>,
    ) -> Result<ToolSchemaPin, CanonError> {
        let mut guard = self
            .tool_pins
            .write()
            .map_err(|_| CanonError::InvalidConfig("tool_pins lock poisoned".to_owned()))?;
        guard.refresh_pin(def, now)
    }

    /// Lists optional unbounded text fields that `args` populates on the PINNED schema of
    /// `namespaced_tool` without an operator declaration in `declared`.
    ///
    /// Returns an empty list for unpinned tools, which already escalate as `tool_unpinned`.
    pub fn undeclared_text_fields(
        &self,
        namespaced_tool: &str,
        args: &serde_json::Value,
        declared: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<Vec<String>, CanonError> {
        let guard = self
            .tool_pins
            .read()
            .map_err(|_| CanonError::InvalidConfig("tool_pins lock poisoned".to_owned()))?;
        Ok(guard
            .get(namespaced_tool)
            .map(|pin| undeclared_optional_text(&pin.definition.input_schema, args, declared))
            .unwrap_or_default())
    }

    /// Marks `payee` as owner-approved in the internal [`SpendWindowTracker`].
    pub fn mark_payee_known(&self, payee: &str) -> Result<(), CanonError> {
        if let Some(tracker_lock) = &self.spend_tracker {
            let mut tracker = tracker_lock.lock().map_err(|_| {
                CanonError::SpendPolicyError("spend_tracker lock poisoned".to_owned())
            })?;
            tracker.mark_payee_known(payee);
        }
        Ok(())
    }

    /// Forgets a payment that was counted under `idempotency_key` and then never sent.
    pub fn release_payment(&self, idempotency_key: &str) {
        if let Some(Ok(mut tracker)) = self.spend_tracker.as_ref().map(Mutex::lock) {
            tracker.release_reservation(idempotency_key);
        }
    }

    /// Returns a shared handle to the [`UrlGuard`].
    #[must_use]
    pub fn url_guard(&self) -> Arc<UrlGuard> {
        Arc::clone(&self.url_guard)
    }

    /// Returns a reference to the configured [`FsConfinement`], if any.
    #[must_use]
    pub fn fs(&self) -> Option<&FsConfinement> {
        self.fs.as_ref()
    }

    /// Returns a TOCTOU-free [`ConfinedFileExecutor`] backed by this canonicalizer's
    /// [`FsConfinement`], if filesystem confinement is configured.
    #[must_use]
    pub fn file_executor(&self) -> Option<ConfinedFileExecutor<'_>> {
        self.fs.as_ref().map(ConfinedFileExecutor::new)
    }

    /// Analyzes a shell tool invocation using `brush-parser` AST gating if `(upstream, tool)`
    /// corresponds to a shell execution tool.
    #[must_use]
    pub fn analyze_shell_call(
        &self,
        upstream: &str,
        tool: &str,
        canonical_args: &serde_json::Value,
    ) -> Option<ShellAstAnalysis> {
        let namespaced_tool = format!("{upstream}__{tool}");
        analyze_shell_tool_call(upstream, tool, &namespaced_tool, canonical_args)
    }

    /// Returns a reference to the configured [`OwnerScopeVerifier`], if any.
    #[must_use]
    pub fn owner_scope(&self) -> Option<&OwnerScopeVerifier> {
        self.owner_scope.as_ref()
    }

    /// Executes the full Ring-0 canonicalization and fail-closed validation pipeline.
    ///
    /// Produces a [`CanonicalCall`] (with deterministic sorted-key `canonical_args_sha256`),
    /// a monotone [`Verdict`], and structured [`CanonReason`] entries. Never downgrades
    /// `Ask` or `Deny`.
    pub async fn canonicalize_call(&self, req: &CanonRequest) -> CanonOutcome {
        let mut verdict = Verdict::Allow;
        let mut reasons = Vec::new();
        let received_at = req.received_at.unwrap_or_else(Utc::now);
        let call_id = req.call_id.unwrap_or_else(Uuid::now_v7);
        let namespaced_tool = format!("{}__{}", req.upstream, req.tool);

        if req.session_id.trim().is_empty()
            || req.agent_id.trim().is_empty()
            || req.upstream.trim().is_empty()
            || req.tool.trim().is_empty()
        {
            verdict = verdict.compose(Verdict::Deny);
            reasons.push(CanonReason::new(
                "envelope",
                Verdict::Deny,
                "missing_identifier",
                "session_id, agent_id, upstream, and tool must all be non-empty",
            ));
        }

        // 1. Validate raw JSON-RPC frame (if provided) and parse canonical arguments.
        let mut extracted_frame_args: Option<serde_json::Value> = None;
        if let Some(raw_frame) = &req.raw_jsonrpc_frame {
            match validate_jsonrpc_frame(raw_frame) {
                Ok(validated) => {
                    if let Some(tc) = validated.tool_call {
                        if tc.name != namespaced_tool {
                            verdict = verdict.compose(Verdict::Deny);
                            reasons.push(CanonReason::new(
                                "mcp",
                                Verdict::Deny,
                                "jsonrpc_tool_name_mismatch",
                                format!(
                                    "JSON-RPC tools/call name '{}' does not match '{}'",
                                    tc.name, namespaced_tool
                                ),
                            ));
                        }
                        extracted_frame_args = Some(canonicalize_json_value(
                            &serde_json::Value::Object(tc.arguments),
                        ));
                    }
                }
                Err(err) => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "mcp",
                        Verdict::Deny,
                        "invalid_jsonrpc_frame",
                        err.to_string(),
                    ));
                }
            }
        }

        let canonical_args = if let Some(raw_args) = &req.raw_args_json {
            match parse_strict_unique_json(raw_args) {
                Ok(val) if val.is_object() => {
                    if let Some(frame_args) = &extracted_frame_args
                        && &val != frame_args
                    {
                        verdict = verdict.compose(Verdict::Deny);
                        reasons.push(CanonReason::new(
                            "mcp",
                            Verdict::Deny,
                            "jsonrpc_args_mismatch",
                            "raw_args_json does not match JSON-RPC tools/call params.arguments",
                        ));
                    }
                    val
                }
                Ok(_) => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "mcp",
                        Verdict::Deny,
                        "non_object_arguments",
                        "tool arguments must be a JSON object",
                    ));
                    serde_json::Value::Object(serde_json::Map::new())
                }
                Err(err) => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "mcp",
                        Verdict::Deny,
                        "invalid_arguments_json",
                        err.to_string(),
                    ));
                    serde_json::Value::Object(serde_json::Map::new())
                }
            }
        } else if let Some(frame_args) = extracted_frame_args {
            frame_args
        } else {
            serde_json::Value::Object(serde_json::Map::new())
        };

        let canonical_args_sha256 = match canonical_json_sha256(&canonical_args) {
            Ok(digest) => digest,
            Err(err) => {
                verdict = verdict.compose(Verdict::Deny);
                reasons.push(CanonReason::new(
                    "mcp",
                    Verdict::Deny,
                    "canonical_hash_error",
                    err.to_string(),
                ));
                [0u8; 32]
            }
        };

        // 2. Verify MCP tool schema pin & validate call arguments against pinned schema.
        match self.tool_pins.read() {
            Ok(pins) => {
                if let Some(def) = &req.tool_definition {
                    if def.namespaced_tool() != namespaced_tool {
                        verdict = verdict.compose(Verdict::Deny);
                        reasons.push(CanonReason::new(
                            "mcp",
                            Verdict::Deny,
                            "tool_definition_mismatch",
                            format!(
                                "tool_definition '{}' does not match call '{}'",
                                def.namespaced_tool(),
                                namespaced_tool
                            ),
                        ));
                    } else {
                        match pins.verify(def) {
                            Ok(PinVerification::Matched(_)) => {}
                            Ok(PinVerification::Unpinned {
                                namespaced_tool: tool,
                            }) => {
                                if self.require_pinned_tools {
                                    verdict = verdict.compose(Verdict::Ask);
                                    reasons.push(CanonReason::new(
                                        "mcp",
                                        Verdict::Ask,
                                        "tool_unpinned",
                                        format!(
                                            "tool '{tool}' is not registered in ToolPinRegistry"
                                        ),
                                    ));
                                }
                            }
                            Ok(PinVerification::RugPull {
                                namespaced_tool: tool,
                                expected_sha256,
                                actual_sha256,
                            }) => {
                                verdict = verdict.compose(Verdict::Deny);
                                reasons.push(CanonReason::new(
                                    "mcp",
                                    Verdict::Deny,
                                    "mcp_tool_rug_pull",
                                    format!(
                                        "tool '{tool}' schema hash changed from {} to {}",
                                        hex_encode_32(&expected_sha256),
                                        hex_encode_32(&actual_sha256)
                                    ),
                                ));
                            }
                            Err(err) => {
                                verdict = verdict.compose(Verdict::Deny);
                                reasons.push(CanonReason::new(
                                    "mcp",
                                    Verdict::Deny,
                                    "tool_pin_error",
                                    err.to_string(),
                                ));
                            }
                        }
                    }
                } else if self.require_pinned_tools
                    && !req.agent_builtin
                    && pins.get(&namespaced_tool).is_none()
                {
                    verdict = verdict.compose(Verdict::Ask);
                    reasons.push(CanonReason::new(
                        "mcp",
                        Verdict::Ask,
                        "tool_unpinned",
                        format!("tool '{namespaced_tool}' is not registered in ToolPinRegistry"),
                    ));
                }

                if let Err(err) = pins.validate_call_arguments(&namespaced_tool, &canonical_args) {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "mcp",
                        Verdict::Deny,
                        "schema_argument_violation",
                        err.to_string(),
                    ));
                }
            }
            Err(_) => {
                verdict = verdict.compose(Verdict::Deny);
                reasons.push(CanonReason::new(
                    "mcp",
                    Verdict::Deny,
                    "pin_registry_lock_poisoned",
                    "tool pin registry lock poisoned (fail-closed)",
                ));
            }
        }

        // 3. Filesystem confinement for every candidate path.
        let mut resolved_paths = Vec::with_capacity(req.candidate_paths.len());
        if !req.candidate_paths.is_empty() {
            match &self.fs {
                Some(fs_guard) => {
                    for raw_path in &req.candidate_paths {
                        match fs_guard.resolve_path(raw_path) {
                            Ok(cp) => resolved_paths.push(cp),
                            Err(err) => {
                                verdict = verdict.compose(Verdict::Deny);
                                reasons.push(CanonReason::new(
                                    "fs",
                                    Verdict::Deny,
                                    "path_confinement_rejected",
                                    err.to_string(),
                                ));
                            }
                        }
                    }
                }
                None => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "fs",
                        Verdict::Deny,
                        "no_allowed_roots",
                        "candidate filesystem paths supplied with no allowed_roots configured",
                    ));
                }
            }
        }

        // 4. URL normalization, PSL boundary enforcement, and connect-time IP/CIDR validation.
        let mut resolved_urls = Vec::with_capacity(req.candidate_urls.len());
        for raw_url in &req.candidate_urls {
            match self.url_guard.validate_and_resolve(raw_url).await {
                Ok(cu) => resolved_urls.push(cu),
                Err(err) => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "url_guard",
                        Verdict::Deny,
                        "url_egress_rejected",
                        err.to_string(),
                    ));
                }
            }
        }

        // 5. Strict Decimal money parsing & sliding-window cumulative spend quotas.
        let mut money: Option<MoneyAmount> = None;
        if let Some(raw_money) = &req.raw_money_json {
            match parse_money_amount_json(raw_money) {
                Ok(parsed_money) => {
                    money = Some(parsed_money.clone());
                    match &self.spend_tracker {
                        Some(tracker_lock) => {
                            let payee = req.spend_payee.as_deref().unwrap_or_default();
                            let idem = req.spend_idempotency_key.as_deref().unwrap_or_default();
                            if payee.trim().is_empty() || idem.trim().is_empty() {
                                verdict = verdict.compose(Verdict::Deny);
                                reasons.push(CanonReason::new(
                                    "money",
                                    Verdict::Deny,
                                    "missing_spend_metadata",
                                    "monetary calls require non-empty spend_payee and spend_idempotency_key",
                                ));
                            } else if let Ok(mut tracker) = tracker_lock.lock() {
                                let spend_req = SpendRequest {
                                    idempotency_key: idem.to_owned(),
                                    session_id: req.session_id.clone(),
                                    agent_id: req.agent_id.clone(),
                                    user_id: req.user_id.clone(),
                                    payee: payee.to_owned(),
                                    amount: parsed_money,
                                    timestamp: received_at,
                                };
                                // Never mutate the spend ledger or burn idempotency keys when an
                                // earlier stage already denied the call.
                                let outcome = if verdict == Verdict::Deny {
                                    tracker.check(&spend_req)
                                } else {
                                    tracker.check_and_record(&spend_req)
                                };
                                verdict = verdict.compose(outcome.verdict);
                                for violation in outcome.violations {
                                    let v_verdict = match violation {
                                        SpendViolation::NewPayeeRequiresAsk { .. } => Verdict::Ask,
                                        _ => Verdict::Deny,
                                    };
                                    reasons.push(CanonReason::new(
                                        "money",
                                        v_verdict,
                                        "spend_quota_violation",
                                        format!("{violation:?}"),
                                    ));
                                }
                            } else {
                                verdict = verdict.compose(Verdict::Deny);
                                reasons.push(CanonReason::new(
                                    "money",
                                    Verdict::Deny,
                                    "spend_tracker_lock_poisoned",
                                    "spend tracker lock poisoned (fail-closed)",
                                ));
                            }
                        }
                        None => {
                            // Fail closed: never auto-allow money transfers without spend policy.
                            verdict = verdict.compose(Verdict::Ask);
                            reasons.push(CanonReason::new(
                                "money",
                                Verdict::Ask,
                                "no_spend_policy",
                                "monetary call requires approval because no SpendPolicy is configured",
                            ));
                        }
                    }
                }
                Err(err) => {
                    verdict = verdict.compose(Verdict::Deny);
                    reasons.push(CanonReason::new(
                        "money",
                        Verdict::Deny,
                        "invalid_money_amount",
                        err.to_string(),
                    ));
                }
            }
        }

        // 5b. Shell AST gating (brush-parser) for shell__exec / bash / sh / shell tools.
        let mut shell_not_readonly = false;
        if let Some(shell_analysis) =
            analyze_shell_tool_call(&req.upstream, &req.tool, &namespaced_tool, &canonical_args)
        {
            if shell_analysis.risk != ShellRisk::SafeReadOnly {
                shell_not_readonly = true;
            }
            verdict = verdict.compose(shell_analysis.verdict());
            for finding in &shell_analysis.findings {
                let f_verdict = finding.risk.to_verdict();
                if f_verdict != Verdict::Allow {
                    reasons.push(CanonReason::new(
                        "shell_ast",
                        f_verdict,
                        finding.code.clone(),
                        finding.detail.clone(),
                    ));
                }
            }
            if !shell_analysis.parsed_ok && shell_analysis.findings.is_empty() {
                reasons.push(CanonReason::new(
                    "shell_ast",
                    Verdict::Deny,
                    "malformed_shell_syntax",
                    shell_analysis
                        .parse_error
                        .unwrap_or_else(|| "malformed shell command".to_owned()),
                ));
            }
        }

        // 6. Owner-scope allowlist tagging (conjunctive: ONLY when not Denied, all paths resolved
        //    cleanly, and the call has no external URLs, monetary transfers, or non-read-only shell).
        let scope_verified = if verdict != Verdict::Deny
            && !shell_not_readonly
            && resolved_paths.len() == req.candidate_paths.len()
            && req.candidate_urls.is_empty()
            && req.raw_money_json.is_none()
            && let Some(scope_verifier) = &self.owner_scope
        {
            scope_verifier.verify_targets(
                &resolved_paths,
                req.git_branch.as_deref(),
                &req.email_recipients,
            )
        } else {
            false
        };

        let call = CanonicalCall {
            call_id,
            session_id: req.session_id.clone(),
            agent_id: req.agent_id.clone(),
            task_id: None,
            upstream: req.upstream.clone(),
            tool: req.tool.clone(),
            namespaced_tool,
            canonical_args,
            canonical_args_sha256,
            resolved_paths,
            resolved_urls,
            money,
            scope_verified,
            received_at,
        };

        CanonOutcome {
            call,
            verdict,
            reasons,
        }
    }
}

/// Builder for [`Ring0Canonicalizer`].
#[derive(Default)]
pub struct Ring0CanonicalizerBuilder {
    fs: Option<FsConfinement>,
    url_guard: Option<Arc<UrlGuard>>,
    spend_tracker: Option<SpendWindowTracker>,
    tool_pins: ToolPinRegistry,
    owner_scope: Option<OwnerScopeVerifier>,
    require_pinned_tools: bool,
}

impl Ring0CanonicalizerBuilder {
    /// Configures filesystem confinement (`allowed_roots`).
    #[must_use]
    pub fn fs(mut self, fs: FsConfinement) -> Self {
        self.fs = Some(fs);
        self
    }

    /// Configures a custom [`UrlGuard`] (e.g. with domain allowlist or mock [`DnsLookup`]).
    #[must_use]
    pub fn url_guard(mut self, url_guard: Arc<UrlGuard>) -> Self {
        self.url_guard = Some(url_guard);
        self
    }

    /// Configures the cumulative sliding-window [`SpendWindowTracker`].
    #[must_use]
    pub fn spend_tracker(mut self, tracker: SpendWindowTracker) -> Self {
        self.spend_tracker = Some(tracker);
        self
    }

    /// Pre-loads an existing [`ToolPinRegistry`].
    #[must_use]
    pub fn tool_pins(mut self, registry: ToolPinRegistry) -> Self {
        self.tool_pins = registry;
        self
    }

    /// Configures the [`OwnerScopeVerifier`].
    #[must_use]
    pub fn owner_scope(mut self, scope: OwnerScopeVerifier) -> Self {
        self.owner_scope = Some(scope);
        self
    }

    /// Sets whether calls to unpinned tools fail closed to `Ask` (default: `false` unless enabled).
    #[must_use]
    pub fn require_pinned_tools(mut self, require: bool) -> Self {
        self.require_pinned_tools = require;
        self
    }

    /// Builds the [`Ring0Canonicalizer`].
    pub fn build(self) -> Result<Ring0Canonicalizer, CanonError> {
        let url_guard = match self.url_guard {
            Some(g) => g,
            None => Arc::new(UrlGuard::new(UrlGuardPolicy::default())?),
        };
        Ok(Ring0Canonicalizer {
            fs: self.fs,
            url_guard,
            spend_tracker: self.spend_tracker.map(Mutex::new),
            tool_pins: RwLock::new(self.tool_pins),
            owner_scope: self.owner_scope,
            require_pinned_tools: self.require_pinned_tools,
        })
    }
}
