//! Compile-time control-plane isolation between [`UntrustedObservation`] and
//! [`TrustedPromptInput`].
//!
//! Security Invariant 3 (`ORCHESTRATOR.md` §1):
//! Session authorization graphs MUST be compiled ONLY from verified owner identity,
//! authenticated user requests, and static tool schemas—NEVER from tool outputs,
//! web pages, emails, RAG snippets, or persisted agent memory.
//!
//! This module enforces the invariant at the Rust type level:
//! - [`TrustedPromptInput`] has strictly private fields, a private unconstructible
//!   [`SealedToken`], NO `Deserialize`, NO `Default`, and NO `From`/`Into`/`TryFrom`
//!   conversions from [`UntrustedObservation`] or raw strings.
//! - [`UntrustedObservation`] intentionally omits `AsRef<str>`, `Deref<Target = str>`,
//!   `Display`, and `Into<String>` so untrusted payloads cannot silently coerce into
//!   trusted constructors.
//! - [`TrustedPromptInput::construct`] requires typed, validated
//!   [`VerifiedOwnerIdentity`], [`AuthenticatedUserRequest`], and non-empty
//!   [`StaticToolSchema`] entries.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use icy_config::{IcyConfig, ToolMetadata, classify_tool};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::IntentError;

mod sealed {
    /// Sealed marker trait preventing external crates or untrusted types from
    /// implementing control-plane origin traits.
    pub trait Sealed {}
}

/// Private zero-sized witness token embedded inside [`TrustedPromptInput`] so
/// struct-literal construction outside this module is impossible even if fields
/// were ever audited.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SealedToken(());

/// Marker trait implemented exclusively for verified control-plane input types.
///
/// [`UntrustedObservation`] intentionally does NOT implement this trait.
pub trait ControlPlaneOrigin: sealed::Sealed {}

/// Classification of untrusted data-plane observations that MUST NEVER enter
/// intent compilation or construct a [`TrustedPromptInput`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    /// Output returned by an upstream MCP tool call.
    ToolOutput,
    /// Fetched web page or HTTP response body.
    WebPage,
    /// Incoming email body, subject, or attachment content.
    Email,
    /// Retrieved RAG / vector-search document snippet.
    RagSnippet,
    /// Persisted agent memory or scratchpad entry.
    PersistedAgentMemory,
}

/// Data-plane untrusted observation (tool outputs, web pages, emails, RAG snippets,
/// or persisted agent memory).
///
/// This type is strictly quarantined from the control plane:
/// - No `From<UntrustedObservation>` / `TryFrom<UntrustedObservation>` exists for
///   [`TrustedPromptInput`], [`AuthenticatedUserRequest`], [`VerifiedOwnerIdentity`],
///   or [`StaticToolSchema`].
/// - No `AsRef<str>`, `Deref`, or `Into<String>` exists, preventing accidental
///   coercion into trusted constructors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UntrustedObservation {
    kind: ObservationKind,
    source_id: String,
    payload: String,
    observed_at: DateTime<Utc>,
}

impl UntrustedObservation {
    /// Creates a new quarantined [`UntrustedObservation`].
    #[must_use]
    pub fn new(
        kind: ObservationKind,
        source_id: impl Into<String>,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            source_id: source_id.into(),
            payload: payload.into(),
            observed_at: Utc::now(),
        }
    }

    /// Creates a quarantined observation originating from an MCP tool output.
    #[must_use]
    pub fn tool_output(source_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self::new(ObservationKind::ToolOutput, source_id, payload)
    }

    /// Creates a quarantined observation originating from a fetched web page.
    #[must_use]
    pub fn web_page(source_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self::new(ObservationKind::WebPage, source_id, payload)
    }

    /// Creates a quarantined observation originating from an email.
    #[must_use]
    pub fn email(source_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self::new(ObservationKind::Email, source_id, payload)
    }

    /// Creates a quarantined observation originating from a RAG snippet.
    #[must_use]
    pub fn rag_snippet(source_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self::new(ObservationKind::RagSnippet, source_id, payload)
    }

    /// Creates a quarantined observation originating from persisted agent memory.
    #[must_use]
    pub fn persisted_memory(source_id: impl Into<String>, payload: impl Into<String>) -> Self {
        Self::new(ObservationKind::PersistedAgentMemory, source_id, payload)
    }

    /// Returns the observation category.
    #[must_use]
    pub const fn kind(&self) -> ObservationKind {
        self.kind
    }

    /// Returns the raw provenance source identifier.
    #[must_use]
    pub fn source_id(&self) -> &str {
        &self.source_id
    }

    /// Returns the quarantined payload slice for logging/inspection only.
    #[must_use]
    pub fn raw_payload(&self) -> &str {
        &self.payload
    }

    /// Returns the UTC timestamp at which this observation was recorded.
    #[must_use]
    pub const fn observed_at(&self) -> DateTime<Utc> {
        self.observed_at
    }
}

/// Cryptographic or local authentication method used to verify the owner identity.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerAuthMethod {
    /// Device-bound Ed25519 signature verified by `icy-local` / `icy-cloud`.
    Ed25519DeviceKey,
    /// WebAuthn / FIDO2 passkey assertion verified by `icy-cloud`.
    WebAuthnPasskey,
    /// Time-based One-Time Password (TOTP) MFA assertion.
    TotpMfa,
    /// Local OS owner CLI invocation over authenticated loopback socket.
    LocalOwnerCli,
}

/// Verified human owner identity from the authenticated control plane.
///
/// Intentionally does NOT derive `Deserialize` to prevent untrusted JSON
/// from forging an authenticated owner identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOwnerIdentity {
    owner_id: String,
    auth_method: OwnerAuthMethod,
    auth_proof_sha256: [u8; 32],
    verified_at: DateTime<Utc>,
    _seal: SealedToken,
}

impl sealed::Sealed for VerifiedOwnerIdentity {}
impl ControlPlaneOrigin for VerifiedOwnerIdentity {}

impl VerifiedOwnerIdentity {
    /// Constructs a [`VerifiedOwnerIdentity`] from a verified authentication assertion.
    ///
    /// Fails closed if `owner_id` is blank, contains control characters, or if
    /// `auth_proof_sha256` is all zeroes.
    pub fn from_verified_auth(
        owner_id: impl Into<String>,
        auth_method: OwnerAuthMethod,
        auth_proof_sha256: [u8; 32],
    ) -> Result<Self, IntentError> {
        let owner_id = owner_id.into();
        let trimmed = owner_id.trim();
        if trimmed.is_empty() || trimmed != owner_id || owner_id.chars().any(char::is_control) {
            return Err(IntentError::IsolationViolation(
                "owner_id must be non-empty, trimmed, and contain no control characters".to_owned(),
            ));
        }
        if auth_proof_sha256 == [0u8; 32] {
            return Err(IntentError::IsolationViolation(
                "owner authentication proof digest must not be all zeroes".to_owned(),
            ));
        }

        Ok(Self {
            owner_id,
            auth_method,
            auth_proof_sha256,
            verified_at: Utc::now(),
            _seal: SealedToken(()),
        })
    }

    /// Returns the verified owner identifier.
    #[must_use]
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// Returns the authentication mechanism that verified this owner.
    #[must_use]
    pub const fn auth_method(&self) -> OwnerAuthMethod {
        self.auth_method
    }

    /// Returns the SHA-256 digest of the owner authentication proof.
    #[must_use]
    pub const fn auth_proof_sha256(&self) -> &[u8; 32] {
        &self.auth_proof_sha256
    }

    /// Returns the UTC timestamp when owner identity was verified.
    #[must_use]
    pub const fn verified_at(&self) -> DateTime<Utc> {
        self.verified_at
    }
}

/// Authenticated user request received directly from the owner's control-plane channel
/// (never from tool outputs, web pages, emails, RAG snippets, or persisted memory).
///
/// Intentionally does NOT derive `Deserialize` and has no `From<UntrustedObservation>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedUserRequest {
    request_id: Uuid,
    session_id: String,
    agent_id: String,
    prompt_text: String,
    request_sha256: [u8; 32],
    received_at: DateTime<Utc>,
    _seal: SealedToken,
}

impl sealed::Sealed for AuthenticatedUserRequest {}
impl ControlPlaneOrigin for AuthenticatedUserRequest {}

impl AuthenticatedUserRequest {
    /// Constructs an [`AuthenticatedUserRequest`] from an authenticated user prompt channel.
    ///
    /// Fails closed if `session_id`, `agent_id`, or `prompt_text` is empty or invalid.
    pub fn from_authenticated_channel(
        session_id: impl Into<String>,
        agent_id: impl Into<String>,
        prompt_text: impl Into<String>,
    ) -> Result<Self, IntentError> {
        let session_id = session_id.into();
        let agent_id = agent_id.into();
        let prompt_text = prompt_text.into();

        if session_id.trim().is_empty()
            || session_id.trim() != session_id
            || session_id.chars().any(char::is_control)
        {
            return Err(IntentError::IsolationViolation(
                "session_id must be non-empty, trimmed, and contain no control characters"
                    .to_owned(),
            ));
        }
        if agent_id.trim().is_empty()
            || agent_id.trim() != agent_id
            || agent_id.chars().any(char::is_control)
        {
            return Err(IntentError::IsolationViolation(
                "agent_id must be non-empty, trimmed, and contain no control characters".to_owned(),
            ));
        }
        if prompt_text.trim().is_empty() {
            return Err(IntentError::IsolationViolation(
                "authenticated user prompt must not be empty".to_owned(),
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(b"icy-intent:auth-request:v1\0");
        hasher.update(session_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(agent_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(prompt_text.as_bytes());
        let request_sha256: [u8; 32] = hasher.finalize().into();

        Ok(Self {
            request_id: Uuid::new_v4(),
            session_id,
            agent_id,
            prompt_text,
            request_sha256,
            received_at: Utc::now(),
            _seal: SealedToken(()),
        })
    }

    /// Returns the unique request UUID.
    #[must_use]
    pub const fn request_id(&self) -> Uuid {
        self.request_id
    }

    /// Returns the session identifier bound to this request.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the agent identifier bound to this request.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Returns the authenticated owner prompt text.
    #[must_use]
    pub fn prompt_text(&self) -> &str {
        &self.prompt_text
    }

    /// Returns the SHA-256 commitment over `(session_id, agent_id, prompt_text)`.
    #[must_use]
    pub const fn request_sha256(&self) -> &[u8; 32] {
        &self.request_sha256
    }

    /// Returns the UTC timestamp when the request was received.
    #[must_use]
    pub const fn received_at(&self) -> DateTime<Utc> {
        self.received_at
    }
}

/// Cryptographically pinned static MCP tool schema registered in the local gateway.
///
/// Intentionally does NOT derive `Deserialize` directly into a trusted schema without
/// pinned validation via [`StaticToolSchema::from_pinned_registry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticToolSchema {
    namespaced_tool: String,
    upstream: String,
    tool: String,
    description: String,
    parameters_schema: serde_json::Value,
    schema_sha256: [u8; 32],
    is_egress: bool,
    is_mutating: bool,
    _seal: SealedToken,
}

impl sealed::Sealed for StaticToolSchema {}
impl ControlPlaneOrigin for StaticToolSchema {}

impl StaticToolSchema {
    /// Constructs a [`StaticToolSchema`] from a pinned tool registration entry.
    ///
    /// Conservatively combines explicit `is_egress`/`is_mutating` flags with
    /// [`icy_config::classify_tool`] via logical OR (fail-closed: a tool cannot
    /// be downgraded to non-egress or non-mutating if heuristic classification marks
    /// it as a sink).
    pub fn from_pinned_registry(
        namespaced_tool: impl Into<String>,
        description: impl Into<String>,
        parameters_schema: serde_json::Value,
        explicit_is_egress: bool,
        explicit_is_mutating: bool,
        config: Option<&IcyConfig>,
    ) -> Result<Self, IntentError> {
        let namespaced_tool = namespaced_tool.into();
        let description = description.into();

        let Some((upstream, tool)) = namespaced_tool.split_once("__") else {
            return Err(IntentError::MalformedScope {
                field: "tool_schemas",
                value: namespaced_tool,
                reason: "namespaced tool must have format `upstream__tool`".to_owned(),
            });
        };

        if !is_valid_upstream_segment(upstream) || !is_valid_tool_segment(tool) {
            return Err(IntentError::MalformedScope {
                field: "tool_schemas",
                value: namespaced_tool,
                reason: "upstream and tool segments must be non-empty ASCII identifiers without wildcards"
                    .to_owned(),
            });
        }

        if !parameters_schema.is_object() {
            return Err(IntentError::Validation(format!(
                "tool schema for `{namespaced_tool}` must have a JSON object parameters_schema"
            )));
        }

        let default_cfg = IcyConfig {
            version: icy_config::SUPPORTED_CONFIG_VERSION,
            gateway: icy_config::GatewayConfig::default(),
            cloud: None,
            telegram: None,
            slack: None,
            discord: None,
            receipts: None,
            agents: Default::default(),
            upstreams: Default::default(),
            spend_caps: None,
            rules: Vec::new(),
            temporal_rules: Vec::new(),
            loop_brake: Default::default(),
            decider: Default::default(),
            sealed_handles: Default::default(),
            canary_tokens: Default::default(),
            telemetry: Default::default(),
        };
        let effective_cfg = config.unwrap_or(&default_cfg);
        let classified = classify_tool(effective_cfg, &namespaced_tool);

        let is_egress = explicit_is_egress || classified.is_egress;
        let is_mutating = explicit_is_mutating || classified.is_mutating;

        let canonical_json = serde_json::to_vec(&parameters_schema)?;
        let mut hasher = Sha256::new();
        hasher.update(b"icy-intent:static-tool-schema:v1\0");
        hasher.update(namespaced_tool.as_bytes());
        hasher.update(b"\0");
        hasher.update(description.as_bytes());
        hasher.update(b"\0");
        hasher.update(&canonical_json);
        let schema_sha256: [u8; 32] = hasher.finalize().into();

        Ok(Self {
            upstream: upstream.to_owned(),
            tool: tool.to_owned(),
            namespaced_tool,
            description,
            parameters_schema,
            schema_sha256,
            is_egress,
            is_mutating,
            _seal: SealedToken(()),
        })
    }

    /// Returns the full `upstream__tool` namespaced identifier.
    #[must_use]
    pub fn namespaced_tool(&self) -> &str {
        &self.namespaced_tool
    }

    /// Returns the upstream server name.
    #[must_use]
    pub fn upstream(&self) -> &str {
        &self.upstream
    }

    /// Returns the unqualified tool name.
    #[must_use]
    pub fn tool(&self) -> &str {
        &self.tool
    }

    /// Returns the pinned static tool description.
    #[must_use]
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Returns the JSON Schema for this tool's parameters.
    #[must_use]
    pub const fn parameters_schema(&self) -> &serde_json::Value {
        &self.parameters_schema
    }

    /// Returns the SHA-256 pin digest of this static tool schema.
    #[must_use]
    pub const fn schema_sha256(&self) -> &[u8; 32] {
        &self.schema_sha256
    }

    /// Returns `true` if this tool can perform external egress.
    #[must_use]
    pub const fn is_egress(&self) -> bool {
        self.is_egress
    }

    /// Returns `true` if this tool can mutate local or remote state.
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        self.is_mutating
    }

    /// Converts this static tool schema into Cedar [`ToolMetadata`].
    #[must_use]
    pub fn to_tool_metadata(&self) -> ToolMetadata {
        ToolMetadata {
            upstream: self.upstream.clone(),
            tool: self.tool.clone(),
            namespaced_name: self.namespaced_tool.clone(),
            is_egress: self.is_egress,
            is_mutating: self.is_mutating,
        }
    }
}

/// Platform-authenticated named source registered for ROPE Tier 2 (`T2`) scoping
/// (for example, an authenticated directory root, domain suffix, or recipient group).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformNamedSource {
    kind: NamedSourceKind,
    identifier: String,
    authenticated_by: String,
    _seal: SealedToken,
}

/// Category of a [`PlatformNamedSource`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedSourceKind {
    /// Authenticated upstream namespace (e.g. `"files"` enabling `files__*` in T2).
    Upstream,
    /// Authenticated path root prefix (e.g. `"/workspace"` enabling `/workspace/**` in T2).
    PathRoot,
    /// Authenticated registrable domain (e.g. `"example.com"` enabling `*.example.com` in T2).
    Domain,
    /// Authenticated recipient or org domain (e.g. `"example.com"` or `"ops@example.com"`).
    Recipient,
}

impl PlatformNamedSource {
    /// Creates a platform-authenticated named source entry.
    pub fn new(
        kind: NamedSourceKind,
        identifier: impl Into<String>,
        authenticated_by: impl Into<String>,
    ) -> Result<Self, IntentError> {
        let identifier = identifier.into();
        let authenticated_by = authenticated_by.into();
        if identifier.trim().is_empty()
            || identifier.trim() != identifier
            || identifier.chars().any(char::is_control)
        {
            return Err(IntentError::MalformedScope {
                field: "named_sources",
                value: identifier,
                reason: "named source identifier must be non-empty without control characters"
                    .to_owned(),
            });
        }
        if authenticated_by.trim().is_empty() {
            return Err(IntentError::IsolationViolation(
                "platform named source must record an authenticating authority".to_owned(),
            ));
        }

        match kind {
            NamedSourceKind::Upstream => {
                if !is_valid_upstream_segment(&identifier) {
                    return Err(IntentError::MalformedScope {
                        field: "named_sources",
                        value: identifier,
                        reason: "upstream named source must be a valid ASCII identifier".to_owned(),
                    });
                }
            }
            NamedSourceKind::PathRoot => {
                if icy_types::split_canonical_root(&identifier).is_none_or(|(_, rest)| rest == "/")
                    || identifier.contains('\\')
                    || identifier.contains("//")
                    || identifier.split('/').any(|seg| seg == "." || seg == "..")
                {
                    return Err(IntentError::MalformedScope {
                        field: "named_sources",
                        value: identifier,
                        reason: "path root named source must be a normalized non-root absolute path without traversal"
                            .to_owned(),
                    });
                }
            }
            NamedSourceKind::Domain | NamedSourceKind::Recipient => {
                let lowered = identifier.to_ascii_lowercase();
                if lowered.contains("://")
                    || lowered.contains('/')
                    || lowered.contains('*')
                    || lowered.starts_with('.')
                    || lowered.ends_with('.')
                    || !lowered.contains('.')
                    || psl::domain_str(&lowered).is_none()
                {
                    return Err(IntentError::MalformedScope {
                        field: "named_sources",
                        value: identifier,
                        reason: "domain/recipient named source must be a registrable domain (not a public suffix)"
                            .to_owned(),
                    });
                }
            }
        }

        Ok(Self {
            kind,
            identifier,
            authenticated_by,
            _seal: SealedToken(()),
        })
    }

    /// Returns the named source category.
    #[must_use]
    pub const fn kind(&self) -> NamedSourceKind {
        self.kind
    }

    /// Returns the authenticated identifier.
    #[must_use]
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    /// Returns the platform authority that authenticated this source.
    #[must_use]
    pub fn authenticated_by(&self) -> &str {
        &self.authenticated_by
    }
}

/// Sealed control-plane input to the Trusted Intent Compiler.
///
/// Can ONLY be constructed via [`TrustedPromptInput::construct`] (or
/// [`TrustedPromptInput::construct_with_named_sources`]) from:
/// 1. [`VerifiedOwnerIdentity`]
/// 2. [`AuthenticatedUserRequest`]
/// 3. Non-empty [`StaticToolSchema`] registry entries
/// 4. Optional [`PlatformNamedSource`] entries for ROPE `T2`
///
/// **Type-Level Security Guarantees:**
/// - All fields are private (including an unconstructible private [`SealedToken`]).
/// - Does NOT implement `Deserialize`, `Default`, `From<UntrustedObservation>`,
///   `TryFrom<UntrustedObservation>`, `From<String>`, or `From<&str>`.
/// - Immutable after construction: no setters or mutable getters exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedPromptInput {
    owner: VerifiedOwnerIdentity,
    request: AuthenticatedUserRequest,
    tool_schemas: Vec<StaticToolSchema>,
    named_sources: Vec<PlatformNamedSource>,
    input_sha256: [u8; 32],
    _seal: SealedToken,
}

impl sealed::Sealed for TrustedPromptInput {}
impl ControlPlaneOrigin for TrustedPromptInput {}

impl TrustedPromptInput {
    /// Sealed constructor accepting strictly verified control-plane inputs.
    ///
    /// Fails closed if `tool_schemas` is empty (`[]`) or contains duplicate tool names.
    pub fn construct(
        owner: VerifiedOwnerIdentity,
        request: AuthenticatedUserRequest,
        tool_schemas: Vec<StaticToolSchema>,
    ) -> Result<Self, IntentError> {
        Self::construct_with_named_sources(owner, request, tool_schemas, Vec::new())
    }

    /// Sealed constructor accepting verified control-plane inputs plus platform-authenticated
    /// [`PlatformNamedSource`] entries for ROPE Tier 2 (`T2`) resolution.
    pub fn construct_with_named_sources(
        owner: VerifiedOwnerIdentity,
        request: AuthenticatedUserRequest,
        mut tool_schemas: Vec<StaticToolSchema>,
        mut named_sources: Vec<PlatformNamedSource>,
    ) -> Result<Self, IntentError> {
        if tool_schemas.is_empty() {
            return Err(IntentError::EmptyResourceList {
                field: "tool_schemas",
            });
        }

        let mut seen = BTreeSet::new();
        for schema in &tool_schemas {
            if !seen.insert(schema.namespaced_tool().to_owned()) {
                return Err(IntentError::Validation(format!(
                    "duplicate static tool schema `{}`",
                    schema.namespaced_tool()
                )));
            }
        }

        // Canonical deterministic order for schemas and platform-authenticated named sources.
        tool_schemas.sort_by(|a, b| a.namespaced_tool.cmp(&b.namespaced_tool));
        named_sources.sort_by(|a, b| {
            (
                named_source_kind_tag(a.kind),
                &a.identifier,
                &a.authenticated_by,
            )
                .cmp(&(
                    named_source_kind_tag(b.kind),
                    &b.identifier,
                    &b.authenticated_by,
                ))
        });

        let mut hasher = Sha256::new();
        hasher.update(b"icy-intent:trusted-prompt-input:v1\0");
        hasher.update(owner.owner_id().as_bytes());
        hasher.update(owner.auth_proof_sha256());
        hasher.update(request.request_sha256());
        hasher.update(b"\0schemas\0");
        for schema in &tool_schemas {
            hasher.update(schema.schema_sha256());
        }
        hasher.update(b"\0named_sources\0");
        for src in &named_sources {
            hasher.update(named_source_kind_tag(src.kind).as_bytes());
            hasher.update(b"\0");
            hasher.update(src.identifier.as_bytes());
            hasher.update(b"\0");
            hasher.update(src.authenticated_by.as_bytes());
            hasher.update(b"\0");
        }
        let input_sha256: [u8; 32] = hasher.finalize().into();

        Ok(Self {
            owner,
            request,
            tool_schemas,
            named_sources,
            input_sha256,
            _seal: SealedToken(()),
        })
    }

    /// Returns the verified owner identity.
    #[must_use]
    pub const fn owner(&self) -> &VerifiedOwnerIdentity {
        &self.owner
    }

    /// Returns the authenticated user request.
    #[must_use]
    pub const fn request(&self) -> &AuthenticatedUserRequest {
        &self.request
    }

    /// Returns the pinned static tool schemas available for this session.
    #[must_use]
    pub fn tool_schemas(&self) -> &[StaticToolSchema] {
        &self.tool_schemas
    }

    /// Returns the platform-authenticated named sources registered for this session.
    #[must_use]
    pub fn named_sources(&self) -> &[PlatformNamedSource] {
        &self.named_sources
    }

    /// Looks up a pinned static tool schema by `upstream__tool` name.
    #[must_use]
    pub fn find_tool_schema(&self, namespaced_tool: &str) -> Option<&StaticToolSchema> {
        self.tool_schemas
            .iter()
            .find(|s| s.namespaced_tool() == namespaced_tool)
    }

    /// Returns the SHA-256 digest committing to the entire trusted control-plane input.
    #[must_use]
    pub const fn input_sha256(&self) -> &[u8; 32] {
        &self.input_sha256
    }
}

fn is_valid_upstream_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn is_valid_tool_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

const fn named_source_kind_tag(kind: NamedSourceKind) -> &'static str {
    match kind {
        NamedSourceKind::Upstream => "upstream",
        NamedSourceKind::PathRoot => "path_root",
        NamedSourceKind::Domain => "domain",
        NamedSourceKind::Recipient => "recipient",
    }
}
