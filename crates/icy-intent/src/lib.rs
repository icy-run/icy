#![forbid(unsafe_code)]

//! Trusted intent compiler (`icy-intent`) for `icy`.
//!
//! Enforces compile-time control-plane isolation ([`TrustedPromptInput`] cannot be
//! constructed from [`UntrustedObservation`]), lowers grammar-constrained [`IntentIR`]
//! under ROPE tiers (`T1`/`T2`/`T3`) into Cedar v4.16.0 policies, proves formal
//! containment against the offline floor `π_0` (`A(P_session) ⊆ A(π_0)`) and parent
//! session policies (`A(P_child) ⊆ A(P_parent)`) via `cedar-policy-symcc = "0.10.0"` +
//! `cvc5` strictly at session-start and sub-agent delegation boundaries (ZERO hot-path
//! SMT), and renders deterministic plain-English back-translations with ambiguity
//! scoring for `AuditRow` and owner review.

pub mod backtranslate;
pub mod compiler;
pub mod isolation;
pub mod prover;
pub mod rope;

pub use backtranslate::{
    AmbiguityFactor, BackTranslation, DEFAULT_AMBIGUITY_THRESHOLD, IntentAuditRecord,
    backtranslate_intent,
};
pub use compiler::{
    CompiledSessionPolicy, IntentCompiler, IntentCompilerConfig, SessionEvalOutcome,
    parse_intent_ir_json,
};
pub use icy_config::{CedarEvalContext, ConfigError};
pub use icy_pdp::PdpError;
pub use icy_types::{AuditRow, CanonicalCall, IntentIR, MoneyAmount, RopeTier, Verdict};
pub use isolation::{
    AuthenticatedUserRequest, ControlPlaneOrigin, NamedSourceKind, ObservationKind,
    OwnerAuthMethod, PlatformNamedSource, StaticToolSchema, TrustedPromptInput,
    UntrustedObservation, VerifiedOwnerIdentity,
};
pub use prover::{
    ContainmentKind, ContainmentProof, ContainmentViolation, INTENT_CEDAR_SCHEMA_SRC,
    build_intent_floor_policy_set, build_intent_schema, prove_delegation_contained,
    prove_session_contained_in_bundle_policies, prove_session_contained_in_floor,
};
pub use rope::{
    SPEND_MICROS_SCALE, ValidatedDomainScope, ValidatedIntent, ValidatedPathScope,
    ValidatedRecipientScope, ValidatedSpendCap, ValidatedToolScope, decimal_to_micros,
    validate_intent_for_tier, validate_spend_cap,
};

/// Errors produced during intent isolation, ROPE validation, Cedar compilation,
/// and formal `cedar-policy-symcc` containment verification.
#[derive(Debug, thiserror::Error)]
pub enum IntentError {
    /// Policy configuration or compilation error.
    #[error("config error: {0}")]
    Config(#[from] Box<ConfigError>),
    /// PDP policy evaluation or bundle error.
    #[error("pdp error: {0}")]
    Pdp(#[from] Box<PdpError>),
    /// Control-plane isolation validation failure.
    #[error("control-plane isolation violation: {0}")]
    IsolationViolation(String),
    /// Fail-closed rejection of an empty required resource list `[]`.
    #[error("empty resource list `[]` rejected fail-closed for field `{field}`")]
    EmptyResourceList { field: &'static str },
    /// Malformed tool, path, domain, recipient, or spend scope.
    #[error("malformed scope in `{field}` (`{value}`): {reason}")]
    MalformedScope {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// Intent violates the declared ROPE tier constraints (`T1`, `T2`, or `T3`).
    #[error("ROPE tier {tier:?} violation: {reason}")]
    RopeTierViolation { tier: RopeTier, reason: String },
    /// Referenced tool is not registered in the trusted static tool schema registry.
    #[error("unknown or unregistered tool `{tool}`")]
    UnknownTool { tool: String },
    /// ROPE `T2` scope references a named source not authenticated by the platform.
    #[error("unauthenticated T2 named source `{named_source}`")]
    UnauthenticatedNamedSource { named_source: String },
    /// Generic semantic validation failure.
    #[error("intent validation failed: {0}")]
    Validation(String),
    /// Cedar schema parse error.
    #[error("cedar schema error: {0}")]
    CedarSchema(#[from] Box<cedar_policy::CedarSchemaError>),
    /// Cedar policy parse error.
    #[error("cedar parse error: {0}")]
    CedarParse(#[from] Box<cedar_policy::ParseErrors>),
    /// Cedar policy set error.
    #[error("cedar policy set error: {0}")]
    CedarPolicySet(#[from] Box<cedar_policy::PolicySetError>),
    /// Cedar strict schema validation failure.
    #[error("cedar strict validation failed: {0}")]
    CedarValidation(String),
    /// Cedar runtime request/entity evaluation error.
    #[error("cedar evaluation error: {0}")]
    CedarEval(String),
    /// Symbolic containment (`cedar-policy-symcc`) solver/compiler error.
    #[error("symcc error: {0}")]
    Symcc(#[from] Box<cedar_policy_symcc::err::Error>),
    /// Formal containment proof failed: candidate policy widens floor `π_0` or parent.
    #[error("formal containment violation: {0}")]
    ContainmentViolation(#[from] Box<ContainmentViolation>),
    /// JSON serialization or deserialization failure (including unknown fields).
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Logs an intent compilation boundary trace.
pub fn trace_intent_tier(tier: RopeTier) {
    tracing::trace!(?tier, "intent compiler boundary");
}
