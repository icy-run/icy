//! Error types for the deterministic Policy Decision Point (`icy-pdp`).

/// Errors produced during deterministic PDP initialization or evaluation.
///
/// All PDP errors are fail-closed: callers MUST treat any `Err` from PDP evaluation
/// as `Deny` (or `Ask` per gateway policy) and NEVER as `Allow`.
#[derive(Debug, thiserror::Error)]
pub enum PdpError {
    /// Policy bundle did not pass load-time `cedar-policy-symcc` floor verification.
    #[error(
        "refusing unverified policy bundle: compile_and_verify with SymCC floor proof is required"
    )]
    UnverifiedPolicyBundle,

    /// Policy bundle violates a fail-closed structural invariant.
    #[error("invalid policy bundle: {0}")]
    InvalidPolicyBundle(String),

    /// Configuration or policy compilation error.
    #[error("config error: {0}")]
    Config(#[from] icy_config::ConfigError),

    /// SQLite store or temporal predicate query error.
    #[error("store error: {0}")]
    Store(#[from] icy_store_sqlite::StoreError),

    /// Cedar request/entity/context construction or evaluation error.
    #[error("cedar evaluation error: {0}")]
    CedarEval(String),

    /// Caller supplied an invalid or inconsistent PDP request.
    #[error("invalid PDP request: {0}")]
    InvalidRequest(String),

    /// Temporal query parameter binding or sliding-window timestamp arithmetic failed.
    #[error("temporal evaluation error: {0}")]
    TemporalEval(String),

    /// Internal policy bundle lock poisoned (fail-closed).
    #[error("PDP policy bundle lock poisoned in {0}")]
    LockPoisoned(&'static str),
}
