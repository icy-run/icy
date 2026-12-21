//! Error types for `icy-auditd`.

use thiserror::Error;

/// Unified error type returned by `icy-auditd` pipeline steps, storage queries, and ports.
#[derive(Debug, Error)]
pub enum AuditError {
    /// Underlying SQLite / `sqlx` failure.
    #[error("sqlite error: {0}")]
    Database(#[from] sqlx::Error),

    /// JSON serialization/deserialization failure (e.g. boundary probes or weights metadata).
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Frozen `icy-ml-types` parsing or byte-length validation error.
    #[error("ml-types validation error: {0}")]
    MlTypes(#[from] icy_ml_types::MlTypesError),

    /// Invalid or corrupt persisted SQLite record encountered while decoding.
    #[error("invalid record field `{field}`: {detail}")]
    InvalidRecord { field: &'static str, detail: String },

    /// Invalid configuration supplied to `AuditPipeline`.
    #[error("invalid auditd config: {0}")]
    InvalidConfig(String),

    /// Tool dictionary trainer port failed.
    #[error("dict trainer failed: {0}")]
    DictTrainingFailed(String),

    /// Head refitter port failed.
    #[error("head refitter failed: {0}")]
    HeadRefitFailed(String),

    /// Dream-cycle proposer port failed.
    #[error("dream proposer failed: {0}")]
    DreamProposalFailed(String),

    /// Burst witness auditor port failed.
    #[error("burst auditor failed: {0}")]
    BurstAuditFailed(String),

    /// Safety invariant violated (e.g. blocked model artifact or auto-activation attempt).
    #[error("safety invariant violation: {0}")]
    SafetyViolation(String),

    /// Simulated or injected failure used for atomicity / abort testing.
    #[error("injected failure: {0}")]
    InjectedFailure(String),
}
