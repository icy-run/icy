//! Error types for `icy-local-stack` construction, persistence, and adapter operations.

use thiserror::Error;

/// Errors returned by `icy-local-stack` setup, persistence, and offline operations.
#[derive(Debug, Error)]
pub enum LocalStackError {
    #[error("vsa error: {0}")]
    Vsa(#[from] icy_vsa::VsaError),

    #[error("mdl error: {0}")]
    Mdl(#[from] icy_mdl::MdlError),

    #[error("governor error: {0}")]
    Governor(#[from] icy_governor::GovernorError),

    #[error("vega head error: {0}")]
    Vega(#[from] icy_vega::VegaError),

    #[error("dream error: {0}")]
    Dream(#[from] icy_dream::DreamError),

    #[error("auditd error: {0}")]
    Auditd(#[from] icy_auditd::AuditError),

    #[error("sqlite error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("invalid configuration or state: {0}")]
    InvalidState(String),

    #[error("internal lock poisoned: {0}")]
    LockPoisoned(&'static str),
}
