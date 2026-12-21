//! Error types for `icy-dream`.

use std::fmt;
use thiserror::Error;

/// Counterexample diagnostic returned when `cedar-policy-symcc` + `cvc5` proves
/// a candidate policy widens the offline safety floor `π_0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymccCounterexample {
    pub request_env: String,
    pub counterexample: String,
    pub detail: String,
}

impl fmt::Display for SymccCounterexample {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (env={}): {}",
            self.detail, self.request_env, self.counterexample
        )
    }
}

/// All fallible errors produced by the Dream-Cycle pipeline.
#[derive(Debug, Error)]
pub enum DreamError {
    #[error("cedar schema error: {0}")]
    CedarSchema(String),

    #[error("cedar policy parse error: {0}")]
    CedarParse(String),

    #[error("cedar strict validation failed: {0}")]
    CedarValidation(String),

    #[error("cedar evaluation error: {0}")]
    CedarEval(String),

    #[error("symcc solver/compiler error: {0}")]
    Symcc(String),

    #[error("symcc containment violation: {0}")]
    SymccContainmentViolation(Box<SymccCounterexample>),

    #[error("invalid canonical input: {0}")]
    InvalidCanonicalInput(String),

    #[error("ASPI safety violation: {0}")]
    AspiViolation(String),

    #[error("proposal transition rejected: {0}")]
    ProposalTransition(String),

    #[error("sqlite persistence error: {0}")]
    Sqlite(#[from] sqlx::Error),

    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}
