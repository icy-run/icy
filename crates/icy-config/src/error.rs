//! Error and floor-violation diagnostic types for `icy-config`.

use std::fmt;
use std::path::PathBuf;

/// Detailed diagnostic returned when `cedar-policy-symcc` discovers a counterexample
/// proving that a candidate policy set relaxes the offline safety floor `π_0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FloorViolation {
    /// Human-readable description of the Cedar `RequestEnv` where containment failed.
    pub request_env: String,
    /// Concrete counterexample request and entity store recovered from the SMT solver.
    pub counterexample: String,
    /// Context explaining which policy set (e.g. `extra_cedar_dir` or combined candidate) failed.
    pub detail: String,
}

impl fmt::Display for FloorViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (env={}): counterexample:\n{}",
            self.detail, self.request_env, self.counterexample
        )
    }
}

impl std::error::Error for FloorViolation {}

/// Errors produced while parsing `icy.toml`, compiling Cedar policies, or proving floor containment.
///
/// Large upstream Cedar/SymCC error payloads are boxed to keep `Result<_, ConfigError>` small.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// TOML deserialization failure (syntax error, type mismatch, or unknown field).
    #[error("invalid icy.toml: {0}")]
    Toml(#[from] toml::de::Error),

    /// Settings of an icy from before 0.1.0.
    #[error(
        "this icy.toml is for an icy from before 0.1.0, which wrote rules in another way. This \
         version can't read them, so it changed nothing. Keep the file, run icy init in another \
         folder and write your rules there ({0})"
    )]
    OldFormat(toml::de::Error),

    /// Semantic / fail-closed configuration validation failure.
    #[error("configuration validation failed: {0}")]
    Validation(String),

    /// Filesystem I/O failure while reading `icy.toml` or `extra_cedar_dir`.
    #[error("config I/O error ({path}): {source}")]
    Io {
        /// Path that could not be read or inspected.
        path: PathBuf,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },

    /// Configured `extra_cedar_dir` does not exist or is not a readable directory.
    #[error("extra_cedar_dir not found or not a directory: {0}")]
    ExtraCedarDirNotFound(PathBuf),

    /// Cedar schema parse or construction error.
    #[error("cedar schema error: {0}")]
    CedarSchema(#[from] Box<cedar_policy::CedarSchemaError>),

    /// Cedar policy parse error.
    #[error("cedar policy parse error: {0}")]
    CedarParse(#[from] Box<cedar_policy::ParseErrors>),

    /// Cedar policy set construction error (for example, duplicate policy ID).
    #[error("cedar policy set error: {0}")]
    CedarPolicySet(#[from] Box<cedar_policy::PolicySetError>),

    /// Cedar strict schema validation error.
    #[error("cedar strict validation failed: {0}")]
    CedarValidation(String),

    /// Cedar request, entity, or context construction error.
    #[error("cedar evaluation error: {0}")]
    CedarEval(String),

    /// Symbolic verification (`cedar-policy-symcc`) compiler or solver error.
    #[error("symcc verification error: {0}")]
    Symcc(#[from] Box<cedar_policy_symcc::err::Error>),

    /// Candidate policy attempted to relax the offline safety floor `π_0`.
    #[error("policy violates offline safety floor π_0: {0}")]
    FloorViolation(#[from] Box<FloorViolation>),
}
