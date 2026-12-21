//! Error types for `icy-vsa` (Method 3: Static-VSA Provenance Algebra).

use thiserror::Error;

/// Errors returned by `icy-vsa` model loading, fingerprint verification, and episodic memory.
#[derive(Debug, Error)]
pub enum VsaError {
    /// Attempted to load or reference a licensing-blocked model (e.g. `potion-code-16M-v2`).
    #[error("blocked model artifact rejected: {0}")]
    BlockedModel(String),

    /// Cryptographic or crate-version fingerprint mismatch (prevents mixing incompatible INT8 spaces).
    #[error("model fingerprint mismatch: expected {expected}, got {actual}")]
    FingerprintMismatch { expected: String, actual: String },

    /// Loaded embedding model does not produce canonical 256-d vectors.
    #[error("embedding dimension mismatch: expected {expected}, got {actual}")]
    DimensionMismatch { expected: usize, actual: usize },

    /// Failed to locate required local model files (`tokenizer.json`, `model.safetensors`, `config.json`).
    #[error(
        "invalid local model directory '{0}': missing tokenizer.json, model.safetensors, or config.json"
    )]
    InvalidModelDir(String),

    /// Underlying `model2vec-rs` deserialization or initialization failure.
    #[error("model2vec-rs load failure: {0}")]
    ModelLoad(String),

    /// Hard security invariant violation: tainted/untrusted or canary-tripped episode cannot be stored as ALLOW.
    #[error("blocked untrusted/tainted ALLOW prototype insertion for call_id '{call_id}'")]
    UntrustedAllowPrototypeBlocked { call_id: String },

    /// Local filesystem I/O failure.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// SQLite persistence failure.
    #[error("sqlite error: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// Frozen `icy-ml-types` parsing or byte-length violation.
    #[error("ml-types error: {0}")]
    Types(#[from] icy_ml_types::MlTypesError),
}
