//! Error types for `icy-vega` training, serialization, and SQLite dataset loading.

use thiserror::Error;

/// Errors returned by `icy-vega` model training, binary I/O, or dataset loading.
#[derive(Debug, Error)]
pub enum VegaError {
    #[error("training dataset is empty")]
    EmptyDataset,

    #[error("training dataset contains non-finite values at row {row_index}")]
    NonFiniteTrainingInput { row_index: usize },

    #[error("invalid binary model header: expected magic {expected:?}, got {actual:?}")]
    InvalidMagic { expected: [u8; 8], actual: [u8; 8] },

    #[error("unsupported binary model version: {version}")]
    UnsupportedVersion { version: u32 },

    #[error(
        "corrupted binary model payload: expected at least {min_bytes} bytes, got {actual_bytes}"
    )]
    TruncatedPayload {
        min_bytes: usize,
        actual_bytes: usize,
    },

    #[error("binary model checksum mismatch: expected 0x{expected:016x}, got 0x{actual:016x}")]
    ChecksumMismatch { expected: u64, actual: u64 },

    #[error("binary model contains non-finite parameter values")]
    NonFiniteParameters,

    #[error("invalid feature dimension: expected {expected}, got {actual}")]
    InvalidDimension { expected: usize, actual: usize },

    #[error("invalid hyperparameter configuration: {0}")]
    InvalidConfig(String),

    #[error("sqlite query error: {0}")]
    Sqlite(#[from] sqlx::Error),

    #[error("feature decoding error: {0}")]
    MlTypes(#[from] icy_ml_types::MlTypesError),
}
