#![forbid(unsafe_code)]

//! Method 4: Differential Zstd-MDL surprise scorer, per-tool Zstd dictionary trainer/store,
//! and bounded recursive canonical obfuscation normalizer (`icy-mdl`).
//!
//! Core components:
//! - [`canon`]: Bounded (max depth 3) zero-width, URL percent, Punycode (`idna`), Base64,
//!   and ROT13 normalizer tracking `has_encoding_obf` and post-decode deltas.
//! - [`dict`]: Real `zstd::dict::from_samples` per-tool dictionary trainer requiring `>= 100`
//!   trusted-provenance owner-approved samples, bounded `<= 20` tools / `<= 2.5 MB` store,
//!   roundtrip integrity validation, and SQLite persistence (`tool_dicts`).
//! - [`scorer`]: Differential Zstd-MDL scorer implementing [`icy_ml_types::LocalScorer`] and
//!   emitting all 5 `FeatureVec280` MDL features (`262..267`), exact culprit span IDs,
//!   sink-class attenuation/amplification, `< 128 KB` sliding-window chunking, and strict
//!   fail-closed `Verdict::Ask` floors on corrupt dictionaries or errors.

pub mod canon;
pub mod dict;
pub mod scorer;

pub use canon::{
    MAX_DECODE_DEPTH, MAX_DECODED_BYTES, NormalizationReport, NormalizedText, ObfuscationFlags,
    is_zero_width_char, normalize, normalize_into, rot13_transform,
};
pub use dict::{
    DEFAULT_COMPRESSION_LEVEL, DEFAULT_TARGET_DICT_BYTES, MAX_TOOLS, MAX_TOTAL_DICT_BYTES,
    MIN_DICT_BYTES, MIN_TRAINING_SAMPLES, PreparedToolDict, ToolDictEntry, ToolDictStore,
    TrainingSample, ZSTD_DICT_MAGIC, train_tool_dict, validate_dict_blob,
};
pub use scorer::{
    DEFAULT_CHUNK_OVERLAP_BYTES, DEFAULT_CHUNK_WINDOW_BYTES, MAX_COMPRESS_BLOCK_BYTES, MdlConfig,
    MdlDetailedScore, MdlFeatures, MdlScorer, SinkWeights, SpanMdlAttribution, has_untrusted_spans,
};

use thiserror::Error;

/// Errors returned by `icy-mdl` dictionary training, validation, store management, and persistence.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MdlError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("insufficient training samples: required >= {required}, provided {provided}")]
    InsufficientSamples { required: usize, provided: usize },

    #[error("training sample at index {index} is tainted, untrusted, or not owner-approved")]
    UntrustedOrTaintedSample { index: usize },

    #[error("zstd dictionary training failed: {0}")]
    DictTrainingFailed(String),

    #[error("corrupt zstd dictionary: {reason}")]
    CorruptDictionary { reason: String },

    #[error("dictionary store tool cap exceeded (max {max_tools}) while inserting '{tool_name}'")]
    StoreToolCapExceeded { max_tools: usize, tool_name: String },

    #[error("dictionary store byte cap exceeded: {projected_bytes} > {max_bytes} bytes")]
    StoreByteCapExceeded {
        projected_bytes: usize,
        max_bytes: usize,
    },

    #[error("sqlite storage error: {0}")]
    Storage(String),
}
