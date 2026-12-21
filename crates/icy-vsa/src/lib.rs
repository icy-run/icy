#![forbid(unsafe_code)]

//! Method 3: Static-VSA Provenance Algebra (`icy-vsa`).
//!
//! Provides:
//! - [`Model2VecEmbedder`]: Offline `local-only` `model2vec-rs` INT8 (`0.6.1`) adapter enforcing
//!   `ModelFingerprint` parity and blocking `potion-code-16M-v2`.
//! - [`VsaProjector`] & [`RoleBasis`]: 4,096-bit bipolar Structured Orthogonal Hadamard-Rademacher
//!   projection (`256-d -> [u64; 64]`, 32 KB footprint) and XOR/permutation role-filler algebra.
//! - [`pool_call_spans`] & [`PrototypeBank`]: Monotone 48-token sliding-span max-risk pooling
//!   (16-token overlap), clause-scoped negation role-binding, and pairwise cross-channel `POPCNT`
//!   overlap detecting 2-channel fragmented attacks inside 8–32 KB documents.
//! - [`HammingMemory`]: Contiguous 5,000-episode (`2.5 MB`) `u64::count_ones` linear k-NN memory
//!   with 1-shot `DENY` write, exact row-delete unlearning, and hard untrusted-`ALLOW` rejection.
//! - [`VsaScorer`]: [`icy_ml_types::LocalScorer`] integrating [`icy_ml_types::ShellRiskScorer`].

pub mod embedder;
pub mod error;
pub mod memory;
pub mod pooling;
pub mod scorer;
pub mod vsa;

pub use embedder::{
    EMBED_DIM, MODEL2VEC_CRATE_VERSION, MODEL2VEC_INT8_QUANTIZATION, Model2VecEmbedder,
    VerifiedEmbedder, sha256_hex, verify_fingerprint, verify_model_not_blocked,
};
pub use error::VsaError;
pub use memory::{
    DEFAULT_MAX_EPISODES, EpisodeEntry, EpisodeMeta, HammingMemory, MemoryQuerySummary, NeighborHit,
};
pub use pooling::{
    CallChannelAnchors, PrototypeBank, SLIDING_WINDOW_OVERLAP, SLIDING_WINDOW_STRIDE,
    SLIDING_WINDOW_TOKENS, SpanPoolingReport, SpanSummary, clause_is_negated, pool_call_spans,
    pool_single_span, score_flat_mean_pooled_spans, score_flat_raw_cosine_spans,
};
pub use scorer::{VsaConfig, VsaEvaluation, VsaScorer};
pub use vsa::{
    DEFAULT_VSA_SEED, RoleBasis, VsaProjector, bundle, bundle_weighted, cosine_sim_fast,
    hamming_distance_bounded, hamming_distance_fast, inv_permute, invert,
};
