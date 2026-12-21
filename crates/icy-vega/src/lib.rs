#![forbid(unsafe_code)]

//! Method 6 (`icy-vega`): `Micro-Vega` 3-well damped Hamiltonian ordinal decision head
//! and mandatory fair 3-class L2-regularized multinomial Logistic Regression baseline.
//!
//! # Guarantees
//! - `#![forbid(unsafe_code)]`, zero network calls, zero `unwrap()`/`expect()`/`panic!()` on hot paths.
//! - Strict `NaN`/`±Inf` input and state guard -> fail-closed [`icy_ml_types::Verdict::Ask`].
//! - Zero dynamic allocations on hot-path `predict` (`<0.1 ms`, total weights `<250 KB`).
//! - Shared [`DecisionHead`] trait and [`SwappableHead`] enum so `icy-local-stack` can swap
//!   between `MicroVegaHead` and `LogisticBaselineHead` via a config flag (`HeadKind`).

pub mod dataset;
pub mod error;
pub mod eval;
pub mod head;
pub mod logistic;
pub mod vega;

pub use dataset::{
    DESC_EMBED_DIM, FEATURE_DIM, FeatureStats, LabeledRow, NUM_CLASSES, class_to_verdict,
    compute_desc_centroid, load_labeled_rows_from_sqlite, verdict_to_class,
};
pub use error::VegaError;
pub use eval::{
    ECE_BINS, EvalMetrics, KillTestEReport, KillTestVerdict, compare_heads, evaluate_head,
};
pub use head::{DecisionHead, HeadKind, HeadPrediction, SwappableHead};
pub use logistic::{LogisticBaselineHead, LogisticTrainConfig, LogisticTrainReport};
pub use vega::{
    HIDDEN1_DIM, LATENT_DIM, MAX_VERLET_STEPS, MicroVegaHead, MicroVegaPhysicsConfig,
    MicroVegaTrainConfig, MicroVegaTrainReport, WELL_CENTERS,
};
