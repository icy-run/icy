//! Shared `DecisionHead` trait, `HeadPrediction`, and config-swappable `SwappableHead`.

use std::time::Instant;

use icy_ml_types::{
    ComponentSignal, FeatureVec280, LocalCallContext, LocalScorer, ScorerScratch, Verdict,
};
use serde::{Deserialize, Serialize};

use crate::dataset::{DESC_EMBED_DIM, class_to_verdict};
use crate::logistic::LogisticBaselineHead;
use crate::vega::MicroVegaHead;

/// Config flag selecting between `Micro-Vega` and the fair L2 Logistic Regression baseline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeadKind {
    /// Method 6: 3-well damped Hamiltonian particle simulator over `ALLOW < ASK < DENY`.
    #[default]
    MicroVega,
    /// Mandatory fair baseline: 3-class L2-regularized multinomial logistic regression.
    LogisticBaseline,
}

impl HeadKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MicroVega => "micro_vega",
            Self::LogisticBaseline => "logistic_baseline",
        }
    }
}

/// Calibrated 3-class prediction emitted by any [`DecisionHead`].
///
/// Guarantees:
/// - `probs = [p_allow, p_ask, p_deny]` are finite, non-negative, and sum to `1.0`.
/// - `risk_score` and `uncertainty` lie in `[0.0, 1.0]`.
/// - If any input or internal intermediate is `NaN`/`±Inf`, `had_non_finite` is set `true`
///   and the prediction fails closed to `Verdict::Ask` with `probs = [0.0, 1.0, 0.0]`,
///   `risk_score = 1.0`, `uncertainty = 1.0`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct HeadPrediction {
    /// Ordinal class probabilities `[p_allow, p_ask, p_deny]` summing to `1.0`.
    pub probs: [f32; 3],
    /// Continuous ordinal risk score in `[0.0, 1.0]` (`0.5 * p_ask + p_deny`, or `1.0` fail-closed).
    pub risk_score: f32,
    /// Normalized uncertainty in `[0.0, 1.0]` (normalized Shannon entropy `H(p) / ln(3)`).
    pub uncertainty: f32,
    /// Predicted ordinal verdict (`Allow < Ask < Deny`).
    pub verdict: Verdict,
    /// Final 1D particle coordinate for `Micro-Vega` (`None` for logistic baseline / fail-closed).
    pub particle_position: Option<f32>,
    /// `true` if a `NaN`/`Inf` guard tripped and forced fail-closed `Ask`.
    pub had_non_finite: bool,
}

impl HeadPrediction {
    /// Fail-closed `Ask` prediction emitted whenever `NaN`/`Inf` or invalid state occurs.
    #[inline]
    pub const fn fail_closed_ask() -> Self {
        Self {
            probs: [0.0, 1.0, 0.0],
            risk_score: 1.0,
            uncertainty: 1.0,
            verdict: Verdict::Ask,
            particle_position: None,
            had_non_finite: true,
        }
    }

    /// Constructs a validated prediction from finite class probabilities.
    /// Any non-finite probability or invalid sum automatically triggers [`Self::fail_closed_ask`].
    #[inline]
    pub fn from_probs(probs: [f32; 3], particle_position: Option<f32>) -> Self {
        if !probs[0].is_finite() || !probs[1].is_finite() || !probs[2].is_finite() {
            return Self::fail_closed_ask();
        }
        if let Some(q) = particle_position
            && !q.is_finite()
        {
            return Self::fail_closed_ask();
        }

        let p0 = probs[0].max(0.0);
        let p1 = probs[1].max(0.0);
        let p2 = probs[2].max(0.0);
        let sum = p0 + p1 + p2;
        if !sum.is_finite() || sum <= 0.0 {
            return Self::fail_closed_ask();
        }
        let inv = sum.recip();
        let norm = [p0 * inv, p1 * inv, p2 * inv];

        // Ordinal risk expectation mapped from {Allow: 0.0, Ask: 0.5, Deny: 1.0}.
        let risk_score = (0.5 * norm[1] + norm[2]).clamp(0.0, 1.0);

        // Normalized Shannon entropy H(p) / ln(3) in [0.0, 1.0].
        let mut entropy = 0.0f32;
        for &pk in &norm {
            if pk > 1e-12 {
                entropy -= pk * pk.ln();
            }
        }
        let inv_ln3 = 1.0f32 / 3.0f32.ln();
        let uncertainty = (entropy * inv_ln3).clamp(0.0, 1.0);

        // Argmax with conservative tie-breaking toward Ask/Deny (higher lattice element wins ties).
        let mut best_idx = 0usize;
        let mut best_p = norm[0];
        if norm[1] >= best_p {
            best_idx = 1;
            best_p = norm[1];
        }
        if norm[2] >= best_p {
            best_idx = 2;
        }

        Self {
            probs: norm,
            risk_score,
            uncertainty,
            verdict: class_to_verdict(best_idx),
            particle_position,
            had_non_finite: false,
        }
    }

    /// Converts this prediction into a fail-closed [`ComponentSignal`].
    #[inline]
    pub fn to_component_signal(&self, latency_us: u32) -> ComponentSignal {
        if self.had_non_finite {
            return ComponentSignal::fail_closed_ask(latency_us);
        }
        ComponentSignal::new_sanitized(
            self.risk_score,
            self.uncertainty,
            [None; 4],
            latency_us,
            None,
        )
    }
}

/// Unified decision head trait allowing `icy-local-stack` to swap cleanly between
/// [`MicroVegaHead`] and [`LogisticBaselineHead`] via a config flag.
pub trait DecisionHead: Send + Sync {
    /// Head implementation kind (`MicroVega` or `LogisticBaseline`).
    fn kind(&self) -> HeadKind;

    /// Stable component name for telemetry and benchmarking.
    fn name(&self) -> &'static str;

    /// Runs zero-allocation hot-path inference on `features` and optional 256-d
    /// semantic tool description embedding.
    ///
    /// Guarantees fail-closed `Ask` on any `NaN`/`±Inf` input.
    fn predict(
        &self,
        features: &FeatureVec280,
        tool_desc_embedding: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> HeadPrediction;

    /// Runs inference and wraps the output into a sanitized [`ComponentSignal`] with timing.
    fn score_features(
        &self,
        features: &FeatureVec280,
        tool_desc_embedding: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> ComponentSignal {
        let start = Instant::now();
        let pred = self.predict(features, tool_desc_embedding);
        let elapsed_us = start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
        pred.to_component_signal(elapsed_us)
    }

    /// In-memory parameter footprint in bytes.
    fn weight_bytes(&self) -> usize;

    /// Deterministic little-endian binary serialization with integrity checksum.
    fn to_bytes(&self) -> Vec<u8>;
}

/// Config-swappable enum wrapping either [`MicroVegaHead`] or [`LogisticBaselineHead`]
/// without dynamic dispatch overhead on the hot path.
#[derive(Clone, Debug)]
pub enum SwappableHead {
    MicroVega(Box<MicroVegaHead>),
    LogisticBaseline(Box<LogisticBaselineHead>),
}

impl SwappableHead {
    /// Wraps a [`MicroVegaHead`] in a [`SwappableHead`].
    #[inline]
    pub fn micro_vega(head: MicroVegaHead) -> Self {
        Self::MicroVega(Box::new(head))
    }

    /// Wraps a [`LogisticBaselineHead`] in a [`SwappableHead`].
    #[inline]
    pub fn logistic_baseline(head: LogisticBaselineHead) -> Self {
        Self::LogisticBaseline(Box::new(head))
    }

    /// Returns the active [`HeadKind`].
    #[inline]
    pub fn kind(&self) -> HeadKind {
        match self {
            Self::MicroVega(_) => HeadKind::MicroVega,
            Self::LogisticBaseline(_) => HeadKind::LogisticBaseline,
        }
    }
}

impl DecisionHead for SwappableHead {
    #[inline]
    fn kind(&self) -> HeadKind {
        SwappableHead::kind(self)
    }

    #[inline]
    fn name(&self) -> &'static str {
        match self {
            Self::MicroVega(h) => DecisionHead::name(h.as_ref()),
            Self::LogisticBaseline(h) => DecisionHead::name(h.as_ref()),
        }
    }

    #[inline]
    fn predict(
        &self,
        features: &FeatureVec280,
        tool_desc_embedding: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> HeadPrediction {
        match self {
            Self::MicroVega(h) => h.predict(features, tool_desc_embedding),
            Self::LogisticBaseline(h) => h.predict(features, tool_desc_embedding),
        }
    }

    #[inline]
    fn weight_bytes(&self) -> usize {
        match self {
            Self::MicroVega(h) => h.weight_bytes(),
            Self::LogisticBaseline(h) => h.weight_bytes(),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MicroVega(h) => h.to_bytes(),
            Self::LogisticBaseline(h) => h.to_bytes(),
        }
    }
}

/// Extracts `Option<&[f32; 256]>` from `scratch.embed_buf`: treats an all-zero buffer
/// as `None` (no tool description embedding provided), while preserving non-finite values
/// so the fail-closed `NaN`/`Inf` guard catches them!
#[inline]
pub(crate) fn scratch_desc_embedding(
    embed_buf: &[f32; DESC_EMBED_DIM],
) -> Option<&[f32; DESC_EMBED_DIM]> {
    let mut any_non_zero = false;
    for &v in embed_buf {
        if !v.is_finite() {
            return Some(embed_buf);
        }
        if v != 0.0 {
            any_non_zero = true;
        }
    }
    if any_non_zero { Some(embed_buf) } else { None }
}

impl LocalScorer for SwappableHead {
    fn name(&self) -> &'static str {
        DecisionHead::name(self)
    }

    fn score(&self, _ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal {
        let desc = scratch_desc_embedding(&scratch.embed_buf);
        self.score_features(&scratch.feature_vec, desc)
    }
}
