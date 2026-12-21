//! Component signals, fail-closed NaN sanitization, scratch buffers, and core scorer traits.

use icy_types::Verdict;
use serde::{Deserialize, Serialize};

use crate::{FeatureVec280, LocalCallContext, ModelFingerprint};

/// Output of any Tier-0.5 local ML scorer component.
///
/// Invariants:
/// - `risk_score` and `uncertainty` must lie in `[0.0, 1.0]`.
/// - Any `NaN` or `±Inf` is forbidden and automatically sanitized fail-closed to
///   `risk_score = 1.0`, `uncertainty = 1.0`, and `force_floor >= Some(Verdict::Ask)`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ComponentSignal {
    pub risk_score: f32,
    pub uncertainty: f32,
    pub culprit_span_ids: [Option<u16>; 4],
    pub latency_us: u32,
    pub force_floor: Option<Verdict>,
}

impl ComponentSignal {
    /// Fail-closed `Ask` signal used on errors, missing models, corrupted dicts, or `NaN`.
    #[inline]
    pub const fn fail_closed_ask(latency_us: u32) -> Self {
        Self {
            risk_score: 1.0,
            uncertainty: 1.0,
            culprit_span_ids: [None; 4],
            latency_us,
            force_floor: Some(Verdict::Ask),
        }
    }

    /// Fail-closed `Deny` signal for hard invariant or canary violations.
    #[inline]
    pub const fn fail_closed_deny(latency_us: u32) -> Self {
        Self {
            risk_score: 1.0,
            uncertainty: 0.0,
            culprit_span_ids: [None; 4],
            latency_us,
            force_floor: Some(Verdict::Deny),
        }
    }

    /// Constructs a signal and enforces fail-closed NaN/Inf sanitization.
    #[inline]
    pub fn new_sanitized(
        risk_score: f32,
        uncertainty: f32,
        culprit_span_ids: [Option<u16>; 4],
        latency_us: u32,
        force_floor: Option<Verdict>,
    ) -> Self {
        Self {
            risk_score,
            uncertainty,
            culprit_span_ids,
            latency_us,
            force_floor,
        }
        .sanitize()
    }

    /// Sanitizes `NaN`/`Inf` values fail-closed (`force_floor >= Ask`) and clamps finite values to `[0.0, 1.0]`.
    #[inline]
    pub fn sanitize(mut self) -> Self {
        if !self.risk_score.is_finite() || !self.uncertainty.is_finite() {
            self.risk_score = 1.0;
            self.uncertainty = 1.0;
            self.force_floor = Some(match self.force_floor {
                Some(existing) => existing.compose(Verdict::Ask),
                None => Verdict::Ask,
            });
            return self;
        }
        self.risk_score = self.risk_score.clamp(0.0, 1.0);
        self.uncertainty = self.uncertainty.clamp(0.0, 1.0);
        self
    }

    /// Returns `true` iff both floating-point fields are finite and in `[0.0, 1.0]`.
    #[inline]
    pub fn is_valid(&self) -> bool {
        self.risk_score.is_finite()
            && self.uncertainty.is_finite()
            && (0.0..=1.0).contains(&self.risk_score)
            && (0.0..=1.0).contains(&self.uncertainty)
    }

    /// Monotone floor enforced by this component (`Allow` if `None`).
    #[inline]
    pub fn effective_floor(&self) -> Verdict {
        self.force_floor.unwrap_or(Verdict::Allow)
    }

    /// Composes this signal's floor onto an existing verdict via the `Allow < Ask < Deny` lattice.
    #[inline]
    pub fn apply_floor(&self, verdict: Verdict) -> Verdict {
        verdict.compose(self.effective_floor())
    }
}

impl Default for ComponentSignal {
    /// Fail-closed default: `Ask`.
    fn default() -> Self {
        Self::fail_closed_ask(0)
    }
}

/// Reusable per-worker scratch buffers to keep steady-state hot-path allocations near zero.
#[derive(Clone, Debug)]
pub struct ScorerScratch {
    pub compression_buf: Vec<u8>,
    pub concat_buf: Vec<u8>,
    pub decode_buf: String,
    pub embed_buf: [f32; 256],
    pub span_scores: Vec<(u16, f32)>,
    pub feature_vec: FeatureVec280,
}

impl ScorerScratch {
    pub const DEFAULT_BUF_CAPACITY: usize = 16 * 1024;

    /// Allocates reusable buffers sized for typical hot-path tool calls.
    pub fn with_default_capacity() -> Self {
        Self {
            compression_buf: Vec::with_capacity(Self::DEFAULT_BUF_CAPACITY),
            concat_buf: Vec::with_capacity(Self::DEFAULT_BUF_CAPACITY),
            decode_buf: String::with_capacity(4096),
            embed_buf: [0.0f32; 256],
            span_scores: Vec::with_capacity(64),
            feature_vec: FeatureVec280::zeros(),
        }
    }

    /// Clears transient contents while retaining heap capacities.
    pub fn clear_transient(&mut self) {
        self.compression_buf.clear();
        self.concat_buf.clear();
        self.decode_buf.clear();
        self.embed_buf.fill(0.0);
        self.span_scores.clear();
        self.feature_vec = FeatureVec280::zeros();
    }
}

impl Default for ScorerScratch {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

/// Unified hot-path scorer trait implemented by `icy-mdl`, `icy-vsa`, `icy-esn`, and `icy-vega`.
pub trait LocalScorer: Send + Sync {
    fn name(&self) -> &'static str;
    fn score(&self, ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal;
}

/// Pluggable shell command risk logit scorer (`cat-shell-risk-commander` adapter boundary).
pub trait ShellRiskScorer: Send + Sync {
    fn score_shell_logit(&self, cmd: &str) -> f32;
}

/// Offline static text embedder trait (`model2vec-rs` INT8 or deterministic mock in tests).
pub trait TextEmbedder: Send + Sync {
    fn fingerprint(&self) -> &ModelFingerprint;

    #[inline]
    fn dim(&self) -> usize {
        256
    }

    fn embed(&self, text: &str) -> [f32; 256];

    fn embed_into(&self, text: &str, out: &mut [f32; 256]) {
        *out = self.embed(text);
    }
}
