//! Core `ExAUL`-Lattice bandit threshold governor implementation.
//!
//! Maintains an isolated `20 x 20` upper-triangular threshold grid for each of the `8`
//! [`RiskFamily`] variants, combining:
//! - Hard `DTCR` cold-start guard (`n_eff < 25.0` strictly forces at least `Verdict::Ask`)
//! - Monotone partial-feedback threshold unlocking across all `210` valid pairs on every `ASK`
//! - Exp3-IX importance-weighted updates on queried and unqueried steps
//! - Reviewer fatigue (`eps_hat`) tracking under fast taps (`< 800 ms`) and burst spikes
//! - Randomized shadow-audit probing (`gamma_t in [0.005, 0.02]`, strictly `Allow -> Ask` only)
//! - Fatigue-aware 15-minute `ASK` budget tracking & fail-closed pacing
//! - Per-family Page-Hinkley regime-shift detection
//! - Exact little-endian persistence matching [`icy_ml_types::GovernorStateRecord`]

use icy_ml_types::{GovernorStateRecord, RiskFamily, Verdict};
use rand::{Rng, RngExt};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::str::FromStr;

use crate::GovernorError;
use crate::budget::AskWindowRing;
use crate::cost::{
    CostMatrix, EPS_HAT_MAX, EPS_HAT_MIN, counterfactual_loss, observation_reliability,
    update_eps_hat,
};
use crate::grid::{
    GRID_SIZE, PRIOR_LOG_WEIGHTS, SelectedThresholds, THRESHOLD_LEVELS, VALID_GRID_INDICES,
    VALID_PAIR_COUNT, VALID_PAIRS, VALID_TAU_HIGH, VALID_TAU_LOW,
};
use crate::shift::{
    OneSidedPageHinkley, RegimeShiftDetector, SHIFT_STATS_BYTES, SHIFT_STATS_MAGIC,
    ShiftDetectorConfig, TwoSidedPageHinkley,
};

/// Exact byte length of serialized `grid_weights` per risk family (`400 * 8 = 3,200` bytes).
pub const GRID_WEIGHTS_BYTES: usize = GRID_SIZE * std::mem::size_of::<f64>();

/// Default hard cold-start effective sample threshold (`n_eff < 25` forces `Ask` floor).
pub const DEFAULT_COLD_START_MIN_N_EFF: f64 = 25.0;

/// Minimum shadow-audit probe probability `gamma_t` (exclusively upgrades `Allow -> Ask`).
pub const SHADOW_PROBE_MIN_GAMMA: f64 = 0.005;

/// Maximum shadow-audit probe probability `gamma_t` (exclusively upgrades `Allow -> Ask`).
pub const SHADOW_PROBE_MAX_GAMMA: f64 = 0.02;

/// Maximum log-weight spread relative to the best arm (`exp(-16) ≈ 1.1e-7`), preventing
/// numerical underflow and allowing rapid recovery after regime shifts.
const MAX_LOG_SPREAD: f64 = 16.0;

/// Capacity of each per-family 15-minute ASK timestamp ring buffer.
const FAMILY_ASK_RING_CAP: usize = 128;

/// Capacity of the global 15-minute ASK timestamp ring buffer.
const GLOBAL_ASK_RING_CAP: usize = 256;

/// Configuration for [`ExAulGovernor`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct GovernorConfig {
    /// Asymmetric security cost matrix `(C_FN, C_FP, C_deny_FP)`.
    pub costs: CostMatrix,
    /// Hard DTCR cold-start guard floor: families with `n_eff < cold_start_min_n_eff`
    /// never return `Verdict::Allow`.
    pub cold_start_min_n_eff: f64,
    /// Exp3-IX learning rate `eta` for counterfactual updates.
    pub eta: f64,
    /// Exp3-IX implicit exploration stabilizer `gamma_ix` in loss denominator `(q_obs + gamma_ix)`.
    pub gamma_ix: f64,
    /// Uniform exploration mixture weight under stationary conditions.
    pub base_exploration_mix: f64,
    /// Elevated exploration mixture weight immediately after a detected regime shift.
    pub post_shift_exploration_mix: f64,
    /// Multiplicative weight decay applied to stale `log_weights` when a regime shift fires.
    pub shift_weight_decay: f64,
    /// Per-update gentle forgetting factor (`Discounted Exp3`) for gradual non-stationarity.
    pub forget_factor: f64,
    /// Fixed-Share mixing rate applied on unqueried steps to prevent stale weight lock-in.
    pub unqueried_share_alpha: f64,
    /// Number of steps per family with boosted exploration after a regime shift fires.
    pub post_shift_boost_steps: u32,
    /// Rolling 15-minute `ASK` budget per risk family (post-cold-start fail-closed cap).
    pub max_asks_per_15m_per_family: usize,
    /// Rolling 15-minute global `ASK` budget across all risk families (post-cold-start cap).
    pub max_asks_per_15m_global: usize,
    /// Page-Hinkley regime-shift detector tuning.
    #[serde(skip)]
    pub shift_detector: ShiftDetectorConfig,
}

impl Default for GovernorConfig {
    fn default() -> Self {
        Self {
            costs: CostMatrix::default(),
            cold_start_min_n_eff: DEFAULT_COLD_START_MIN_N_EFF,
            eta: 10.0,
            gamma_ix: 0.15,
            base_exploration_mix: 0.0,
            post_shift_exploration_mix: 0.0,
            shift_weight_decay: 0.20,
            forget_factor: 0.990,
            unqueried_share_alpha: 0.001,
            post_shift_boost_steps: 40,
            max_asks_per_15m_per_family: 30,
            max_asks_per_15m_global: 75,
            shift_detector: ShiftDetectorConfig::default(),
        }
    }
}

/// Owner feedback received when an `ASK` decision (regular, cold-start, or shadow-audit probe)
/// is resolved.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct AskFeedback {
    pub family: RiskFamily,
    pub risk_score: f32,
    pub uncertainty: f32,
    pub selected_thresholds: SelectedThresholds,
    pub is_shadow_probe: bool,
    pub owner_label: Verdict,
    pub tap_latency_ms: i64,
    /// Optional explicit burst rate (ASKs/min). When `None`, computed from the governor's
    /// internal rolling 60-second window.
    pub burst_rate: Option<f64>,
    pub ts_ms: i64,
}

/// Unqueried decision observation (`Verdict::Allow` or `Verdict::Deny` where no owner prompt
/// occurred).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnqueriedObservation {
    pub family: RiskFamily,
    pub risk_score: f32,
    pub uncertainty: f32,
    pub selected_verdict: Verdict,
    pub selected_thresholds: SelectedThresholds,
    pub ts_ms: i64,
}

/// Summary returned after an update step (`record_ask_resolution` / `record_unqueried`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UpdateOutcome {
    pub shift_detected: bool,
    pub eps_hat: f64,
    pub n_eff: f64,
    pub observation_prob: f64,
}

/// Read-only diagnostic snapshot of a single risk family's governor state.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct FamilySnapshot {
    pub family: RiskFamily,
    pub n_eff: f64,
    pub in_cold_start: bool,
    pub eps_hat: f64,
    pub expected_tau_low: f32,
    pub expected_tau_high: f32,
    pub shift_count: u64,
    pub total_steps: u64,
    pub resolved_asks: u64,
    pub shadow_probes: u64,
    pub asks_in_15m: usize,
}

/// Per-risk-family ExAUL-Lattice state (`~7.8 KB` per family, `~62 KB` across all 8 families).
#[derive(Clone, Debug)]
struct FamilyGovernor {
    /// Full `20 x 20` log-weight grid (`400 * 8 B = 3,200 B`).
    /// Only upper-triangular slots `low_idx <= high_idx` are valid and ever read.
    log_weights: [f64; GRID_SIZE],
    /// Cached normalized Exp3-IX sampling probabilities over the `210` valid pairs.
    valid_probs: [f64; VALID_PAIR_COUNT],
    /// Cached cumulative distribution function over `valid_probs` for `O(log 210)` sampling.
    valid_cdf: [f64; VALID_PAIR_COUNT],
    /// Effective resolved sample count (discounted by rubber-stamp unreliability).
    n_eff: f64,
    /// Live estimated reviewer rubber-stamp rate `eps_hat in [0.01, 0.45]`.
    eps_hat: f64,
    /// Per-family Page-Hinkley regime-shift detector.
    shift_detector: RegimeShiftDetector,
    /// Remaining steps of post-shift exploration boost.
    post_shift_boost: u32,
    /// Rolling 15-minute `ASK` timestamp ring buffer.
    ask_ring: AskWindowRing<FAMILY_ASK_RING_CAP>,
    total_steps: u64,
    resolved_asks: u64,
    shadow_probes: u64,
    last_ts_ms: i64,
}

impl FamilyGovernor {
    fn new(base_exploration_mix: f64) -> Self {
        let mut log_weights = [0.0f64; GRID_SIZE];
        for k in 0..VALID_PAIR_COUNT {
            log_weights[VALID_GRID_INDICES[k]] = PRIOR_LOG_WEIGHTS[k];
        }
        let mut fam = Self {
            log_weights,
            valid_probs: [0.0f64; VALID_PAIR_COUNT],
            valid_cdf: [0.0f64; VALID_PAIR_COUNT],
            n_eff: 0.0,
            eps_hat: EPS_HAT_MIN,
            shift_detector: RegimeShiftDetector::default(),
            post_shift_boost: 0,
            ask_ring: AskWindowRing::new(),
            total_steps: 0,
            resolved_asks: 0,
            shadow_probes: 0,
            last_ts_ms: 0,
        };
        fam.normalize_and_rebuild_cache(base_exploration_mix);
        fam
    }

    #[inline]
    fn effective_exploration_mix(&self, cfg: &GovernorConfig) -> f64 {
        let mix = if self.post_shift_boost > 0 {
            cfg.post_shift_exploration_mix
        } else {
            cfg.base_exploration_mix
        };
        if mix.is_finite() {
            mix.clamp(0.0, 0.5)
        } else {
            0.0
        }
    }

    /// Recenters `log_weights` so the maximum valid entry is `0.0`, clamps the spread to
    /// `[-MAX_LOG_SPREAD, 0.0]`, and refreshes `valid_probs` and `valid_cdf`.
    #[inline]
    fn normalize_and_rebuild_cache(&mut self, exploration_mix: f64) {
        let mut max_lw = f64::NEG_INFINITY;
        for &idx in &VALID_GRID_INDICES {
            let w = self.log_weights[idx];
            if w.is_finite() && w > max_lw {
                max_lw = w;
            }
        }
        self.normalize_with_max(max_lw, exploration_mix);
    }

    #[inline]
    fn normalize_with_max(&mut self, mut max_lw: f64, exploration_mix: f64) {
        let mix = if exploration_mix.is_finite() {
            exploration_mix.clamp(0.0, 0.5)
        } else {
            0.0
        };
        if !max_lw.is_finite() {
            max_lw = 0.0;
        }

        // Exact value of (-16.0_f64).exp() avoids calling libm::exp for saturated tail arms.
        const EXP_NEG_MAX_SPREAD: f64 = 1.125_351_747_192_591_2e-7;

        let mut sum_exp = 0.0f64;
        for k in 0..VALID_PAIR_COUNT {
            let idx = VALID_GRID_INDICES[k];
            let raw = self.log_weights[idx];
            let shifted = if raw.is_finite() {
                (raw - max_lw).clamp(-MAX_LOG_SPREAD, 0.0)
            } else {
                -MAX_LOG_SPREAD
            };
            self.log_weights[idx] = shifted;
            let e = if shifted <= -MAX_LOG_SPREAD {
                EXP_NEG_MAX_SPREAD
            } else if shifted == 0.0 {
                1.0
            } else {
                shifted.exp()
            };
            self.valid_probs[k] = e;
            sum_exp += e;
        }

        let uniform = 1.0 / (VALID_PAIR_COUNT as f64);
        let inv_sum = if sum_exp.is_finite() && sum_exp > 0.0 {
            1.0 / sum_exp
        } else {
            0.0
        };

        let mut acc = 0.0f64;
        if mix == 0.0 && inv_sum > 0.0 {
            for k in 0..VALID_PAIR_COUNT {
                let p = self.valid_probs[k] * inv_sum;
                self.valid_probs[k] = p;
                acc += p;
                self.valid_cdf[k] = acc;
            }
        } else {
            for k in 0..VALID_PAIR_COUNT {
                let p = if inv_sum > 0.0 {
                    (1.0 - mix) * (self.valid_probs[k] * inv_sum) + mix * uniform
                } else {
                    uniform
                };
                self.valid_probs[k] = p;
                acc += p;
                self.valid_cdf[k] = acc;
            }
        }
        // Guarantee exact unit tail so binary search always terminates in bounds.
        self.valid_cdf[VALID_PAIR_COUNT - 1] = 1.0;
    }

    /// Samples a valid upper-triangular threshold pair in `O(log 210)` time with zero allocs.
    #[inline]
    fn sample_thresholds<R: Rng + ?Sized>(&self, rng: &mut R) -> SelectedThresholds {
        let u: f64 = rng.random::<f64>();
        let mut lo = 0usize;
        let mut hi = VALID_PAIR_COUNT - 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.valid_cdf[mid] < u {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let (i, j) = VALID_PAIRS[lo];
        SelectedThresholds::from_indices(i as usize, j as usize)
    }

    /// Computes posterior expected `(tau_low, tau_high)` under `valid_probs`.
    fn expected_thresholds(&self) -> (f32, f32) {
        let mut e_low = 0.0f64;
        let mut e_high = 0.0f64;
        for k in 0..VALID_PAIR_COUNT {
            let p = self.valid_probs[k];
            e_low += p * (VALID_TAU_LOW[k] as f64);
            e_high += p * (VALID_TAU_HIGH[k] as f64);
        }
        let lo = (e_low as f32).clamp(0.0, 1.0);
        let hi = (e_high as f32).clamp(lo, 1.0);
        (lo, hi)
    }

    /// Computes the randomized shadow-audit probe probability `gamma_t in [0.005, 0.02]`
    /// for a borderline `ALLOW` decision.
    #[inline]
    fn shadow_probe_gamma(&self, score: f32, uncertainty: f32, tau_low: f32) -> f64 {
        let margin = (tau_low - score).clamp(0.0, 1.0) as f64;
        // Calls within 0.15 below tau_low are borderline and receive higher probe rate.
        let borderline_factor = (1.0 - (margin / 0.15)).clamp(0.0, 1.0);
        let unc = uncertainty.clamp(0.0, 1.0) as f64;
        let shift_bonus = if self.post_shift_boost > 0 { 0.5 } else { 0.0 };

        let intensity = (0.60 * borderline_factor + 0.30 * unc + shift_bonus).clamp(0.0, 1.0);
        (SHADOW_PROBE_MIN_GAMMA + intensity * (SHADOW_PROBE_MAX_GAMMA - SHADOW_PROBE_MIN_GAMMA))
            .clamp(SHADOW_PROBE_MIN_GAMMA, SHADOW_PROBE_MAX_GAMMA)
    }

    /// Computes the exact query probability `q_obs` that a call with `(score, uncertainty)`
    /// was queried (`ASK`ed) under the current distribution `valid_probs`.
    #[inline]
    fn query_probability(&self, score: f32, uncertainty: f32, in_cold_start: bool) -> f64 {
        // Precompute shadow-probe rate once per tau_low level (20 levels instead of 210 pairs).
        let mut gamma_by_low = [1.0f64; crate::grid::GRID_DIM];
        if !in_cold_start {
            for (i, slot) in gamma_by_low.iter_mut().enumerate() {
                let tau_low = THRESHOLD_LEVELS[i];
                if score < tau_low {
                    *slot = self.shadow_probe_gamma(score, uncertainty, tau_low);
                }
            }
        }

        let mut q = 0.0f64;
        for k in 0..VALID_PAIR_COUNT {
            let p = self.valid_probs[k];
            if score < VALID_TAU_LOW[k] {
                let low_i = VALID_PAIRS[k].0 as usize;
                q += p * gamma_by_low[low_i];
            } else if score < VALID_TAU_HIGH[k] {
                q += p;
            }
        }
        q.clamp(SHADOW_PROBE_MIN_GAMMA, 1.0)
    }

    /// Triggers regime-shift recovery: decays stale log-weights toward the safe conservative
    /// prior and activates post-shift exploration boost without violating safety invariants.
    #[inline]
    fn apply_regime_shift(&mut self, cfg: &GovernorConfig) {
        let decay = if cfg.shift_weight_decay.is_finite() {
            cfg.shift_weight_decay.clamp(0.05, 0.95)
        } else {
            0.20
        };
        let prior_blend = 1.0 - decay;
        for k in 0..VALID_PAIR_COUNT {
            let idx = VALID_GRID_INDICES[k];
            self.log_weights[idx] =
                self.log_weights[idx] * decay + prior_blend * PRIOR_LOG_WEIGHTS[k];
        }
        self.post_shift_boost = cfg.post_shift_boost_steps;
    }

    fn encode_grid_weights(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GRID_WEIGHTS_BYTES);
        for &w in &self.log_weights {
            let finite = if w.is_finite() { w } else { -MAX_LOG_SPREAD };
            out.extend_from_slice(&finite.to_le_bytes());
        }
        out
    }

    fn encode_shift_stats(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SHIFT_STATS_BYTES);
        out.extend_from_slice(&SHIFT_STATS_MAGIC);
        out.extend_from_slice(&self.eps_hat.to_le_bytes());
        out.extend_from_slice(&self.total_steps.to_le_bytes());
        out.extend_from_slice(&self.resolved_asks.to_le_bytes());
        out.extend_from_slice(&self.shadow_probes.to_le_bytes());
        out.extend_from_slice(&self.post_shift_boost.to_le_bytes());
        out.extend_from_slice(&self.shift_detector.shift_count.to_le_bytes());
        out.extend_from_slice(&self.shift_detector.last_shift_step.to_le_bytes());
        // Two-sided score Page-Hinkley (48 bytes)
        let sp = &self.shift_detector.score_ph;
        out.extend_from_slice(&sp.count.to_le_bytes());
        out.extend_from_slice(&sp.mean.to_le_bytes());
        out.extend_from_slice(&sp.sum_pos.to_le_bytes());
        out.extend_from_slice(&sp.min_pos.to_le_bytes());
        out.extend_from_slice(&sp.sum_neg.to_le_bytes());
        out.extend_from_slice(&sp.min_neg.to_le_bytes());
        // One-sided loss Page-Hinkley (32 bytes)
        let lp = &self.shift_detector.loss_ph;
        out.extend_from_slice(&lp.count.to_le_bytes());
        out.extend_from_slice(&lp.mean.to_le_bytes());
        out.extend_from_slice(&lp.sum_pos.to_le_bytes());
        out.extend_from_slice(&lp.min_pos.to_le_bytes());
        // Last seen timestamp (8 bytes)
        out.extend_from_slice(&self.last_ts_ms.to_le_bytes());
        out
    }

    fn load_from_record(
        &mut self,
        record: &GovernorStateRecord,
        cfg: &GovernorConfig,
    ) -> Result<(), GovernorError> {
        if !record.n_eff.is_finite() || record.n_eff < 0.0 {
            return Err(GovernorError::CorruptState(
                "n_eff must be finite and >= 0.0".to_owned(),
            ));
        }
        if record.grid_weights.len() != GRID_WEIGHTS_BYTES {
            return Err(GovernorError::InvalidBlobLength {
                field: "grid_weights",
                expected: GRID_WEIGHTS_BYTES,
                actual: record.grid_weights.len(),
            });
        }
        if record.shift_stats.len() != SHIFT_STATS_BYTES {
            return Err(GovernorError::InvalidBlobLength {
                field: "shift_stats",
                expected: SHIFT_STATS_BYTES,
                actual: record.shift_stats.len(),
            });
        }

        // Decode and validate grid weights before mutating `self` (atomic on error).
        let mut parsed_weights = [0.0f64; GRID_SIZE];
        let (chunks, _) = record.grid_weights.as_chunks::<8>();
        for (slot, &arr) in chunks.iter().enumerate() {
            let val = f64::from_le_bytes(arr);
            if !val.is_finite() {
                return Err(GovernorError::CorruptState(format!(
                    "non-finite grid weight at index {slot}"
                )));
            }
            parsed_weights[slot] = val;
        }

        let buf = &record.shift_stats;
        if buf[0..4] != SHIFT_STATS_MAGIC {
            return Err(GovernorError::CorruptState(
                "invalid shift_stats magic header".to_owned(),
            ));
        }

        let mut cursor = 4usize;
        let eps_hat = read_f64_le(buf, &mut cursor)?;
        let total_steps = read_u64_le(buf, &mut cursor)?;
        let resolved_asks = read_u64_le(buf, &mut cursor)?;
        let shadow_probes = read_u64_le(buf, &mut cursor)?;
        let post_shift_boost = read_u32_le(buf, &mut cursor)?;
        let shift_count = read_u64_le(buf, &mut cursor)?;
        let last_shift_step = read_u64_le(buf, &mut cursor)?;

        let score_ph = TwoSidedPageHinkley {
            count: read_u64_le(buf, &mut cursor)?,
            mean: read_f64_le(buf, &mut cursor)?,
            sum_pos: read_f64_le(buf, &mut cursor)?,
            min_pos: read_f64_le(buf, &mut cursor)?,
            sum_neg: read_f64_le(buf, &mut cursor)?,
            min_neg: read_f64_le(buf, &mut cursor)?,
        };
        let loss_ph = OneSidedPageHinkley {
            count: read_u64_le(buf, &mut cursor)?,
            mean: read_f64_le(buf, &mut cursor)?,
            sum_pos: read_f64_le(buf, &mut cursor)?,
            min_pos: read_f64_le(buf, &mut cursor)?,
        };
        let last_ts_ms = read_i64_le(buf, &mut cursor)?;

        let shift_detector = RegimeShiftDetector {
            score_ph,
            loss_ph,
            shift_count,
            last_shift_step,
        };

        if !eps_hat.is_finite() || !shift_detector.is_finite() {
            return Err(GovernorError::CorruptState(
                "non-finite shift_stats floating-point field".to_owned(),
            ));
        }

        self.log_weights = parsed_weights;
        self.n_eff = record.n_eff;
        self.eps_hat = eps_hat.clamp(EPS_HAT_MIN, EPS_HAT_MAX);
        self.total_steps = total_steps;
        self.resolved_asks = resolved_asks;
        self.shadow_probes = shadow_probes;
        self.post_shift_boost = post_shift_boost;
        self.shift_detector = shift_detector;
        self.last_ts_ms = last_ts_ms;
        self.ask_ring.clear();
        let mix = self.effective_exploration_mix(cfg);
        self.normalize_and_rebuild_cache(mix);
        Ok(())
    }
}

/// Method 2: `ExAUL`-Lattice multi-family bandit threshold governor.
///
/// Memory footprint is strictly `< 200 KB` across all `8` risk families (including
/// `8 * 400 * 8 B = 25.6 KB` grid weights, cached sampling tables, shift stats, and
/// 15-minute ASK budget rings) with zero heap allocations on hot paths.
#[derive(Clone, Debug)]
pub struct ExAulGovernor {
    config: GovernorConfig,
    families: [FamilyGovernor; RiskFamily::COUNT],
    global_ask_ring: AskWindowRing<GLOBAL_ASK_RING_CAP>,
    global_last_ts_ms: i64,
}

impl Default for ExAulGovernor {
    fn default() -> Self {
        Self::new(GovernorConfig::default())
    }
}

impl ExAulGovernor {
    /// Creates a fresh governor initialized with cold-start `n_eff = 0.0` for all 8 families.
    pub fn new(config: GovernorConfig) -> Self {
        let base_mix = config.base_exploration_mix;
        let families = std::array::from_fn(|_| FamilyGovernor::new(base_mix));
        Self {
            config,
            families,
            global_ask_ring: AskWindowRing::new(),
            global_last_ts_ms: 0,
        }
    }

    /// Returns the active governor configuration.
    #[inline]
    pub const fn config(&self) -> &GovernorConfig {
        &self.config
    }

    /// Selects a monotone verdict `(Verdict, SelectedThresholds, is_shadow_probe)` for
    /// `(family, risk_score, uncertainty)`.
    ///
    /// Guarantees:
    /// - Monotone lattice: `Allow < Ask < Deny`, `tau_low <= tau_high`.
    /// - Hard DTCR cold-start guard: when `n_eff < 25` (`cold_start_min_n_eff`), NEVER returns `Allow`.
    /// - Fail-closed on `NaN` / `±Inf`: returns at least `Verdict::Ask`.
    /// - Shadow-audit probe (`gamma_t in [0.005, 0.02]`): exclusively upgrades borderline `Allow -> Ask`,
    ///   never downgrades `Ask` or `Deny`.
    #[inline]
    pub fn select_decision<R: Rng + ?Sized>(
        &mut self,
        family: RiskFamily,
        risk_score: f32,
        uncertainty: f32,
        rng: &mut R,
    ) -> (Verdict, SelectedThresholds, bool) {
        let ts_ms = self.global_last_ts_ms;
        self.select_decision_at(family, risk_score, uncertainty, ts_ms, None, rng)
    }

    /// Full timestamped and upstream-floor-aware decision selection for hot-path integration.
    ///
    /// Enforces `final_verdict >= upstream_floor` (monotone lattice), hard DTCR cold-start
    /// guard (`n_eff < 25` -> `>= Ask`), fail-closed `NaN` sanitization, shadow-audit probing,
    /// and fatigue-aware 15-minute `ASK` budget pacing (failing closed to `Deny` if budget is
    /// exhausted post-cold-start, never failing open!).
    #[inline]
    pub fn select_decision_at<R: Rng + ?Sized>(
        &mut self,
        family: RiskFamily,
        risk_score: f32,
        uncertainty: f32,
        ts_ms: i64,
        upstream_floor: Option<Verdict>,
        rng: &mut R,
    ) -> (Verdict, SelectedThresholds, bool) {
        let idx = family.as_index();
        let floor = upstream_floor.unwrap_or(Verdict::Allow);
        let eff_ts = if ts_ms >= self.global_last_ts_ms {
            self.global_last_ts_ms = ts_ms;
            ts_ms
        } else {
            self.global_last_ts_ms
        };

        let fam = &mut self.families[idx];
        if eff_ts > fam.last_ts_ms {
            fam.last_ts_ms = eff_ts;
        }
        fam.total_steps = fam.total_steps.saturating_add(1);

        let thresholds = fam.sample_thresholds(rng);

        // Fail closed immediately on any non-finite risk_score or uncertainty.
        if !risk_score.is_finite() || !uncertainty.is_finite() {
            let verdict = floor.compose(Verdict::Ask);
            if verdict == Verdict::Ask {
                fam.ask_ring.record_ask(eff_ts);
                self.global_ask_ring.record_ask(eff_ts);
            }
            return (verdict, thresholds, false);
        }

        let score = risk_score.clamp(0.0, 1.0);
        let unc = uncertainty.clamp(0.0, 1.0);
        let in_cold_start = !fam.n_eff.is_finite() || fam.n_eff < self.config.cold_start_min_n_eff;

        // 1. Evaluate discrete threshold pair (monotone Allow < Ask < Deny).
        let mut verdict = thresholds.evaluate(score).compose(floor);

        // 2. Hard DTCR Cold-Start Guard: strictly forbid Allow while n_eff < 25.
        if in_cold_start {
            verdict = verdict.compose(Verdict::Ask);
        }

        // Compute current 15-minute ASK budget utilization before emitting a new ASK.
        let fam_asks_15m = fam.ask_ring.count_in_15m(eff_ts);
        let global_asks_15m = self.global_ask_ring.count_in_15m(eff_ts);
        let fam_budget_full = self.config.max_asks_per_15m_per_family > 0
            && fam_asks_15m >= self.config.max_asks_per_15m_per_family;
        let global_budget_full = self.config.max_asks_per_15m_global > 0
            && global_asks_15m >= self.config.max_asks_per_15m_global;
        let near_budget_cap = (self.config.max_asks_per_15m_per_family > 0
            && fam_asks_15m * 10 >= self.config.max_asks_per_15m_per_family * 9)
            || (self.config.max_asks_per_15m_global > 0
                && global_asks_15m * 10 >= self.config.max_asks_per_15m_global * 9);

        // 3. Randomized shadow-audit probe: EXCLUSIVELY upgrades Allow -> Ask.
        //    Never downgrades Ask or Deny; suppressed only when budget is nearly saturated.
        let mut is_shadow_probe = false;
        if verdict == Verdict::Allow && !near_budget_cap {
            let gamma_t = fam.shadow_probe_gamma(score, unc, thresholds.tau_low);
            let u: f64 = rng.random::<f64>();
            if u < gamma_t {
                verdict = Verdict::Ask;
                is_shadow_probe = true;
                fam.shadow_probes = fam.shadow_probes.saturating_add(1);
            }
        }

        // 4. Fatigue-aware 15-minute ASK budget cap (post-cold-start only):
        //    If reviewer ASK budget is exhausted, fail closed (Ask -> Deny), NEVER fail open!
        if !in_cold_start && verdict == Verdict::Ask && (fam_budget_full || global_budget_full) {
            verdict = Verdict::Deny;
            is_shadow_probe = false;
        }

        // Final invariant guard: never return Allow during cold start.
        if in_cold_start && verdict == Verdict::Allow {
            verdict = Verdict::Ask;
        }

        // Record emitted ASK into both per-family and global 15-minute budget rings.
        if verdict == Verdict::Ask {
            fam.ask_ring.record_ask(eff_ts);
            self.global_ask_ring.record_ask(eff_ts);
        }

        (verdict, thresholds, is_shadow_probe)
    }

    /// Updates the governor on every resolved `ASK` via monotone partial-feedback threshold
    /// unlocking across all `210` valid pairs under the fatigue-adjusted asymmetric cost matrix.
    ///
    /// Zero heap allocations on the hot path (`~2-4 us` in release builds).
    pub fn record_ask_resolution(&mut self, feedback: &AskFeedback) -> UpdateOutcome {
        let idx = feedback.family.as_index();
        let eff_ts = if feedback.ts_ms >= self.global_last_ts_ms {
            self.global_last_ts_ms = feedback.ts_ms;
            feedback.ts_ms
        } else {
            self.global_last_ts_ms
        };

        let internal_global_burst = self.global_ask_ring.burst_rate_per_min(eff_ts);
        let global_asks = self.global_ask_ring.count_in_15m(eff_ts);

        let cfg = self.config;
        let in_cold_start = self.is_in_cold_start_raw(self.families[idx].n_eff);
        let fam = &mut self.families[idx];

        if eff_ts > fam.last_ts_ms {
            fam.last_ts_ms = eff_ts;
        }
        fam.resolved_asks = fam.resolved_asks.saturating_add(1);

        // 1. Update live reviewer rubber-stamp rate `eps_hat`.
        let fam_burst = fam.ask_ring.burst_rate_per_min(eff_ts);
        let burst_rate = feedback
            .burst_rate
            .filter(|b| b.is_finite() && *b >= 0.0)
            .unwrap_or_else(|| internal_global_burst.max(fam_burst));
        fam.eps_hat = update_eps_hat(fam.eps_hat, feedback.tap_latency_ms, burst_rate);

        // Guard against non-finite feedback scores (fail-closed: skip weight corruption).
        if !feedback.risk_score.is_finite() {
            return UpdateOutcome {
                shift_detected: false,
                eps_hat: fam.eps_hat,
                n_eff: fam.n_eff,
                observation_prob: 1.0,
            };
        }
        let score = feedback.risk_score.clamp(0.0, 1.0);
        let unc = if feedback.uncertainty.is_finite() {
            feedback.uncertainty.clamp(0.0, 1.0)
        } else {
            1.0
        };

        // 2. Compute 15-minute ASK budget pressure (raises marginal ASK friction smoothly).
        let fam_asks = fam.ask_ring.count_in_15m(eff_ts);
        let fam_util = if cfg.max_asks_per_15m_per_family > 0 {
            (fam_asks as f64) / (cfg.max_asks_per_15m_per_family as f64)
        } else {
            0.0
        };
        let glob_util = if cfg.max_asks_per_15m_global > 0 {
            (global_asks as f64) / (cfg.max_asks_per_15m_global as f64)
        } else {
            0.0
        };
        let max_util = fam_util.max(glob_util);
        let budget_pressure = if max_util > 0.35 {
            2.2 * (max_util - 0.35)
        } else {
            0.0
        };

        // 3. Exact observation probability `q_obs` and reliability weight `w_rel`.
        let q_obs = fam.query_probability(score, unc, in_cold_start);
        let w_rel =
            observation_reliability(feedback.owner_label, feedback.tap_latency_ms, fam.eps_hat);

        let costs = cfg.costs.sanitized();
        let max_loss = costs.max_loss_scale();

        // 4. Regime-shift check on both incoming score and selected-arm counterfactual loss.
        let selected_cf_verdict = feedback.selected_thresholds.evaluate(score);
        let selected_loss_norm = counterfactual_loss(
            selected_cf_verdict,
            feedback.owner_label,
            score,
            fam.eps_hat,
            feedback.tap_latency_ms,
            costs,
            0.0,
        ) / max_loss;

        let score_shifted =
            fam.shift_detector
                .observe_score(score, fam.total_steps, &cfg.shift_detector);
        let loss_shifted = fam.shift_detector.observe_loss(
            selected_loss_norm,
            fam.total_steps,
            &cfg.shift_detector,
        );
        let shift_detected = score_shifted || loss_shifted;
        if shift_detected {
            fam.apply_regime_shift(&cfg);
        }

        // 5. Monotone partial-feedback Exp3-IX update across ALL 210 valid threshold pairs.
        let eta = if cfg.eta.is_finite() && cfg.eta > 0.0 {
            cfg.eta
        } else {
            1.0
        };
        let gamma_ix = if cfg.gamma_ix.is_finite() && cfg.gamma_ix > 0.0 {
            cfg.gamma_ix
        } else {
            0.15
        };
        let forget = if cfg.forget_factor.is_finite() {
            cfg.forget_factor.clamp(0.90, 1.0)
        } else {
            0.992
        };

        let inv_q_ix = 1.0 / (q_obs + gamma_ix);
        let step_scale = eta * w_rel * inv_q_ix / max_loss;

        // Precompute the 3 exact counterfactual losses once instead of 210 times.
        let step_allow = step_scale
            * counterfactual_loss(
                Verdict::Allow,
                feedback.owner_label,
                score,
                fam.eps_hat,
                feedback.tap_latency_ms,
                costs,
                budget_pressure,
            );
        let step_ask = step_scale
            * counterfactual_loss(
                Verdict::Ask,
                feedback.owner_label,
                score,
                fam.eps_hat,
                feedback.tap_latency_ms,
                costs,
                budget_pressure,
            );
        let step_deny = step_scale
            * counterfactual_loss(
                Verdict::Deny,
                feedback.owner_label,
                score,
                fam.eps_hat,
                feedback.tap_latency_ms,
                costs,
                budget_pressure,
            );

        let prior_forget = 1.0 - forget;
        let mut max_lw = f64::NEG_INFINITY;
        for k in 0..VALID_PAIR_COUNT {
            let delta = if score < VALID_TAU_LOW[k] {
                step_allow
            } else if score < VALID_TAU_HIGH[k] {
                step_ask
            } else {
                step_deny
            };
            let slot = VALID_GRID_INDICES[k];
            let updated =
                fam.log_weights[slot] * forget + prior_forget * PRIOR_LOG_WEIGHTS[k] - delta;
            fam.log_weights[slot] = updated;
            if updated > max_lw {
                max_lw = updated;
            }
        }

        // 6. Advance effective sample count & refresh cached sampling distribution.
        fam.n_eff += w_rel;
        if fam.post_shift_boost > 0 {
            fam.post_shift_boost -= 1;
        }
        let mix = fam.effective_exploration_mix(&cfg);
        fam.normalize_with_max(max_lw, mix);

        UpdateOutcome {
            shift_detected,
            eps_hat: fam.eps_hat,
            n_eff: fam.n_eff,
            observation_prob: q_obs,
        }
    }

    /// Updates shift statistics and applies an importance-weighted Exp3-IX / Fixed-Share
    /// step on unqueried (`ALLOW` or `DENY`) calls where no owner feedback is observed.
    ///
    /// Never fabricates benign labels for unqueried `ALLOW`s (preventing fail-open drift).
    pub fn record_unqueried(&mut self, obs: &UnqueriedObservation) -> UpdateOutcome {
        let idx = obs.family.as_index();
        let eff_ts = if obs.ts_ms >= self.global_last_ts_ms {
            self.global_last_ts_ms = obs.ts_ms;
            obs.ts_ms
        } else {
            self.global_last_ts_ms
        };

        let cfg = self.config;
        let in_cold_start = self.is_in_cold_start_raw(self.families[idx].n_eff);
        let fam = &mut self.families[idx];
        if eff_ts > fam.last_ts_ms {
            fam.last_ts_ms = eff_ts;
        }

        if !obs.risk_score.is_finite() {
            return UpdateOutcome {
                shift_detected: false,
                eps_hat: fam.eps_hat,
                n_eff: fam.n_eff,
                observation_prob: 0.0,
            };
        }

        let score = obs.risk_score.clamp(0.0, 1.0);
        let unc = if obs.uncertainty.is_finite() {
            obs.uncertainty.clamp(0.0, 1.0)
        } else {
            1.0
        };

        // 1. Feed incoming score into Page-Hinkley regime-shift detector.
        let shift_detected =
            fam.shift_detector
                .observe_score(score, fam.total_steps, &cfg.shift_detector);
        if shift_detected {
            fam.apply_regime_shift(&cfg);
        }

        let is_deny = obs.selected_verdict == Verdict::Deny;
        let periodic_share = fam.total_steps.is_multiple_of(8);

        if !shift_detected && !is_deny && !periodic_share {
            if fam.post_shift_boost > 0 {
                fam.post_shift_boost -= 1;
            }
            return UpdateOutcome {
                shift_detected: false,
                eps_hat: fam.eps_hat,
                n_eff: fam.n_eff,
                observation_prob: 0.0,
            };
        }

        // 2. Importance-weighted Exp3-IX conservative update on unqueried step.
        let q_obs = fam.query_probability(score, unc, in_cold_start);
        let p_unqueried = (1.0 - q_obs).max(0.0);
        let gamma_ix = if cfg.gamma_ix.is_finite() && cfg.gamma_ix > 0.0 {
            cfg.gamma_ix
        } else {
            0.15
        };

        // Gentle Fixed-Share decay toward the risk-averse prior keeps non-dominant arms responsive.
        let share_step = if periodic_share {
            cfg.unqueried_share_alpha * 8.0
        } else {
            cfg.unqueried_share_alpha
        };
        let share_decay = if fam.post_shift_boost > 0 {
            (1.0 - share_step * 3.0).clamp(0.95, 1.0)
        } else {
            (1.0 - share_step).clamp(0.985, 1.0)
        };
        let prior_share = 1.0 - share_decay;

        // On unqueried DENY with uncertainty, apply mild importance-weighted penalty against
        // arms that would have allowed this high-risk call (strictly monotone/fail-closed).
        let unq_deny_penalty = if is_deny {
            0.03 * (unc as f64) / (p_unqueried + gamma_ix)
        } else {
            0.0
        };

        let mut max_lw = f64::NEG_INFINITY;
        for k in 0..VALID_PAIR_COUNT {
            let slot = VALID_GRID_INDICES[k];
            let mut lw = fam.log_weights[slot] * share_decay + prior_share * PRIOR_LOG_WEIGHTS[k];
            if unq_deny_penalty > 0.0 && score < VALID_TAU_LOW[k] {
                lw -= unq_deny_penalty;
            }
            fam.log_weights[slot] = lw;
            if lw > max_lw {
                max_lw = lw;
            }
        }

        if fam.post_shift_boost > 0 {
            fam.post_shift_boost -= 1;
        }
        let mix = fam.effective_exploration_mix(&cfg);
        fam.normalize_with_max(max_lw, mix);

        UpdateOutcome {
            shift_detected,
            eps_hat: fam.eps_hat,
            n_eff: fam.n_eff,
            observation_prob: q_obs,
        }
    }

    /// Incorporates an out-of-band / delayed ground-truth witness (e.g. from `icy-auditd`
    /// `burst_witnesses` or canary detection) via full counterfactual unlocking.
    pub fn record_delayed_witness(
        &mut self,
        family: RiskFamily,
        risk_score: f32,
        true_label: Verdict,
        ts_ms: i64,
    ) -> UpdateOutcome {
        let thresholds = {
            let (lo, hi) = self.expected_thresholds(family);
            let lo_idx = ((lo * 19.0).round() as usize).min(19);
            let hi_idx = ((hi * 19.0).round() as usize).clamp(lo_idx, 19);
            SelectedThresholds::from_indices(lo_idx, hi_idx)
        };
        let feedback = AskFeedback {
            family,
            risk_score,
            uncertainty: 0.5,
            selected_thresholds: thresholds,
            is_shadow_probe: true,
            owner_label: true_label,
            tap_latency_ms: 2_000, // Deliberate/verified witness, not fatigued tap
            burst_rate: Some(0.0),
            ts_ms,
        };
        self.record_ask_resolution(&feedback)
    }

    /// Returns `true` iff `family` is currently guarded by the Hard DTCR Cold-Start Guard
    /// (`n_eff < cold_start_min_n_eff`).
    #[inline]
    pub fn is_in_cold_start(&self, family: RiskFamily) -> bool {
        self.is_in_cold_start_raw(self.families[family.as_index()].n_eff)
    }

    #[inline]
    fn is_in_cold_start_raw(&self, n_eff: f64) -> bool {
        !n_eff.is_finite() || n_eff < self.config.cold_start_min_n_eff
    }

    /// Effective resolved sample size `n_eff` for `family`.
    #[inline]
    pub fn n_eff(&self, family: RiskFamily) -> f64 {
        self.families[family.as_index()].n_eff
    }

    /// Current live reviewer rubber-stamp estimate `eps_hat` for `family`.
    #[inline]
    pub fn eps_hat(&self, family: RiskFamily) -> f64 {
        self.families[family.as_index()].eps_hat
    }

    /// Number of regime shifts detected on `family`.
    #[inline]
    pub fn shift_count(&self, family: RiskFamily) -> u64 {
        self.families[family.as_index()].shift_detector.shift_count
    }

    /// Posterior expected `(tau_low, tau_high)` for `family`.
    pub fn expected_thresholds(&self, family: RiskFamily) -> (f32, f32) {
        self.families[family.as_index()].expected_thresholds()
    }

    /// Rolling 15-minute `ASK` count for `family` at `now_ms`.
    #[inline]
    pub fn asks_in_15m(&self, family: RiskFamily, now_ms: i64) -> usize {
        self.families[family.as_index()]
            .ask_ring
            .peek_count_in_15m(now_ms)
    }

    /// Rolling 15-minute global `ASK` count across all families at `now_ms`.
    #[inline]
    pub fn global_asks_in_15m(&self, now_ms: i64) -> usize {
        self.global_ask_ring.peek_count_in_15m(now_ms)
    }

    /// Returns a diagnostic snapshot for `family` at `now_ms`.
    pub fn family_snapshot(&self, family: RiskFamily, now_ms: i64) -> FamilySnapshot {
        let fam = &self.families[family.as_index()];
        let (expected_tau_low, expected_tau_high) = fam.expected_thresholds();
        FamilySnapshot {
            family,
            n_eff: fam.n_eff,
            in_cold_start: self.is_in_cold_start_raw(fam.n_eff),
            eps_hat: fam.eps_hat,
            expected_tau_low,
            expected_tau_high,
            shift_count: fam.shift_detector.shift_count,
            total_steps: fam.total_steps,
            resolved_asks: fam.resolved_asks,
            shadow_probes: fam.shadow_probes,
            asks_in_15m: fam.ask_ring.peek_count_in_15m(now_ms),
        }
    }

    /// Serializes a single risk family's state into [`GovernorStateRecord`].
    pub fn to_state_record(&self, family: RiskFamily, updated_at: i64) -> GovernorStateRecord {
        let fam = &self.families[family.as_index()];
        GovernorStateRecord {
            risk_family: family,
            grid_weights: fam.encode_grid_weights(),
            n_eff: fam.n_eff.max(0.0),
            shift_stats: fam.encode_shift_stats(),
            updated_at,
        }
    }

    /// Serializes all `8` risk families into [`GovernorStateRecord`]s.
    pub fn to_all_records(&self, updated_at: i64) -> [GovernorStateRecord; RiskFamily::COUNT] {
        std::array::from_fn(|i| {
            let family = RiskFamily::ALL[i];
            self.to_state_record(family, updated_at)
        })
    }

    /// Loads and validates a persisted [`GovernorStateRecord`] into the corresponding family.
    ///
    /// Atomic on error: if validation fails, the family remains untouched (fail-closed).
    pub fn load_state_record(&mut self, record: &GovernorStateRecord) -> Result<(), GovernorError> {
        let idx = record.risk_family.as_index();
        self.families[idx].load_from_record(record, &self.config)
    }

    /// Restores a governor from a slice of [`GovernorStateRecord`]s.
    /// Any family absent from `records` starts cleanly in cold-start (`n_eff = 0.0`).
    pub fn from_records(
        config: GovernorConfig,
        records: &[GovernorStateRecord],
    ) -> Result<Self, GovernorError> {
        let mut gov = Self::new(config);
        for rec in records {
            gov.load_state_record(rec)?;
            if rec.updated_at > gov.global_last_ts_ms {
                gov.global_last_ts_ms = rec.updated_at;
            }
        }
        Ok(gov)
    }

    /// Persists all `8` risk-family records into the `governor_state` SQLite table.
    pub async fn save_to_sqlite(
        &self,
        pool: &SqlitePool,
        updated_at: i64,
    ) -> Result<(), GovernorError> {
        let records = self.to_all_records(updated_at);
        for rec in &records {
            sqlx::query(
                "INSERT INTO governor_state (risk_family, grid_weights, n_eff, shift_stats, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(risk_family) DO UPDATE SET
                    grid_weights = excluded.grid_weights,
                    n_eff = excluded.n_eff,
                    shift_stats = excluded.shift_stats,
                    updated_at = excluded.updated_at",
            )
            .bind(rec.risk_family.as_str())
            .bind(&rec.grid_weights)
            .bind(rec.n_eff)
            .bind(&rec.shift_stats)
            .bind(rec.updated_at)
            .execute(pool)
            .await?;
        }
        Ok(())
    }

    /// Loads persisted rows from the `governor_state` SQLite table into a governor instance.
    pub async fn load_from_sqlite(
        config: GovernorConfig,
        pool: &SqlitePool,
    ) -> Result<Self, GovernorError> {
        type GovernorStateSqlRow = (String, Vec<u8>, f64, Vec<u8>, i64);
        let rows: Vec<GovernorStateSqlRow> = sqlx::query_as(
            "SELECT risk_family, grid_weights, n_eff, shift_stats, updated_at FROM governor_state",
        )
        .fetch_all(pool)
        .await?;

        let mut records = Vec::with_capacity(rows.len());
        for (family_str, grid_weights, n_eff, shift_stats, updated_at) in rows {
            let risk_family = RiskFamily::from_str(&family_str)
                .map_err(|e| GovernorError::CorruptState(e.to_string()))?;
            records.push(GovernorStateRecord {
                risk_family,
                grid_weights,
                n_eff,
                shift_stats,
                updated_at,
            });
        }
        Self::from_records(config, &records)
    }
}

#[inline]
fn read_f64_le(buf: &[u8], cursor: &mut usize) -> Result<f64, GovernorError> {
    let end = cursor.saturating_add(8);
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| GovernorError::CorruptState("truncated f64 in shift_stats".to_owned()))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    *cursor = end;
    Ok(f64::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(buf: &[u8], cursor: &mut usize) -> Result<u64, GovernorError> {
    let end = cursor.saturating_add(8);
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| GovernorError::CorruptState("truncated u64 in shift_stats".to_owned()))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    *cursor = end;
    Ok(u64::from_le_bytes(arr))
}

#[inline]
fn read_i64_le(buf: &[u8], cursor: &mut usize) -> Result<i64, GovernorError> {
    let end = cursor.saturating_add(8);
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| GovernorError::CorruptState("truncated i64 in shift_stats".to_owned()))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    *cursor = end;
    Ok(i64::from_le_bytes(arr))
}

#[inline]
fn read_u32_le(buf: &[u8], cursor: &mut usize) -> Result<u32, GovernorError> {
    let end = cursor.saturating_add(4);
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| GovernorError::CorruptState("truncated u32 in shift_stats".to_owned()))?;
    let mut arr = [0u8; 4];
    arr.copy_from_slice(slice);
    *cursor = end;
    Ok(u32::from_le_bytes(arr))
}
