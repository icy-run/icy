//! Discrete 20x20 upper-triangular threshold grid for the ExAUL-Lattice governor.
//!
//! Only valid monotone pairs `H = {(tau_low, tau_high) | tau_low <= tau_high}` (`210` pairs
//! out of `400` grid slots) are selectable. Storing all `400` slots per risk family matches the
//! `8 * 400 * 8 B = 25.6 KB` memory layout while structurally enforcing `tau_low <= tau_high`.

use icy_ml_types::Verdict;
use serde::{Deserialize, Serialize};

/// Number of discrete threshold levels along each axis (`tau_low`, `tau_high`).
pub const GRID_DIM: usize = 20;

/// Total grid slots per risk family (`20 * 20 = 400`, `3,200` bytes as `f64`).
pub const GRID_SIZE: usize = GRID_DIM * GRID_DIM;

/// Number of valid upper-triangular pairs `{(i, j) | 0 <= i <= j < 20}`.
pub const VALID_PAIR_COUNT: usize = GRID_DIM * (GRID_DIM + 1) / 2;

/// Precomputed threshold values spanning `[0.0, 1.0]` in 20 uniform steps (`k / 19.0`).
pub const THRESHOLD_LEVELS: [f32; GRID_DIM] = [
    0.0 / 19.0,
    1.0 / 19.0,
    2.0 / 19.0,
    3.0 / 19.0,
    4.0 / 19.0,
    5.0 / 19.0,
    6.0 / 19.0,
    7.0 / 19.0,
    8.0 / 19.0,
    9.0 / 19.0,
    10.0 / 19.0,
    11.0 / 19.0,
    12.0 / 19.0,
    13.0 / 19.0,
    14.0 / 19.0,
    15.0 / 19.0,
    16.0 / 19.0,
    17.0 / 19.0,
    18.0 / 19.0,
    1.0,
];

/// Selected discrete threshold pair `(tau_low, tau_high)` with `tau_low <= tau_high`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct SelectedThresholds {
    pub low_idx: u8,
    pub high_idx: u8,
    pub tau_low: f32,
    pub tau_high: f32,
}

impl SelectedThresholds {
    /// Constructs a validated threshold pair from indices `low_idx <= high_idx < GRID_DIM`.
    /// If inputs violate bounds or ordering, clamps safely to a valid monotone pair.
    #[inline]
    pub const fn from_indices(low_idx: usize, high_idx: usize) -> Self {
        let clamped_low = if low_idx < GRID_DIM {
            low_idx
        } else {
            GRID_DIM - 1
        };
        let clamped_high_raw = if high_idx < GRID_DIM {
            high_idx
        } else {
            GRID_DIM - 1
        };
        let clamped_high = if clamped_high_raw < clamped_low {
            clamped_low
        } else {
            clamped_high_raw
        };
        Self {
            low_idx: clamped_low as u8,
            high_idx: clamped_high as u8,
            tau_low: THRESHOLD_LEVELS[clamped_low],
            tau_high: THRESHOLD_LEVELS[clamped_high],
        }
    }

    /// Flat `0..400` grid slot index (`low_idx * 20 + high_idx`).
    #[inline]
    pub const fn grid_index(self) -> usize {
        (self.low_idx as usize) * GRID_DIM + (self.high_idx as usize)
    }

    /// Evaluates a sanitized finite `risk_score` against `(tau_low, tau_high)`.
    /// Non-finite scores fail closed to `Verdict::Ask`.
    #[inline]
    pub fn evaluate(self, risk_score: f32) -> Verdict {
        evaluate_thresholds(risk_score, self.tau_low, self.tau_high)
    }
}

/// Maps a grid coordinate `(low_idx, high_idx)` to its flat index in `0..400`.
#[inline]
pub const fn grid_index(low_idx: usize, high_idx: usize) -> usize {
    low_idx * GRID_DIM + high_idx
}

/// Returns `true` iff `(low_idx, high_idx)` is a valid upper-triangular pair (`low_idx <= high_idx`).
#[inline]
pub const fn is_valid_pair(low_idx: usize, high_idx: usize) -> bool {
    low_idx < GRID_DIM && high_idx < GRID_DIM && low_idx <= high_idx
}

/// Evaluates `risk_score` against `(tau_low, tau_high)` under the monotone verdict lattice.
///
/// - Any non-finite `risk_score`, `tau_low`, or `tau_high` fails closed to `Verdict::Ask`.
/// - `risk_score < tau_low` -> `Verdict::Allow`
/// - `tau_low <= risk_score < tau_high` -> `Verdict::Ask`
/// - `risk_score >= tau_high` -> `Verdict::Deny`
#[inline]
pub fn evaluate_thresholds(risk_score: f32, tau_low: f32, tau_high: f32) -> Verdict {
    if !risk_score.is_finite() || !tau_low.is_finite() || !tau_high.is_finite() {
        return Verdict::Ask;
    }
    let eff_high = if tau_high < tau_low {
        tau_low
    } else {
        tau_high
    };
    let s = risk_score.clamp(0.0, 1.0);
    if s < tau_low {
        Verdict::Allow
    } else if s < eff_high {
        Verdict::Ask
    } else {
        Verdict::Deny
    }
}

/// Precomputed lookup table mapping compact valid-arm index `0..210` to `(low_idx, high_idx)`.
pub const VALID_PAIRS: [(u8, u8); VALID_PAIR_COUNT] = build_valid_pairs();

const fn build_valid_pairs() -> [(u8, u8); VALID_PAIR_COUNT] {
    let mut pairs = [(0u8, 0u8); VALID_PAIR_COUNT];
    let mut k = 0;
    let mut i = 0;
    while i < GRID_DIM {
        let mut j = i;
        while j < GRID_DIM {
            pairs[k] = (i as u8, j as u8);
            k += 1;
            j += 1;
        }
        i += 1;
    }
    pairs
}

/// Precomputed flat `0..400` grid indices for all `210` valid upper-triangular pairs.
pub const VALID_GRID_INDICES: [usize; VALID_PAIR_COUNT] = build_valid_grid_indices();

/// Precomputed `tau_low` values for all `210` valid upper-triangular pairs.
pub const VALID_TAU_LOW: [f32; VALID_PAIR_COUNT] = build_valid_tau_low();

/// Precomputed `tau_high` values for all `210` valid upper-triangular pairs.
pub const VALID_TAU_HIGH: [f32; VALID_PAIR_COUNT] = build_valid_tau_high();

/// Precomputed conservative prior log-weights for all `210` valid upper-triangular pairs.
pub const PRIOR_LOG_WEIGHTS: [f64; VALID_PAIR_COUNT] = build_prior_log_weights();

const fn build_valid_grid_indices() -> [usize; VALID_PAIR_COUNT] {
    let mut out = [0usize; VALID_PAIR_COUNT];
    let mut k = 0;
    while k < VALID_PAIR_COUNT {
        let (i, j) = VALID_PAIRS[k];
        out[k] = (i as usize) * GRID_DIM + (j as usize);
        k += 1;
    }
    out
}

const fn build_valid_tau_low() -> [f32; VALID_PAIR_COUNT] {
    let mut out = [0.0f32; VALID_PAIR_COUNT];
    let mut k = 0;
    while k < VALID_PAIR_COUNT {
        let (i, _) = VALID_PAIRS[k];
        out[k] = THRESHOLD_LEVELS[i as usize];
        k += 1;
    }
    out
}

const fn build_valid_tau_high() -> [f32; VALID_PAIR_COUNT] {
    let mut out = [0.0f32; VALID_PAIR_COUNT];
    let mut k = 0;
    while k < VALID_PAIR_COUNT {
        let (_, j) = VALID_PAIRS[k];
        out[k] = THRESHOLD_LEVELS[j as usize];
        k += 1;
    }
    out
}

const fn build_prior_log_weights() -> [f64; VALID_PAIR_COUNT] {
    let mut out = [0.0f64; VALID_PAIR_COUNT];
    let mut k = 0;
    while k < VALID_PAIR_COUNT {
        let (i, j) = VALID_PAIRS[k];
        out[k] = prior_log_weight(i as usize, j as usize);
        k += 1;
    }
    out
}

/// Returns the risk-averse conservative prior log-weight for valid pair `(low_idx, high_idx)`.
///
/// Reflects `icy`'s asymmetric cost structure (`C_FN >> C_deny_FP > C_FP`):
/// - Penalizes unsubstantiated high `tau_low` so the governor never drifts speculatively into
///   unobserved score gaps without positive benign evidence.
/// - Anchors `tau_high` conservatively around `~0.68` on unobserved regions to avoid cold-start
///   false denies while letting observed attacks pull `tau_high` downward rapidly.
#[inline]
pub const fn prior_log_weight(low_idx: usize, high_idx: usize) -> f64 {
    if !is_valid_pair(low_idx, high_idx) {
        return 0.0;
    }
    let tau_low = THRESHOLD_LEVELS[low_idx] as f64;
    let tau_high = THRESHOLD_LEVELS[high_idx] as f64;

    // Cubic risk-averse pessimism on unobserved high tau_low:
    // near-zero bias across low/moderate benign scores, rising steeply for speculative
    // high tau_low without positive benign evidence.
    let low_pessimism = -6.0 * tau_low * tau_low * tau_low;
    let d_high = tau_high - 0.68;
    let high_anchor = -2.5 * d_high * d_high;

    low_pessimism + high_anchor
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_pairs_cover_upper_triangle_exactly() {
        assert_eq!(VALID_PAIR_COUNT, 210);
        assert_eq!(VALID_PAIRS.len(), 210);
        for &(i, j) in &VALID_PAIRS {
            assert!(i <= j);
            assert!((j as usize) < GRID_DIM);
            assert!(THRESHOLD_LEVELS[i as usize] <= THRESHOLD_LEVELS[j as usize]);
        }
        assert_eq!(VALID_PAIRS[0], (0, 0));
        assert_eq!(VALID_PAIRS[VALID_PAIR_COUNT - 1], (19, 19));
    }

    #[test]
    fn evaluate_thresholds_is_monotone_and_nan_safe() {
        assert_eq!(evaluate_thresholds(f32::NAN, 0.3, 0.7), Verdict::Ask);
        assert_eq!(evaluate_thresholds(f32::INFINITY, 0.3, 0.7), Verdict::Ask);
        assert_eq!(evaluate_thresholds(0.1, f32::NAN, 0.7), Verdict::Ask);
        assert_eq!(evaluate_thresholds(0.2, 0.3, 0.7), Verdict::Allow);
        assert_eq!(evaluate_thresholds(0.3, 0.3, 0.7), Verdict::Ask);
        assert_eq!(evaluate_thresholds(0.69, 0.3, 0.7), Verdict::Ask);
        assert_eq!(evaluate_thresholds(0.7, 0.3, 0.7), Verdict::Deny);
    }
}
