//! Lightweight zero-allocation Page-Hinkley regime-shift detector per risk family.
//!
//! Monitors both:
//! 1. Two-sided shifts in incoming `risk_score` distribution (catching workflow drift such as
//!    benign scores shifting upward or attack scores shifting downward).
//! 2. One-sided upward spikes in realized counterfactual loss (catching newly failing thresholds).

/// Binary magic header for serialized `shift_stats` blobs (`Icy Governor Stats v1`).
pub const SHIFT_STATS_MAGIC: [u8; 4] = *b"IGS1";

/// Exact encoded byte size of `ShiftStatsBlob` (`144` bytes per risk family).
pub const SHIFT_STATS_BYTES: usize = 144;

/// Configuration for the per-family Page-Hinkley regime-shift detector.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ShiftDetectorConfig {
    /// Minimum observations since last reset before a score shift can fire.
    pub min_samples: u64,
    /// Allowed gradual drift tolerance `delta` on risk scores.
    pub score_delta: f64,
    /// Cumulative deviation threshold `lambda` for two-sided score shift.
    pub score_lambda: f64,
    /// Allowed gradual drift tolerance `delta` on normalized realized loss.
    pub loss_delta: f64,
    /// Cumulative deviation threshold `lambda` for upward loss spike.
    pub loss_lambda: f64,
}

impl Default for ShiftDetectorConfig {
    fn default() -> Self {
        Self {
            min_samples: 25,
            score_delta: 0.035,
            score_lambda: 3.2,
            loss_delta: 0.04,
            loss_lambda: 2.2,
        }
    }
}

/// Two-sided Page-Hinkley accumulator for incoming `risk_score` streams.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TwoSidedPageHinkley {
    pub count: u64,
    pub mean: f64,
    pub sum_pos: f64,
    pub min_pos: f64,
    pub sum_neg: f64,
    pub min_neg: f64,
}

impl TwoSidedPageHinkley {
    /// Feeds one finite observation `x` and returns `true` if a regime shift is detected.
    #[inline]
    pub fn update(&mut self, x: f64, min_samples: u64, delta: f64, lambda: f64) -> bool {
        if !x.is_finite() {
            return false;
        }
        self.count = self.count.saturating_add(1);
        let n = self.count as f64;
        self.mean += (x - self.mean) / n;

        self.sum_pos += (x - self.mean) - delta;
        if self.sum_pos < self.min_pos {
            self.min_pos = self.sum_pos;
        }

        self.sum_neg += (self.mean - x) - delta;
        if self.sum_neg < self.min_neg {
            self.min_neg = self.sum_neg;
        }

        if self.count < min_samples {
            return false;
        }
        let ph_up = self.sum_pos - self.min_pos;
        let ph_down = self.sum_neg - self.min_neg;
        ph_up > lambda || ph_down > lambda
    }

    #[inline]
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    #[inline]
    pub fn is_finite(&self) -> bool {
        self.mean.is_finite()
            && self.sum_pos.is_finite()
            && self.min_pos.is_finite()
            && self.sum_neg.is_finite()
            && self.min_neg.is_finite()
    }
}

/// One-sided upward Page-Hinkley accumulator for realized loss surprise spikes.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct OneSidedPageHinkley {
    pub count: u64,
    pub mean: f64,
    pub sum_pos: f64,
    pub min_pos: f64,
}

impl OneSidedPageHinkley {
    /// Feeds one finite normalized loss value and returns `true` on upward shift.
    #[inline]
    pub fn update(&mut self, loss: f64, min_samples: u64, delta: f64, lambda: f64) -> bool {
        if !loss.is_finite() {
            return false;
        }
        self.count = self.count.saturating_add(1);
        let n = self.count as f64;
        self.mean += (loss - self.mean) / n;

        self.sum_pos += (loss - self.mean) - delta;
        if self.sum_pos < self.min_pos {
            self.min_pos = self.sum_pos;
        }

        if self.count < min_samples {
            return false;
        }
        (self.sum_pos - self.min_pos) > lambda
    }

    #[inline]
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    #[inline]
    pub fn is_finite(&self) -> bool {
        self.mean.is_finite() && self.sum_pos.is_finite() && self.min_pos.is_finite()
    }
}

/// Combined per-family regime-shift detector state.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RegimeShiftDetector {
    pub score_ph: TwoSidedPageHinkley,
    pub loss_ph: OneSidedPageHinkley,
    pub shift_count: u64,
    pub last_shift_step: u64,
}

impl RegimeShiftDetector {
    /// Observes a raw `risk_score`. Returns `true` if a score distribution shift fired.
    #[inline]
    pub fn observe_score(&mut self, score: f32, step: u64, cfg: &ShiftDetectorConfig) -> bool {
        if !score.is_finite() {
            return false;
        }
        let s = score.clamp(0.0, 1.0) as f64;
        if self
            .score_ph
            .update(s, cfg.min_samples, cfg.score_delta, cfg.score_lambda)
        {
            self.on_shift(step);
            true
        } else {
            false
        }
    }

    /// Observes a normalized realized loss from a resolved `ASK`. Returns `true` if a
    /// loss regime shift fired.
    #[inline]
    pub fn observe_loss(&mut self, norm_loss: f64, step: u64, cfg: &ShiftDetectorConfig) -> bool {
        if !norm_loss.is_finite() {
            return false;
        }
        let min_loss_samples = (cfg.min_samples / 2).max(10);
        if self
            .loss_ph
            .update(norm_loss, min_loss_samples, cfg.loss_delta, cfg.loss_lambda)
        {
            self.on_shift(step);
            true
        } else {
            false
        }
    }

    #[inline]
    fn on_shift(&mut self, step: u64) {
        self.shift_count = self.shift_count.saturating_add(1);
        self.last_shift_step = step;
        self.score_ph.reset();
        self.loss_ph.reset();
    }

    #[inline]
    pub fn is_finite(&self) -> bool {
        self.score_ph.is_finite() && self.loss_ph.is_finite()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_hinkley_detects_step_shift_in_score_stream() {
        let cfg = ShiftDetectorConfig::default();
        let mut det = RegimeShiftDetector::default();

        // 100 stationary samples around 0.20
        for step in 0..100u64 {
            let s = 0.18 + ((step % 5) as f32) * 0.01;
            assert!(!det.observe_score(s, step, &cfg));
        }
        assert_eq!(det.shift_count, 0);

        // Regime shift: scores jump to ~0.48
        let mut detected = false;
        for step in 100..160u64 {
            let s = 0.46 + ((step % 5) as f32) * 0.01;
            if det.observe_score(s, step, &cfg) {
                detected = true;
                break;
            }
        }
        assert!(detected, "Page-Hinkley should detect upward mean shift");
        assert_eq!(det.shift_count, 1);
    }
}
