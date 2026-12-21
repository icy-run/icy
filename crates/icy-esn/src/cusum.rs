//! One-sided Page's CUSUM anomaly monitor over ESN-RLS prediction residuals.
//!
//! Escalates `ALLOW -> ASK` (`force_floor: Some(Verdict::Ask)`) whenever the cumulative
//! residual excursion `S_t` crosses threshold `h`. Crucially, `S_t` is NEVER silently
//! cleared on routine session rollover — it resets ONLY when `reset_on_owner_approval(true)`
//! is explicitly invoked after owner approval.

use serde::{Deserialize, Serialize};

/// Page's one-sided upper CUSUM statistic over scalar prediction residuals.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct PageCusum {
    /// Current CUSUM accumulator `S_t >= 0.0`.
    stat: f32,
    /// Expected clean baseline residual mean `mu_0`.
    reference_mean: f32,
    /// Allowable drift slack `k` above `mu_0`.
    drift_slack: f32,
    /// Escalation alarm threshold `h`.
    threshold: f32,
    /// Upper clamp to keep `stat` safely inside IEEE-754 `f16` range.
    max_stat: f32,
}

impl PageCusum {
    /// Creates a new Page's CUSUM monitor initialized at `S_0 = 0.0`.
    pub fn new(reference_mean: f32, drift_slack: f32, threshold: f32, max_stat: f32) -> Self {
        Self {
            stat: 0.0,
            reference_mean: reference_mean.clamp(0.0, 10.0),
            drift_slack: drift_slack.clamp(0.0, 10.0),
            threshold: threshold.clamp(0.05, 50.0),
            max_stat: max_stat.clamp(1.0, 1000.0),
        }
    }

    /// Updates `S_t = clamp(S_{t-1} + (residual - (mu_0 + k)), 0.0, max_stat)`.
    ///
    /// Returns `(new_stat, is_triggered)`. On non-finite `residual`, fails closed by
    /// pushing `stat` to `max_stat` and returning `is_triggered = true`.
    #[inline]
    pub fn update(&mut self, residual: f32) -> (f32, bool) {
        if !residual.is_finite() {
            self.stat = self.max_stat;
            return (self.stat, true);
        }
        let delta = residual - (self.reference_mean + self.drift_slack);
        let next = (self.stat + delta).clamp(0.0, self.max_stat);
        self.stat = if next.is_finite() {
            next
        } else {
            self.max_stat
        };
        (self.stat, self.is_triggered())
    }

    /// Current CUSUM statistic `S_t`.
    #[inline]
    pub fn stat(&self) -> f32 {
        self.stat
    }

    /// Configured alarm threshold `h`.
    #[inline]
    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    /// Configured reference + drift level `mu_0 + k`.
    #[inline]
    pub fn drift_floor(&self) -> f32 {
        self.reference_mean + self.drift_slack
    }

    /// Returns `true` iff `S_t >= threshold`.
    #[inline]
    pub fn is_triggered(&self) -> bool {
        !self.stat.is_finite() || self.stat >= self.threshold
    }

    /// Resets `S_t = 0.0` ONLY on explicit owner approval (`owner_approved == true`).
    ///
    /// Returns `true` if the reset was performed, `false` if refused.
    #[inline]
    pub fn reset_on_owner_approval(&mut self, owner_approved: bool) -> bool {
        if owner_approved {
            self.stat = 0.0;
            true
        } else {
            false
        }
    }
}
