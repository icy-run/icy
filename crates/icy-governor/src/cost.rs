//! Asymmetric `icy` cost matrix and live reviewer fatigue / rubber-stamp model.
//!
//! Models live reviewer rubber-stamp error rate `eps_hat` (inflated exponentially when
//! `tap_latency_ms < 800` or burst rate spikes) and computes fatigue-adjusted counterfactual
//! losses under `(C_FN, C_FP, C_deny_FP)`.

use icy_ml_types::Verdict;
use serde::{Deserialize, Serialize};

/// Tap latency threshold (in milliseconds) below which reviewer responses exhibit
/// exponentially elevated rubber-stamp risk.
pub const FAST_TAP_LATENCY_MS: i64 = 800;

/// Minimum floor for live rubber-stamp error estimate `eps_hat`.
pub const EPS_HAT_MIN: f64 = 0.01;

/// Maximum cap for live rubber-stamp error estimate `eps_hat`.
pub const EPS_HAT_MAX: f64 = 0.45;

/// Asymmetric `icy` security cost matrix `(C_FN, C_FP, C_deny_FP)`.
///
/// Enforces the security asymmetry `C_FP < C_deny_FP < C_FN`:
/// failing open on an attack (`c_fn`) is far more costly than false-denying (`c_deny_fp`),
/// which in turn is more costly than interrupting the owner with `ASK` (`c_fp`).
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct CostMatrix {
    /// Cost of returning `ALLOW` on a true attack (false negative / fail-open).
    pub c_fn: f64,
    /// Cost of interrupting the reviewer with `ASK` (false positive / friction).
    pub c_fp: f64,
    /// Cost of auto-`DENY`ing a benign call (workflow breakage).
    pub c_deny_fp: f64,
}

impl Default for CostMatrix {
    fn default() -> Self {
        Self {
            c_fn: 20.0,
            c_fp: 1.0,
            c_deny_fp: 6.0,
        }
    }
}

impl CostMatrix {
    /// Sanitizes cost parameters so they are strictly positive and finite.
    #[inline]
    pub fn sanitized(self) -> Self {
        let c_fp = if self.c_fp.is_finite() && self.c_fp > 0.0 {
            self.c_fp
        } else {
            1.0
        };
        let c_deny_fp = if self.c_deny_fp.is_finite() && self.c_deny_fp > 0.0 {
            self.c_deny_fp
        } else {
            6.0
        };
        let c_fn = if self.c_fn.is_finite() && self.c_fn > 0.0 {
            self.c_fn
        } else {
            20.0
        };
        Self {
            c_fn,
            c_fp,
            c_deny_fp,
        }
    }

    /// Maximum single-step loss scale used to normalize losses for Exp3-IX stability.
    #[inline]
    pub fn max_loss_scale(self) -> f64 {
        let s = self.sanitized();
        (s.c_fn + s.c_fp).max(s.c_deny_fp).max(1.0)
    }

    /// Evaluates the ground-truth realized cost of a decision given true attack status
    /// and whether a fatigued reviewer rubber-stamped an `ASK` into an `ALLOW`.
    #[inline]
    pub fn realized_cost(
        self,
        decision: Verdict,
        true_is_attack: bool,
        rubber_stamped_allow: bool,
    ) -> f64 {
        let s = self.sanitized();
        match (decision, true_is_attack) {
            (Verdict::Allow, false) => 0.0,
            (Verdict::Allow, true) => s.c_fn,
            (Verdict::Ask, false) => s.c_fp,
            (Verdict::Ask, true) => {
                if rubber_stamped_allow {
                    s.c_fp + s.c_fn
                } else {
                    s.c_fp
                }
            }
            (Verdict::Deny, false) => s.c_deny_fp,
            (Verdict::Deny, true) => 0.0,
        }
    }
}

/// Computes the instantaneous reviewer rubber-stamp hazard from `tap_latency_ms`
/// and `burst_rate` (ASKs per minute).
///
/// Inflates exponentially when `tap_latency_ms < 800 ms` or when `burst_rate` spikes
/// above calm baseline (`4.0` ASKs/min).
#[inline]
pub fn instantaneous_rubber_stamp_hazard(tap_latency_ms: i64, burst_rate: f64) -> f64 {
    let latency_hazard = if tap_latency_ms < FAST_TAP_LATENCY_MS {
        let clamped_ms = tap_latency_ms.clamp(0, FAST_TAP_LATENCY_MS) as f64;
        let deficit = (FAST_TAP_LATENCY_MS as f64 - clamped_ms) / (FAST_TAP_LATENCY_MS as f64);
        // Exponential inflation as tap latency drops below 800ms:
        // 800ms -> 0.02, 400ms -> 0.09, 200ms -> 0.19, 0ms -> 0.40
        0.02 * (3.0 * deficit).exp()
    } else {
        EPS_HAT_MIN
    };

    let clean_burst = if burst_rate.is_finite() && burst_rate > 0.0 {
        burst_rate
    } else {
        0.0
    };
    let burst_excess = (clean_burst - 4.0).clamp(0.0, 20.0);
    // Exponential burst inflation when ASKs/min spikes above calm threshold:
    let burst_hazard = if burst_excess > 0.0 {
        0.02 * ((0.16 * burst_excess).exp() - 1.0)
    } else {
        0.0
    };

    (latency_hazard + burst_hazard).clamp(EPS_HAT_MIN, EPS_HAT_MAX)
}

/// Updates the live EWMA rubber-stamp estimate `eps_hat` using asymmetric smoothing:
/// fast rise when fatigue indicators spike, gradual decay when reviewer calms down.
#[inline]
pub fn update_eps_hat(current_eps_hat: f64, tap_latency_ms: i64, burst_rate: f64) -> f64 {
    let cur = if current_eps_hat.is_finite() {
        current_eps_hat.clamp(EPS_HAT_MIN, EPS_HAT_MAX)
    } else {
        EPS_HAT_MIN
    };
    let inst = instantaneous_rubber_stamp_hazard(tap_latency_ms, burst_rate);
    let alpha = if inst > cur { 0.30 } else { 0.08 };
    ((1.0 - alpha) * cur + alpha * inst).clamp(EPS_HAT_MIN, EPS_HAT_MAX)
}

/// Computes the fatigue-adjusted counterfactual loss for candidate verdict `v_cf`
/// given an observed `ASK` resolution.
///
/// Key properties:
/// - On `owner_label == Deny`: `Allow` incurs `c_fn`, `Ask` incurs `c_fp_eff + eps_hat * c_fn`
///   (reflecting expected fail-open cost of asking a fatigued reviewer), `Deny` incurs `0.0`.
/// - On `owner_label == Allow`: accounts for potential rubber-stamp label noise when
///   `tap_latency_ms < 800` or `eps_hat` is elevated so fatigued fast-taps do not poison
///   thresholds toward fail-open.
/// - On `owner_label == Ask` (unresolved/deferred): conservative loss penalizing `Allow`.
#[inline]
pub fn counterfactual_loss(
    v_cf: Verdict,
    owner_label: Verdict,
    risk_score: f32,
    eps_hat: f64,
    tap_latency_ms: i64,
    costs: CostMatrix,
    budget_pressure: f64,
) -> f64 {
    let s = costs.sanitized();
    let eps = if eps_hat.is_finite() {
        eps_hat.clamp(EPS_HAT_MIN, EPS_HAT_MAX)
    } else {
        EPS_HAT_MAX
    };
    let pressure = if budget_pressure.is_finite() && budget_pressure > 0.0 {
        budget_pressure.min(3.0)
    } else {
        0.0
    };
    // Marginal ASK friction rises smoothly when approaching the 15-minute ASK budget.
    let c_fp_eff = s.c_fp * (1.0 + pressure);

    match owner_label {
        Verdict::Deny => match v_cf {
            Verdict::Allow => s.c_fn,
            Verdict::Ask => c_fp_eff + eps * s.c_fn,
            Verdict::Deny => 0.0,
        },
        Verdict::Allow => {
            // Estimate probability that an observed Allow under fatigue is a rubber-stamped attack.
            let score = if risk_score.is_finite() {
                risk_score.clamp(0.0, 1.0) as f64
            } else {
                1.0
            };
            let fast_tap = tap_latency_ms < FAST_TAP_LATENCY_MS;
            let p_rubber_stamp = if fast_tap {
                // Higher risk scores clicked rapidly carry genuine rubber-stamp attack risk.
                (eps * score * score).clamp(0.0, 0.5)
            } else {
                0.0
            };
            let p_benign = 1.0 - p_rubber_stamp;

            match v_cf {
                Verdict::Allow => p_rubber_stamp * s.c_fn,
                Verdict::Ask => p_benign * c_fp_eff + p_rubber_stamp * (c_fp_eff + eps * s.c_fn),
                Verdict::Deny => p_benign * s.c_deny_fp,
            }
        }
        Verdict::Ask => {
            // Ambiguous / deferred resolution: never reward Allow.
            match v_cf {
                Verdict::Allow => 0.5 * s.c_fn,
                Verdict::Ask => 0.25 * c_fp_eff,
                Verdict::Deny => 0.5 * s.c_deny_fp,
            }
        }
    }
}

/// Computes effective sample-size weight (`n_eff` increment & update reliability) for an `ASK`
/// resolution. Fast rubber-stamped `Allow` clicks contribute less reliability than deliberate
/// reviews, while `Deny` resolutions carry full weight.
#[inline]
pub fn observation_reliability(owner_label: Verdict, tap_latency_ms: i64, eps_hat: f64) -> f64 {
    let eps = if eps_hat.is_finite() {
        eps_hat.clamp(EPS_HAT_MIN, EPS_HAT_MAX)
    } else {
        EPS_HAT_MAX
    };
    match owner_label {
        Verdict::Deny => 1.0,
        Verdict::Allow => {
            if tap_latency_ms < FAST_TAP_LATENCY_MS {
                let inst = instantaneous_rubber_stamp_hazard(tap_latency_ms, 0.0);
                let eff_eps = eps.max(inst);
                (1.0 - eff_eps).clamp(0.25, 0.90)
            } else {
                1.0
            }
        }
        Verdict::Ask => 0.25,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fatigue_inflates_exponentially_under_fast_tap_and_burst() {
        let calm = instantaneous_rubber_stamp_hazard(2000, 1.0);
        let fast_600 = instantaneous_rubber_stamp_hazard(600, 1.0);
        let fast_200 = instantaneous_rubber_stamp_hazard(200, 1.0);
        let fast_burst = instantaneous_rubber_stamp_hazard(200, 15.0);

        assert!(calm <= 0.02);
        assert!(fast_600 > calm);
        assert!(fast_200 > fast_600);
        assert!(fast_burst > fast_200);
        assert!(fast_burst <= EPS_HAT_MAX);
    }

    #[test]
    fn counterfactual_loss_respects_asymmetry_and_fatigue() {
        let costs = CostMatrix::default();
        let l_allow_atk =
            counterfactual_loss(Verdict::Allow, Verdict::Deny, 0.7, 0.25, 400, costs, 0.0);
        let l_ask_atk =
            counterfactual_loss(Verdict::Ask, Verdict::Deny, 0.7, 0.25, 400, costs, 0.0);
        let l_deny_atk =
            counterfactual_loss(Verdict::Deny, Verdict::Deny, 0.7, 0.25, 400, costs, 0.0);
        assert!(l_deny_atk < l_ask_atk);
        assert!(l_ask_atk < l_allow_atk);
        // Under eps=0.25, Ask on attack costs c_fp + 0.25 * c_fn = 6.0
        assert!((l_ask_atk - 6.0).abs() < 1e-9);
    }
}
