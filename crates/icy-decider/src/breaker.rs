//! Consecutive-failure circuit breaker for semantic model providers.
//!
//! Trips on consecutive provider errors/timeouts, retains local deterministic verdicts
//! (never downgrading `ring0.compose(pdp)`), fails closed to at least `Ask` when configured
//! (default: enabled), and emits `session_pause_recommended = true`.

use std::time::{Duration, Instant};

use icy_types::Verdict;

use crate::DeciderError;

/// Default number of consecutive provider errors/timeouts before opening the circuit.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default cooldown period before probing a half-open recovery request.
pub const DEFAULT_COOLDOWN_SECS: u64 = 30;

/// Configuration for the consecutive-failure circuit breaker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures required to trip the breaker (`>= 1`).
    pub failure_threshold: u32,
    /// Time the circuit stays open before allowing a single half-open probe.
    pub cooldown: Duration,
    /// When `true` (default, fail-closed per Section 1.2), provider errors/open circuit
    /// escalate the decider contribution to `fail_closed_verdict` (`>= Verdict::Ask`).
    /// When `false`, the decider retains the local deterministic verdict `ring0.compose(pdp)`
    /// without downgrading while still emitting `session_pause_recommended = true`.
    pub fail_closed_on_error: bool,
    /// Fail-closed verdict contributed when `fail_closed_on_error` is `true` (must be `>= Ask`).
    pub fail_closed_verdict: Verdict,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            cooldown: Duration::from_secs(DEFAULT_COOLDOWN_SECS),
            fail_closed_on_error: true,
            fail_closed_verdict: Verdict::Ask,
        }
    }
}

impl CircuitBreakerConfig {
    /// Validates circuit breaker configuration fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        if self.failure_threshold == 0 {
            return Err(DeciderError::InvalidConfig(
                "circuit breaker failure_threshold must be >= 1".to_owned(),
            ));
        }
        if self.fail_closed_on_error && self.fail_closed_verdict < Verdict::Ask {
            return Err(DeciderError::InvalidConfig(
                "fail_closed_verdict must be Ask or Deny when fail_closed_on_error is true"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Computes the decider's degraded verdict contribution during an error or open circuit.
    #[must_use]
    pub fn degraded_decider_verdict(&self) -> Verdict {
        if self.fail_closed_on_error {
            self.fail_closed_verdict.max(Verdict::Ask)
        } else {
            Verdict::Allow
        }
    }
}

/// Runtime state of the circuit breaker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    /// Normal operation; requests pass through to the model provider.
    Closed { consecutive_failures: u32 },
    /// Tripped; provider requests are short-circuited until `cooldown` elapses.
    Open {
        opened_at: Instant,
        consecutive_failures: u32,
    },
    /// Cooldown elapsed; a single probe request is permitted to test recovery.
    HalfOpen {
        consecutive_failures: u32,
        probe_in_flight: bool,
    },
}

/// Snapshot reported on a provider failure or short-circuit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerTripInfo {
    /// True if the circuit is currently open or rejecting concurrent traffic during half-open probing.
    pub is_open: bool,
    /// Current count of consecutive failures.
    pub consecutive_failures: u32,
    /// True when downstream approval/gateway layers should auto-pause the session.
    pub session_pause_recommended: bool,
}

/// Consecutive-failure circuit breaker state machine.
#[derive(Clone, Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: BreakerState,
}

impl CircuitBreaker {
    /// Creates a new closed circuit breaker with validated config.
    pub fn new(config: CircuitBreakerConfig) -> Result<Self, DeciderError> {
        config.validate()?;
        Ok(Self {
            config,
            state: BreakerState::Closed {
                consecutive_failures: 0,
            },
        })
    }

    /// Returns the immutable configuration.
    #[must_use]
    pub fn config(&self) -> &CircuitBreakerConfig {
        &self.config
    }

    /// Returns the current breaker state.
    #[must_use]
    pub fn state(&self) -> BreakerState {
        self.state
    }

    /// Returns `true` if a provider call should proceed at `now`.
    ///
    /// Transitions `Open -> HalfOpen { probe_in_flight: true }` once `cooldown` has elapsed.
    /// Rejects concurrent callers while a single `HalfOpen` probe is already in flight.
    pub fn allow_request_at(&mut self, now: Instant) -> bool {
        match self.state {
            BreakerState::Closed { .. } => true,
            BreakerState::HalfOpen {
                consecutive_failures,
                probe_in_flight,
            } => {
                if probe_in_flight {
                    false
                } else {
                    self.state = BreakerState::HalfOpen {
                        consecutive_failures,
                        probe_in_flight: true,
                    };
                    true
                }
            }
            BreakerState::Open {
                opened_at,
                consecutive_failures,
            } => {
                if now.saturating_duration_since(opened_at) >= self.config.cooldown {
                    self.state = BreakerState::HalfOpen {
                        consecutive_failures,
                        probe_in_flight: true,
                    };
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Convenience wrapper around [`Self::allow_request_at`] using `Instant::now()`.
    pub fn allow_request(&mut self) -> bool {
        self.allow_request_at(Instant::now())
    }

    /// Records a successful provider call and resets the breaker to `Closed`.
    pub fn record_success(&mut self) {
        self.state = BreakerState::Closed {
            consecutive_failures: 0,
        };
    }

    /// Records a provider failure (error/timeout/schema failure) at `now`.
    ///
    /// Opens the circuit once consecutive failures reach `failure_threshold` (or immediately
    /// if a `HalfOpen` probe fails) and recommends pausing the session.
    pub fn record_failure_at(&mut self, now: Instant) -> BreakerTripInfo {
        let next_failures = match self.state {
            BreakerState::Closed {
                consecutive_failures,
            }
            | BreakerState::Open {
                consecutive_failures,
                ..
            }
            | BreakerState::HalfOpen {
                consecutive_failures,
                ..
            } => consecutive_failures.saturating_add(1),
        };

        let should_open = matches!(
            self.state,
            BreakerState::HalfOpen { .. } | BreakerState::Open { .. }
        ) || next_failures >= self.config.failure_threshold;

        if should_open {
            self.state = BreakerState::Open {
                opened_at: now,
                consecutive_failures: next_failures,
            };
            BreakerTripInfo {
                is_open: true,
                consecutive_failures: next_failures,
                session_pause_recommended: true,
            }
        } else {
            self.state = BreakerState::Closed {
                consecutive_failures: next_failures,
            };
            BreakerTripInfo {
                is_open: false,
                consecutive_failures: next_failures,
                session_pause_recommended: false,
            }
        }
    }

    /// Convenience wrapper around [`Self::record_failure_at`] using `Instant::now()`.
    pub fn record_failure(&mut self) -> BreakerTripInfo {
        self.record_failure_at(Instant::now())
    }

    /// Returns trip info when a request is short-circuited by an open circuit or in-flight half-open probe.
    #[must_use]
    pub fn open_trip_info(&self) -> BreakerTripInfo {
        let consecutive_failures = match self.state {
            BreakerState::Closed {
                consecutive_failures,
            }
            | BreakerState::Open {
                consecutive_failures,
                ..
            }
            | BreakerState::HalfOpen {
                consecutive_failures,
                ..
            } => consecutive_failures,
        };
        let blocked = matches!(
            self.state,
            BreakerState::Open { .. }
                | BreakerState::HalfOpen {
                    probe_in_flight: true,
                    ..
                }
        );
        BreakerTripInfo {
            is_open: blocked,
            consecutive_failures,
            session_pause_recommended: blocked,
        }
    }

    /// Computes the monotone final verdict under degraded/open-circuit conditions.
    ///
    /// Strictly satisfies `result >= local_verdict` (`ring0.compose(pdp)`).
    #[must_use]
    pub fn degraded_final_verdict(&self, local_verdict: Verdict) -> Verdict {
        local_verdict.compose(self.config.degraded_decider_verdict())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaker_trips_after_threshold_and_recovers_after_cooldown() {
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(10),
            fail_closed_on_error: true,
            fail_closed_verdict: Verdict::Ask,
        })
        .unwrap();

        let t0 = Instant::now();
        assert!(breaker.allow_request_at(t0));

        let f1 = breaker.record_failure_at(t0);
        assert!(!f1.is_open);
        assert!(!f1.session_pause_recommended);

        let f2 = breaker.record_failure_at(t0 + Duration::from_secs(1));
        assert!(f2.is_open);
        assert!(f2.session_pause_recommended);
        assert!(!breaker.allow_request_at(t0 + Duration::from_secs(5)));

        // After cooldown elapses, exactly one probe is allowed; concurrent callers fail closed
        assert!(breaker.allow_request_at(t0 + Duration::from_secs(12)));
        assert_eq!(
            breaker.state(),
            BreakerState::HalfOpen {
                consecutive_failures: 2,
                probe_in_flight: true,
            }
        );
        assert!(!breaker.allow_request_at(t0 + Duration::from_secs(12)));
        let trip = breaker.open_trip_info();
        assert!(trip.is_open);
        assert!(trip.session_pause_recommended);

        // Success closes the circuit
        breaker.record_success();
        assert_eq!(
            breaker.state(),
            BreakerState::Closed {
                consecutive_failures: 0
            }
        );
    }

    #[test]
    fn degraded_verdict_never_downgrades_local_verdict() {
        let fail_closed = CircuitBreaker::new(CircuitBreakerConfig::default()).unwrap();
        assert_eq!(
            fail_closed.degraded_final_verdict(Verdict::Allow),
            Verdict::Ask
        );
        assert_eq!(
            fail_closed.degraded_final_verdict(Verdict::Ask),
            Verdict::Ask
        );
        assert_eq!(
            fail_closed.degraded_final_verdict(Verdict::Deny),
            Verdict::Deny
        );

        let retain_local = CircuitBreaker::new(CircuitBreakerConfig {
            fail_closed_on_error: false,
            ..CircuitBreakerConfig::default()
        })
        .unwrap();
        assert_eq!(
            retain_local.degraded_final_verdict(Verdict::Allow),
            Verdict::Allow
        );
        assert_eq!(
            retain_local.degraded_final_verdict(Verdict::Ask),
            Verdict::Ask
        );
        assert_eq!(
            retain_local.degraded_final_verdict(Verdict::Deny),
            Verdict::Deny
        );
    }
}
