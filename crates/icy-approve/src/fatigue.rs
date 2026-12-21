//! Rolling 15-minute escalation fatigue cap and decider-storm session auto-pause tracker.
//!
//! Security invariants:
//! - Tracks rolling 15-minute (900s) escalation load `ℓ` per `session_id`, pruning entries
//!   strictly older than 900 seconds (`ts < now - 900s`).
//! - Escalations `1..=cap_15m` pass as `WithinCap`. Escalation `cap_15m + 1` (or any escalation
//!   when `cap_15m == 0`) auto-pauses the session (`CapExceeded` with a single consolidated
//!   summary, failing closed to `Verdict::Deny`).
//! - Receiving a decider storm signal (`trigger_decider_storm`) immediately auto-pauses the
//!   session (`StormPaused` with a consolidated summary suitable for `DeviceToCloud::SessionPaused`).
//! - Once paused, a session remains paused (failing closed to `Deny`) until explicitly resumed
//!   via `clear_session_pause(session_id)`.

use std::collections::HashMap;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use icy_types::DeviceToCloud;
use serde::{Deserialize, Serialize};

use crate::render::sanitize_single_line;

/// Rolling escalation window length in seconds (15 minutes = 900 seconds).
pub const FATIGUE_WINDOW_SECS: i64 = 900;

/// Outcome of recording an escalation or storm signal in [`FatigueTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FatigueOutcome {
    /// Rolling 15-minute escalation count is within `cap_15m`.
    WithinCap { count_15m: u32 },
    /// Rolling 15-minute escalation count exceeded `cap_15m`; session is auto-paused (`Deny`).
    CapExceeded { count_15m: u32, summary: String },
    /// Decider storm signal triggered an immediate session auto-pause (`Deny`).
    StormPaused { summary: String },
}

impl FatigueOutcome {
    /// Returns `true` when the session is paused (`CapExceeded` or `StormPaused`).
    #[must_use]
    pub fn is_paused(&self) -> bool {
        !matches!(self, Self::WithinCap { .. })
    }

    /// Returns the consolidated pause summary when the session is paused.
    #[must_use]
    pub fn summary(&self) -> Option<&str> {
        match self {
            Self::WithinCap { .. } => None,
            Self::CapExceeded { summary, .. } | Self::StormPaused { summary } => Some(summary),
        }
    }

    /// Builds a [`DeviceToCloud::SessionPaused`] relay frame when the outcome pauses the session.
    #[must_use]
    pub fn to_session_paused_frame(&self, session_id: impl Into<String>) -> Option<DeviceToCloud> {
        self.summary().map(|summary| DeviceToCloud::SessionPaused {
            session_id: session_id.into(),
            reason: summary.to_owned(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PauseOrigin {
    FatigueCap,
    DeciderStorm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SessionPauseRecord {
    origin: PauseOrigin,
    summary: String,
    paused_at: DateTime<Utc>,
}

/// Per-session rolling 15-minute escalation load tracker (`ℓ`) and storm auto-pause latch.
#[derive(Clone, Debug)]
pub struct FatigueTracker {
    cap_15m: u32,
    escalations: HashMap<String, Vec<DateTime<Utc>>>,
    paused_sessions: HashMap<String, SessionPauseRecord>,
}

impl FatigueTracker {
    /// Creates a new [`FatigueTracker`] enforcing `cap_15m` escalations per 15-minute window
    /// per `session_id`.
    #[must_use]
    pub fn new(cap_15m: u32) -> Self {
        Self {
            cap_15m,
            escalations: HashMap::new(),
            paused_sessions: HashMap::new(),
        }
    }

    /// Returns the configured 15-minute escalation cap (`fatigue_cap_15m`).
    #[must_use]
    pub fn cap_15m(&self) -> u32 {
        self.cap_15m
    }

    /// Records a new `Ask` escalation for `session_id` at `now`, pruning entries older than 900s.
    ///
    /// - Escalations `1..=cap_15m` return [`FatigueOutcome::WithinCap`].
    /// - Escalation `cap_15m + 1` marks `session_id` paused and returns
    ///   [`FatigueOutcome::CapExceeded`] with a consolidated summary.
    /// - If `session_id` is already paused (from an earlier cap breach or decider storm), keeps
    ///   it paused until [`Self::clear_session_pause`] is explicitly called.
    pub fn record_escalation(&mut self, session_id: &str, now: DateTime<Utc>) -> FatigueOutcome {
        let count_15m = self.prune_and_push(session_id, now);

        if let Some(existing) = self.paused_sessions.get(session_id) {
            return match existing.origin {
                PauseOrigin::DeciderStorm => FatigueOutcome::StormPaused {
                    summary: existing.summary.clone(),
                },
                PauseOrigin::FatigueCap => FatigueOutcome::CapExceeded {
                    count_15m,
                    summary: existing.summary.clone(),
                },
            };
        }

        if count_15m <= self.cap_15m {
            FatigueOutcome::WithinCap { count_15m }
        } else {
            let summary = format!(
                "session '{}' auto-paused at {}: 15-minute approval fatigue cap exceeded ({}/{} escalations in {}s)",
                sanitize_single_line(session_id),
                now.to_rfc3339_opts(SecondsFormat::Secs, true),
                count_15m,
                self.cap_15m,
                FATIGUE_WINDOW_SECS
            );
            tracing::warn!(
                session_id = %sanitize_single_line(session_id),
                count_15m,
                cap_15m = self.cap_15m,
                "15-minute approval fatigue cap exceeded; auto-pausing session"
            );
            self.paused_sessions.insert(
                session_id.to_owned(),
                SessionPauseRecord {
                    origin: PauseOrigin::FatigueCap,
                    summary: summary.clone(),
                    paused_at: now,
                },
            );
            FatigueOutcome::CapExceeded { count_15m, summary }
        }
    }

    /// Immediately pauses `session_id` in response to a semantic decider storm signal
    /// (e.g. CUSUM/circuit-breaker flood), returning [`FatigueOutcome::StormPaused`] with a single
    /// consolidated summary suitable for [`DeviceToCloud::SessionPaused`].
    pub fn trigger_decider_storm(
        &mut self,
        session_id: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> FatigueOutcome {
        let sanitized_reason = if reason.trim().is_empty() {
            "decider storm signal".to_owned()
        } else {
            sanitize_single_line(reason)
        };
        let count_15m = self.count_15m(session_id, now);
        let summary = format!(
            "session '{}' auto-paused at {} due to decider storm: {} (recent_escalations_15m={})",
            sanitize_single_line(session_id),
            now.to_rfc3339_opts(SecondsFormat::Secs, true),
            sanitized_reason,
            count_15m
        );
        tracing::warn!(
            session_id = %sanitize_single_line(session_id),
            count_15m,
            "decider storm triggered; auto-pausing session"
        );
        self.paused_sessions.insert(
            session_id.to_owned(),
            SessionPauseRecord {
                origin: PauseOrigin::DeciderStorm,
                summary: summary.clone(),
                paused_at: now,
            },
        );
        FatigueOutcome::StormPaused { summary }
    }

    /// Returns `true` if `session_id` is currently paused due to fatigue cap or decider storm.
    #[must_use]
    pub fn is_session_paused(&self, session_id: &str) -> bool {
        self.paused_sessions.contains_key(session_id)
    }

    /// Returns the consolidated pause summary for `session_id` if paused.
    #[must_use]
    pub fn pause_summary(&self, session_id: &str) -> Option<&str> {
        self.paused_sessions
            .get(session_id)
            .map(|rec| rec.summary.as_str())
    }

    /// Returns the timestamp when `session_id` was paused, if paused.
    #[must_use]
    pub fn paused_at(&self, session_id: &str) -> Option<DateTime<Utc>> {
        self.paused_sessions
            .get(session_id)
            .map(|rec| rec.paused_at)
    }

    /// Explicitly clears the paused state and rolling escalation window for `session_id` after
    /// owner review. Returns `true` if the session was previously paused.
    pub fn clear_session_pause(&mut self, session_id: &str) -> bool {
        self.escalations.remove(session_id);
        let was_paused = self.paused_sessions.remove(session_id).is_some();
        if was_paused {
            tracing::info!(
                session_id = %sanitize_single_line(session_id),
                "cleared session pause and reset 15-minute fatigue window"
            );
        }
        was_paused
    }

    /// Prunes entries older than 900 seconds and returns the current rolling 15-minute escalation
    /// count `ℓ` for `session_id`.
    pub fn count_15m(&mut self, session_id: &str, now: DateTime<Utc>) -> u32 {
        let Some(entries) = self.escalations.get_mut(session_id) else {
            return 0;
        };
        prune_older_than_window(entries, now);
        u32::try_from(entries.len()).unwrap_or(u32::MAX)
    }

    fn prune_and_push(&mut self, session_id: &str, now: DateTime<Utc>) -> u32 {
        let entries = self.escalations.entry(session_id.to_owned()).or_default();
        prune_older_than_window(entries, now);
        entries.push(now);
        u32::try_from(entries.len()).unwrap_or(u32::MAX)
    }
}

fn prune_older_than_window(entries: &mut Vec<DateTime<Utc>>, now: DateTime<Utc>) {
    let window = Duration::seconds(FATIGUE_WINDOW_SECS);
    if let Some(cutoff) = now.checked_sub_signed(window) {
        entries.retain(|&ts| ts >= cutoff);
    }
}
