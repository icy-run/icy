//! Built-in Action Budgets & Loop Brakes: bound how fast one agent can act, fail and export.
//!
//! A crafted tool result can ask for "one more call" indefinitely, and a steered agent keeps its
//! valid identity while it enumerates or exports. Four budgets apply, all counted by icy and never
//! by a model or a tool:
//! - attempts of one tool in one session,
//! - attempts of one agent across every tool and session,
//! - refused attempts of one agent (escalates, then freezes the agent),
//! - result bytes and rows handed to one agent.
//!
//! Each evaluation reserves its slot atomically, and an exceeded budget raises Cedar's
//! `context.temporal_triggered`, whose floor forbid is proved at policy load. State is in memory:
//! a restart clears at most one window. An agent freeze is persisted by the freeze latch.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use icy_config::LoopBrakeConfig;
use icy_types::CanonicalCall;

use crate::error::PdpError;
use crate::temporal::TriggeredTemporalRule;

/// Rule name reported in audit reasons when the built-in loop brake triggers.
pub const LOOP_BRAKE_RULE_NAME: &str = "icy_loop_brake";
/// Rule name reported when an agent exceeds its budget across all tools and sessions.
pub const AGENT_BRAKE_RULE_NAME: &str = "icy_agent_call_brake";
/// Rule name reported when an agent has collected too many refusals.
pub const REFUSAL_BRAKE_RULE_NAME: &str = "icy_refusal_brake";
/// Rule name reported when an agent has received more result data than its export budget.
pub const EXPORT_BRAKE_RULE_NAME: &str = "icy_export_brake";

/// Map size above which idle entries are swept.
const SWEEP_THRESHOLD: usize = 4_096;

#[derive(Debug)]
struct Export {
    at: i64,
    bytes: u64,
    rows: u64,
}

#[derive(Debug, Default)]
struct AgentLog {
    calls: VecDeque<i64>,
    refused: VecDeque<i64>,
    exports: VecDeque<Export>,
}

impl AgentLog {
    fn prune(&mut self, now: i64, cfg: &LoopBrakeConfig) {
        drop_before(&mut self.calls, cutoff(now, cfg.window_secs));
        drop_before(&mut self.refused, cutoff(now, cfg.refused_window_secs));
        let since = cutoff(now, cfg.export_window_secs);
        while self.exports.front().is_some_and(|e| e.at < since) {
            self.exports.pop_front();
        }
    }

    fn is_idle(&self) -> bool {
        self.calls.is_empty() && self.refused.is_empty() && self.exports.is_empty()
    }

    /// Total `(bytes, rows)` in the export window. Call after [`Self::prune`].
    fn exported(&self) -> (u64, u64) {
        self.exports.iter().fold((0, 0), |(bytes, rows), e| {
            (bytes.saturating_add(e.bytes), rows.saturating_add(e.rows))
        })
    }
}

#[derive(Debug, Default)]
struct State {
    attempts: HashMap<(String, String), VecDeque<i64>>,
    agents: HashMap<String, AgentLog>,
}

#[derive(Debug, Default)]
pub(crate) struct LoopBrake {
    state: Mutex<State>,
}

fn cutoff(now: i64, window_secs: u64) -> i64 {
    now.saturating_sub(i64::try_from(window_secs.saturating_mul(1_000)).unwrap_or(i64::MAX))
}

fn drop_before(log: &mut VecDeque<i64>, since: i64) {
    while log.front().is_some_and(|first| *first < since) {
        log.pop_front();
    }
}

/// Appends `now` and reports whether `limit` is exceeded. One entry past the limit is enough to
/// know that, so the log never grows beyond it.
fn push_over(log: &mut VecDeque<i64>, now: i64, limit: u32) -> bool {
    let limit = limit as usize;
    log.push_back(now);
    while log.len() > limit + 1 {
        log.pop_front();
    }
    log.len() > limit
}

fn count(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl LoopBrake {
    /// Records this attempt and returns every budget that is now exceeded.
    pub(crate) fn reserve(
        &self,
        call: &CanonicalCall,
        cfg: &LoopBrakeConfig,
    ) -> Result<Vec<TriggeredTemporalRule>, PdpError> {
        let now = call.received_at.timestamp_millis();
        let since = cutoff(now, cfg.window_secs);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::reserve"))?;
        let State { attempts, agents } = &mut *guard;

        if attempts.len() >= SWEEP_THRESHOLD {
            attempts.retain(|_, log| log.back().is_some_and(|last| *last >= since));
        }
        if agents.len() >= SWEEP_THRESHOLD {
            agents.retain(|_, log| {
                log.prune(now, cfg);
                !log.is_idle()
            });
        }

        let mut triggered = Vec::new();
        let mut trigger = |name: &str, observed: i64, threshold: i64, window_secs: u64| {
            triggered.push(TriggeredTemporalRule {
                rule_name: name.to_owned(),
                observed_count: observed,
                threshold,
                window_secs,
                verdict: cfg.verdict,
            });
        };

        let log = attempts
            .entry((call.session_id.clone(), call.namespaced_tool.clone()))
            .or_default();
        drop_before(log, since);
        if push_over(log, now, cfg.max_calls_per_tool) {
            let threshold = i64::from(cfg.max_calls_per_tool) + 1;
            trigger(LOOP_BRAKE_RULE_NAME, threshold, threshold, cfg.window_secs);
        }

        let agent = agents.entry(call.agent_id.clone()).or_default();
        agent.prune(now, cfg);
        if push_over(&mut agent.calls, now, cfg.max_calls_per_agent) {
            let threshold = i64::from(cfg.max_calls_per_agent) + 1;
            trigger(AGENT_BRAKE_RULE_NAME, threshold, threshold, cfg.window_secs);
        }
        if agent.refused.len() >= cfg.max_refused_per_agent as usize {
            trigger(
                REFUSAL_BRAKE_RULE_NAME,
                count(agent.refused.len() as u64),
                i64::from(cfg.max_refused_per_agent),
                cfg.refused_window_secs,
            );
        }
        let (bytes, rows) = agent.exported();
        if bytes >= cfg.max_export_bytes {
            let max = count(cfg.max_export_bytes);
            trigger(
                EXPORT_BRAKE_RULE_NAME,
                count(bytes),
                max,
                cfg.export_window_secs,
            );
        } else if rows >= cfg.max_export_rows {
            let max = count(cfg.max_export_rows);
            trigger(
                EXPORT_BRAKE_RULE_NAME,
                count(rows),
                max,
                cfg.export_window_secs,
            );
        }
        Ok(triggered)
    }

    /// Counts a refused attempt. Returns `true` when the agent must be frozen, and then starts a
    /// new count, so an owner who lifts the freeze does not trip it again at once.
    pub(crate) fn record_refusal(
        &self,
        agent_id: &str,
        now: DateTime<Utc>,
        cfg: &LoopBrakeConfig,
    ) -> Result<bool, PdpError> {
        let now = now.timestamp_millis();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::record_refusal"))?;
        let agent = guard.agents.entry(agent_id.to_owned()).or_default();
        agent.prune(now, cfg);
        agent.refused.push_back(now);
        let freeze = agent.refused.len() >= cfg.freeze_after_refused as usize;
        if freeze {
            agent.refused.clear();
        }
        Ok(freeze)
    }

    /// Charges a result to the agent and reports whether the window total is within both ceilings.
    pub(crate) fn charge_export(
        &self,
        agent_id: &str,
        now: DateTime<Utc>,
        bytes: u64,
        rows: u64,
        cfg: &LoopBrakeConfig,
    ) -> Result<bool, PdpError> {
        let at = now.timestamp_millis();
        let mut guard = self
            .state
            .lock()
            .map_err(|_| PdpError::LockPoisoned("LoopBrake::charge_export"))?;
        let agent = guard.agents.entry(agent_id.to_owned()).or_default();
        agent.prune(at, cfg);
        agent.exports.push_back(Export { at, bytes, rows });
        let (bytes, rows) = agent.exported();
        Ok(bytes <= cfg.max_export_bytes && rows <= cfg.max_export_rows)
    }
}
