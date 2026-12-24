//! Deterministic evaluator for Dogwood-lowered parameterized SQLite temporal queries.
//!
//! Executes strictly read-only `SELECT` queries lowered at policy-load time by `icy-config`
//! against `icy-store-sqlite`, binding `(session_id, agent_id, now - window_secs)` without any
//! runtime MFOTL/Dogwood interpreter or string interpolation.

use chrono::{DateTime, Duration, Utc};
use icy_config::{LoweredTemporalQuery, TemporalBindParam};
use icy_store_sqlite::{SqliteStore, TemporalBind};
use icy_types::Verdict;
use serde::{Deserialize, Serialize};

use crate::error::PdpError;

/// Diagnostic record for a single temporal rule whose sliding-window threshold was met or exceeded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggeredTemporalRule {
    /// Unique rule name from `icy.toml` (`[[temporal_rules]]`).
    pub rule_name: String,
    /// Observed event count returned by the lowered SQLite query.
    pub observed_count: i64,
    /// Configured trigger threshold (`observed_count >= threshold`).
    pub threshold: i64,
    /// Sliding window duration in seconds.
    pub window_secs: u64,
    /// Escalation verdict contributed by this rule (`Ask` or `Deny`, never `Allow`).
    pub verdict: Verdict,
}

/// Aggregated result of evaluating all applicable lowered temporal queries for a call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemporalEvalOutcome {
    /// `true` if at least one applicable temporal rule met or exceeded its threshold.
    pub triggered: bool,
    /// Monotone composition of all triggered rules' verdicts (`None` if none triggered).
    pub verdict: Option<Verdict>,
    /// Detailed records for each triggered rule in deterministic policy order.
    pub triggered_rules: Vec<TriggeredTemporalRule>,
}

impl TemporalEvalOutcome {
    /// Records a triggered rule, composing its verdict monotonically (floored at `Ask`).
    pub(crate) fn trigger(&mut self, mut rule: TriggeredTemporalRule) {
        rule.verdict = rule.verdict.compose(Verdict::Ask);
        self.triggered = true;
        self.verdict = Some(
            self.verdict
                .map_or(rule.verdict, |prev| prev.compose(rule.verdict)),
        );
        self.triggered_rules.push(rule);
    }
}

/// Resolves a list of load-time [`TemporalBindParam`] placeholders into concrete
/// [`TemporalBind`] values for `(session_id, agent_id, now)`.
pub fn resolve_temporal_binds(
    params: &[TemporalBindParam],
    session_id: &str,
    agent_id: &str,
    now: DateTime<Utc>,
) -> Result<Vec<TemporalBind>, PdpError> {
    let mut binds = Vec::with_capacity(params.len());
    for param in params {
        let bound = match param {
            TemporalBindParam::SessionId => TemporalBind::Text(session_id.to_owned()),
            TemporalBindParam::AgentId => TemporalBind::Text(agent_id.to_owned()),
            TemporalBindParam::WindowStartMillis { window_secs } => {
                let secs = i64::try_from(*window_secs).map_err(|_| {
                    PdpError::TemporalEval(format!(
                        "temporal window_secs {window_secs} exceeds i64::MAX"
                    ))
                })?;
                let delta = Duration::try_seconds(secs).ok_or_else(|| {
                    PdpError::TemporalEval(format!(
                        "temporal window_secs {window_secs} overflows chrono::Duration"
                    ))
                })?;
                let since = now.checked_sub_signed(delta).ok_or_else(|| {
                    PdpError::TemporalEval(format!(
                        "temporal window start underflow for now={now} window_secs={window_secs}"
                    ))
                })?;
                TemporalBind::Timestamp(since)
            }
            TemporalBindParam::LiteralText(text) => TemporalBind::Text(text.clone()),
            TemporalBindParam::LiteralInt(value) => TemporalBind::Int(*value),
        };
        binds.push(bound);
    }
    Ok(binds)
}

/// Evaluates every applicable [`LoweredTemporalQuery`] against `store`, monotonically composing
/// triggered rule verdicts (each floored fail-closed at `Verdict::Ask`).
pub async fn evaluate_temporal_queries(
    store: &SqliteStore,
    queries: &[LoweredTemporalQuery],
    session_id: &str,
    agent_id: &str,
    namespaced_tool: &str,
    now: DateTime<Utc>,
) -> Result<TemporalEvalOutcome, PdpError> {
    let mut outcome = TemporalEvalOutcome::default();

    for query in queries {
        if !query.applies_to(agent_id, namespaced_tool) {
            continue;
        }

        let binds = resolve_temporal_binds(&query.binds, session_id, agent_id, now)?;
        let observed_count = store.execute_temporal_i64(&query.sql, &binds).await?;

        if query.is_triggered(observed_count) {
            // Fail-closed floor: a triggered temporal rule must never resolve to Allow.
            let rule_verdict = query.verdict.compose(Verdict::Ask);
            outcome.triggered = true;
            outcome.verdict = Some(match outcome.verdict {
                Some(prev) => prev.compose(rule_verdict),
                None => rule_verdict,
            });

            tracing::debug!(
                rule = %query.rule_name,
                observed_count,
                threshold = query.threshold,
                window_secs = query.window_secs,
                verdict = ?rule_verdict,
                "temporal rule triggered"
            );

            outcome.triggered_rules.push(TriggeredTemporalRule {
                rule_name: query.rule_name.clone(),
                observed_count,
                threshold: query.threshold,
                window_secs: query.window_secs,
                verdict: rule_verdict,
            });
        }
    }

    Ok(outcome)
}
