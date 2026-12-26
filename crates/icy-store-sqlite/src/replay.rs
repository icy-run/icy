//! Strictly read-only, explicitly column-allowlisted SQLite slice reader for `icy replay`.
//!
//! Security invariants:
//! - Explicit SQL column lists only (never `SELECT *`).
//! - Never reads `jev_probs_json` from `audit_log`.
//! - Never reads forbidden tables (`staged_actions`, `held_actions`, `agent_tokens`,
//!   `approval_grants`, `spend_ledger`, `call_requests`, `canary_tokens`, `open_calls`).
//! - Silently counts unknown SQL columns across read tables via `PRAGMA table_info(...)` without
//!   ever storing, logging, or printing dropped column names.
//! - Deterministic `ORDER BY created_at ASC, call_id ASC` ordering and strict `LIMIT`.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use icy_types::{DecisionStatus, SensitivityLevel, TrustLevel, Verdict};
use sqlx::{QueryBuilder, Row, Sqlite};
use uuid::Uuid;

use crate::codec::{
    decode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid, str_to_decision_status,
    str_to_sens, str_to_trust, str_to_verdict, verdict_to_str,
};
use crate::{CallOutcome, SqliteStore, StoreError};

/// Filter parameters for chronological `icy replay` queries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayFilter {
    /// Matches `session_id = ?` OR `task_id = ?` on `audit_log`.
    pub session_or_task: Option<String>,
    /// Matches exact `agent_id = ?`.
    pub agent_id: Option<String>,
    /// Matches exact `call_id = ?`.
    pub call_id: Option<Uuid>,
    /// Inclusive lower bound on `created_at`.
    pub since: Option<DateTime<Utc>>,
    /// Inclusive upper bound on `created_at`.
    pub until: Option<DateTime<Utc>>,
    /// Matches exact `final_verdict = ?`.
    pub verdict: Option<Verdict>,
}

/// Raw projected `audit_log` row for `icy replay` (`jev_probs_json` intentionally never selected).
#[derive(Clone, Debug)]
pub struct ReplayAuditRowRaw {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub task_id: Option<String>,
    pub namespaced_tool: String,
    pub canonical_args_sha256: [u8; 32],
    pub ring0_verdict: Verdict,
    pub pdp_verdict: Verdict,
    pub second_judge_verdict: Option<Verdict>,
    pub final_verdict: Verdict,
    pub decision_status: DecisionStatus,
    pub taint_trust: TrustLevel,
    pub taint_sens: SensitivityLevel,
    pub tainted_sources_json: String,
    pub latency_ms: u64,
    pub approved_by: Option<String>,
    pub sealed_handles_count: u32,
    pub canary_tripped_json: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Raw projected `events` row for `icy replay`.
#[derive(Clone, Debug)]
pub struct ReplayEventRowRaw {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub upstream: String,
    pub tool: String,
    pub namespaced_tool: String,
    pub verdict: Verdict,
    pub target: Option<String>,
    pub metadata_json: String,
    pub created_at: DateTime<Utc>,
}

/// Raw projected `call_outcomes` row for `icy replay`.
#[derive(Clone, Debug)]
pub struct ReplayOutcomeRowRaw {
    pub call_id: Uuid,
    pub outcome: CallOutcome,
    pub policy_sha256: String,
    pub detail: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Raw projected `dry_run_hits` row for `icy replay`.
#[derive(Clone, Debug)]
pub struct ReplayDryRunHitRaw {
    pub call_id: Uuid,
    pub agent_id: String,
    pub namespaced_tool: String,
    pub rule_id: String,
    pub would_verdict: Verdict,
    pub created_at: DateTime<Utc>,
}

/// Bounded read-only replay slice returned from SQLite.
#[derive(Clone, Debug, Default)]
pub struct ReplayRawSlice {
    pub audit_rows: Vec<ReplayAuditRowRaw>,
    pub events: Vec<ReplayEventRowRaw>,
    pub outcomes: Vec<ReplayOutcomeRowRaw>,
    pub dry_run_hits: Vec<ReplayDryRunHitRaw>,
    pub truncated: bool,
    pub unknown_table_columns_count: u64,
}

/// Maximum per-cell byte length allowed for replay JSON/detail columns in SQL (16 MiB).
const MAX_REPLAY_CELL_BYTES: i64 = 16 * 1_048_576;

const AUDIT_KNOWN_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "session_id",
    "agent_id",
    "task_id",
    "namespaced_tool",
    "canonical_args_sha256",
    "ring0_verdict",
    "pdp_verdict",
    "jev_probs_json",
    "second_judge_verdict",
    "final_verdict",
    "decision_status",
    "taint_trust",
    "taint_sens",
    "tainted_sources_json",
    "latency_ms",
    "approved_by",
    "sealed_handles_count",
    "canary_tripped_json",
    "created_at",
];

const EVENTS_KNOWN_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "session_id",
    "agent_id",
    "upstream",
    "tool",
    "namespaced_tool",
    "verdict",
    "target",
    "metadata_json",
    "created_at",
];

const OUTCOMES_KNOWN_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "phase",
    "outcome",
    "policy_sha256",
    "detail",
    "created_at",
];

const DRY_RUN_KNOWN_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "agent_id",
    "namespaced_tool",
    "rule_id",
    "would_verdict",
    "created_at",
];

impl SqliteStore {
    /// Reads a bounded, chronologically ordered (`created_at ASC, call_id ASC`) replay slice
    /// strictly read-only with explicit column projections and zero reads of forbidden tables.
    pub async fn read_replay_slice(
        &self,
        filter: &ReplayFilter,
        max_rows: usize,
    ) -> Result<ReplayRawSlice, StoreError> {
        let mut slice = ReplayRawSlice::default();
        let audit_exists = self
            .count_unknown_columns_if_exists(
                "audit_log",
                AUDIT_KNOWN_COLUMNS,
                &mut slice.unknown_table_columns_count,
            )
            .await?;
        let events_exists = self
            .count_unknown_columns_if_exists(
                "events",
                EVENTS_KNOWN_COLUMNS,
                &mut slice.unknown_table_columns_count,
            )
            .await?;
        let outcomes_exists = self
            .count_unknown_columns_if_exists(
                "call_outcomes",
                OUTCOMES_KNOWN_COLUMNS,
                &mut slice.unknown_table_columns_count,
            )
            .await?;
        let dry_run_exists = self
            .count_unknown_columns_if_exists(
                "dry_run_hits",
                DRY_RUN_KNOWN_COLUMNS,
                &mut slice.unknown_table_columns_count,
            )
            .await?;

        if !audit_exists {
            return Ok(slice);
        }

        let fetch_limit = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);
        let mut qb = QueryBuilder::<Sqlite>::new(
            "SELECT call_id, session_id, agent_id, task_id, namespaced_tool, \
                    canonical_args_sha256, ring0_verdict, pdp_verdict, second_judge_verdict, \
                    final_verdict, decision_status, taint_trust, taint_sens, \
                    CASE WHEN length(CAST(tainted_sources_json AS BLOB)) > ",
        );
        qb.push_bind(MAX_REPLAY_CELL_BYTES);
        qb.push(
            " THEN NULL ELSE tainted_sources_json END AS tainted_sources_json, \
             length(CAST(tainted_sources_json AS BLOB)) AS tainted_sources_json_bytes, \
             latency_ms, approved_by, sealed_handles_count, \
             CASE WHEN length(CAST(canary_tripped_json AS BLOB)) > ",
        );
        qb.push_bind(MAX_REPLAY_CELL_BYTES);
        qb.push(
            " THEN NULL ELSE canary_tripped_json END AS canary_tripped_json, \
             length(CAST(canary_tripped_json AS BLOB)) AS canary_tripped_json_bytes, \
             created_at \
             FROM audit_log WHERE 1 = 1",
        );

        if let Some(ref sid) = filter.session_or_task {
            qb.push(" AND (session_id = ");
            qb.push_bind(sid.as_str());
            qb.push(" OR task_id = ");
            qb.push_bind(sid.as_str());
            qb.push(")");
        }
        if let Some(ref agent) = filter.agent_id {
            qb.push(" AND agent_id = ");
            qb.push_bind(agent.as_str());
        }
        if let Some(cid) = filter.call_id {
            qb.push(" AND call_id = ");
            qb.push_bind(cid.to_string());
        }
        if let Some(since) = filter.since {
            qb.push(" AND created_at >= ");
            qb.push_bind(format_rfc3339_nanos(since));
        }
        if let Some(until) = filter.until {
            qb.push(" AND created_at <= ");
            qb.push_bind(format_rfc3339_nanos(until));
        }
        if let Some(verdict) = filter.verdict {
            qb.push(" AND final_verdict = ");
            qb.push_bind(verdict_to_str(verdict));
        }
        qb.push(" ORDER BY created_at ASC, call_id ASC LIMIT ");
        qb.push_bind(fetch_limit);

        let audit_rows_sql = qb.build().fetch_all(&self.pool).await?;
        if audit_rows_sql.len() > max_rows {
            slice.truncated = true;
        }

        let mut selected_call_ids: BTreeSet<String> = BTreeSet::new();
        for row in audit_rows_sql.iter().take(max_rows) {
            let decoded = decode_replay_audit_row(row)?;
            selected_call_ids.insert(decoded.call_id.to_string());
            slice.audit_rows.push(decoded);
        }

        if selected_call_ids.is_empty() {
            return Ok(slice);
        }

        let call_id_list: Vec<String> = selected_call_ids.into_iter().collect();

        // Batch IN(...) queries cleanly in chunks of 400 to stay well below SQLite's bind limit.
        if events_exists {
            let max_events = max_rows.saturating_mul(4).max(max_rows);
            for chunk in call_id_list.chunks(400) {
                if slice.events.len() >= max_events {
                    break;
                }
                let remaining = max_events - slice.events.len();
                let mut eqb = QueryBuilder::<Sqlite>::new(
                    "SELECT call_id, session_id, agent_id, upstream, tool, namespaced_tool, \
                            verdict, target, \
                            CASE WHEN length(CAST(metadata_json AS BLOB)) > ",
                );
                eqb.push_bind(MAX_REPLAY_CELL_BYTES);
                eqb.push(
                    " THEN NULL ELSE metadata_json END AS metadata_json, \
                     length(CAST(metadata_json AS BLOB)) AS metadata_json_bytes, \
                     created_at \
                     FROM events WHERE call_id IN (",
                );
                let mut sep = eqb.separated(", ");
                for cid in chunk {
                    sep.push_bind(cid.as_str());
                }
                eqb.push(") ORDER BY created_at ASC, call_id ASC, id ASC LIMIT ");
                eqb.push_bind(i64::try_from(remaining).unwrap_or(i64::MAX));
                let rows = eqb.build().fetch_all(&self.pool).await?;
                for row in &rows {
                    slice.events.push(decode_replay_event_row(row)?);
                }
            }
        }

        if outcomes_exists {
            let mut by_call: std::collections::BTreeMap<Uuid, ReplayOutcomeRowRaw> =
                std::collections::BTreeMap::new();
            for chunk in call_id_list.chunks(400) {
                let mut oqb = QueryBuilder::<Sqlite>::new(
                    "SELECT call_id, phase, outcome, policy_sha256, \
                            CASE WHEN length(CAST(detail AS BLOB)) > ",
                );
                oqb.push_bind(MAX_REPLAY_CELL_BYTES);
                oqb.push(
                    " THEN NULL ELSE detail END AS detail, \
                     length(CAST(detail AS BLOB)) AS detail_bytes, \
                     created_at \
                     FROM call_outcomes WHERE call_id IN (",
                );
                let mut sep = oqb.separated(", ");
                for cid in chunk {
                    sep.push_bind(cid.as_str());
                }
                oqb.push(") ORDER BY id ASC LIMIT ");
                oqb.push_bind(i64::try_from(chunk.len().saturating_mul(2)).unwrap_or(i64::MAX));
                let rows = oqb.build().fetch_all(&self.pool).await?;
                for row in &rows {
                    merge_replay_outcome_row(row, &mut by_call)?;
                }
            }
            slice.outcomes = by_call.into_values().collect();
            slice.outcomes.sort_by(|a, b| {
                a.created_at
                    .cmp(&b.created_at)
                    .then_with(|| a.call_id.cmp(&b.call_id))
            });
        }

        if dry_run_exists {
            let max_hits = max_rows.saturating_mul(8).max(max_rows);
            for chunk in call_id_list.chunks(400) {
                if slice.dry_run_hits.len() >= max_hits {
                    break;
                }
                let remaining = max_hits - slice.dry_run_hits.len();
                let mut dqb = QueryBuilder::<Sqlite>::new(
                    "SELECT call_id, agent_id, namespaced_tool, rule_id, would_verdict, created_at \
                     FROM dry_run_hits WHERE call_id IN (",
                );
                let mut sep = dqb.separated(", ");
                for cid in chunk {
                    sep.push_bind(cid.as_str());
                }
                dqb.push(") ORDER BY created_at ASC, call_id ASC, rule_id ASC LIMIT ");
                dqb.push_bind(i64::try_from(remaining).unwrap_or(i64::MAX));
                let rows = dqb.build().fetch_all(&self.pool).await?;
                for row in &rows {
                    slice.dry_run_hits.push(decode_replay_dry_run_row(row)?);
                }
            }
        }

        Ok(slice)
    }

    async fn count_unknown_columns_if_exists(
        &self,
        table: &'static str,
        known_columns: &[&str],
        unknown_counter: &mut u64,
    ) -> Result<bool, StoreError> {
        let pragma = match table {
            "audit_log" => "PRAGMA table_info(audit_log)",
            "events" => "PRAGMA table_info(events)",
            "call_outcomes" => "PRAGMA table_info(call_outcomes)",
            "dry_run_hits" => "PRAGMA table_info(dry_run_hits)",
            _ => return Ok(false),
        };
        let rows = sqlx::query(pragma).fetch_all(&self.pool).await?;
        if rows.is_empty() {
            return Ok(false);
        }
        for row in &rows {
            let name: String = row.try_get("name")?;
            if !known_columns.contains(&name.as_str()) {
                *unknown_counter = unknown_counter.saturating_add(1);
            }
        }
        Ok(true)
    }
}

fn decode_replay_audit_row(row: &sqlx::sqlite::SqliteRow) -> Result<ReplayAuditRowRaw, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let session_id: String = row.try_get("session_id")?;
    let agent_id: String = row.try_get("agent_id")?;
    let task_id: Option<String> = row.try_get("task_id")?;
    let namespaced_tool: String = row.try_get("namespaced_tool")?;
    let sha_hex: String = row.try_get("canonical_args_sha256")?;
    let ring0_raw: String = row.try_get("ring0_verdict")?;
    let pdp_raw: String = row.try_get("pdp_verdict")?;
    let second_judge_raw: Option<String> = row.try_get("second_judge_verdict")?;
    let final_raw: String = row.try_get("final_verdict")?;
    let decision_status_raw: String = row.try_get("decision_status")?;
    let taint_trust_raw: String = row.try_get("taint_trust")?;
    let taint_sens_raw: String = row.try_get("taint_sens")?;
    let tainted_sources_bytes: i64 = row.try_get("tainted_sources_json_bytes")?;
    let tainted_sources_opt: Option<String> = row.try_get("tainted_sources_json")?;
    if tainted_sources_bytes > MAX_REPLAY_CELL_BYTES || tainted_sources_opt.is_none() {
        return Err(StoreError::CorruptData(format!(
            "audit_log.tainted_sources_json exceeds maximum allowed size of {MAX_REPLAY_CELL_BYTES} bytes ({tainted_sources_bytes} bytes)"
        )));
    }
    let tainted_sources_json = tainted_sources_opt.unwrap_or_default();
    let latency_ms_i64: i64 = row.try_get("latency_ms")?;
    let approved_by: Option<String> = row.try_get("approved_by")?;
    let sealed_handles_count_i64: i64 = row.try_get("sealed_handles_count")?;
    let canary_bytes: Option<i64> = row.try_get("canary_tripped_json_bytes")?;
    if let Some(n) = canary_bytes
        && n > MAX_REPLAY_CELL_BYTES
    {
        return Err(StoreError::CorruptData(format!(
            "audit_log.canary_tripped_json exceeds maximum allowed size of {MAX_REPLAY_CELL_BYTES} bytes ({n} bytes)"
        )));
    }
    let canary_tripped_json: Option<String> = row.try_get("canary_tripped_json")?;
    let created_at_raw: String = row.try_get("created_at")?;

    let latency_ms = u64::try_from(latency_ms_i64)
        .map_err(|_| StoreError::CorruptData(format!("negative latency_ms `{latency_ms_i64}`")))?;
    let sealed_handles_count = u32::try_from(sealed_handles_count_i64).map_err(|_| {
        StoreError::CorruptData(format!(
            "invalid sealed_handles_count `{sealed_handles_count_i64}`"
        ))
    })?;

    Ok(ReplayAuditRowRaw {
        call_id: parse_uuid(&call_id_raw)?,
        session_id,
        agent_id,
        task_id,
        namespaced_tool,
        canonical_args_sha256: decode_hex32(&sha_hex)?,
        ring0_verdict: str_to_verdict(&ring0_raw)?,
        pdp_verdict: str_to_verdict(&pdp_raw)?,
        second_judge_verdict: second_judge_raw
            .as_deref()
            .map(str_to_verdict)
            .transpose()?,
        final_verdict: str_to_verdict(&final_raw)?,
        decision_status: str_to_decision_status(&decision_status_raw)?,
        taint_trust: str_to_trust(&taint_trust_raw)?,
        taint_sens: str_to_sens(&taint_sens_raw)?,
        tainted_sources_json,
        latency_ms,
        approved_by,
        sealed_handles_count,
        canary_tripped_json,
        created_at: parse_rfc3339_utc(&created_at_raw)?,
    })
}

fn decode_replay_event_row(row: &sqlx::sqlite::SqliteRow) -> Result<ReplayEventRowRaw, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let session_id: String = row.try_get("session_id")?;
    let agent_id: String = row.try_get("agent_id")?;
    let upstream: String = row.try_get("upstream")?;
    let tool: String = row.try_get("tool")?;
    let namespaced_tool: String = row.try_get("namespaced_tool")?;
    let verdict_raw: String = row.try_get("verdict")?;
    let target: Option<String> = row.try_get("target")?;
    let metadata_bytes: i64 = row.try_get("metadata_json_bytes")?;
    let metadata_opt: Option<String> = row.try_get("metadata_json")?;
    if metadata_bytes > MAX_REPLAY_CELL_BYTES || metadata_opt.is_none() {
        return Err(StoreError::CorruptData(format!(
            "events.metadata_json exceeds maximum allowed size of {MAX_REPLAY_CELL_BYTES} bytes ({metadata_bytes} bytes)"
        )));
    }
    let metadata_json = metadata_opt.unwrap_or_default();
    let created_at_ms: i64 = row.try_get("created_at")?;
    let created_at = DateTime::from_timestamp_millis(created_at_ms).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "invalid events.created_at millis `{created_at_ms}`"
        ))
    })?;

    Ok(ReplayEventRowRaw {
        call_id: parse_uuid(&call_id_raw)?,
        session_id,
        agent_id,
        upstream,
        tool,
        namespaced_tool,
        verdict: str_to_verdict(&verdict_raw)?,
        target,
        metadata_json,
        created_at,
    })
}

fn merge_replay_outcome_row(
    row: &sqlx::sqlite::SqliteRow,
    by_call: &mut std::collections::BTreeMap<Uuid, ReplayOutcomeRowRaw>,
) -> Result<(), StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let call_id = parse_uuid(&call_id_raw)?;
    let phase: String = row.try_get("phase")?;
    let outcome_raw: Option<String> = row.try_get("outcome")?;
    let policy_sha256: Option<String> = row.try_get("policy_sha256")?;
    let detail_bytes: Option<i64> = row.try_get("detail_bytes")?;
    if let Some(n) = detail_bytes
        && n > MAX_REPLAY_CELL_BYTES
    {
        return Err(StoreError::CorruptData(format!(
            "call_outcomes.detail exceeds maximum allowed size of {MAX_REPLAY_CELL_BYTES} bytes ({n} bytes)"
        )));
    }
    let detail: Option<String> = row.try_get("detail")?;
    let created_at_raw: String = row.try_get("created_at")?;
    let created_at = parse_rfc3339_utc(&created_at_raw)?;

    if let Some(ref sha) = policy_sha256 {
        let _ = decode_hex32(sha)?;
    }

    match phase.as_str() {
        "started" => {
            let sha = policy_sha256
                .map(|s| s.to_ascii_lowercase())
                .ok_or_else(|| {
                    StoreError::CorruptData(
                        "call_outcomes started row missing policy_sha256".into(),
                    )
                })?;
            by_call
                .entry(call_id)
                .and_modify(|e| {
                    if e.policy_sha256.is_empty() {
                        e.policy_sha256 = sha.clone();
                    }
                })
                .or_insert(ReplayOutcomeRowRaw {
                    call_id,
                    outcome: CallOutcome::Unknown,
                    policy_sha256: sha,
                    detail: None,
                    created_at,
                });
        }
        "result" => {
            let outcome = match outcome_raw.as_deref() {
                Some("succeeded") => CallOutcome::Succeeded,
                Some("failed") => CallOutcome::Failed,
                Some("unknown") => CallOutcome::Unknown,
                other => {
                    return Err(StoreError::CorruptData(format!(
                        "unknown call outcome `{other:?}`"
                    )));
                }
            };
            let sha = policy_sha256.map(|s| s.to_ascii_lowercase());
            by_call
                .entry(call_id)
                .and_modify(|e| {
                    e.outcome = outcome;
                    e.detail = detail.clone();
                    e.created_at = created_at;
                    if let Some(ref s) = sha {
                        e.policy_sha256 = s.clone();
                    }
                })
                .or_insert(ReplayOutcomeRowRaw {
                    call_id,
                    outcome,
                    policy_sha256: sha.unwrap_or_default(),
                    detail,
                    created_at,
                });
        }
        other => {
            return Err(StoreError::CorruptData(format!(
                "unknown call_outcomes phase `{other}`"
            )));
        }
    }
    Ok(())
}

fn decode_replay_dry_run_row(
    row: &sqlx::sqlite::SqliteRow,
) -> Result<ReplayDryRunHitRaw, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let agent_id: String = row.try_get("agent_id")?;
    let namespaced_tool: String = row.try_get("namespaced_tool")?;
    let rule_id: String = row.try_get("rule_id")?;
    let would_raw: String = row.try_get("would_verdict")?;
    let created_at_ms: i64 = row.try_get("created_at")?;
    let created_at = DateTime::from_timestamp_millis(created_at_ms).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "invalid dry_run_hits.created_at millis `{created_at_ms}`"
        ))
    })?;

    Ok(ReplayDryRunHitRaw {
        call_id: parse_uuid(&call_id_raw)?,
        agent_id,
        namespaced_tool,
        rule_id,
        would_verdict: str_to_verdict(&would_raw)?,
        created_at,
    })
}
