//! Strictly read-only, explicit-column SQLite projections for `icy incident export`.
//!
//! Security invariants:
//! - Every query uses an explicit allowlisted column list (NEVER `SELECT *`).
//! - NEVER selects `jev_probs_json` or reads sensitive tables (`staged_actions`, `held_actions`,
//!   `agent_tokens`, `approval_grants`, `spend_ledger`, `call_requests`, `canary_tokens`,
//!   `open_calls`).
//! - Detects unknown extra columns on `audit_log` / `events` via read-only `PRAGMA table_info`
//!   and returns ONLY a count (never column names or values).

use chrono::{DateTime, Utc};
use icy_types::{DecisionStatus, SensitivityLevel, TrustLevel, Verdict};
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{
    decode_hex32, encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid,
    str_to_decision_status, str_to_sens, str_to_trust, str_to_verdict,
};
use crate::outcomes::CallOutcome;
use crate::{SqliteStore, StoreError};

/// Known schema columns for `audit_log` (used to count any extra unknown columns silently).
const KNOWN_AUDIT_LOG_COLUMNS: &[&str] = &[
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

/// Known schema columns for `events` (used to count any extra unknown columns silently).
const KNOWN_EVENTS_COLUMNS: &[&str] = &[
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

/// Known schema columns for `call_outcomes`.
const KNOWN_OUTCOMES_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "phase",
    "outcome",
    "policy_sha256",
    "detail",
    "created_at",
];

/// Known schema columns for `dry_run_hits`.
const KNOWN_DRY_RUN_HITS_COLUMNS: &[&str] = &[
    "id",
    "call_id",
    "agent_id",
    "namespaced_tool",
    "rule_id",
    "would_verdict",
    "created_at",
];

/// Known schema columns for `tool_schema_pins`.
const KNOWN_PINS_COLUMNS: &[&str] = &[
    "namespaced_tool",
    "upstream",
    "tool",
    "schema_sha256",
    "schema_json",
    "pinned_at",
    "updated_at",
];

/// Selector for an `icy incident export` slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncidentFilter {
    /// Export rows matching `session_id = ?`.
    Session(String),
    /// Export rows matching `call_id = ?`.
    CallId(Uuid),
    /// Export rows with `created_at >= ?`.
    Since(DateTime<Utc>),
}

/// Explicit read-only projection of an `audit_log` row for redaction in `icy-local`.
#[derive(Clone, Debug)]
pub struct IncidentAuditRowRaw {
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

/// Explicit read-only projection of an `events` row for redaction in `icy-local`.
#[derive(Clone, Debug)]
pub struct IncidentEventRowRaw {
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

/// Explicit read-only projection of a `call_outcomes` started/result pair.
#[derive(Clone, Debug)]
pub struct IncidentOutcomeRowRaw {
    pub call_id: Uuid,
    pub outcome: CallOutcome,
    pub policy_sha256: String,
    pub detail: Option<String>,
}

/// Explicit read-only projection of a `dry_run_hits` row.
#[derive(Clone, Debug)]
pub struct IncidentDryRunHitRaw {
    pub call_id: Uuid,
    pub agent_id: String,
    pub namespaced_tool: String,
    pub rule_id: String,
    pub would_verdict: Verdict,
    pub created_at: DateTime<Utc>,
}

/// Explicit read-only projection of a `tool_schema_pins` row.
#[derive(Clone, Debug)]
pub struct IncidentPinRowRaw {
    pub namespaced_tool: String,
    pub upstream: String,
    pub tool: String,
    pub schema_sha256: String,
    pub schema_json: String,
    pub pinned_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Raw bounded read-only slice collected from SQLite before redaction.
#[derive(Clone, Debug, Default)]
pub struct IncidentRawSlice {
    pub truncated: bool,
    pub unknown_table_columns_count: u64,
    pub audit_rows: Vec<IncidentAuditRowRaw>,
    pub events: Vec<IncidentEventRowRaw>,
    pub outcomes: Vec<IncidentOutcomeRowRaw>,
    pub dry_run_hits: Vec<IncidentDryRunHitRaw>,
    pub pins: Vec<IncidentPinRowRaw>,
}

impl SqliteStore {
    /// Reads a strictly allowlisted, bounded, deterministic incident slice from a read-only
    /// SQLite handle without ever mutating the database or reading sensitive tables.
    pub async fn read_incident_slice(
        &self,
        filter: &IncidentFilter,
        max_rows: usize,
        include_pin_digests: bool,
    ) -> Result<IncidentRawSlice, StoreError> {
        if max_rows == 0 {
            return Ok(IncidentRawSlice::default());
        }

        let mut slice = IncidentRawSlice::default();
        let fetch_limit = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);

        // Silently count any unknown schema columns on exported tables without ever
        // reading their values or echoing their column names.
        let mut unknown_cols = self
            .count_unknown_columns("audit_log", KNOWN_AUDIT_LOG_COLUMNS)
            .await?
            .saturating_add(
                self.count_unknown_columns("events", KNOWN_EVENTS_COLUMNS)
                    .await?,
            )
            .saturating_add(
                self.count_unknown_columns("call_outcomes", KNOWN_OUTCOMES_COLUMNS)
                    .await?,
            )
            .saturating_add(
                self.count_unknown_columns("dry_run_hits", KNOWN_DRY_RUN_HITS_COLUMNS)
                    .await?,
            );
        if include_pin_digests {
            unknown_cols = unknown_cols.saturating_add(
                self.count_unknown_columns("tool_schema_pins", KNOWN_PINS_COLUMNS)
                    .await?,
            );
        }
        slice.unknown_table_columns_count = unknown_cols;

        // 1. audit_log (explicit column list, deterministic ASC order).
        if self.table_exists("audit_log").await? {
            let rows = self.query_incident_audit_rows(filter, fetch_limit).await?;
            if rows.len() > max_rows {
                slice.truncated = true;
            }
            for row in rows.into_iter().take(max_rows) {
                slice.audit_rows.push(decode_incident_audit_row(&row)?);
            }
        }

        // 2. events (explicit column list, deterministic ASC order).
        if self.table_exists("events").await? {
            let rows = self.query_incident_event_rows(filter, fetch_limit).await?;
            if rows.len() > max_rows {
                slice.truncated = true;
            }
            for row in rows.into_iter().take(max_rows) {
                slice.events.push(decode_incident_event_row(&row)?);
            }
        }

        // Collect deterministic sorted unique call_ids from both audit_log and events.
        let mut call_ids: Vec<Uuid> = slice
            .audit_rows
            .iter()
            .map(|r| r.call_id)
            .chain(slice.events.iter().map(|r| r.call_id))
            .collect();
        call_ids.sort();
        call_ids.dedup();

        // 3. call_outcomes for matching call_ids (explicit column list, capped at max_rows).
        if !call_ids.is_empty() && self.table_exists("call_outcomes").await? {
            let mut outcomes = self
                .query_incident_outcomes(&call_ids, max_rows.saturating_add(1))
                .await?;
            if outcomes.len() > max_rows {
                slice.truncated = true;
                outcomes.truncate(max_rows);
            }
            slice.outcomes = outcomes;
        }

        // 4. dry_run_hits for matching call_ids (explicit column list, capped).
        if !call_ids.is_empty() && self.table_exists("dry_run_hits").await? {
            let mut hits = self
                .query_incident_dry_run_hits(&call_ids, max_rows.saturating_add(1))
                .await?;
            if hits.len() > max_rows {
                slice.truncated = true;
                hits.truncate(max_rows);
            }
            slice.dry_run_hits = hits;
        }

        // 5. Optional tool_schema_pins metadata (explicit column list, capped).
        if include_pin_digests && self.table_exists("tool_schema_pins").await? {
            let mut pins = self.query_incident_pins(fetch_limit).await?;
            if pins.len() > max_rows {
                slice.truncated = true;
                pins.truncate(max_rows);
            }
            slice.pins = pins;
        }

        Ok(slice)
    }

    async fn table_exists(&self, table_name: &str) -> Result<bool, StoreError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        )
        .bind(table_name)
        .fetch_one(&self.pool)
        .await?;
        Ok(count > 0)
    }

    async fn count_unknown_columns(
        &self,
        table_name: &'static str,
        known_columns: &[&str],
    ) -> Result<u64, StoreError> {
        if !self.table_exists(table_name).await? {
            return Ok(0);
        }
        // Only static allowlisted table names are ever passed here.
        let pragma = match table_name {
            "audit_log" => "PRAGMA table_info(audit_log)",
            "events" => "PRAGMA table_info(events)",
            "call_outcomes" => "PRAGMA table_info(call_outcomes)",
            "dry_run_hits" => "PRAGMA table_info(dry_run_hits)",
            "tool_schema_pins" => "PRAGMA table_info(tool_schema_pins)",
            _ => return Ok(0),
        };
        let rows = sqlx::query(pragma).fetch_all(&self.pool).await?;
        let mut unknown = 0u64;
        for row in &rows {
            let name: String = row.try_get("name")?;
            if !known_columns.contains(&name.as_str()) {
                unknown = unknown.saturating_add(1);
            }
        }
        Ok(unknown)
    }

    async fn query_incident_audit_rows(
        &self,
        filter: &IncidentFilter,
        limit_i64: i64,
    ) -> Result<Vec<sqlx::sqlite::SqliteRow>, StoreError> {
        match filter {
            IncidentFilter::Session(session_id) => sqlx::query(
                "SELECT call_id, session_id, agent_id, task_id, namespaced_tool, \
                        canonical_args_sha256, ring0_verdict, pdp_verdict, second_judge_verdict, \
                        final_verdict, decision_status, taint_trust, taint_sens, \
                        tainted_sources_json, latency_ms, approved_by, sealed_handles_count, \
                        canary_tripped_json, created_at \
                 FROM audit_log \
                 WHERE session_id = ?1 \
                 ORDER BY created_at ASC, call_id ASC \
                 LIMIT ?2",
            )
            .bind(session_id)
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
            IncidentFilter::CallId(call_id) => sqlx::query(
                "SELECT call_id, session_id, agent_id, task_id, namespaced_tool, \
                        canonical_args_sha256, ring0_verdict, pdp_verdict, second_judge_verdict, \
                        final_verdict, decision_status, taint_trust, taint_sens, \
                        tainted_sources_json, latency_ms, approved_by, sealed_handles_count, \
                        canary_tripped_json, created_at \
                 FROM audit_log \
                 WHERE call_id = ?1 \
                 ORDER BY created_at ASC, call_id ASC \
                 LIMIT ?2",
            )
            .bind(call_id.to_string())
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
            IncidentFilter::Since(since) => sqlx::query(
                "SELECT call_id, session_id, agent_id, task_id, namespaced_tool, \
                        canonical_args_sha256, ring0_verdict, pdp_verdict, second_judge_verdict, \
                        final_verdict, decision_status, taint_trust, taint_sens, \
                        tainted_sources_json, latency_ms, approved_by, sealed_handles_count, \
                        canary_tripped_json, created_at \
                 FROM audit_log \
                 WHERE created_at >= ?1 \
                 ORDER BY created_at ASC, call_id ASC \
                 LIMIT ?2",
            )
            .bind(format_rfc3339_nanos(*since))
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
        }
    }

    async fn query_incident_event_rows(
        &self,
        filter: &IncidentFilter,
        limit_i64: i64,
    ) -> Result<Vec<sqlx::sqlite::SqliteRow>, StoreError> {
        match filter {
            IncidentFilter::Session(session_id) => sqlx::query(
                "SELECT call_id, session_id, agent_id, upstream, tool, namespaced_tool, \
                        verdict, target, metadata_json, created_at \
                 FROM events \
                 WHERE session_id = ?1 \
                 ORDER BY created_at ASC, call_id ASC, id ASC \
                 LIMIT ?2",
            )
            .bind(session_id)
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
            IncidentFilter::CallId(call_id) => sqlx::query(
                "SELECT call_id, session_id, agent_id, upstream, tool, namespaced_tool, \
                        verdict, target, metadata_json, created_at \
                 FROM events \
                 WHERE call_id = ?1 \
                 ORDER BY created_at ASC, call_id ASC, id ASC \
                 LIMIT ?2",
            )
            .bind(call_id.to_string())
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
            IncidentFilter::Since(since) => sqlx::query(
                "SELECT call_id, session_id, agent_id, upstream, tool, namespaced_tool, \
                        verdict, target, metadata_json, created_at \
                 FROM events \
                 WHERE created_at >= ?1 \
                 ORDER BY created_at ASC, call_id ASC, id ASC \
                 LIMIT ?2",
            )
            .bind(since.timestamp_millis())
            .bind(limit_i64)
            .fetch_all(&self.pool)
            .await
            .map_err(Into::into),
        }
    }

    async fn query_incident_outcomes(
        &self,
        call_ids: &[Uuid],
        cap: usize,
    ) -> Result<Vec<IncidentOutcomeRowRaw>, StoreError> {
        let mut out = Vec::new();
        for chunk in call_ids.chunks(500) {
            if out.len() >= cap {
                break;
            }
            let remaining = i64::try_from(cap.saturating_sub(out.len())).unwrap_or(i64::MAX);
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT s.call_id AS call_id, s.policy_sha256 AS policy_sha256, \
                        r.outcome AS outcome, r.detail AS detail \
                 FROM call_outcomes s \
                 LEFT JOIN call_outcomes r ON r.call_id = s.call_id AND r.phase = 'result' \
                 WHERE s.phase = 'started' AND s.call_id IN (",
            );
            let mut separated = qb.separated(", ");
            for cid in chunk {
                separated.push_bind(cid.to_string());
            }
            separated.push_unseparated(") ORDER BY s.call_id ASC LIMIT ");
            separated.push_bind_unseparated(remaining);
            let rows = qb.build().fetch_all(&self.pool).await?;
            for row in &rows {
                let cid_raw: String = row.try_get("call_id")?;
                let raw_policy_sha: String = row.try_get("policy_sha256")?;
                let policy_sha256 = encode_hex32(&decode_hex32(&raw_policy_sha)?);
                let outcome = match row.try_get::<Option<String>, _>("outcome")?.as_deref() {
                    Some("succeeded") => CallOutcome::Succeeded,
                    Some("failed") => CallOutcome::Failed,
                    _ => CallOutcome::Unknown,
                };
                out.push(IncidentOutcomeRowRaw {
                    call_id: parse_uuid(&cid_raw)?,
                    outcome,
                    policy_sha256,
                    detail: row.try_get("detail")?,
                });
            }
        }
        out.sort_by_key(|r| r.call_id);
        out.truncate(cap);
        Ok(out)
    }

    async fn query_incident_dry_run_hits(
        &self,
        call_ids: &[Uuid],
        cap: usize,
    ) -> Result<Vec<IncidentDryRunHitRaw>, StoreError> {
        let mut out = Vec::new();
        for chunk in call_ids.chunks(500) {
            if out.len() >= cap {
                break;
            }
            let remaining = i64::try_from(cap.saturating_sub(out.len())).unwrap_or(i64::MAX);
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT call_id, agent_id, namespaced_tool, rule_id, would_verdict, created_at \
                 FROM dry_run_hits \
                 WHERE call_id IN (",
            );
            let mut separated = qb.separated(", ");
            for cid in chunk {
                separated.push_bind(cid.to_string());
            }
            separated.push_unseparated(
                ") ORDER BY created_at ASC, call_id ASC, rule_id ASC, id ASC LIMIT ",
            );
            separated.push_bind_unseparated(remaining);
            let rows = qb.build().fetch_all(&self.pool).await?;
            for row in &rows {
                let cid_raw: String = row.try_get("call_id")?;
                let verdict_raw: String = row.try_get("would_verdict")?;
                let created_ms: i64 = row.try_get("created_at")?;
                let created_at =
                    DateTime::<Utc>::from_timestamp_millis(created_ms).ok_or_else(|| {
                        StoreError::CorruptData(format!(
                            "invalid created_at millis `{created_ms}` in dry_run_hits"
                        ))
                    })?;
                out.push(IncidentDryRunHitRaw {
                    call_id: parse_uuid(&cid_raw)?,
                    agent_id: row.try_get("agent_id")?,
                    namespaced_tool: row.try_get("namespaced_tool")?,
                    rule_id: row.try_get("rule_id")?,
                    would_verdict: str_to_verdict(&verdict_raw)?,
                    created_at,
                });
            }
        }
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.call_id.cmp(&b.call_id))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        out.truncate(cap);
        Ok(out)
    }

    async fn query_incident_pins(
        &self,
        limit_i64: i64,
    ) -> Result<Vec<IncidentPinRowRaw>, StoreError> {
        let rows = sqlx::query(
            "SELECT namespaced_tool, upstream, tool, schema_sha256, schema_json, \
                    pinned_at, updated_at \
             FROM tool_schema_pins \
             ORDER BY namespaced_tool ASC \
             LIMIT ?1",
        )
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let pinned_raw: String = row.try_get("pinned_at")?;
            let updated_raw: String = row.try_get("updated_at")?;
            let raw_schema_sha: String = row.try_get("schema_sha256")?;
            let schema_sha256 = encode_hex32(&decode_hex32(&raw_schema_sha)?);
            out.push(IncidentPinRowRaw {
                namespaced_tool: row.try_get("namespaced_tool")?,
                upstream: row.try_get("upstream")?,
                tool: row.try_get("tool")?,
                schema_sha256,
                schema_json: row.try_get("schema_json")?,
                pinned_at: parse_rfc3339_utc(&pinned_raw)?,
                updated_at: parse_rfc3339_utc(&updated_raw)?,
            });
        }
        Ok(out)
    }
}

fn decode_incident_audit_row(
    row: &sqlx::sqlite::SqliteRow,
) -> Result<IncidentAuditRowRaw, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let sha_hex: String = row.try_get("canonical_args_sha256")?;
    let ring0_raw: String = row.try_get("ring0_verdict")?;
    let pdp_raw: String = row.try_get("pdp_verdict")?;
    let second_judge_raw: Option<String> = row.try_get("second_judge_verdict")?;
    let final_raw: String = row.try_get("final_verdict")?;
    let decision_status_raw: String = row.try_get("decision_status")?;
    let taint_trust_raw: String = row.try_get("taint_trust")?;
    let taint_sens_raw: String = row.try_get("taint_sens")?;
    let latency_ms_i64: i64 = row.try_get("latency_ms")?;
    let sealed_handles_count_i64: i64 = row.try_get("sealed_handles_count")?;
    let created_at_raw: String = row.try_get("created_at")?;

    let latency_ms = u64::try_from(latency_ms_i64).map_err(|_| {
        StoreError::CorruptData(format!(
            "negative latency_ms `{latency_ms_i64}` in audit_log"
        ))
    })?;
    let sealed_handles_count = u32::try_from(sealed_handles_count_i64).map_err(|_| {
        StoreError::CorruptData(format!(
            "invalid sealed_handles_count `{sealed_handles_count_i64}` in audit_log"
        ))
    })?;

    Ok(IncidentAuditRowRaw {
        call_id: parse_uuid(&call_id_raw)?,
        session_id: row.try_get("session_id")?,
        agent_id: row.try_get("agent_id")?,
        task_id: row.try_get("task_id")?,
        namespaced_tool: row.try_get("namespaced_tool")?,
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
        tainted_sources_json: row.try_get("tainted_sources_json")?,
        latency_ms,
        approved_by: row.try_get("approved_by")?,
        sealed_handles_count,
        canary_tripped_json: row.try_get("canary_tripped_json")?,
        created_at: parse_rfc3339_utc(&created_at_raw)?,
    })
}

fn decode_incident_event_row(
    row: &sqlx::sqlite::SqliteRow,
) -> Result<IncidentEventRowRaw, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let verdict_raw: String = row.try_get("verdict")?;
    let created_ms: i64 = row.try_get("created_at")?;
    let created_at = DateTime::<Utc>::from_timestamp_millis(created_ms).ok_or_else(|| {
        StoreError::CorruptData(format!(
            "invalid created_at millis `{created_ms}` in events"
        ))
    })?;

    Ok(IncidentEventRowRaw {
        call_id: parse_uuid(&call_id_raw)?,
        session_id: row.try_get("session_id")?,
        agent_id: row.try_get("agent_id")?,
        upstream: row.try_get("upstream")?,
        tool: row.try_get("tool")?,
        namespaced_tool: row.try_get("namespaced_tool")?,
        verdict: str_to_verdict(&verdict_raw)?,
        target: row.try_get("target")?,
        metadata_json: row.try_get("metadata_json")?,
        created_at,
    })
}
