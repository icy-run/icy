//! Out-of-band OTLP / SIEM telemetry cursor persistence and incremental `audit_log` tailing.

use chrono::Utc;
use icy_types::AuditRow;
use sqlx::Row;

use crate::audit::decode_audit_row;
use crate::codec::{format_rfc3339_nanos, require_non_empty};
use crate::{SqliteStore, StoreError};

/// An immutable [`AuditRow`] paired with its strictly monotonic SQLite `audit_log.id` (`rowid`).
#[derive(Clone, Debug, PartialEq)]
pub struct IndexedAuditRow {
    /// SQLite `audit_log.id` primary key (`INTEGER PRIMARY KEY AUTOINCREMENT`, alias of `rowid`).
    pub rowid: i64,
    /// Decoded immutable audit record.
    pub row: AuditRow,
}

impl SqliteStore {
    /// Returns the durable `last_audit_rowid` cursor for `sink_name` (defaults to `0` if unseen).
    pub async fn get_telemetry_cursor(&self, sink_name: &str) -> Result<i64, StoreError> {
        require_non_empty("sink_name", sink_name)?;

        let row =
            sqlx::query("SELECT last_audit_rowid FROM telemetry_cursors WHERE sink_name = ?1")
                .bind(sink_name)
                .fetch_optional(&self.pool)
                .await?;

        match row {
            Some(r) => {
                let last_rowid: i64 = r.try_get("last_audit_rowid")?;
                if last_rowid < 0 {
                    return Err(StoreError::CorruptData(format!(
                        "negative last_audit_rowid `{last_rowid}` for telemetry sink `{sink_name}`"
                    )));
                }
                Ok(last_rowid)
            }
            None => Ok(0),
        }
    }

    /// Durably advances `telemetry_cursors.last_audit_rowid` for `sink_name`.
    ///
    /// Monotonic upsert: never moves a sink cursor backward if a lower rowid is supplied.
    pub async fn advance_telemetry_cursor(
        &self,
        sink_name: &str,
        last_audit_rowid: i64,
    ) -> Result<(), StoreError> {
        require_non_empty("sink_name", sink_name)?;
        if last_audit_rowid < 0 {
            return Err(StoreError::InvalidInput(format!(
                "last_audit_rowid must be non-negative, got {last_audit_rowid}"
            )));
        }

        let now = format_rfc3339_nanos(Utc::now());
        sqlx::query(
            "INSERT INTO telemetry_cursors (sink_name, last_audit_rowid, updated_at) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(sink_name) DO UPDATE SET \
                 last_audit_rowid = MAX(telemetry_cursors.last_audit_rowid, excluded.last_audit_rowid), \
                 updated_at = excluded.updated_at",
        )
        .bind(sink_name)
        .bind(last_audit_rowid)
        .bind(now)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Reads up to `limit` append-only `audit_log` rows strictly after `last_id` in ascending
    /// `id` order (`WHERE id > ?1 ORDER BY id ASC LIMIT ?2`).
    pub async fn read_audit_rows_after(
        &self,
        last_id: i64,
        limit: usize,
    ) -> Result<Vec<IndexedAuditRow>, StoreError> {
        if last_id < 0 {
            return Err(StoreError::InvalidInput(format!(
                "last_id must be non-negative, got {last_id}"
            )));
        }
        if limit == 0 {
            return Ok(Vec::new());
        }

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT \
                id, call_id, session_id, agent_id, task_id, namespaced_tool, canonical_args_sha256, \
                ring0_verdict, pdp_verdict, jev_probs_json, second_judge_verdict, final_verdict, \
                decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms, \
                approved_by, sealed_handles_count, canary_tripped_json, created_at \
             FROM audit_log \
             WHERE id > ?1 \
             ORDER BY id ASC \
             LIMIT ?2",
        )
        .bind(last_id)
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let rowid: i64 = row.try_get("id")?;
            let decoded = decode_audit_row(row)?;
            out.push(IndexedAuditRow {
                rowid,
                row: decoded,
            });
        }
        Ok(out)
    }
}
