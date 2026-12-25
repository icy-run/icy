//! Append-only audit log persistence with fail-closed verdict monotonicity enforcement,
//! explicit [`icy_types::DecisionStatus`] telemetry, dry-run hit aggregation, and run summaries.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use icy_types::{AuditRow, CanaryEvent, TaintState, Verdict};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{
    decision_status_to_str, decode_hex32, encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc,
    parse_uuid, require_non_empty, sens_to_str, str_to_decision_status, str_to_sens, str_to_trust,
    str_to_verdict, trust_to_str, verdict_to_str,
};
use crate::shape::insert_exactly;
use crate::{SqliteStore, StoreError};

/// Single `dry_run = true` rule match persisted for shadow impact telemetry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunHit {
    pub call_id: Uuid,
    pub agent_id: String,
    pub namespaced_tool: String,
    pub rule_id: String,
    pub would_verdict: Verdict,
    pub created_at: DateTime<Utc>,
}

/// Aggregated dry-run impact counts grouped by `(agent_id, namespaced_tool, rule_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunImpactRow {
    pub agent_id: String,
    pub namespaced_tool: String,
    pub rule_id: String,
    pub would_deny_count: i64,
    pub would_ask_count: i64,
}

/// Aggregated summary of a recent agent run grouped by `COALESCE(task_id, session_id)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentRunSummary {
    pub run_id: String,
    pub session_id: String,
    pub task_id: Option<String>,
    pub agent_id: String,
    pub total_calls: i64,
    pub allowed_count: i64,
    pub denied_count: i64,
    pub staged_count: i64,
    pub dry_run_hits_count: i64,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

pub(crate) fn decode_audit_row(row: &sqlx::sqlite::SqliteRow) -> Result<AuditRow, StoreError> {
    let call_id_raw: String = row.try_get("call_id")?;
    let session_id: String = row.try_get("session_id")?;
    let agent_id: String = row.try_get("agent_id")?;
    let task_id: Option<String> = row.try_get("task_id")?;
    let namespaced_tool: String = row.try_get("namespaced_tool")?;
    let sha_hex: String = row.try_get("canonical_args_sha256")?;
    let ring0_raw: String = row.try_get("ring0_verdict")?;
    let pdp_raw: String = row.try_get("pdp_verdict")?;
    let jev_probs_raw: Option<String> = row.try_get("jev_probs_json")?;
    let second_judge_raw: Option<String> = row.try_get("second_judge_verdict")?;
    let final_raw: String = row.try_get("final_verdict")?;
    let decision_status_raw: String = row.try_get("decision_status")?;
    let taint_trust_raw: String = row.try_get("taint_trust")?;
    let taint_sens_raw: String = row.try_get("taint_sens")?;
    let tainted_sources_raw: String = row.try_get("tainted_sources_json")?;
    let latency_ms_i64: i64 = row.try_get("latency_ms")?;
    let approved_by: Option<String> = row.try_get("approved_by")?;
    let sealed_handles_count_i64: i64 = row.try_get("sealed_handles_count")?;
    let canary_tripped_raw: Option<String> = row.try_get("canary_tripped_json")?;
    let created_at_raw: String = row.try_get("created_at")?;

    let jev_probs = match jev_probs_raw {
        Some(raw) => {
            let map: BTreeMap<String, f64> = serde_json::from_str(&raw).map_err(|e| {
                StoreError::CorruptData(format!("invalid jev_probs_json in audit_log: {e}"))
            })?;
            Some(map)
        }
        None => None,
    };

    let tainted_sources: Vec<String> = serde_json::from_str(&tainted_sources_raw).map_err(|e| {
        StoreError::CorruptData(format!("invalid tainted_sources_json in audit_log: {e}"))
    })?;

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

    let canary_tripped = match canary_tripped_raw {
        Some(raw) => {
            let event: CanaryEvent = serde_json::from_str(&raw).map_err(|e| {
                StoreError::CorruptData(format!("invalid canary_tripped_json in audit_log: {e}"))
            })?;
            Some(event)
        }
        None => None,
    };

    Ok(AuditRow {
        call_id: parse_uuid(&call_id_raw)?,
        session_id,
        agent_id,
        task_id,
        namespaced_tool,
        canonical_args_sha256: decode_hex32(&sha_hex)?,
        ring0_verdict: str_to_verdict(&ring0_raw)?,
        pdp_verdict: str_to_verdict(&pdp_raw)?,
        jev_probs,
        second_judge_verdict: second_judge_raw
            .as_deref()
            .map(str_to_verdict)
            .transpose()?,
        final_verdict: str_to_verdict(&final_raw)?,
        decision_status: str_to_decision_status(&decision_status_raw)?,
        taint_state: TaintState {
            trust: str_to_trust(&taint_trust_raw)?,
            sens: str_to_sens(&taint_sens_raw)?,
            tainted_sources,
        },
        latency_ms,
        approved_by,
        sealed_handles_count,
        canary_tripped,
        created_at: parse_rfc3339_utc(&created_at_raw)?,
    })
}

impl SqliteStore {
    /// Appends an immutable [`AuditRow`] into `audit_log`.
    ///
    /// Verifies [`AuditRow::verify_monotonicity`] fail-closed BEFORE attempting the SQL insert.
    /// The underlying table also enforces append-only semantics (`BEFORE UPDATE` / `BEFORE DELETE`)
    /// and insert monotonicity via SQLite triggers.
    pub async fn append_audit(&self, row: &AuditRow) -> Result<(), StoreError> {
        if !row.verify_monotonicity() {
            tracing::warn!(
                call_id = %row.call_id,
                ring0 = ?row.ring0_verdict,
                pdp = ?row.pdp_verdict,
                second_judge = ?row.second_judge_verdict,
                final_verdict = ?row.final_verdict,
                "rejecting non-monotone AuditRow before insert"
            );
            return Err(StoreError::NonMonotoneAuditRow {
                call_id: row.call_id,
                ring0: row.ring0_verdict,
                pdp: row.pdp_verdict,
                second_judge: row.second_judge_verdict,
                final_verdict: row.final_verdict,
            });
        }

        require_non_empty("session_id", &row.session_id)?;
        require_non_empty("agent_id", &row.agent_id)?;
        require_non_empty("namespaced_tool", &row.namespaced_tool)?;

        let latency_ms = i64::try_from(row.latency_ms).map_err(|_| {
            StoreError::InvalidInput(format!("latency_ms exceeds i64::MAX: {}", row.latency_ms))
        })?;

        let jev_probs_json = match &row.jev_probs {
            Some(map) => {
                if let Some((family, val)) = map.iter().find(|(_, v)| !v.is_finite()) {
                    return Err(StoreError::InvalidInput(format!(
                        "non-finite jev_probs value `{val}` for family `{family}`"
                    )));
                }
                Some(serde_json::to_string(map)?)
            }
            None => None,
        };

        let tainted_sources_json = serde_json::to_string(&row.taint_state.tainted_sources)?;

        let sealed_handles_count = i64::from(row.sealed_handles_count);
        let canary_tripped_json = match &row.canary_tripped {
            Some(event) => {
                require_non_empty("canary_tripped.canary_id", &event.canary_id)?;
                require_non_empty("canary_tripped.session_id", &event.session_id)?;
                require_non_empty("canary_tripped.namespaced_tool", &event.namespaced_tool)?;
                require_non_empty("canary_tripped.encoding_matched", &event.encoding_matched)?;
                Some(serde_json::to_string(event)?)
            }
            None => None,
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let entry = [
            ("call_id", row.call_id.to_string().into()),
            ("session_id", row.session_id.as_str().into()),
            ("agent_id", row.agent_id.as_str().into()),
            ("task_id", row.task_id.as_deref().into()),
            ("namespaced_tool", row.namespaced_tool.as_str().into()),
            (
                "canonical_args_sha256",
                encode_hex32(&row.canonical_args_sha256).into(),
            ),
            ("ring0_verdict", verdict_to_str(row.ring0_verdict).into()),
            ("pdp_verdict", verdict_to_str(row.pdp_verdict).into()),
            ("jev_probs_json", jev_probs_json.into()),
            (
                "second_judge_verdict",
                row.second_judge_verdict.map(verdict_to_str).into(),
            ),
            ("final_verdict", verdict_to_str(row.final_verdict).into()),
            (
                "decision_status",
                decision_status_to_str(row.decision_status).into(),
            ),
            ("taint_trust", trust_to_str(row.taint_state.trust).into()),
            ("taint_sens", sens_to_str(row.taint_state.sens).into()),
            ("tainted_sources_json", tainted_sources_json.into()),
            ("latency_ms", latency_ms.into()),
            ("approved_by", row.approved_by.as_deref().into()),
            ("created_at", format_rfc3339_nanos(row.created_at).into()),
            ("sealed_handles_count", sealed_handles_count.into()),
            ("canary_tripped_json", canary_tripped_json.into()),
        ];
        let id = insert_exactly(&mut tx, "audit_log", "id", &entry).await?;
        let receipt = self.receipt_for_decision(&mut tx, id).await?;
        tx.commit().await?;
        self.receipt_written(receipt, row.approved_by.is_some());

        Ok(())
    }

    /// Lists the most recent `limit` audit rows ordered newest-first (`created_at DESC, id DESC`).
    pub async fn list_audit_recent(&self, limit: usize) -> Result<Vec<AuditRow>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT \
                call_id, session_id, agent_id, task_id, namespaced_tool, canonical_args_sha256, \
                ring0_verdict, pdp_verdict, jev_probs_json, second_judge_verdict, final_verdict, \
                decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms, \
                approved_by, sealed_handles_count, canary_tripped_json, created_at \
             FROM audit_log \
             ORDER BY created_at DESC, id DESC \
             LIMIT ?1",
        )
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_audit_row).collect()
    }

    /// Retrieves a single persisted [`AuditRow`] by its `call_id`, if present.
    pub async fn get_audit_by_call_id(
        &self,
        call_id: Uuid,
    ) -> Result<Option<AuditRow>, StoreError> {
        let row = sqlx::query(
            "SELECT \
                call_id, session_id, agent_id, task_id, namespaced_tool, canonical_args_sha256, \
                ring0_verdict, pdp_verdict, jev_probs_json, second_judge_verdict, final_verdict, \
                decision_status, taint_trust, taint_sens, tainted_sources_json, latency_ms, \
                approved_by, sealed_handles_count, canary_tripped_json, created_at \
             FROM audit_log \
             WHERE call_id = ?1",
        )
        .bind(call_id.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(decode_audit_row).transpose()
    }

    /// Persists one or more `dry_run = true` shadow-rule hits inside a single transaction.
    ///
    /// Rejects empty identifiers or `Verdict::Allow` fail-closed.
    pub async fn record_dry_run_hits(&self, hits: &[DryRunHit]) -> Result<(), StoreError> {
        if hits.is_empty() {
            return Ok(());
        }

        for hit in hits {
            require_non_empty("agent_id", &hit.agent_id)?;
            require_non_empty("namespaced_tool", &hit.namespaced_tool)?;
            require_non_empty("rule_id", &hit.rule_id)?;
            if hit.would_verdict == Verdict::Allow {
                return Err(StoreError::InvalidInput(
                    "dry_run_hits.would_verdict must be 'ask' or 'deny', never 'allow'".to_owned(),
                ));
            }
        }

        let mut tx = self.pool.begin().await?;
        for hit in hits {
            sqlx::query(
                "INSERT INTO dry_run_hits (\
                    call_id, agent_id, namespaced_tool, rule_id, would_verdict, created_at\
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(hit.call_id.to_string())
            .bind(&hit.agent_id)
            .bind(&hit.namespaced_tool)
            .bind(&hit.rule_id)
            .bind(verdict_to_str(hit.would_verdict))
            .bind(hit.created_at.timestamp_millis())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Lists all persisted [`DryRunHit`] entries associated with a given `call_id`.
    pub async fn list_dry_run_hits_by_call_id(
        &self,
        call_id: Uuid,
    ) -> Result<Vec<DryRunHit>, StoreError> {
        let rows = sqlx::query(
            "SELECT call_id, agent_id, namespaced_tool, rule_id, would_verdict, created_at \
             FROM dry_run_hits \
             WHERE call_id = ?1 \
             ORDER BY rule_id ASC, id ASC",
        )
        .bind(call_id.to_string())
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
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
            out.push(DryRunHit {
                call_id: parse_uuid(&cid_raw)?,
                agent_id: row.try_get("agent_id")?,
                namespaced_tool: row.try_get("namespaced_tool")?,
                rule_id: row.try_get("rule_id")?,
                would_verdict: str_to_verdict(&verdict_raw)?,
                created_at,
            });
        }
        Ok(out)
    }

    /// Aggregates `dry_run = true` shadow-rule impact counts over the trailing `window_hours`
    /// grouped by `(agent_id, namespaced_tool, rule_id)`.
    pub async fn dry_run_impact_summary(
        &self,
        window_hours: u64,
    ) -> Result<Vec<DryRunImpactRow>, StoreError> {
        let now = Utc::now();
        let since = window_hours
            .checked_mul(3_600)
            .and_then(|secs| i64::try_from(secs).ok())
            .and_then(Duration::try_seconds)
            .and_then(|delta| now.checked_sub_signed(delta))
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
        self.dry_run_impact_summary_since(since).await
    }

    /// Aggregates `dry_run = true` shadow-rule impact counts for hits with `created_at >= since`,
    /// grouped by `(agent_id, namespaced_tool, rule_id)`.
    pub async fn dry_run_impact_summary_since(
        &self,
        since: DateTime<Utc>,
    ) -> Result<Vec<DryRunImpactRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT \
                agent_id, \
                namespaced_tool, \
                rule_id, \
                SUM(CASE WHEN would_verdict = 'deny' THEN 1 ELSE 0 END) AS would_deny_count, \
                SUM(CASE WHEN would_verdict = 'ask' THEN 1 ELSE 0 END) AS would_ask_count \
             FROM dry_run_hits \
             WHERE created_at >= ?1 \
             GROUP BY agent_id, namespaced_tool, rule_id \
             ORDER BY would_deny_count DESC, would_ask_count DESC, \
                      agent_id ASC, namespaced_tool ASC, rule_id ASC",
        )
        .bind(since.timestamp_millis())
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(DryRunImpactRow {
                agent_id: row.try_get("agent_id")?,
                namespaced_tool: row.try_get("namespaced_tool")?,
                rule_id: row.try_get("rule_id")?,
                would_deny_count: row.try_get("would_deny_count")?,
                would_ask_count: row.try_get("would_ask_count")?,
            });
        }
        Ok(out)
    }

    /// Summarizes the most recent `limit` runs from `audit_log`, grouped by
    /// `COALESCE(task_id, session_id)` and ordered newest-first.
    pub async fn list_recent_runs(
        &self,
        limit: usize,
    ) -> Result<Vec<RecentRunSummary>, StoreError> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT \
                COALESCE(task_id, session_id) AS run_id, \
                MIN(session_id) AS session_id, \
                MAX(task_id) AS task_id, \
                MIN(agent_id) AS agent_id, \
                COUNT(*) AS total_calls, \
                SUM(CASE WHEN final_verdict = 'allow' THEN 1 ELSE 0 END) AS allowed_count, \
                SUM(CASE WHEN final_verdict = 'deny' THEN 1 ELSE 0 END) AS denied_count, \
                SUM(CASE WHEN final_verdict = 'ask' THEN 1 ELSE 0 END) AS staged_count, \
                SUM(CASE WHEN decision_status IN ('dry_run_would_deny', 'dry_run_would_ask') THEN 1 ELSE 0 END) AS dry_run_hits_count, \
                MIN(created_at) AS first_seen_at, \
                MAX(created_at) AS last_seen_at \
             FROM audit_log \
             GROUP BY COALESCE(task_id, session_id) \
             ORDER BY last_seen_at DESC, run_id ASC \
             LIMIT ?1",
        )
        .bind(limit_i64)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let first_raw: String = row.try_get("first_seen_at")?;
            let last_raw: String = row.try_get("last_seen_at")?;
            out.push(RecentRunSummary {
                run_id: row.try_get("run_id")?,
                session_id: row.try_get("session_id")?,
                task_id: row.try_get("task_id")?,
                agent_id: row.try_get("agent_id")?,
                total_calls: row.try_get("total_calls")?,
                allowed_count: row.try_get("allowed_count")?,
                denied_count: row.try_get("denied_count")?,
                staged_count: row.try_get("staged_count")?,
                dry_run_hits_count: row.try_get("dry_run_hits_count")?,
                first_seen_at: parse_rfc3339_utc(&first_raw)?,
                last_seen_at: parse_rfc3339_utc(&last_raw)?,
            });
        }
        Ok(out)
    }
}
