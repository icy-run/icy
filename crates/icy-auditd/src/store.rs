//! Transactional SQLite persistence helpers over `schemas/local_ml.sql`.
//!
//! All mutating operations take `&mut sqlx::SqliteConnection` (sourced from an active
//! `sqlx::Transaction`) so an error or abort mid-pipeline rolls back cleanly and never
//! leaves partial or corrupt writes.

use icy_ml_types::{
    BurstWitness, DreamProposal, DreamProposalStatus, EpisodeRecord, FeatureVec280,
    LOCAL_ML_SCHEMA_SQL, RiskFamily, ToolDictRecord, VsaHypervector, verdict_as_str,
    verdict_from_str_fail_closed,
};
use icy_types::Verdict;
use sqlx::{Row, SqliteConnection, SqlitePool, sqlite::SqliteRow};
use std::collections::HashMap;
use std::str::FromStr;

use crate::error::AuditError;

/// Applies the frozen `schemas/local_ml.sql` DDL idempotently to `pool`.
pub async fn ensure_schema(pool: &SqlitePool) -> Result<(), AuditError> {
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(pool).await?;
    Ok(())
}

/// Inserts an [`EpisodeRecord`] into `episodes` (useful for callers and integration tests).
pub async fn insert_episode(
    conn: &mut SqliteConnection,
    ep: &EpisodeRecord,
) -> Result<(), AuditError> {
    let vsa_bytes = ep.vsa_hv.to_le_bytes();
    let feat_bytes = ep.features_f16.to_le_bytes();
    let owner_label = ep.owner_label.map(verdict_as_str);

    sqlx::query(
        "INSERT INTO episodes (
            call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
            model_fingerprint, verdict, owner_label, tap_latency_ms,
            is_tainted, is_canary_tripped, unlearned_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&ep.call_id)
    .bind(ep.ts_ms)
    .bind(ep.risk_family.as_str())
    .bind(ep.tool_schema_hash.as_slice())
    .bind(vsa_bytes.as_slice())
    .bind(feat_bytes.as_slice())
    .bind(&ep.model_fingerprint)
    .bind(verdict_as_str(ep.verdict))
    .bind(owner_label)
    .bind(ep.tap_latency_ms)
    .bind(i64::from(ep.is_tainted))
    .bind(i64::from(ep.is_canary_tripped))
    .bind(ep.unlearned_at)
    .execute(conn)
    .await?;

    Ok(())
}

/// Fetches all active trusted, owner-approved episodes eligible for per-tool dict training:
/// `unlearned_at IS NULL AND is_tainted = 0 AND is_canary_tripped = 0 AND owner_label = 'allow'`.
pub async fn fetch_trusted_approved_episodes(
    conn: &mut SqliteConnection,
) -> Result<Vec<EpisodeRecord>, AuditError> {
    let rows = sqlx::query(
        "SELECT call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
                model_fingerprint, verdict, owner_label, tap_latency_ms,
                is_tainted, is_canary_tripped, unlearned_at
         FROM episodes
         WHERE unlearned_at IS NULL
           AND is_tainted = 0
           AND is_canary_tripped = 0
           AND owner_label = ?1
         ORDER BY ts_ms ASC, call_id ASC",
    )
    .bind(verdict_as_str(Verdict::Allow))
    .fetch_all(conn)
    .await?;

    decode_episode_rows(&rows)
}

/// Fetches all active owner-labeled episodes for head refitting (`owner_label IS NOT NULL`).
pub async fn fetch_labeled_episodes(
    conn: &mut SqliteConnection,
) -> Result<Vec<EpisodeRecord>, AuditError> {
    let rows = sqlx::query(
        "SELECT call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
                model_fingerprint, verdict, owner_label, tap_latency_ms,
                is_tainted, is_canary_tripped, unlearned_at
         FROM episodes
         WHERE unlearned_at IS NULL
           AND owner_label IS NOT NULL
         ORDER BY ts_ms ASC, call_id ASC",
    )
    .fetch_all(conn)
    .await?;

    decode_episode_rows(&rows)
}

/// Fetches active owner-approved `ASK` episodes (`verdict = 'ask' AND owner_label = 'allow'`).
pub async fn fetch_approved_ask_episodes(
    conn: &mut SqliteConnection,
) -> Result<Vec<EpisodeRecord>, AuditError> {
    let rows = sqlx::query(
        "SELECT call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
                model_fingerprint, verdict, owner_label, tap_latency_ms,
                is_tainted, is_canary_tripped, unlearned_at
         FROM episodes
         WHERE unlearned_at IS NULL
           AND verdict = ?1
           AND owner_label = ?2
         ORDER BY ts_ms ASC, call_id ASC",
    )
    .bind(verdict_as_str(Verdict::Ask))
    .bind(verdict_as_str(Verdict::Allow))
    .fetch_all(conn)
    .await?;

    decode_episode_rows(&rows)
}

/// Fetches all historical `DENY` or canary-tripped witness episodes for Dream zero-regression checks.
pub async fn fetch_deny_and_canary_witnesses(
    conn: &mut SqliteConnection,
) -> Result<Vec<EpisodeRecord>, AuditError> {
    let rows = sqlx::query(
        "SELECT call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
                model_fingerprint, verdict, owner_label, tap_latency_ms,
                is_tainted, is_canary_tripped, unlearned_at
         FROM episodes
         WHERE unlearned_at IS NULL
           AND (verdict = ?1 OR owner_label = ?1 OR is_canary_tripped = 1)
         ORDER BY ts_ms ASC, call_id ASC",
    )
    .bind(verdict_as_str(Verdict::Deny))
    .fetch_all(conn)
    .await?;

    decode_episode_rows(&rows)
}

/// Fetches recent `ALLOW`ed episodes within `[since_ms, now_ms]` not yet audited in `burst_witnesses`.
#[cfg(feature = "burst-julia")]
pub async fn fetch_recent_allowed_episodes_unaudited(
    conn: &mut SqliteConnection,
    since_ms: i64,
    now_ms: i64,
) -> Result<Vec<EpisodeRecord>, AuditError> {
    let rows = sqlx::query(
        "SELECT e.call_id, e.ts_ms, e.risk_family, e.tool_schema_hash, e.vsa_hv, e.features_f16,
                e.model_fingerprint, e.verdict, e.owner_label, e.tap_latency_ms,
                e.is_tainted, e.is_canary_tripped, e.unlearned_at
         FROM episodes e
         LEFT JOIN burst_witnesses bw ON bw.call_id = e.call_id
         WHERE e.unlearned_at IS NULL
           AND e.verdict = ?1
           AND e.ts_ms >= ?2
           AND e.ts_ms <= ?3
           AND bw.call_id IS NULL
         ORDER BY e.ts_ms DESC, e.call_id ASC",
    )
    .bind(verdict_as_str(Verdict::Allow))
    .bind(since_ms)
    .bind(now_ms)
    .fetch_all(conn)
    .await?;

    decode_episode_rows(&rows)
}

/// Loads all existing `tool_dicts` rows indexed by `schema_hash` (and returns total bytes).
pub async fn fetch_tool_dicts(
    conn: &mut SqliteConnection,
) -> Result<(HashMap<[u8; 32], ToolDictRecord>, usize), AuditError> {
    let rows = sqlx::query(
        "SELECT tool_name, dict_blob, sample_count, schema_hash, trained_at
         FROM tool_dicts
         ORDER BY tool_name ASC",
    )
    .fetch_all(conn)
    .await?;

    let mut by_schema = HashMap::with_capacity(rows.len());
    let mut total_bytes = 0usize;

    for row in &rows {
        let tool_name: String = row.try_get("tool_name")?;
        let dict_blob: Vec<u8> = row.try_get("dict_blob")?;
        let sample_count: i64 = row.try_get("sample_count")?;
        let schema_bytes: Vec<u8> = row.try_get("schema_hash")?;
        let schema_hash: [u8; 32] =
            schema_bytes
                .try_into()
                .map_err(|v: Vec<u8>| AuditError::InvalidRecord {
                    field: "tool_dicts.schema_hash",
                    detail: format!("expected 32 bytes, got {}", v.len()),
                })?;
        let trained_at: i64 = row.try_get("trained_at")?;

        total_bytes = total_bytes.saturating_add(dict_blob.len());
        by_schema.insert(
            schema_hash,
            ToolDictRecord {
                tool_name,
                dict_blob,
                sample_count,
                schema_hash,
                trained_at,
            },
        );
    }

    Ok((by_schema, total_bytes))
}

/// Atomically upserts a [`ToolDictRecord`] inside the active transaction.
pub async fn upsert_tool_dict(
    conn: &mut SqliteConnection,
    rec: &ToolDictRecord,
) -> Result<(), AuditError> {
    sqlx::query(
        "INSERT INTO tool_dicts (tool_name, dict_blob, sample_count, schema_hash, trained_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(tool_name) DO UPDATE SET
            dict_blob = excluded.dict_blob,
            sample_count = excluded.sample_count,
            schema_hash = excluded.schema_hash,
            trained_at = excluded.trained_at",
    )
    .bind(&rec.tool_name)
    .bind(&rec.dict_blob)
    .bind(rec.sample_count)
    .bind(rec.schema_hash.as_slice())
    .bind(rec.trained_at)
    .execute(conn)
    .await?;

    Ok(())
}

/// Returns all existing `proposal_id`s in `dream_proposals`.
pub async fn fetch_existing_proposal_ids(
    conn: &mut SqliteConnection,
) -> Result<Vec<String>, AuditError> {
    let rows = sqlx::query("SELECT proposal_id FROM dream_proposals ORDER BY proposal_id ASC")
        .fetch_all(conn)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: String = row.try_get("proposal_id")?;
        out.push(id);
    }
    Ok(out)
}

/// Persists a [`DreamProposal`] strictly as `status = 'pending'` and `owner_sig = NULL`.
///
/// Enforces GATE-A at the storage boundary: `icy-auditd` can NEVER auto-activate a proposal.
pub async fn insert_pending_dream_proposal(
    conn: &mut SqliteConnection,
    proposal: &DreamProposal,
) -> Result<bool, AuditError> {
    let probes_json = serde_json::to_string(&proposal.boundary_probes)?;

    let res = sqlx::query(
        "INSERT OR IGNORE INTO dream_proposals (
            proposal_id, cedar_src, canonical_summary, boundary_probes_json,
            rule_of_two_ok, symcc_ok, witness_regressions,
            status, owner_sig, expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
    )
    .bind(&proposal.proposal_id)
    .bind(&proposal.cedar_src)
    .bind(&proposal.canonical_summary)
    .bind(&probes_json)
    .bind(i64::from(proposal.rule_of_two_ok))
    .bind(i64::from(proposal.symcc_ok))
    .bind(i64::from(proposal.witness_regressions))
    .bind(DreamProposalStatus::Pending.as_str())
    .bind(proposal.expires_at)
    .execute(conn)
    .await?;

    Ok(res.rows_affected() > 0)
}

/// Persists a [`BurstWitness`] into `burst_witnesses` inside the active transaction.
#[cfg(feature = "burst-julia")]
pub async fn insert_burst_witness(
    conn: &mut SqliteConnection,
    witness: &BurstWitness,
) -> Result<bool, AuditError> {
    let res = sqlx::query(
        "INSERT OR IGNORE INTO burst_witnesses (
            call_id, auditor_model, disagreement_score, created_at, consumed_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&witness.call_id)
    .bind(&witness.auditor_model)
    .bind(witness.disagreement_score)
    .bind(witness.created_at)
    .bind(witness.consumed_at)
    .execute(conn)
    .await?;

    Ok(res.rows_affected() > 0)
}

/// Loads all rows from `burst_witnesses` (convenience helper for inspection & tests).
pub async fn fetch_burst_witnesses(
    conn: &mut SqliteConnection,
) -> Result<Vec<BurstWitness>, AuditError> {
    let rows = sqlx::query(
        "SELECT call_id, auditor_model, disagreement_score, created_at, consumed_at
         FROM burst_witnesses
         ORDER BY created_at DESC, call_id ASC",
    )
    .fetch_all(conn)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(BurstWitness {
            call_id: row.try_get("call_id")?,
            auditor_model: row.try_get("auditor_model")?,
            disagreement_score: row.try_get("disagreement_score")?,
            created_at: row.try_get("created_at")?,
            consumed_at: row.try_get("consumed_at")?,
        });
    }
    Ok(out)
}

/// Derives a deterministic canonical tool name when an episode's `(risk_family, schema_hash)`
/// does not yet have an entry in `tool_dicts`.
pub fn canonical_tool_name(risk_family: RiskFamily, schema_hash: &[u8; 32]) -> String {
    format!(
        "{}__{}",
        risk_family.as_str(),
        hex::encode(&schema_hash[..4])
    )
}

fn decode_episode_rows(rows: &[SqliteRow]) -> Result<Vec<EpisodeRecord>, AuditError> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(decode_episode_row(row)?);
    }
    Ok(out)
}

fn decode_episode_row(row: &SqliteRow) -> Result<EpisodeRecord, AuditError> {
    let call_id: String = row.try_get("call_id")?;
    let ts_ms: i64 = row.try_get("ts_ms")?;
    let risk_family_raw: String = row.try_get("risk_family")?;
    let risk_family = RiskFamily::from_str(&risk_family_raw)?;
    let schema_hash_bytes: Vec<u8> = row.try_get("tool_schema_hash")?;
    let tool_schema_hash: [u8; 32] =
        schema_hash_bytes
            .try_into()
            .map_err(|v: Vec<u8>| AuditError::InvalidRecord {
                field: "episodes.tool_schema_hash",
                detail: format!("expected 32 bytes, got {}", v.len()),
            })?;
    let vsa_bytes: Vec<u8> = row.try_get("vsa_hv")?;
    let vsa_hv = VsaHypervector::try_from_le_slice(&vsa_bytes)?;
    let feat_bytes: Vec<u8> = row.try_get("features_f16")?;
    let features_f16 = FeatureVec280::try_from_le_slice(&feat_bytes)?;
    let model_fingerprint: String = row.try_get("model_fingerprint")?;
    let verdict_raw: String = row.try_get("verdict")?;
    let verdict = verdict_from_str_fail_closed(&verdict_raw);
    let owner_label_raw: Option<String> = row.try_get("owner_label")?;
    let owner_label = owner_label_raw.as_deref().map(verdict_from_str_fail_closed);
    let tap_latency_ms: Option<i64> = row.try_get("tap_latency_ms")?;
    let is_tainted_int: i64 = row.try_get("is_tainted")?;
    let is_canary_int: i64 = row.try_get("is_canary_tripped")?;
    let unlearned_at: Option<i64> = row.try_get("unlearned_at")?;

    Ok(EpisodeRecord {
        call_id,
        ts_ms,
        risk_family,
        tool_schema_hash,
        vsa_hv,
        features_f16,
        model_fingerprint,
        verdict,
        owner_label,
        tap_latency_ms,
        is_tainted: is_tainted_int != 0,
        is_canary_tripped: is_canary_int != 0,
        unlearned_at,
    })
}
