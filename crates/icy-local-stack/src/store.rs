//! SQLite state management & CLI backing operations for `icy ml status`, `icy ml unlearn`,
//! `icy dream run`, `icy dream list`, and `icy auditd --once`.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use icy_dream::{
    DreamConfig, DreamEngine, DreamTrace, load_dream_proposals, persist_dream_proposal,
    render_aspi_diff_card_json,
};
use icy_ml_types::{
    DreamProposal, DreamProposalStatus, EpisodeRecord, LOCAL_ML_SCHEMA_SQL, RiskFamily, SinkClass,
    Verdict, VsaHypervector, verdict_as_str, verdict_from_str_fail_closed,
};
use icy_vega::HeadKind;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use crate::error::LocalStackError;

/// Opens a local SQLite database at `db_path` (creating it if missing) and applies
/// the frozen `schemas/local_ml.sql` DDL idempotently.
pub async fn open_ml_sqlite_pool(db_path: &Path) -> Result<SqlitePool, LocalStackError> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            LocalStackError::InvalidState(format!(
                "failed to create sqlite parent dir {}: {e}",
                parent.display()
            ))
        })?;
    }
    let opts = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await?;
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(&pool).await?;
    Ok(pool)
}

/// Inserts or replaces an [`EpisodeRecord`] into SQLite `episodes`.
pub async fn persist_episode(pool: &SqlitePool, ep: &EpisodeRecord) -> Result<(), LocalStackError> {
    let hv_bytes = ep.vsa_hv.to_le_bytes();
    let fv_bytes = ep.features_f16.to_le_bytes();
    let owner_label_str = ep.owner_label.map(verdict_as_str);

    sqlx::query(
        "INSERT OR REPLACE INTO episodes (
             call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16,
             model_fingerprint, verdict, owner_label, tap_latency_ms,
             is_tainted, is_canary_tripped, unlearned_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )
    .bind(&ep.call_id)
    .bind(ep.ts_ms)
    .bind(ep.risk_family.as_str())
    .bind(ep.tool_schema_hash.as_slice())
    .bind(hv_bytes.as_slice())
    .bind(fv_bytes.as_slice())
    .bind(&ep.model_fingerprint)
    .bind(verdict_as_str(ep.verdict))
    .bind(owner_label_str)
    .bind(ep.tap_latency_ms)
    .bind(i64::from(ep.is_tainted))
    .bind(i64::from(ep.is_canary_tripped))
    .bind(ep.unlearned_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Result returned by [`unlearn_episode_in_sqlite`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlearnReport {
    pub call_id: String,
    pub rows_affected: u64,
    pub unlearned_at_ms: i64,
    pub vsa_row_zeroed: bool,
}

/// Immediately wipes the 512-byte VSA hypervector (`zeroblob(512)`) and sets `unlearned_at`
/// for `call_id` in SQLite `episodes` so it is excluded from all future Hamming memory loads
/// and training refits.
pub async fn unlearn_episode_in_sqlite(
    pool: &SqlitePool,
    call_id: &str,
    now_ms: i64,
) -> Result<UnlearnReport, LocalStackError> {
    let zero_hv = VsaHypervector::zeros().to_le_bytes();
    let res = sqlx::query(
        "UPDATE episodes
            SET unlearned_at = ?1,
                vsa_hv = ?2
          WHERE call_id = ?3",
    )
    .bind(now_ms)
    .bind(zero_hv.as_slice())
    .bind(call_id)
    .execute(pool)
    .await?;

    let rows_affected = res.rows_affected();
    Ok(UnlearnReport {
        call_id: call_id.to_owned(),
        rows_affected,
        unlearned_at_ms: now_ms,
        vsa_row_zeroed: rows_affected > 0,
    })
}

/// Per-risk-family status entry surfaced by `icy ml status`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FamilyStatus {
    pub risk_family: String,
    pub n_eff: f64,
    pub in_cold_start: bool,
}

/// Snapshot returned by [`query_ml_status`] (`icy ml status`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MlStatusSnapshot {
    pub active_head_kind: String,
    pub model_fingerprints: Vec<String>,
    pub vm_rss_kb: Option<u64>,
    pub vm_hwm_kb: Option<u64>,
    pub active_episodes: i64,
    pub unlearned_episodes: i64,
    pub active_tool_dicts: i64,
    pub dream_proposals_pending: i64,
    pub dream_proposals_approved: i64,
    pub dream_proposals_revoked: i64,
    pub burst_witnesses_total: i64,
    pub families: Vec<FamilyStatus>,
}

/// Reads Linux `/proc/self/status` for `(VmRSS_kB, VmHWM_kB)` safely without panics.
pub fn read_proc_self_memory_kb() -> (Option<u64>, Option<u64>) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut rss = None;
    let mut hwm = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            rss = rest
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            hwm = rest
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<u64>().ok());
        }
    }
    (rss, hwm)
}

/// Queries live ML status metrics from SQLite + `/proc/self/status` for `icy ml status`.
pub async fn query_ml_status(
    pool: &SqlitePool,
    active_head_kind: HeadKind,
) -> Result<MlStatusSnapshot, LocalStackError> {
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(pool).await?;

    let fp_rows = sqlx::query(
        "SELECT DISTINCT model_fingerprint FROM episodes WHERE unlearned_at IS NULL ORDER BY model_fingerprint",
    )
    .fetch_all(pool)
    .await?;
    let mut model_fingerprints: Vec<String> = Vec::with_capacity(fp_rows.len());
    for row in fp_rows {
        let fp: String = row.try_get("model_fingerprint")?;
        model_fingerprints.push(fp);
    }

    let active_episodes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM episodes WHERE unlearned_at IS NULL")
            .fetch_one(pool)
            .await?;
    let unlearned_episodes: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM episodes WHERE unlearned_at IS NOT NULL")
            .fetch_one(pool)
            .await?;
    let active_tool_dicts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tool_dicts")
        .fetch_one(pool)
        .await?;
    let dream_proposals_pending: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dream_proposals WHERE status = 'pending'")
            .fetch_one(pool)
            .await?;
    let dream_proposals_approved: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dream_proposals WHERE status = 'approved'")
            .fetch_one(pool)
            .await?;
    let dream_proposals_revoked: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dream_proposals WHERE status = 'revoked'")
            .fetch_one(pool)
            .await?;
    let burst_witnesses_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM burst_witnesses")
        .fetch_one(pool)
        .await?;

    let gov_rows = sqlx::query("SELECT risk_family, n_eff FROM governor_state")
        .fetch_all(pool)
        .await?;
    let mut neff_map: BTreeMap<String, f64> = BTreeMap::new();
    for row in gov_rows {
        let fam: String = row.try_get("risk_family")?;
        let neff: f64 = row.try_get("n_eff")?;
        neff_map.insert(fam, neff);
    }

    let cold_min = icy_governor::DEFAULT_COLD_START_MIN_N_EFF;
    let mut families = Vec::with_capacity(RiskFamily::COUNT);
    for fam in RiskFamily::ALL {
        let n_eff = neff_map.get(fam.as_str()).copied().unwrap_or(0.0);
        families.push(FamilyStatus {
            risk_family: fam.as_str().to_owned(),
            n_eff,
            in_cold_start: !n_eff.is_finite() || n_eff < cold_min,
        });
    }

    let (vm_rss_kb, vm_hwm_kb) = read_proc_self_memory_kb();

    Ok(MlStatusSnapshot {
        active_head_kind: active_head_kind.as_str().to_owned(),
        model_fingerprints,
        vm_rss_kb,
        vm_hwm_kb,
        active_episodes,
        unlearned_episodes,
        active_tool_dicts,
        dream_proposals_pending,
        dream_proposals_approved,
        dream_proposals_revoked,
        burst_witnesses_total,
        families,
    })
}

/// Summary returned by [`run_dream_batch_from_sqlite`] (`icy dream run`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamRunSummary {
    pub approved_ask_episodes_scanned: usize,
    pub deny_witnesses_scanned: usize,
    pub proposals_persisted_pending: usize,
    pub rejected_candidates: usize,
    pub diff_cards_json: Vec<String>,
}

/// Runs a Dream-Cycle compilation batch over SQLite `episodes`, persisting ONLY verified
/// `Pending` proposals (`owner_sig = NULL`; NEVER auto-commits `permit` rules!).
pub async fn run_dream_batch_from_sqlite(
    pool: &SqlitePool,
    now_ms: i64,
) -> Result<DreamRunSummary, LocalStackError> {
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(pool).await?;

    let rows = sqlx::query(
        "SELECT call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv,
                verdict, owner_label, is_tainted, is_canary_tripped
           FROM episodes
          WHERE unlearned_at IS NULL",
    )
    .fetch_all(pool)
    .await?;

    let mut approved_asks: Vec<DreamTrace> = Vec::new();
    let mut deny_witnesses: Vec<DreamTrace> = Vec::new();

    for row in rows {
        let call_id: String = row.try_get("call_id")?;
        let ts_ms: i64 = row.try_get("ts_ms")?;
        let fam_str: String = row.try_get("risk_family")?;
        let Ok(risk_family) = RiskFamily::from_str(&fam_str) else {
            continue;
        };
        let hash_blob: Vec<u8> = row.try_get("tool_schema_hash")?;
        let Ok(tool_schema_hash) = <[u8; 32]>::try_from(hash_blob.as_slice()) else {
            continue;
        };
        let hv_blob: Vec<u8> = row.try_get("vsa_hv")?;
        let vsa_hv = VsaHypervector::try_from_le_slice(&hv_blob).ok();
        let verdict_str: String = row.try_get("verdict")?;
        let verdict = verdict_from_str_fail_closed(&verdict_str);
        let owner_label_opt: Option<String> = row.try_get("owner_label")?;
        let owner_label = owner_label_opt.as_deref().map(verdict_from_str_fail_closed);
        let is_tainted: i64 = row.try_get("is_tainted")?;
        let is_canary_tripped: i64 = row.try_get("is_canary_tripped")?;

        let sink_class = match risk_family {
            RiskFamily::Shell | RiskFamily::CodeExec => SinkClass::Exec,
            RiskFamily::FsWrite => SinkClass::WriteLocal,
            RiskFamily::NetEgress | RiskFamily::McpEmail => SinkClass::NetEgress,
            RiskFamily::Payment => SinkClass::Financial,
            RiskFamily::SecretRead | RiskFamily::Generic => SinkClass::ReadOnly,
        };
        let trace = DreamTrace {
            call_id,
            tool_name: format!("{}__tool", risk_family.as_str()),
            tool_schema_hash,
            risk_family,
            sink_class,
            canonical_path: Some(format!("/workspace/{}/item", risk_family.as_str())),
            canonical_host: None,
            canonical_args: "{}".to_owned(),
            has_untrusted_taint: is_tainted != 0,
            has_sensitive_taint: is_canary_tripped != 0,
            owner_label: owner_label.unwrap_or(verdict),
            is_canary_tripped: is_canary_tripped != 0,
            ts_ms,
            vsa_hv,
        };

        if verdict == Verdict::Deny || owner_label == Some(Verdict::Deny) || is_canary_tripped != 0
        {
            deny_witnesses.push(trace);
        } else if verdict == Verdict::Ask && owner_label == Some(Verdict::Allow) {
            approved_asks.push(trace);
        }
    }

    let engine = DreamEngine::new(DreamConfig::default())?;
    let report = engine
        .run_dream_cycle(&approved_asks, &deny_witnesses, None, now_ms)
        .await?;

    let mut persisted = 0usize;
    let mut diff_cards_json = Vec::new();
    for bundle in report
        .permit_proposals
        .into_iter()
        .chain(report.monotone_narrowing_proposals)
    {
        // Hard invariant: CLI dream run NEVER auto-approves or attaches owner_sig.
        let mut pending = bundle.proposal;
        pending.status = DreamProposalStatus::Pending;
        pending.owner_sig = None;
        persist_dream_proposal(pool, &pending).await?;
        persisted += 1;
        diff_cards_json.push(render_aspi_diff_card_json(&bundle.diff_card, now_ms)?);
    }

    Ok(DreamRunSummary {
        approved_ask_episodes_scanned: approved_asks.len(),
        deny_witnesses_scanned: deny_witnesses.len(),
        proposals_persisted_pending: persisted,
        rejected_candidates: report.rejected_candidates.len(),
        diff_cards_json,
    })
}

/// Loads all Dream-Cycle proposals from SQLite `dream_proposals` for `icy dream list`.
pub async fn list_dream_proposals_from_sqlite(
    pool: &SqlitePool,
) -> Result<Vec<DreamProposal>, LocalStackError> {
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(pool).await?;
    let proposals = load_dream_proposals(pool).await?;
    Ok(proposals)
}
