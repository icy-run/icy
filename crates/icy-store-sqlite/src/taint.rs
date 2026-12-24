//! Strictly monotonic session and persistent artifact taint ledger operations.

use chrono::{DateTime, Utc};
use icy_types::TaintState;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::codec::{
    format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty, sens_to_str, str_to_sens,
    str_to_trust, trust_to_str,
};
use crate::{SqliteStore, StoreError};

/// Classification for persistent tainted artifacts stored in `artifact_taint`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// Filesystem artifact keyed by canonical path.
    File,
    /// Persistent agent memory / note / KV entry keyed by memory key.
    Memory,
}

impl ArtifactKind {
    /// Returns the canonical database representation (`"file"` or `"memory"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Memory => "memory",
        }
    }
}

fn decode_taint_row(
    trust: &str,
    sens: &str,
    tainted_sources_json: &str,
) -> Result<TaintState, StoreError> {
    let trust = str_to_trust(trust)?;
    let sens = str_to_sens(sens)?;
    let tainted_sources: Vec<String> = serde_json::from_str(tainted_sources_json)
        .map_err(|e| StoreError::CorruptData(format!("invalid tainted_sources_json: {e}")))?;

    Ok(TaintState {
        trust,
        sens,
        tainted_sources,
    })
}

impl SqliteStore {
    /// Loads the current taint state for `session_id`, returning [`TaintState::clean()`]
    /// if no taint has been recorded yet.
    pub async fn get_session_taint(&self, session_id: &str) -> Result<TaintState, StoreError> {
        require_non_empty("session_id", session_id)?;

        let row = sqlx::query(
            "SELECT trust, sens, tainted_sources_json FROM taint_ledger WHERE session_id = ?1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let trust: String = r.try_get("trust")?;
                let sens: String = r.try_get("sens")?;
                let sources: String = r.try_get("tainted_sources_json")?;
                decode_taint_row(&trust, &sens, &sources)
            }
            None => Ok(TaintState::clean()),
        }
    }

    /// Monotonically merges `incoming` into `session_id`'s persisted [`TaintState`] via
    /// [`TaintState::join`] inside a `BEGIN IMMEDIATE` transaction and returns the new state.
    ///
    /// Taint levels and sources never downgrade.
    pub async fn merge_session_taint(
        &self,
        session_id: &str,
        incoming: &TaintState,
    ) -> Result<TaintState, StoreError> {
        require_non_empty("session_id", session_id)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing = sqlx::query(
            "SELECT trust, sens, tainted_sources_json FROM taint_ledger WHERE session_id = ?1",
        )
        .bind(session_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (merged, existed) = match existing {
            Some(r) => {
                let trust: String = r.try_get("trust")?;
                let sens: String = r.try_get("sens")?;
                let sources: String = r.try_get("tainted_sources_json")?;
                let current = decode_taint_row(&trust, &sens, &sources)?;
                let merged = current.join(incoming);
                if merged == current {
                    // Nothing new, so `updated_at` still says when this taint was first seen.
                    return Ok(current);
                }
                (merged, true)
            }
            None => (TaintState::clean().join(incoming), false),
        };

        let sources_json = serde_json::to_string(&merged.tainted_sources)?;
        let now = format_rfc3339_nanos(Utc::now());

        if existed {
            sqlx::query(
                "UPDATE taint_ledger \
                 SET trust = ?1, sens = ?2, tainted_sources_json = ?3, updated_at = ?4 \
                 WHERE session_id = ?5",
            )
            .bind(trust_to_str(merged.trust))
            .bind(sens_to_str(merged.sens))
            .bind(&sources_json)
            .bind(&now)
            .bind(session_id)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO taint_ledger \
                 (session_id, trust, sens, tainted_sources_json, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .bind(session_id)
            .bind(trust_to_str(merged.trust))
            .bind(sens_to_str(merged.sens))
            .bind(&sources_json)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(merged)
    }

    /// When `session_id`'s taint last changed, or `None` if it has none.
    pub async fn session_taint_updated_at(
        &self,
        session_id: &str,
    ) -> Result<Option<DateTime<Utc>>, StoreError> {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT updated_at FROM taint_ledger WHERE session_id = ?1")
                .bind(session_id)
                .fetch_optional(&self.pool)
                .await?;
        raw.as_deref().map(parse_rfc3339_utc).transpose()
    }

    /// When the taint of `(artifact_key, kind)` last changed, or `None` if it has none.
    pub async fn artifact_taint_updated_at(
        &self,
        artifact_key: &str,
        kind: ArtifactKind,
    ) -> Result<Option<DateTime<Utc>>, StoreError> {
        let raw: Option<String> = sqlx::query_scalar(
            "SELECT updated_at FROM artifact_taint WHERE artifact_key = ?1 AND kind = ?2",
        )
        .bind(artifact_key)
        .bind(kind.as_str())
        .fetch_optional(&self.pool)
        .await?;
        raw.as_deref().map(parse_rfc3339_utc).transpose()
    }

    /// Notes that `agent_key` uses `session_id`, and gives that session the joined taint of every
    /// session used by that agent or by one of `teammates`. Without this, an agent could drop its
    /// taint by picking a new session id or by passing the work on.
    pub async fn carry_agent_taint(
        &self,
        agent_key: &str,
        teammates: &[&str],
        session_id: &str,
    ) -> Result<TaintState, StoreError> {
        require_non_empty("agent_key", agent_key)?;
        require_non_empty("session_id", session_id)?;

        sqlx::query("INSERT OR IGNORE INTO agent_sessions (agent_key, session_id) VALUES (?1, ?2)")
            .bind(agent_key)
            .bind(session_id)
            .execute(&self.pool)
            .await?;

        let mut sources = teammates.to_vec();
        sources.push(agent_key);
        // DISTINCT, because an agent's sessions mostly end up with the same taint.
        let rows = sqlx::query(
            "SELECT DISTINCT t.trust, t.sens, t.tainted_sources_json \
             FROM agent_sessions a JOIN taint_ledger t ON t.session_id = a.session_id \
             WHERE a.agent_key IN (SELECT value FROM json_each(?1))",
        )
        .bind(serde_json::to_string(&sources)?)
        .fetch_all(&self.pool)
        .await?;
        let mut carried = TaintState::clean();
        for row in &rows {
            let trust: String = row.try_get("trust")?;
            let sens: String = row.try_get("sens")?;
            let sources: String = row.try_get("tainted_sources_json")?;
            carried = carried.join(&decode_taint_row(&trust, &sens, &sources)?);
        }

        let current = self.get_session_taint(session_id).await?;
        if current.join(&carried) == current {
            return Ok(current);
        }
        self.merge_session_taint(session_id, &carried).await
    }

    /// Forgets which sessions `agent_keys` have used, so their next new sessions start clean. The
    /// old sessions keep their taint. Returns how many sessions were forgotten.
    pub async fn forget_agent_sessions(&self, agent_keys: &[&str]) -> Result<u64, StoreError> {
        for agent_key in agent_keys {
            require_non_empty("agent_key", agent_key)?;
        }
        let done = sqlx::query(
            "DELETE FROM agent_sessions WHERE agent_key IN (SELECT value FROM json_each(?1))",
        )
        .bind(serde_json::to_string(agent_keys)?)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    /// Loads the persistent taint state for `(artifact_key, kind)`, returning
    /// [`TaintState::clean()`] if no taint has been recorded yet.
    pub async fn get_artifact_taint(
        &self,
        artifact_key: &str,
        kind: ArtifactKind,
    ) -> Result<TaintState, StoreError> {
        require_non_empty("artifact_key", artifact_key)?;

        let row = sqlx::query(
            "SELECT trust, sens, tainted_sources_json \
             FROM artifact_taint \
             WHERE artifact_key = ?1 AND kind = ?2",
        )
        .bind(artifact_key)
        .bind(kind.as_str())
        .fetch_optional(&self.pool)
        .await?;

        match row {
            Some(r) => {
                let trust: String = r.try_get("trust")?;
                let sens: String = r.try_get("sens")?;
                let sources: String = r.try_get("tainted_sources_json")?;
                decode_taint_row(&trust, &sens, &sources)
            }
            None => Ok(TaintState::clean()),
        }
    }

    /// Monotonically merges `incoming` into the persistent taint record for `(artifact_key, kind)`
    /// via [`TaintState::join`] inside a `BEGIN IMMEDIATE` transaction and returns the new state.
    ///
    /// Persists across process and database restarts and never downgrades.
    pub async fn merge_artifact_taint(
        &self,
        artifact_key: &str,
        kind: ArtifactKind,
        incoming: &TaintState,
    ) -> Result<TaintState, StoreError> {
        require_non_empty("artifact_key", artifact_key)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing = sqlx::query(
            "SELECT trust, sens, tainted_sources_json \
             FROM artifact_taint \
             WHERE artifact_key = ?1 AND kind = ?2",
        )
        .bind(artifact_key)
        .bind(kind.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let (merged, existed) = match existing {
            Some(r) => {
                let trust: String = r.try_get("trust")?;
                let sens: String = r.try_get("sens")?;
                let sources: String = r.try_get("tainted_sources_json")?;
                let current = decode_taint_row(&trust, &sens, &sources)?;
                let merged = current.join(incoming);
                if merged == current {
                    // Nothing new, so `updated_at` still says when this taint was first seen.
                    return Ok(current);
                }
                (merged, true)
            }
            None => (TaintState::clean().join(incoming), false),
        };

        let sources_json = serde_json::to_string(&merged.tainted_sources)?;
        let now = format_rfc3339_nanos(Utc::now());

        if existed {
            sqlx::query(
                "UPDATE artifact_taint \
                 SET trust = ?1, sens = ?2, tainted_sources_json = ?3, updated_at = ?4 \
                 WHERE artifact_key = ?5 AND kind = ?6",
            )
            .bind(trust_to_str(merged.trust))
            .bind(sens_to_str(merged.sens))
            .bind(&sources_json)
            .bind(&now)
            .bind(artifact_key)
            .bind(kind.as_str())
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "INSERT INTO artifact_taint \
                 (artifact_key, kind, trust, sens, tainted_sources_json, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(artifact_key)
            .bind(kind.as_str())
            .bind(trust_to_str(merged.trust))
            .bind(sens_to_str(merged.sens))
            .bind(&sources_json)
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(merged)
    }
}
