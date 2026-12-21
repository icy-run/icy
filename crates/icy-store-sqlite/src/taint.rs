//! Strictly monotonic session and persistent artifact taint ledger operations.

use chrono::Utc;
use icy_types::TaintState;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::codec::{
    format_rfc3339_nanos, require_non_empty, sens_to_str, str_to_sens, str_to_trust, trust_to_str,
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
                (current.join(incoming), true)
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
                (current.join(incoming), true)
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
