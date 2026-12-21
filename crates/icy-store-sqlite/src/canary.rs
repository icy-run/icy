//! Canary token metadata persistence (SHA-256 digests only; never plaintext secrets).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty};
use crate::{SqliteStore, StoreError};

/// Supported canary token kinds permitted in `canary_tokens.kind`.
pub const VALID_CANARY_KINDS: [&str; 4] = ["aws_key", "api_key", "decoy_email", "decoy_url"];

/// Persisted canary token metadata record from `canary_tokens`.
///
/// Stores only the 32-byte SHA-256 digest (`value_sha256`) of the planted decoy token;
/// plaintext canary secrets are never written to disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryTokenRecord {
    pub canary_id: String,
    pub session_id: String,
    pub kind: String,
    #[serde(with = "icy_types::codec::hex32")]
    pub value_sha256: [u8; 32],
    pub source_path: Option<String>,
    pub created_at: DateTime<Utc>,
    pub tripped_at: Option<DateTime<Utc>>,
}

fn validate_canary_kind(kind: &str) -> Result<(), StoreError> {
    if VALID_CANARY_KINDS.contains(&kind) {
        Ok(())
    } else {
        Err(StoreError::InvalidInput(format!(
            "invalid canary token kind `{kind}`; expected one of: {}",
            VALID_CANARY_KINDS.join(", ")
        )))
    }
}

fn decode_canary_row(row: &sqlx::sqlite::SqliteRow) -> Result<CanaryTokenRecord, StoreError> {
    let canary_id: String = row.try_get("canary_id")?;
    let session_id: String = row.try_get("session_id")?;
    let kind: String = row.try_get("kind")?;
    let value_sha256_raw: Vec<u8> = row.try_get("value_sha256")?;
    let source_path: Option<String> = row.try_get("source_path")?;
    let created_at_raw: String = row.try_get("created_at")?;
    let tripped_at_raw: Option<String> = row.try_get("tripped_at")?;

    if !VALID_CANARY_KINDS.contains(&kind.as_str()) {
        return Err(StoreError::CorruptData(format!(
            "unknown canary kind `{kind}` in canary_tokens"
        )));
    }

    let value_sha256: [u8; 32] = value_sha256_raw.try_into().map_err(|raw: Vec<u8>| {
        StoreError::CorruptData(format!(
            "expected 32-byte value_sha256 BLOB in canary_tokens, got {} bytes",
            raw.len()
        ))
    })?;

    Ok(CanaryTokenRecord {
        canary_id,
        session_id,
        kind,
        value_sha256,
        source_path,
        created_at: parse_rfc3339_utc(&created_at_raw)?,
        tripped_at: tripped_at_raw
            .as_deref()
            .map(parse_rfc3339_utc)
            .transpose()?,
    })
}

impl SqliteStore {
    /// Persists a canary token metadata record into `canary_tokens`.
    ///
    /// Fails closed on empty `canary_id` / `session_id` or unsupported `kind`.
    pub async fn record_canary_token(&self, record: &CanaryTokenRecord) -> Result<(), StoreError> {
        require_non_empty("canary_id", &record.canary_id)?;
        require_non_empty("session_id", &record.session_id)?;
        validate_canary_kind(&record.kind)?;

        sqlx::query(
            "INSERT INTO canary_tokens (\
                canary_id, session_id, kind, value_sha256, source_path, created_at, tripped_at\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&record.canary_id)
        .bind(&record.session_id)
        .bind(&record.kind)
        .bind(&record.value_sha256[..])
        .bind(&record.source_path)
        .bind(format_rfc3339_nanos(record.created_at))
        .bind(record.tripped_at.map(format_rfc3339_nanos))
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// Atomically marks a canary token as tripped if `tripped_at` is not already set.
    ///
    /// Preserves the earliest `tripped_at` timestamp when called repeatedly for the same
    /// `canary_id`. Returns `true` if a row with `canary_id` existed, or `false` otherwise.
    pub async fn mark_canary_tripped(
        &self,
        canary_id: &str,
        tripped_at: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        require_non_empty("canary_id", canary_id)?;

        let result = sqlx::query(
            "UPDATE canary_tokens \
             SET tripped_at = COALESCE(tripped_at, ?1) \
             WHERE canary_id = ?2",
        )
        .bind(format_rfc3339_nanos(tripped_at))
        .bind(canary_id)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Retrieves a single persisted [`CanaryTokenRecord`] by its `canary_id`, if present.
    pub async fn get_canary_token(
        &self,
        canary_id: &str,
    ) -> Result<Option<CanaryTokenRecord>, StoreError> {
        require_non_empty("canary_id", canary_id)?;

        let row = sqlx::query(
            "SELECT \
                canary_id, session_id, kind, value_sha256, source_path, created_at, tripped_at \
             FROM canary_tokens \
             WHERE canary_id = ?1",
        )
        .bind(canary_id)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(decode_canary_row).transpose()
    }

    /// Lists all canary tokens recorded for `session_id`, ordered oldest-first
    /// (`created_at ASC, canary_id ASC`).
    pub async fn list_canary_tokens_for_session(
        &self,
        session_id: &str,
    ) -> Result<Vec<CanaryTokenRecord>, StoreError> {
        require_non_empty("session_id", session_id)?;

        let rows = sqlx::query(
            "SELECT \
                canary_id, session_id, kind, value_sha256, source_path, created_at, tripped_at \
             FROM canary_tokens \
             WHERE session_id = ?1 \
             ORDER BY created_at ASC, canary_id ASC",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_canary_row).collect()
    }
}
