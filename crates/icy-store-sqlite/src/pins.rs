//! MCP tool schema SHA-256 pinning for rug-pull detection.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::codec::{
    decode_hex32, encode_hex32, format_rfc3339_nanos, parse_rfc3339_utc, require_non_empty,
};
use crate::{SqliteStore, StoreError};

/// Outcome of verifying an upstream MCP tool's schema hash against the persisted pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinStatus {
    /// No prior pin existed; the tool schema was newly pinned.
    NewlyPinned,
    /// The presented schema SHA-256 matches the persisted pin.
    Matched,
    /// Rug-pull detected: the presented schema SHA-256 differs from the persisted pin.
    Mismatch {
        #[serde(with = "icy_types::codec::hex32")]
        expected: [u8; 32],
        #[serde(with = "icy_types::codec::hex32")]
        actual: [u8; 32],
    },
}

/// Persisted MCP tool schema pin record from `tool_schema_pins`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchemaPin {
    pub upstream: String,
    pub tool: String,
    pub namespaced_tool: String,
    #[serde(with = "icy_types::codec::hex32")]
    pub schema_sha256: [u8; 32],
    pub schema_json: String,
    pub pinned_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn decode_pin_row(row: &sqlx::sqlite::SqliteRow) -> Result<ToolSchemaPin, StoreError> {
    let upstream: String = row.try_get("upstream")?;
    let tool: String = row.try_get("tool")?;
    let namespaced_tool: String = row.try_get("namespaced_tool")?;
    let sha_hex: String = row.try_get("schema_sha256")?;
    let schema_json: String = row.try_get("schema_json")?;
    let pinned_at_raw: String = row.try_get("pinned_at")?;
    let updated_at_raw: String = row.try_get("updated_at")?;

    Ok(ToolSchemaPin {
        upstream,
        tool,
        namespaced_tool,
        schema_sha256: decode_hex32(&sha_hex)?,
        schema_json,
        pinned_at: parse_rfc3339_utc(&pinned_at_raw)?,
        updated_at: parse_rfc3339_utc(&updated_at_raw)?,
    })
}

impl SqliteStore {
    /// Verifies `schema_sha256` for `namespaced_tool` against any persisted pin, or registers a
    /// new pin on first observation.
    ///
    /// Never overwrites an existing pin on mismatch (rug-pull protection).
    pub async fn verify_or_register_tool_pin(
        &self,
        upstream: &str,
        tool: &str,
        namespaced_tool: &str,
        schema_sha256: [u8; 32],
        schema_json: &str,
    ) -> Result<PinStatus, StoreError> {
        require_non_empty("upstream", upstream)?;
        require_non_empty("tool", tool)?;
        require_non_empty("namespaced_tool", namespaced_tool)?;
        require_non_empty("schema_json", schema_json)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing = sqlx::query(
            "SELECT upstream, tool, schema_sha256 \
             FROM tool_schema_pins \
             WHERE namespaced_tool = ?1",
        )
        .bind(namespaced_tool)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(row) = existing {
            let existing_upstream: String = row.try_get("upstream")?;
            let existing_tool: String = row.try_get("tool")?;
            let existing_hex: String = row.try_get("schema_sha256")?;

            if existing_upstream != upstream || existing_tool != tool {
                return Err(StoreError::InvalidInput(format!(
                    "namespaced_tool `{namespaced_tool}` is pinned to \
                     `{existing_upstream}` / `{existing_tool}`, not `{upstream}` / `{tool}`"
                )));
            }

            let expected = decode_hex32(&existing_hex)?;
            tx.commit().await?;

            if expected == schema_sha256 {
                return Ok(PinStatus::Matched);
            }

            let actual_hex = encode_hex32(&schema_sha256);
            tracing::warn!(
                namespaced_tool,
                expected_sha256 = %existing_hex,
                actual_sha256 = %actual_hex,
                "MCP tool schema pin mismatch detected (potential rug-pull)"
            );
            return Ok(PinStatus::Mismatch {
                expected,
                actual: schema_sha256,
            });
        }

        let now = format_rfc3339_nanos(Utc::now());
        let sha_hex = encode_hex32(&schema_sha256);

        sqlx::query(
            "INSERT INTO tool_schema_pins \
             (namespaced_tool, upstream, tool, schema_sha256, schema_json, pinned_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(namespaced_tool)
        .bind(upstream)
        .bind(tool)
        .bind(&sha_hex)
        .bind(schema_json)
        .bind(&now)
        .bind(&now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(PinStatus::NewlyPinned)
    }

    /// Explicitly refreshes (or creates) an owner-approved tool schema pin (`icy pin refresh`).
    ///
    /// Preserves the original `pinned_at` timestamp when updating an existing pin.
    pub async fn refresh_tool_pin(
        &self,
        upstream: &str,
        tool: &str,
        namespaced_tool: &str,
        schema_sha256: [u8; 32],
        schema_json: &str,
    ) -> Result<ToolSchemaPin, StoreError> {
        require_non_empty("upstream", upstream)?;
        require_non_empty("tool", tool)?;
        require_non_empty("namespaced_tool", namespaced_tool)?;
        require_non_empty("schema_json", schema_json)?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let now = Utc::now();
        let now_str = format_rfc3339_nanos(now);
        let sha_hex = encode_hex32(&schema_sha256);

        let existing_pinned_at: Option<String> =
            sqlx::query_scalar("SELECT pinned_at FROM tool_schema_pins WHERE namespaced_tool = ?1")
                .bind(namespaced_tool)
                .fetch_optional(&mut *tx)
                .await?;

        let pinned_at = match existing_pinned_at {
            Some(prev) => {
                let parsed = parse_rfc3339_utc(&prev)?;
                sqlx::query(
                    "UPDATE tool_schema_pins \
                     SET upstream = ?1, tool = ?2, schema_sha256 = ?3, schema_json = ?4, updated_at = ?5 \
                     WHERE namespaced_tool = ?6",
                )
                .bind(upstream)
                .bind(tool)
                .bind(&sha_hex)
                .bind(schema_json)
                .bind(&now_str)
                .bind(namespaced_tool)
                .execute(&mut *tx)
                .await?;
                parsed
            }
            None => {
                sqlx::query(
                    "INSERT INTO tool_schema_pins \
                     (namespaced_tool, upstream, tool, schema_sha256, schema_json, pinned_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .bind(namespaced_tool)
                .bind(upstream)
                .bind(tool)
                .bind(&sha_hex)
                .bind(schema_json)
                .bind(&now_str)
                .bind(&now_str)
                .execute(&mut *tx)
                .await?;
                now
            }
        };

        tx.commit().await?;

        Ok(ToolSchemaPin {
            upstream: upstream.to_owned(),
            tool: tool.to_owned(),
            namespaced_tool: namespaced_tool.to_owned(),
            schema_sha256,
            schema_json: schema_json.to_owned(),
            pinned_at,
            updated_at: now,
        })
    }

    /// Retrieves the persisted schema pin for `namespaced_tool`, if present.
    pub async fn get_tool_pin(
        &self,
        namespaced_tool: &str,
    ) -> Result<Option<ToolSchemaPin>, StoreError> {
        require_non_empty("namespaced_tool", namespaced_tool)?;

        let row = sqlx::query(
            "SELECT upstream, tool, namespaced_tool, schema_sha256, schema_json, pinned_at, updated_at \
             FROM tool_schema_pins \
             WHERE namespaced_tool = ?1",
        )
        .bind(namespaced_tool)
        .fetch_optional(&self.pool)
        .await?;

        row.as_ref().map(decode_pin_row).transpose()
    }

    /// Lists all persisted MCP tool schema pins ordered by `namespaced_tool`.
    pub async fn list_tool_pins(&self) -> Result<Vec<ToolSchemaPin>, StoreError> {
        let rows = sqlx::query(
            "SELECT upstream, tool, namespaced_tool, schema_sha256, schema_json, pinned_at, updated_at \
             FROM tool_schema_pins \
             ORDER BY namespaced_tool ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        rows.iter().map(decode_pin_row).collect()
    }

    /// Lists up to `limit` persisted MCP tool schema pins strictly read-only with an explicit
    /// allowlisted column list (never `SELECT *`), optionally filtered by exact `upstream` name,
    /// and enforces a per-row `<= 16 MiB` SQL-side cap on `schema_json` before allocating it in
    /// Rust.
    ///
    /// Returns `(pins, truncated, unknown_columns_count)` where `unknown_columns_count` counts
    /// any non-allowlisted columns on `tool_schema_pins` without ever storing or logging their
    /// names.
    pub async fn list_tool_pins_bounded(
        &self,
        upstream: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<ToolSchemaPin>, bool, u64), StoreError> {
        const MAX_PIN_SCHEMA_JSON_BYTES: i64 = 16 * 1_048_576;
        const ALLOWLISTED_PIN_COLUMNS: &[&str] = &[
            "namespaced_tool",
            "upstream",
            "tool",
            "schema_sha256",
            "schema_json",
            "pinned_at",
            "updated_at",
        ];

        let table_info = sqlx::query("PRAGMA table_info(tool_schema_pins)")
            .fetch_all(&self.pool)
            .await?;
        if table_info.is_empty() {
            return Ok((Vec::new(), false, 0));
        }

        let mut unknown_columns_count = 0u64;
        for col in &table_info {
            let name: String = col.try_get("name")?;
            if !ALLOWLISTED_PIN_COLUMNS.contains(&name.as_str()) {
                unknown_columns_count = unknown_columns_count.saturating_add(1);
            }
        }

        let fetch_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = if let Some(up) = upstream {
            sqlx::query(
                "SELECT upstream, tool, namespaced_tool, schema_sha256, \
                        CASE WHEN length(CAST(schema_json AS BLOB)) > ?2 THEN NULL ELSE schema_json END AS schema_json, \
                        length(CAST(schema_json AS BLOB)) AS schema_json_bytes, \
                        pinned_at, updated_at \
                 FROM tool_schema_pins \
                 WHERE upstream = ?1 \
                 ORDER BY namespaced_tool ASC \
                 LIMIT ?3",
            )
            .bind(up)
            .bind(MAX_PIN_SCHEMA_JSON_BYTES)
            .bind(fetch_limit)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT upstream, tool, namespaced_tool, schema_sha256, \
                        CASE WHEN length(CAST(schema_json AS BLOB)) > ?1 THEN NULL ELSE schema_json END AS schema_json, \
                        length(CAST(schema_json AS BLOB)) AS schema_json_bytes, \
                        pinned_at, updated_at \
                 FROM tool_schema_pins \
                 ORDER BY namespaced_tool ASC \
                 LIMIT ?2",
            )
            .bind(MAX_PIN_SCHEMA_JSON_BYTES)
            .bind(fetch_limit)
            .fetch_all(&self.pool)
            .await?
        };

        let truncated = rows.len() > limit;
        let mut pins = Vec::with_capacity(rows.len().min(limit));
        for row in rows.iter().take(limit) {
            let schema_json_bytes: i64 = row.try_get("schema_json_bytes")?;
            let schema_json_opt: Option<String> = row.try_get("schema_json")?;
            if schema_json_bytes > MAX_PIN_SCHEMA_JSON_BYTES || schema_json_opt.is_none() {
                return Err(StoreError::CorruptData(format!(
                    "tool_schema_pins row schema_json exceeds maximum allowed size of {MAX_PIN_SCHEMA_JSON_BYTES} bytes ({schema_json_bytes} bytes)"
                )));
            }
            pins.push(decode_pin_row(row)?);
        }

        Ok((pins, truncated, unknown_columns_count))
    }
}
