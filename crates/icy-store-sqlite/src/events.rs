//! Tool invocation events and safe read-only temporal query execution.

use chrono::{DateTime, Utc};
use icy_types::{CanonicalCall, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::codec::{require_non_empty, verdict_to_str};
use crate::{SqliteStore, StoreError};

/// Tool invocation event persisted in the `events` table for sliding-window temporal rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub upstream: String,
    pub tool: String,
    pub namespaced_tool: String,
    pub verdict: Verdict,
    pub target: Option<String>,
    pub metadata_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

impl EventRecord {
    /// Builds an [`EventRecord`] from a canonicalized tool call and its evaluated verdict.
    #[must_use]
    pub fn from_canonical(call: &CanonicalCall, verdict: Verdict, target: Option<String>) -> Self {
        Self {
            call_id: call.call_id,
            session_id: call.session_id.clone(),
            agent_id: call.agent_id.clone(),
            upstream: call.upstream.clone(),
            tool: call.tool.clone(),
            namespaced_tool: call.namespaced_tool.clone(),
            verdict,
            target,
            metadata_json: serde_json::json!({}),
            created_at: call.received_at,
        }
    }
}

/// Typed bind parameter for [`SqliteStore::execute_temporal_i64`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TemporalBind {
    /// UTF-8 string parameter (e.g. `session_id`, `agent_id`, `namespaced_tool`, `verdict`).
    Text(String),
    /// 64-bit signed integer parameter (e.g. epoch milliseconds, numeric threshold).
    Int(i64),
    /// UTC timestamp bound as Unix epoch milliseconds (`dt.timestamp_millis()`),
    /// matching `events.created_at`.
    Timestamp(DateTime<Utc>),
    /// SQL `NULL` parameter.
    Null,
}

/// Keywords strictly forbidden anywhere inside a lowered read-only temporal SQL query.
const FORBIDDEN_TEMPORAL_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "UPSERT",
    "RETURNING",
    "CREATE",
    "DROP",
    "ALTER",
    "PRAGMA",
    "ATTACH",
    "DETACH",
    "VACUUM",
    "REINDEX",
    "ANALYZE",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "TRANSACTION",
    "TRIGGER",
    "EXPLAIN",
    "LOAD_EXTENSION",
    "SQLITE_MASTER",
    "SQLITE_SCHEMA",
    "SQLITE_TEMP_MASTER",
    "SQLITE_TEMP_SCHEMA",
];

/// Validates that `sql` is a single read-only `SELECT` statement with no semicolons,
/// comments, control characters, or write/DDL/admin keywords.
pub fn validate_readonly_temporal_sql(sql: &str) -> Result<(), StoreError> {
    if sql
        .bytes()
        .any(|b| b == 0 || (b < 0x20 && !matches!(b, b' ' | b'\t' | b'\n' | b'\r')) || b == 0x7f)
    {
        return Err(StoreError::UnsafeTemporalSql(
            "control characters or NUL bytes are forbidden".to_owned(),
        ));
    }

    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(StoreError::UnsafeTemporalSql(
            "query must not be empty".to_owned(),
        ));
    }

    if trimmed.contains(';') {
        return Err(StoreError::UnsafeTemporalSql(
            "semicolons are forbidden in temporal queries".to_owned(),
        ));
    }

    if trimmed.contains("--") || trimmed.contains("/*") || trimmed.contains("*/") {
        return Err(StoreError::UnsafeTemporalSql(
            "SQL comments are forbidden in temporal queries".to_owned(),
        ));
    }

    // Require the statement itself to begin directly with the `SELECT` keyword (not punctuation or CTE).
    let first_byte = trimmed.as_bytes()[0];
    if !first_byte.is_ascii_alphabetic() {
        return Err(StoreError::UnsafeTemporalSql(
            "temporal query must begin with SELECT".to_owned(),
        ));
    }

    let mut tokens = trimmed
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|tok| !tok.is_empty());

    let Some(first_token) = tokens.next() else {
        return Err(StoreError::UnsafeTemporalSql(
            "temporal query must begin with SELECT".to_owned(),
        ));
    };

    if !first_token.eq_ignore_ascii_case("SELECT") {
        return Err(StoreError::UnsafeTemporalSql(format!(
            "temporal query must start with SELECT, got `{first_token}`"
        )));
    }

    for token in tokens {
        if FORBIDDEN_TEMPORAL_KEYWORDS
            .iter()
            .any(|kw| token.eq_ignore_ascii_case(kw))
        {
            return Err(StoreError::UnsafeTemporalSql(format!(
                "forbidden keyword `{token}` in temporal query"
            )));
        }
    }

    Ok(())
}

impl SqliteStore {
    /// Persists an event into `events` and returns its auto-assigned row id.
    pub async fn record_event(&self, event: &EventRecord) -> Result<i64, StoreError> {
        require_non_empty("session_id", &event.session_id)?;
        require_non_empty("agent_id", &event.agent_id)?;
        require_non_empty("upstream", &event.upstream)?;
        require_non_empty("tool", &event.tool)?;
        require_non_empty("namespaced_tool", &event.namespaced_tool)?;

        let metadata_json = serde_json::to_string(&event.metadata_json)?;
        let created_at_ms = event.created_at.timestamp_millis();

        let result = sqlx::query(
            "INSERT INTO events \
             (call_id, session_id, agent_id, upstream, tool, namespaced_tool, verdict, target, metadata_json, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(event.call_id.to_string())
        .bind(&event.session_id)
        .bind(&event.agent_id)
        .bind(&event.upstream)
        .bind(&event.tool)
        .bind(&event.namespaced_tool)
        .bind(verdict_to_str(event.verdict))
        .bind(&event.target)
        .bind(metadata_json)
        .bind(created_at_ms)
        .execute(&self.pool)
        .await?;

        Ok(result.last_insert_rowid())
    }

    /// The agent whose call was the first recorded in `session_id`, or `None` for a new session.
    pub async fn session_agent(&self, session_id: &str) -> Result<Option<String>, StoreError> {
        require_non_empty("session_id", session_id)?;
        Ok(sqlx::query_scalar(
            "SELECT agent_id FROM events WHERE session_id = ?1 ORDER BY created_at, id LIMIT 1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Counts events for `(session_id, namespaced_tool)` with `created_at >= since`.
    pub async fn count_events_in_window(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        since: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        require_non_empty("session_id", session_id)?;
        require_non_empty("namespaced_tool", namespaced_tool)?;

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM events \
             WHERE session_id = ?1 AND namespaced_tool = ?2 AND created_at >= ?3",
        )
        .bind(session_id)
        .bind(namespaced_tool)
        .bind(since.timestamp_millis())
        .fetch_one(&self.pool)
        .await?;

        Ok(count)
    }

    /// Returns `true` if at least one event exists for `(session_id, namespaced_tool)`
    /// with `created_at >= since`.
    pub async fn exists_event_in_window(
        &self,
        session_id: &str,
        namespaced_tool: &str,
        since: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        require_non_empty("session_id", session_id)?;
        require_non_empty("namespaced_tool", namespaced_tool)?;

        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(\
                 SELECT 1 FROM events \
                 WHERE session_id = ?1 AND namespaced_tool = ?2 AND created_at >= ?3\
             )",
        )
        .bind(session_id)
        .bind(namespaced_tool)
        .bind(since.timestamp_millis())
        .fetch_one(&self.pool)
        .await?;

        Ok(exists != 0)
    }

    /// Counts events for `agent_id` (optionally filtered by `namespaced_tool`)
    /// with `created_at >= since`.
    pub async fn count_agent_events_in_window(
        &self,
        agent_id: &str,
        namespaced_tool: Option<&str>,
        since: DateTime<Utc>,
    ) -> Result<i64, StoreError> {
        require_non_empty("agent_id", agent_id)?;

        let since_ms = since.timestamp_millis();
        let count: i64 = match namespaced_tool {
            Some(tool) => {
                require_non_empty("namespaced_tool", tool)?;
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM events \
                     WHERE agent_id = ?1 AND namespaced_tool = ?2 AND created_at >= ?3",
                )
                .bind(agent_id)
                .bind(tool)
                .bind(since_ms)
                .fetch_one(&self.pool)
                .await?
            }
            None => {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM events \
                     WHERE agent_id = ?1 AND created_at >= ?2",
                )
                .bind(agent_id)
                .bind(since_ms)
                .fetch_one(&self.pool)
                .await?
            }
        };

        Ok(count)
    }

    /// Safely executes a lowered, parameterized read-only `SELECT` query returning a single `i64`
    /// (such as `COUNT(*)` or `EXISTS(...)`).
    ///
    /// Rejects any non-`SELECT` statement, semicolons, SQL comments, or write/DDL/admin keywords
    /// fail-closed before preparing the query.
    pub async fn execute_temporal_i64(
        &self,
        sql: &str,
        binds: &[TemporalBind],
    ) -> Result<i64, StoreError> {
        if let Err(err) = validate_readonly_temporal_sql(sql) {
            tracing::warn!(%err, "rejected unsafe temporal SQL query");
            return Err(err);
        }

        // `validate_readonly_temporal_sql` above fail-closes on non-SELECT statements,
        // semicolons, SQL comments, and write/DDL/admin keywords, so the validated string
        // is safe to pass through sqlx's dynamic-SQL boundary.
        let mut query = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.to_owned()));
        for bind in binds {
            query = match bind {
                TemporalBind::Text(s) => query.bind(s),
                TemporalBind::Int(n) => query.bind(*n),
                TemporalBind::Timestamp(dt) => query.bind(dt.timestamp_millis()),
                TemporalBind::Null => query.bind(Option::<String>::None),
            };
        }

        let value = query.fetch_one(&self.pool).await?;
        Ok(value)
    }
}
