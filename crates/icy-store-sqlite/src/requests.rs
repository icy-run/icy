//! Ids that agents give their calls, so they can ask about a call whose answer they never read.

use chrono::Utc;
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{format_rfc3339_nanos, parse_uuid};
use crate::{SqliteStore, StoreError};

/// The call that an id was used for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRequest {
    /// icy's own id for the call.
    pub call_id: Uuid,
    /// SHA-256 (hex) of the tool name and arguments.
    pub request_sha256: String,
}

impl SqliteStore {
    /// Ties `request_id` to `call_id`. Returns the earlier call, changing nothing, if this agent
    /// already used the id.
    pub async fn claim_call_request(
        &self,
        agent_id: &str,
        request_id: &str,
        request: &CallRequest,
    ) -> Result<Option<CallRequest>, StoreError> {
        let claimed = sqlx::query(
            "INSERT INTO call_requests (agent_id, request_id, call_id, request_sha256, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (agent_id, request_id) DO NOTHING",
        )
        .bind(agent_id)
        .bind(request_id)
        .bind(request.call_id.to_string())
        .bind(&request.request_sha256)
        .bind(format_rfc3339_nanos(Utc::now()))
        .execute(&self.pool)
        .await?
        .rows_affected()
            == 1;
        if claimed {
            return Ok(None);
        }
        self.call_request(agent_id, request_id)
            .await?
            .ok_or_else(|| StoreError::from(sqlx::Error::RowNotFound))
            .map(Some)
    }

    /// The call that `agent_id` used `request_id` for.
    pub async fn call_request(
        &self,
        agent_id: &str,
        request_id: &str,
    ) -> Result<Option<CallRequest>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT call_id, request_sha256 FROM call_requests \
             WHERE agent_id = ?1 AND request_id = ?2",
        )
        .bind(agent_id)
        .bind(request_id)
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(CallRequest {
            call_id: parse_uuid(&row.try_get::<String, _>("call_id")?)?,
            request_sha256: row.try_get("request_sha256")?,
        }))
    }

    /// The held action that `call_id` was turned into.
    pub async fn stage_id_of_call(&self, call_id: Uuid) -> Result<Option<Uuid>, StoreError> {
        let id: Option<String> =
            sqlx::query_scalar("SELECT stage_id FROM staged_actions WHERE call_id = ?1")
                .bind(call_id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        id.as_deref().map(parse_uuid).transpose()
    }
}
