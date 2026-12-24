//! Calls that were sent and never answered, so a repeat of one can be put to the owner.

use chrono::{DateTime, Duration, Utc};
use icy_types::CanonicalCall;

use crate::SqliteStore;
use crate::codec::encode_hex32;
use crate::error::StoreError;

/// How long an unanswered call makes an identical one ask.
const OPEN_CALL_TTL: Duration = Duration::hours(24);

impl SqliteStore {
    /// When this agent last sent a call identical to `call` that has had no answer.
    pub async fn unanswered_since(
        &self,
        call: &CanonicalCall,
        now: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>, StoreError> {
        let sent_at: Option<i64> = sqlx::query_scalar(
            "SELECT sent_at_ms FROM open_calls \
             WHERE agent_id = ?1 AND namespaced_tool = ?2 AND args_sha256 = ?3 AND sent_at_ms >= ?4",
        )
        .bind(&call.agent_id)
        .bind(&call.namespaced_tool)
        .bind(encode_hex32(&call.canonical_args_sha256))
        .bind((now - OPEN_CALL_TTL).timestamp_millis())
        .fetch_optional(&self.pool)
        .await?;
        sent_at
            .map(|ms| {
                DateTime::from_timestamp_millis(ms)
                    .ok_or_else(|| StoreError::CorruptData(format!("open_calls.sent_at_ms {ms}")))
            })
            .transpose()
    }

    /// Records that `call` is about to be sent. Returns `false` when an identical call is already
    /// unanswered. Call this before sending, and [`Self::close_call`] once an answer arrives.
    pub async fn open_call(
        &self,
        call: &CanonicalCall,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM open_calls WHERE sent_at_ms < ?1")
            .bind((now - OPEN_CALL_TTL).timestamp_millis())
            .execute(&mut *tx)
            .await?;
        let inserted = sqlx::query(
            "INSERT INTO open_calls (agent_id, namespaced_tool, args_sha256, sent_at_ms) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
        )
        .bind(&call.agent_id)
        .bind(&call.namespaced_tool)
        .bind(encode_hex32(&call.canonical_args_sha256))
        .bind(now.timestamp_millis())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(inserted == 1)
    }

    /// Forgets `call`: its outcome is known.
    pub async fn close_call(&self, call: &CanonicalCall) -> Result<(), StoreError> {
        sqlx::query(
            "DELETE FROM open_calls \
             WHERE agent_id = ?1 AND namespaced_tool = ?2 AND args_sha256 = ?3",
        )
        .bind(&call.agent_id)
        .bind(&call.namespaced_tool)
        .bind(encode_hex32(&call.canonical_args_sha256))
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_open_call_is_claimed_once_per_agent_and_expires() {
        let store = SqliteStore::open_in_memory().await.unwrap();
        let now = Utc::now();
        let call = CanonicalCall {
            call_id: uuid::Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "a".to_owned(),
            task_id: None,
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            canonical_args: serde_json::json!({}),
            canonical_args_sha256: [7; 32],
            resolved_paths: vec![],
            resolved_urls: vec![],
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let mut other_agent = call.clone();
        other_agent.agent_id = "b".to_owned();

        assert!(store.open_call(&call, now).await.unwrap());
        assert!(!store.open_call(&call, now).await.unwrap());
        assert!(store.unanswered_since(&call, now).await.unwrap().is_some());
        assert!(
            store
                .unanswered_since(&other_agent, now)
                .await
                .unwrap()
                .is_none()
        );

        let later = now + OPEN_CALL_TTL + Duration::seconds(1);
        assert!(
            store
                .unanswered_since(&call, later)
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.open_call(&call, later).await.unwrap());
        store.close_call(&call).await.unwrap();
        assert!(
            store
                .unanswered_since(&call, later)
                .await
                .unwrap()
                .is_none()
        );
    }
}
