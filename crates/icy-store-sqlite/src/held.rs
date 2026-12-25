//! Held actions, the owner's signed answer to each, and the single use of a yes.

use chrono::{DateTime, Utc};
use icy_types::{HeldAction, HeldActionDecision};
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{format_rfc3339_nanos, parse_rfc3339_utc, parse_uuid};
use crate::{SqliteStore, StoreError};

/// A held action with its answer, if there is one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldActionRecord {
    /// What the owner was asked.
    pub request: HeldAction,
    /// The owner's answer, or `None` while icy waits for it.
    pub approved: Option<bool>,
    /// Who answered.
    pub decided_by: Option<String>,
    /// When a yes stops working.
    pub pass_expires_at: Option<DateTime<Utc>>,
    /// The call that used the yes.
    pub used_call_id: Option<Uuid>,
}

/// A held action that can still go out, and whose call it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHeldAction {
    /// The held action.
    pub stage_id: Uuid,
    /// The agent that made the call.
    pub agent_id: String,
    /// The session it was made in.
    pub session_id: String,
    /// Whether the owner said yes. Otherwise it waits for an answer.
    pub approved: bool,
}

impl SqliteStore {
    /// Stores what the owner is asked about a held action. Its `staged_actions` row must exist.
    pub async fn insert_held_action(
        &self,
        request: &HeldAction,
        created_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO held_actions (stage_id, request_json, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(request.stage_id.to_string())
        .bind(serde_json::to_string(request)?)
        .bind(format_rfc3339_nanos(created_at))
        .bind(format_rfc3339_nanos(request.expires_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Loads a held action by `stage_id`.
    pub async fn held_action(
        &self,
        stage_id: Uuid,
    ) -> Result<Option<HeldActionRecord>, StoreError> {
        let Some(row) = sqlx::query(
            "SELECT request_json, approved, decided_by, pass_expires_at, used_call_id \
             FROM held_actions WHERE stage_id = ?1",
        )
        .bind(stage_id.to_string())
        .fetch_optional(&self.pool)
        .await?
        else {
            return Ok(None);
        };
        let request: String = row.try_get("request_json")?;
        let pass_expires_at: Option<String> = row.try_get("pass_expires_at")?;
        let used_call_id: Option<String> = row.try_get("used_call_id")?;
        Ok(Some(HeldActionRecord {
            request: serde_json::from_str(&request)?,
            approved: row.try_get("approved")?,
            decided_by: row.try_get("decided_by")?,
            pass_expires_at: pass_expires_at
                .as_deref()
                .map(parse_rfc3339_utc)
                .transpose()?,
            used_call_id: used_call_id.as_deref().map(parse_uuid).transpose()?,
        }))
    }

    /// Stores a verified answer. Returns `false`, changing nothing, if the action isn't waiting for
    /// one any more. `pass_expires_at` is ignored for a no.
    pub async fn answer_held_action(
        &self,
        decision: &HeldActionDecision,
        pass_expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let now = format_rfc3339_nanos(now);
        let mut tx = self.pool.begin().await?;
        let answered = sqlx::query(
            "UPDATE held_actions \
             SET approved = ?2, decided_by = ?3, auth_strength = ?4, decided_at = ?5, \
                 pass_expires_at = ?6 \
             WHERE stage_id = ?1 AND approved IS NULL AND expires_at > ?7 \
               AND (?2 = 0 OR frozen_at IS NULL OR frozen_at < ?5) \
               AND EXISTS (SELECT 1 FROM staged_actions s \
                           WHERE s.stage_id = ?1 AND s.status = 'pending')",
        )
        .bind(decision.stage_id.to_string())
        .bind(decision.approved)
        .bind(&decision.decided_by)
        .bind(decision.auth_strength.as_str())
        .bind(format_rfc3339_nanos(decision.decided_at))
        .bind(
            decision
                .approved
                .then(|| format_rfc3339_nanos(pass_expires_at)),
        )
        .bind(&now)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if answered && !decision.approved {
            sqlx::query(
                "UPDATE staged_actions SET status = 'rejected_by_user', updated_at = ?2 \
                 WHERE stage_id = ?1",
            )
            .bind(decision.stage_id.to_string())
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        let receipt = if answered {
            self.receipt_for_held_answer(&mut tx, decision).await?
        } else {
            None
        };
        tx.commit().await?;
        self.receipt_written(receipt, answered);
        Ok(answered)
    }

    /// Uses up the owner's yes for `call_id`. Only one call ever gets `true`, and only that call may
    /// be sent.
    pub async fn use_held_action_pass(
        &self,
        stage_id: Uuid,
        call_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let now = format_rfc3339_nanos(now);
        let mut tx = self.pool.begin().await?;
        let used = sqlx::query(
            "UPDATE held_actions SET used_at = ?3, used_call_id = ?2 \
             WHERE stage_id = ?1 AND approved = 1 AND used_at IS NULL AND pass_expires_at > ?3 \
               AND EXISTS (SELECT 1 FROM staged_actions s \
                           WHERE s.stage_id = ?1 AND s.status = 'pending')",
        )
        .bind(stage_id.to_string())
        .bind(call_id.to_string())
        .bind(&now)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if used {
            sqlx::query(
                "UPDATE staged_actions SET status = 'released', updated_at = ?2 WHERE stage_id = ?1",
            )
            .bind(stage_id.to_string())
            .bind(&now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(used)
    }

    /// Every held action that waits for an answer, or has a yes that could be used, at `now`.
    pub async fn open_held_actions(
        &self,
        now: DateTime<Utc>,
    ) -> Result<Vec<OpenHeldAction>, StoreError> {
        let rows = sqlx::query(
            "SELECT s.stage_id, s.agent_id, s.session_id, h.approved IS 1 AS approved \
             FROM held_actions h JOIN staged_actions s ON s.stage_id = h.stage_id \
             WHERE h.used_at IS NULL AND COALESCE(h.pass_expires_at, h.expires_at) > ?1 \
               AND s.status = 'pending'",
        )
        .bind(format_rfc3339_nanos(now))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(OpenHeldAction {
                    stage_id: parse_uuid(&row.try_get::<String, _>("stage_id")?)?,
                    agent_id: row.try_get("agent_id")?,
                    session_id: row.try_get("session_id")?,
                    approved: row.try_get("approved")?,
                })
            })
            .collect()
    }

    /// Makes a held action refuse a yes that was given before `at`, when a freeze that
    /// covers it started or ended.
    pub async fn mark_held_action_frozen(
        &self,
        stage_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE held_actions SET frozen_at = MAX(COALESCE(frozen_at, ''), ?2) \
             WHERE stage_id = ?1 AND used_at IS NULL",
        )
        .bind(stage_id.to_string())
        .bind(format_rfc3339_nanos(at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Closes a held action whose yes hasn't been used. Returns `false` if it was used first.
    pub async fn cancel_pass(
        &self,
        stage_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let closed = sqlx::query(
            "UPDATE staged_actions SET status = 'rejected_by_user', updated_at = ?2 \
             WHERE stage_id = ?1 AND status = 'pending' \
               AND EXISTS (SELECT 1 FROM held_actions h \
                           WHERE h.stage_id = ?1 AND h.approved = 1 AND h.used_at IS NULL)",
        )
        .bind(stage_id.to_string())
        .bind(format_rfc3339_nanos(now))
        .execute(&self.pool)
        .await?;
        Ok(closed.rows_affected() == 1)
    }

    /// Held actions created after `since`, oldest first.
    pub async fn held_actions_since(&self, since: DateTime<Utc>) -> Result<Vec<Uuid>, StoreError> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT stage_id FROM held_actions WHERE created_at > ?1 ORDER BY created_at",
        )
        .bind(format_rfc3339_nanos(since))
        .fetch_all(&self.pool)
        .await?;
        ids.iter().map(|id| parse_uuid(id)).collect()
    }
}
