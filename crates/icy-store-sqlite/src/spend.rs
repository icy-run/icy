//! Exact `rust_decimal::Decimal` cumulative spend ledger with fail-closed idempotency.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use icy_types::MoneyAmount;
use iso_currency::Currency;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use crate::codec::{parse_currency, require_non_empty};
use crate::{SqliteStore, StoreError};

/// Monetary spend entry recorded in `spend_ledger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendRecord {
    pub idempotency_key: String,
    pub call_id: Uuid,
    pub session_id: String,
    pub agent_id: String,
    pub user_id: String,
    pub payee: String,
    pub amount: MoneyAmount,
    pub created_at: DateTime<Utc>,
}

/// Outcome returned by [`SqliteStore::record_spend`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendOutcome {
    /// New spend entry was persisted.
    Recorded,
    /// Identical idempotency key and matching payload already existed; no duplicate row inserted.
    DuplicateIdempotent,
}

fn sum_decimal_rows(rows: Vec<String>) -> Result<Decimal, StoreError> {
    let mut total = Decimal::ZERO;
    for raw in rows {
        let value = Decimal::from_str(&raw).map_err(|e| {
            StoreError::CorruptData(format!(
                "invalid decimal `{raw}` stored in spend_ledger: {e}"
            ))
        })?;
        total = total.checked_add(value).ok_or_else(|| {
            StoreError::ArithmeticOverflow(format!(
                "cumulative spend overflowed Decimal when adding `{raw}`"
            ))
        })?;
    }
    Ok(total)
}

impl SqliteStore {
    /// Records a spend entry with strict fail-closed idempotency inside a `BEGIN IMMEDIATE`
    /// transaction.
    ///
    /// - Rejects negative amounts (which could otherwise reduce cumulative spend).
    /// - If `idempotency_key` already exists with matching
    ///   `(session_id, agent_id, user_id, payee, amount, currency)`, returns
    ///   [`SpendOutcome::DuplicateIdempotent`] without inserting a duplicate row.
    /// - If `idempotency_key` already exists with ANY differing payload field, fails closed with
    ///   [`StoreError::IdempotencyConflict`].
    pub async fn record_spend(&self, record: &SpendRecord) -> Result<SpendOutcome, StoreError> {
        require_non_empty("idempotency_key", &record.idempotency_key)?;
        require_non_empty("session_id", &record.session_id)?;
        require_non_empty("agent_id", &record.agent_id)?;
        require_non_empty("user_id", &record.user_id)?;
        require_non_empty("payee", &record.payee)?;

        if record.amount.amount.is_sign_negative() {
            return Err(StoreError::InvalidInput(format!(
                "spend amount must not be negative: {}",
                record.amount.amount
            )));
        }

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let existing = sqlx::query(
            "SELECT session_id, agent_id, user_id, payee, amount_decimal, currency \
             FROM spend_ledger \
             WHERE idempotency_key = ?1",
        )
        .bind(&record.idempotency_key)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some(row) = existing {
            let existing_session: String = row.try_get("session_id")?;
            let existing_agent: String = row.try_get("agent_id")?;
            let existing_user: String = row.try_get("user_id")?;
            let existing_payee: String = row.try_get("payee")?;
            let existing_amount_raw: String = row.try_get("amount_decimal")?;
            let existing_currency_raw: String = row.try_get("currency")?;

            let existing_amount = Decimal::from_str(&existing_amount_raw).map_err(|e| {
                StoreError::CorruptData(format!(
                    "invalid decimal `{existing_amount_raw}` stored in spend_ledger: {e}"
                ))
            })?;
            let existing_currency = parse_currency(&existing_currency_raw)?;

            let payload_matches = existing_session == record.session_id
                && existing_agent == record.agent_id
                && existing_user == record.user_id
                && existing_payee == record.payee
                && existing_amount == record.amount.amount
                && existing_currency == record.amount.currency;

            if payload_matches {
                tx.commit().await?;
                return Ok(SpendOutcome::DuplicateIdempotent);
            }

            tracing::warn!(
                idempotency_key = %record.idempotency_key,
                "rejecting spend idempotency key reused with conflicting payload"
            );
            return Err(StoreError::IdempotencyConflict {
                idempotency_key: record.idempotency_key.clone(),
            });
        }

        sqlx::query(
            "INSERT INTO spend_ledger \
             (idempotency_key, call_id, session_id, agent_id, user_id, payee, amount_decimal, currency, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&record.idempotency_key)
        .bind(record.call_id.to_string())
        .bind(&record.session_id)
        .bind(&record.agent_id)
        .bind(&record.user_id)
        .bind(&record.payee)
        .bind(record.amount.amount.to_string())
        .bind(record.amount.currency.code())
        .bind(record.created_at.timestamp_millis())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(SpendOutcome::Recorded)
    }

    /// Computes exact cumulative [`Decimal`] spend for `session_id` in `currency`.
    pub async fn sum_spend_session(
        &self,
        session_id: &str,
        currency: Currency,
    ) -> Result<Decimal, StoreError> {
        require_non_empty("session_id", session_id)?;

        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT amount_decimal FROM spend_ledger \
             WHERE session_id = ?1 AND currency = ?2",
        )
        .bind(session_id)
        .bind(currency.code())
        .fetch_all(&self.pool)
        .await?;

        sum_decimal_rows(rows)
    }

    /// Computes exact cumulative [`Decimal`] spend for `agent_id` in `currency`
    /// with `created_at >= since`.
    pub async fn sum_spend_agent_since(
        &self,
        agent_id: &str,
        currency: Currency,
        since: DateTime<Utc>,
    ) -> Result<Decimal, StoreError> {
        require_non_empty("agent_id", agent_id)?;

        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT amount_decimal FROM spend_ledger \
             WHERE agent_id = ?1 AND currency = ?2 AND created_at >= ?3",
        )
        .bind(agent_id)
        .bind(currency.code())
        .bind(since.timestamp_millis())
        .fetch_all(&self.pool)
        .await?;

        sum_decimal_rows(rows)
    }

    /// Computes exact cumulative [`Decimal`] spend for `user_id` in `currency`
    /// with `created_at >= since`.
    pub async fn sum_spend_user_since(
        &self,
        user_id: &str,
        currency: Currency,
        since: DateTime<Utc>,
    ) -> Result<Decimal, StoreError> {
        require_non_empty("user_id", user_id)?;

        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT amount_decimal FROM spend_ledger \
             WHERE user_id = ?1 AND currency = ?2 AND created_at >= ?3",
        )
        .bind(user_id)
        .bind(currency.code())
        .bind(since.timestamp_millis())
        .fetch_all(&self.pool)
        .await?;

        sum_decimal_rows(rows)
    }

    /// Returns `true` if `user_id` has a prior spend entry to `payee`.
    pub async fn is_known_payee(&self, user_id: &str, payee: &str) -> Result<bool, StoreError> {
        require_non_empty("user_id", user_id)?;
        require_non_empty("payee", payee)?;

        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(\
                 SELECT 1 FROM spend_ledger WHERE user_id = ?1 AND payee = ?2\
             )",
        )
        .bind(user_id)
        .bind(payee)
        .fetch_one(&self.pool)
        .await?;

        Ok(exists != 0)
    }
}
