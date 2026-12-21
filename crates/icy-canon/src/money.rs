//! Strict monetary parsing (`rust_decimal::Decimal` + `iso_currency::Currency`) and
//! sliding-window cumulative spend quota enforcement (anti-smurfing).
//!
//! Security invariants:
//! - Rejects JSON floats/numbers, negative amounts, scientific notation, duplicate JSON keys,
//!   and unknown fields (`#[serde(deny_unknown_fields)]`).
//! - Performs all cumulative spend arithmetic in exact `Decimal` with checked addition (zero `f64`).
//! - Enforces `per_session_max`, `per_agent_daily_max`, optional `per_user_daily_max`,
//!   `new_payee_requires_ask`, and strict idempotency keys with conflict detection.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;
use std::sync::LazyLock;

use chrono::{DateTime, Duration, Utc};
use icy_types::{MoneyAmount, Verdict};
use iso_currency::Currency;
use regex::Regex;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::CanonError;
use crate::mcp::parse_strict_unique_json;

static STRICT_NON_NEGATIVE_DECIMAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(0|[1-9][0-9]{0,27})(\.[0-9]{1,8})?$")
        .expect("static non-negative decimal regex is valid")
});

const fn default_daily_window_secs() -> u64 {
    86_400
}

/// Strictly parses a raw JSON string into a non-negative [`MoneyAmount`].
///
/// Rejects:
/// - JSON numbers/floats (`{"amount": 48.0, "currency": "USD"}`)
/// - Duplicate JSON keys (`{"amount": "1.00", "amount": "999.00", "currency": "USD"}`)
/// - Unknown fields (`{"amount": "10.00", "currency": "USD", "bypass_check": true}`)
/// - Negative amounts, signs (`+10.00`, `-10.00`, `-0.00`), scientific notation (`1e2`), whitespace
/// - Non-ISO-4217 or lowercase currency codes
pub fn parse_money_amount_json(raw: &str) -> Result<MoneyAmount, CanonError> {
    let value = parse_strict_unique_json(raw)
        .map_err(|e| CanonError::InvalidMoney(format!("invalid JSON money payload: {e}")))?;
    validate_money_amount_value(&value)
}

/// Strictly validates a [`serde_json::Value`] as a non-negative [`MoneyAmount`].
pub fn validate_money_amount_value(value: &serde_json::Value) -> Result<MoneyAmount, CanonError> {
    let obj = value.as_object().ok_or_else(|| {
        CanonError::InvalidMoney("money payload must be a JSON object".to_owned())
    })?;

    // Explicitly enforce exact field set (deny unknown fields before typed serde check too).
    for key in obj.keys() {
        if key != "amount" && key != "currency" {
            return Err(CanonError::InvalidMoney(format!(
                "unknown field '{key}' in MoneyAmount"
            )));
        }
    }

    let amount_val = obj
        .get("amount")
        .ok_or_else(|| CanonError::InvalidMoney("missing 'amount' field".to_owned()))?;
    let amount_str = amount_val.as_str().ok_or_else(|| {
        CanonError::InvalidMoney(
            "'amount' must be a base-10 string; JSON numbers/floats are rejected".to_owned(),
        )
    })?;

    let currency_val = obj
        .get("currency")
        .ok_or_else(|| CanonError::InvalidMoney("missing 'currency' field".to_owned()))?;
    let currency_str = currency_val.as_str().ok_or_else(|| {
        CanonError::InvalidMoney("'currency' must be an uppercase ISO-4217 string".to_owned())
    })?;

    // Validate canonical string format and non-negativity.
    let parsed = parse_money_amount_str(amount_str, currency_str)?;

    // Also round-trip through `icy_types::MoneyAmount`'s strict serde deserializer
    // (`#[serde(deny_unknown_fields)]` + `rust_decimal::serde::str`).
    let deserialized: MoneyAmount = serde_json::from_value(value.clone())
        .map_err(|e| CanonError::InvalidMoney(e.to_string()))?;

    if deserialized != parsed {
        return Err(CanonError::InvalidMoney(
            "canonical MoneyAmount parity mismatch".to_owned(),
        ));
    }

    Ok(deserialized)
}

/// Strictly parses a base-10 non-negative decimal string and ISO-4217 3-letter uppercase currency code.
pub fn parse_money_amount_str(
    amount_str: &str,
    currency_code: &str,
) -> Result<MoneyAmount, CanonError> {
    if amount_str.starts_with('-') {
        return Err(CanonError::NegativeMoneyAmount(amount_str.to_owned()));
    }

    if !STRICT_NON_NEGATIVE_DECIMAL_RE.is_match(amount_str) {
        return Err(CanonError::InvalidMoney(format!(
            "invalid canonical base-10 decimal amount '{amount_str}'"
        )));
    }

    let amount = Decimal::from_str(amount_str)
        .map_err(|e| CanonError::InvalidMoney(format!("decimal parse error: {e}")))?;

    if amount.is_sign_negative() {
        return Err(CanonError::NegativeMoneyAmount(amount_str.to_owned()));
    }

    if currency_code.len() != 3 || !currency_code.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(CanonError::InvalidMoney(format!(
            "currency code must be 3 uppercase ASCII letters, got '{currency_code}'"
        )));
    }

    let currency = Currency::from_code(currency_code).ok_or_else(|| {
        CanonError::InvalidMoney(format!("unknown ISO-4217 currency code '{currency_code}'"))
    })?;

    Ok(MoneyAmount { amount, currency })
}

/// Validates an existing [`MoneyAmount`] struct for non-negativity.
pub fn validate_money_amount(money: &MoneyAmount) -> Result<(), CanonError> {
    if money.amount.is_sign_negative() {
        return Err(CanonError::NegativeMoneyAmount(money.amount.to_string()));
    }
    Ok(())
}

/// Cumulative spend quota policy enforced by [`SpendWindowTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendPolicy {
    pub currency: Currency,
    #[serde(with = "rust_decimal::serde::str")]
    pub per_session_max: Decimal,
    #[serde(with = "rust_decimal::serde::str")]
    pub per_agent_daily_max: Decimal,
    #[serde(default, with = "rust_decimal::serde::str_option")]
    pub per_user_daily_max: Option<Decimal>,
    pub new_payee_requires_ask: bool,
    /// Sliding window length in seconds for daily limits (default 86,400s = 24h).
    #[serde(default = "default_daily_window_secs")]
    pub daily_window_secs: u64,
    /// Normalized lowercase payees already approved by the owner.
    #[serde(default)]
    pub known_payees: BTreeSet<String>,
}

impl SpendPolicy {
    /// Validates that policy thresholds are non-negative and the window duration is positive.
    pub fn validate(&self) -> Result<(), CanonError> {
        if self.per_session_max.is_sign_negative() {
            return Err(CanonError::SpendPolicyError(
                "per_session_max must be non-negative".to_owned(),
            ));
        }
        if self.per_agent_daily_max.is_sign_negative() {
            return Err(CanonError::SpendPolicyError(
                "per_agent_daily_max must be non-negative".to_owned(),
            ));
        }
        if let Some(user_max) = self.per_user_daily_max
            && user_max.is_sign_negative()
        {
            return Err(CanonError::SpendPolicyError(
                "per_user_daily_max must be non-negative".to_owned(),
            ));
        }
        if self.daily_window_secs == 0 {
            return Err(CanonError::SpendPolicyError(
                "daily_window_secs must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// A spend request submitted to [`SpendWindowTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendRequest {
    pub idempotency_key: String,
    pub session_id: String,
    pub agent_id: String,
    pub user_id: Option<String>,
    pub payee: String,
    pub amount: MoneyAmount,
    pub timestamp: DateTime<Utc>,
}

/// Specific violation or escalation reason returned by [`SpendWindowTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpendViolation {
    NegativeAmount,
    EmptyIdempotencyKey,
    EmptyPayee,
    CurrencyMismatch {
        expected: Currency,
        actual: Currency,
    },
    IdempotencyConflict {
        idempotency_key: String,
    },
    MissingUserId,
    ArithmeticOverflow,
    SessionCapExceeded {
        projected: String,
        limit: String,
    },
    AgentDailyCapExceeded {
        projected: String,
        limit: String,
    },
    UserDailyCapExceeded {
        projected: String,
        limit: String,
    },
    NewPayeeRequiresAsk {
        payee: String,
    },
}

/// Result of evaluating (and optionally recording) a spend request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendCheckOutcome {
    pub verdict: Verdict,
    pub violations: Vec<SpendViolation>,
    pub idempotent_replay: bool,
    pub session_total: Decimal,
    pub agent_daily_total: Decimal,
    pub user_daily_total: Option<Decimal>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SpendFingerprint {
    session_id: String,
    agent_id: String,
    user_id: Option<String>,
    payee_normalized: String,
    amount: Decimal,
    currency: Currency,
}

#[derive(Clone, Debug)]
struct RecordedSpend {
    idempotency_key: String,
    fingerprint: SpendFingerprint,
    timestamp: DateTime<Utc>,
    outcome_verdict: Verdict,
    outcome_violations: Vec<SpendViolation>,
}

/// In-memory sliding-window cumulative spend tracker enforcing session, agent daily, optional
/// user daily, new-payee, and idempotency invariants in exact `Decimal` arithmetic.
#[derive(Clone, Debug)]
pub struct SpendWindowTracker {
    policy: SpendPolicy,
    known_payees: BTreeSet<String>,
    entries: Vec<RecordedSpend>,
    by_idempotency_key: HashMap<String, usize>,
}

impl SpendWindowTracker {
    /// Creates a new tracker from a validated [`SpendPolicy`].
    pub fn new(policy: SpendPolicy) -> Result<Self, CanonError> {
        policy.validate()?;
        let known_payees = policy
            .known_payees
            .iter()
            .map(|p| normalize_payee(p))
            .filter(|p| !p.is_empty())
            .collect();
        Ok(Self {
            policy,
            known_payees,
            entries: Vec::new(),
            by_idempotency_key: HashMap::new(),
        })
    }

    /// Returns the active [`SpendPolicy`].
    #[must_use]
    pub fn policy(&self) -> &SpendPolicy {
        &self.policy
    }

    /// Marks `payee` as known/approved by the owner (e.g. after explicit owner approval).
    pub fn mark_payee_known(&mut self, payee: &str) {
        let normalized = normalize_payee(payee);
        if !normalized.is_empty() {
            self.known_payees.insert(normalized);
        }
    }

    /// Returns whether `payee` is in the known-payee allowlist.
    #[must_use]
    pub fn is_known_payee(&self, payee: &str) -> bool {
        self.known_payees.contains(&normalize_payee(payee))
    }

    /// Evaluates `req` without mutating tracker state.
    #[must_use]
    pub fn check(&self, req: &SpendRequest) -> SpendCheckOutcome {
        self.evaluate_internal(req)
    }

    /// Evaluates `req` and records it in the sliding window if not denied and not an idempotent replay.
    ///
    /// Both `Allow` and `Ask` reservations are tracked so concurrent/repeated `Ask` requests
    /// cannot bypass cumulative caps via smurfing (`8 × $48`). Call [`Self::release_reservation`]
    /// if an `Ask` decision is later rejected by the owner.
    pub fn check_and_record(&mut self, req: &SpendRequest) -> SpendCheckOutcome {
        let outcome = self.evaluate_internal(req);
        if !outcome.idempotent_replay && outcome.verdict != Verdict::Deny {
            let fingerprint = build_fingerprint(req);
            let idx = self.entries.len();
            self.entries.push(RecordedSpend {
                idempotency_key: req.idempotency_key.clone(),
                fingerprint,
                timestamp: req.timestamp,
                outcome_verdict: outcome.verdict,
                outcome_violations: outcome.violations.clone(),
            });
            self.by_idempotency_key
                .insert(req.idempotency_key.clone(), idx);
        }
        outcome
    }

    /// Releases a previously recorded pending spend entry (e.g., if an `Ask` approval was denied
    /// or timed out). Returns `true` if a matching entry was removed.
    pub fn release_reservation(&mut self, idempotency_key: &str) -> bool {
        let Some(&idx) = self.by_idempotency_key.get(idempotency_key) else {
            return false;
        };
        self.entries.remove(idx);
        self.by_idempotency_key.clear();
        for (i, entry) in self.entries.iter().enumerate() {
            self.by_idempotency_key
                .insert(entry.idempotency_key.clone(), i);
        }
        true
    }

    /// Current recorded cumulative spend for `session_id`.
    #[must_use]
    pub fn session_spend(&self, session_id: &str) -> Decimal {
        self.entries
            .iter()
            .filter(|e| e.fingerprint.session_id == session_id)
            .fold(Decimal::ZERO, |acc, e| {
                acc.checked_add(e.fingerprint.amount)
                    .unwrap_or(Decimal::MAX)
            })
    }

    /// Current recorded sliding-window spend for `agent_id` at reference timestamp `now`.
    #[must_use]
    pub fn agent_window_spend(&self, agent_id: &str, now: DateTime<Utc>) -> Decimal {
        let window_start = now - Duration::seconds(self.policy.daily_window_secs as i64);
        self.entries
            .iter()
            .filter(|e| e.fingerprint.agent_id == agent_id && e.timestamp > window_start)
            .fold(Decimal::ZERO, |acc, e| {
                acc.checked_add(e.fingerprint.amount)
                    .unwrap_or(Decimal::MAX)
            })
    }

    /// Current recorded sliding-window spend for `user_id` at reference timestamp `now`.
    #[must_use]
    pub fn user_window_spend(&self, user_id: &str, now: DateTime<Utc>) -> Decimal {
        let window_start = now - Duration::seconds(self.policy.daily_window_secs as i64);
        self.entries
            .iter()
            .filter(|e| {
                e.fingerprint.user_id.as_deref() == Some(user_id) && e.timestamp > window_start
            })
            .fold(Decimal::ZERO, |acc, e| {
                acc.checked_add(e.fingerprint.amount)
                    .unwrap_or(Decimal::MAX)
            })
    }

    fn evaluate_internal(&self, req: &SpendRequest) -> SpendCheckOutcome {
        let mut verdict = Verdict::Allow;
        let mut violations = Vec::new();

        if req.idempotency_key.trim().is_empty() {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::EmptyIdempotencyKey);
        }

        let payee_norm = normalize_payee(&req.payee);
        if payee_norm.is_empty() {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::EmptyPayee);
        }

        if req.amount.amount.is_sign_negative() {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::NegativeAmount);
        }

        if req.amount.currency != self.policy.currency {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::CurrencyMismatch {
                expected: self.policy.currency,
                actual: req.amount.currency,
            });
        }

        // Check idempotency key BEFORE accumulating totals so exact replays are not double-counted
        // and conflicting replays fail closed.
        if !req.idempotency_key.trim().is_empty()
            && let Some(&existing_idx) = self.by_idempotency_key.get(&req.idempotency_key)
        {
            let existing = &self.entries[existing_idx];
            let incoming_fp = build_fingerprint(req);
            if existing.fingerprint == incoming_fp {
                return SpendCheckOutcome {
                    verdict: existing.outcome_verdict,
                    violations: existing.outcome_violations.clone(),
                    idempotent_replay: true,
                    session_total: self.session_spend(&req.session_id),
                    agent_daily_total: self.agent_window_spend(&req.agent_id, req.timestamp),
                    user_daily_total: req
                        .user_id
                        .as_deref()
                        .map(|u| self.user_window_spend(u, req.timestamp)),
                };
            }
            return SpendCheckOutcome {
                verdict: Verdict::Deny,
                violations: vec![SpendViolation::IdempotencyConflict {
                    idempotency_key: req.idempotency_key.clone(),
                }],
                idempotent_replay: false,
                session_total: self.session_spend(&req.session_id),
                agent_daily_total: self.agent_window_spend(&req.agent_id, req.timestamp),
                user_daily_total: req
                    .user_id
                    .as_deref()
                    .map(|u| self.user_window_spend(u, req.timestamp)),
            };
        }

        if verdict == Verdict::Deny {
            return SpendCheckOutcome {
                verdict,
                violations,
                idempotent_replay: false,
                session_total: self.session_spend(&req.session_id),
                agent_daily_total: self.agent_window_spend(&req.agent_id, req.timestamp),
                user_daily_total: req
                    .user_id
                    .as_deref()
                    .map(|u| self.user_window_spend(u, req.timestamp)),
            };
        }

        let window_start = req.timestamp - Duration::seconds(self.policy.daily_window_secs as i64);

        // Exact checked Decimal summation for session spend.
        let mut session_sum = Decimal::ZERO;
        let mut overflow = false;
        for e in self
            .entries
            .iter()
            .filter(|e| e.fingerprint.session_id == req.session_id)
        {
            match session_sum.checked_add(e.fingerprint.amount) {
                Some(v) => session_sum = v,
                None => overflow = true,
            }
        }
        let session_projected = match session_sum.checked_add(req.amount.amount) {
            Some(v) => v,
            None => {
                overflow = true;
                Decimal::MAX
            }
        };

        // Exact checked Decimal summation for sliding-window agent daily spend.
        let mut agent_sum = Decimal::ZERO;
        for e in self
            .entries
            .iter()
            .filter(|e| e.fingerprint.agent_id == req.agent_id && e.timestamp > window_start)
        {
            match agent_sum.checked_add(e.fingerprint.amount) {
                Some(v) => agent_sum = v,
                None => overflow = true,
            }
        }
        let agent_projected = match agent_sum.checked_add(req.amount.amount) {
            Some(v) => v,
            None => {
                overflow = true;
                Decimal::MAX
            }
        };

        // Optional per-user daily limit.
        let user_projected = if let Some(user_max) = self.policy.per_user_daily_max {
            if let Some(user_id) = req.user_id.as_deref().filter(|u| !u.trim().is_empty()) {
                let mut user_sum = Decimal::ZERO;
                for e in self.entries.iter().filter(|e| {
                    e.fingerprint.user_id.as_deref() == Some(user_id) && e.timestamp > window_start
                }) {
                    match user_sum.checked_add(e.fingerprint.amount) {
                        Some(v) => user_sum = v,
                        None => overflow = true,
                    }
                }
                let projected = match user_sum.checked_add(req.amount.amount) {
                    Some(v) => v,
                    None => {
                        overflow = true;
                        Decimal::MAX
                    }
                };
                if projected > user_max {
                    verdict = verdict.compose(Verdict::Deny);
                    violations.push(SpendViolation::UserDailyCapExceeded {
                        projected: projected.to_string(),
                        limit: user_max.to_string(),
                    });
                }
                Some(projected)
            } else {
                // Fail closed if per_user_daily_max is enforced but caller omitted user_id.
                verdict = verdict.compose(Verdict::Deny);
                violations.push(SpendViolation::MissingUserId);
                None
            }
        } else {
            req.user_id.as_deref().map(|u| {
                self.user_window_spend(u, req.timestamp)
                    .checked_add(req.amount.amount)
                    .unwrap_or(Decimal::MAX)
            })
        };

        if overflow {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::ArithmeticOverflow);
        }

        if session_projected > self.policy.per_session_max {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::SessionCapExceeded {
                projected: session_projected.to_string(),
                limit: self.policy.per_session_max.to_string(),
            });
        }

        if agent_projected > self.policy.per_agent_daily_max {
            verdict = verdict.compose(Verdict::Deny);
            violations.push(SpendViolation::AgentDailyCapExceeded {
                projected: agent_projected.to_string(),
                limit: self.policy.per_agent_daily_max.to_string(),
            });
        }

        if self.policy.new_payee_requires_ask && !self.known_payees.contains(&payee_norm) {
            // Monotone composition: never downgrades Deny to Ask.
            verdict = verdict.compose(Verdict::Ask);
            violations.push(SpendViolation::NewPayeeRequiresAsk { payee: payee_norm });
        }

        SpendCheckOutcome {
            verdict,
            violations,
            idempotent_replay: false,
            session_total: session_projected,
            agent_daily_total: agent_projected,
            user_daily_total: user_projected,
        }
    }
}

fn normalize_payee(payee: &str) -> String {
    payee.trim().to_ascii_lowercase()
}

fn build_fingerprint(req: &SpendRequest) -> SpendFingerprint {
    SpendFingerprint {
        session_id: req.session_id.clone(),
        agent_id: req.agent_id.clone(),
        user_id: req.user_id.clone(),
        payee_normalized: normalize_payee(&req.payee),
        amount: req.amount.amount,
        currency: req.amount.currency,
    }
}
