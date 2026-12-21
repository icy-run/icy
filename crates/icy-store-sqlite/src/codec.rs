//! Strict internal codecs between Rust domain types and SQLite column representations.

use std::str::FromStr;

use chrono::{DateTime, SecondsFormat, Utc};
use icy_types::{DecisionStatus, SensitivityLevel, TrustLevel, Verdict};
use iso_currency::Currency;
use uuid::Uuid;

use crate::StoreError;

pub(crate) fn require_non_empty(field: &'static str, value: &str) -> Result<(), StoreError> {
    if value.trim().is_empty() {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

pub(crate) fn verdict_to_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

pub(crate) fn str_to_verdict(s: &str) -> Result<Verdict, StoreError> {
    match s {
        "allow" => Ok(Verdict::Allow),
        "ask" => Ok(Verdict::Ask),
        "deny" => Ok(Verdict::Deny),
        other => Err(StoreError::CorruptData(format!(
            "unknown verdict value `{other}`"
        ))),
    }
}

pub(crate) fn decision_status_to_str(status: DecisionStatus) -> &'static str {
    status.as_str()
}

pub(crate) fn str_to_decision_status(s: &str) -> Result<DecisionStatus, StoreError> {
    DecisionStatus::from_str(s).map_err(StoreError::CorruptData)
}

pub(crate) fn trust_to_str(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::Trusted => "trusted",
        TrustLevel::Sanitized => "sanitized",
        TrustLevel::Derived => "derived",
        TrustLevel::Untrusted => "untrusted",
    }
}

pub(crate) fn str_to_trust(s: &str) -> Result<TrustLevel, StoreError> {
    match s {
        "trusted" => Ok(TrustLevel::Trusted),
        "sanitized" => Ok(TrustLevel::Sanitized),
        "derived" => Ok(TrustLevel::Derived),
        "untrusted" => Ok(TrustLevel::Untrusted),
        other => Err(StoreError::CorruptData(format!(
            "unknown trust level `{other}`"
        ))),
    }
}

pub(crate) fn sens_to_str(s: SensitivityLevel) -> &'static str {
    match s {
        SensitivityLevel::Public => "public",
        SensitivityLevel::Sensitive => "sensitive",
    }
}

pub(crate) fn str_to_sens(s: &str) -> Result<SensitivityLevel, StoreError> {
    match s {
        "public" => Ok(SensitivityLevel::Public),
        "sensitive" => Ok(SensitivityLevel::Sensitive),
        other => Err(StoreError::CorruptData(format!(
            "unknown sensitivity level `{other}`"
        ))),
    }
}

/// Encodes a UTC timestamp in canonical fixed-width 30-char RFC 3339 format
/// (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`) so lexicographic order equals chronological order
/// and nanosecond precision round-trips losslessly.
pub(crate) fn format_rfc3339_nanos(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_rfc3339_utc(s: &str) -> Result<DateTime<Utc>, StoreError> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| StoreError::CorruptData(format!("invalid RFC3339 timestamp `{s}`: {e}")))
}

pub(crate) fn parse_uuid(s: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(s).map_err(|e| StoreError::CorruptData(format!("invalid UUID `{s}`: {e}")))
}

pub(crate) fn parse_currency(code: &str) -> Result<Currency, StoreError> {
    Currency::from_code(code)
        .ok_or_else(|| StoreError::CorruptData(format!("invalid ISO-4217 currency code `{code}`")))
}

pub(crate) fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn decode_hex32(s: &str) -> Result<[u8; 32], StoreError> {
    if s.len() != 64 {
        return Err(StoreError::CorruptData(format!(
            "expected 64 lowercase hex chars, got {}",
            s.len()
        )));
    }
    let raw = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(raw[i * 2])?;
        let lo = decode_nibble(raw[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_nibble(b: u8) -> Result<u8, StoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        other => Err(StoreError::CorruptData(format!(
            "invalid lowercase hex byte `0x{other:02x}`"
        ))),
    }
}
