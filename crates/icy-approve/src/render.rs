//! ASPI-safe canonical diff builder, deterministic `body_sha256` hashing, and approval card renderer.
//!
//! Security invariants:
//! - Approval payloads and rendered cards are derived strictly from `icy-canon`'s canonicalized
//!   action diff (`CanonicalCall` / `CanonicalDiff`) and `icy-pdp`'s raw provenance ledger
//!   (`ProvenanceEntry`, `TaintState`) — ZERO agent-written summaries or justification prose.
//! - `compute_approval_body_sha256` produces byte-for-byte identical output to
//!   `icy_canon::canonical_json_sha256` over `{canonical_diff, provenance, taint_state}` by
//!   recursively sorting all JSON object keys via `BTreeMap` prior to compact JSON serialization.
//! - Inline fields in `plain_text` and `markdown` neutralize control characters (CR/LF/NUL) and
//!   CommonMark backtick fences so untrusted strings cannot forge synthetic card fields.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use icy_types::{
    ApprovalEvent, CanonicalCall, CanonicalDiff, HeldAction, MoneyAmount, ProvenanceEntry,
    SensitivityLevel, TaintState, TrustLevel,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ApproveError;
use crate::crypto::ct_eq_32;

/// Number of lowercase hexadecimal characters shown in the short `body_sha256` fingerprint (64 bits).
pub const SHORT_FINGERPRINT_HEX_LEN: usize = 16;

/// Recursively sorts all JSON object keys lexicographically so serialization is canonical and
/// order-independent even when `serde_json`'s `preserve_order` feature is enabled.
///
/// Matches `icy_canon::canonicalize_json_value` identically.
#[must_use]
pub fn canonicalize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        other => other.clone(),
    }
}

/// Serializes `value` into deterministic compact canonical JSON bytes with recursively sorted keys.
///
/// Matches `icy_canon::canonical_json_bytes` byte-for-byte.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, ApproveError> {
    let sorted = canonicalize_json_value(value);
    Ok(serde_json::to_vec(&sorted)?)
}

/// Computes the SHA-256 digest of the canonical sorted-key JSON representation of `value`.
///
/// Matches `icy_canon::canonical_json_sha256` byte-for-byte.
pub fn canonical_json_sha256(value: &Value) -> Result<[u8; 32], ApproveError> {
    let bytes = canonical_json_bytes(value)?;
    Ok(Sha256::digest(&bytes).into())
}

/// Encodes a 32-byte digest as a 64-character lowercase hexadecimal string.
#[must_use]
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns the short 16-character lowercase hex fingerprint (first 8 bytes) of a 32-byte SHA-256 digest.
#[must_use]
pub fn short_fingerprint(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SHORT_FINGERPRINT_HEX_LEN);
    for &b in &bytes[..SHORT_FINGERPRINT_HEX_LEN / 2] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds an ASPI-safe [`CanonicalDiff`] strictly from `icy-canon`'s [`CanonicalCall`].
///
/// Recursively sorts `canonical_args` object keys for deterministic hashing and rendering,
/// and intentionally omits any agent-written summary or justification prose.
#[must_use]
pub fn build_canonical_diff(call: &CanonicalCall) -> CanonicalDiff {
    CanonicalDiff {
        namespaced_tool: call.namespaced_tool.clone(),
        upstream: call.upstream.clone(),
        tool: call.tool.clone(),
        canonical_args: canonicalize_json_value(&call.canonical_args),
        resolved_paths: call.resolved_paths.clone(),
        resolved_urls: call.resolved_urls.clone(),
        money: call.money.clone(),
    }
}

/// Computes the deterministic SHA-256 digest over the canonical JSON object
/// `{ "canonical_diff": diff, "provenance": provenance, "taint_state": taint_state }`.
///
/// The resulting digest is byte-for-byte identical to `icy_canon::canonical_json_sha256` on the
/// same JSON object and cryptographically binds the approval decision to the exact canonical diff,
/// raw provenance entries, and session taint state shown to the human approver.
pub fn compute_approval_body_sha256(
    diff: &CanonicalDiff,
    provenance: &[ProvenanceEntry],
    taint_state: &TaintState,
) -> Result<[u8; 32], ApproveError> {
    let mut body = Map::with_capacity(3);
    body.insert("canonical_diff".to_owned(), serde_json::to_value(diff)?);
    body.insert("provenance".to_owned(), serde_json::to_value(provenance)?);
    body.insert("taint_state".to_owned(), serde_json::to_value(taint_state)?);
    let digest = canonical_json_sha256(&Value::Object(body))?;
    tracing::trace!(
        tool = %diff.namespaced_tool,
        body_sha256_short = %short_fingerprint(&digest),
        "computed canonical approval body_sha256"
    );
    Ok(digest)
}

/// Fingerprint of everything in `held` except the fingerprint itself.
pub fn held_action_body_sha256(held: &HeldAction) -> Result<[u8; 32], ApproveError> {
    let mut body = serde_json::to_value(held)?;
    if let Some(body) = body.as_object_mut() {
        body.remove("body_sha256");
        body.insert("version".to_owned(), Value::from(1));
    }
    canonical_json_sha256(&body)
}

/// Verifies in constant time that `event.body_sha256` matches the recomputed canonical digest of
/// `(event.canonical_diff, event.provenance, event.taint_state)`.
pub fn verify_approval_event_integrity(event: &ApprovalEvent) -> Result<(), ApproveError> {
    let computed =
        compute_approval_body_sha256(&event.canonical_diff, &event.provenance, &event.taint_state)?;
    if !ct_eq_32(&computed, &event.body_sha256) {
        return Err(ApproveError::BodySha256Mismatch {
            expected: hex_encode_32(&computed),
            actual: hex_encode_32(&event.body_sha256),
        });
    }
    Ok(())
}

/// Builds a complete, integrity-bound [`ApprovalEvent`] from a [`CanonicalCall`], raw provenance,
/// session [`TaintState`], positive `ttl_secs`, and timestamp `now`.
///
/// Fails closed if `ttl_secs == 0` or overflows `chrono::DateTime<Utc>`.
pub fn build_approval_event(
    call: &CanonicalCall,
    provenance: Vec<ProvenanceEntry>,
    taint_state: TaintState,
    ttl_secs: u64,
    now: DateTime<Utc>,
) -> Result<ApprovalEvent, ApproveError> {
    if ttl_secs == 0 {
        return Err(ApproveError::InvalidTtl(
            "approval ttl_secs must be greater than 0".to_owned(),
        ));
    }

    let ttl_i64 = i64::try_from(ttl_secs)
        .map_err(|_| ApproveError::InvalidTtl(format!("ttl_secs {ttl_secs} exceeds i64::MAX")))?;
    let delta = Duration::try_seconds(ttl_i64).ok_or_else(|| {
        ApproveError::InvalidTtl(format!("ttl_secs {ttl_secs} overflows chrono::Duration"))
    })?;
    let expires_at = now.checked_add_signed(delta).ok_or_else(|| {
        ApproveError::InvalidTtl(format!(
            "expires_at overflow for now={now} ttl_secs={ttl_secs}"
        ))
    })?;

    let canonical_diff = build_canonical_diff(call);
    let body_sha256 = compute_approval_body_sha256(&canonical_diff, &provenance, &taint_state)?;

    Ok(ApprovalEvent {
        call_id: call.call_id,
        canonical_diff,
        provenance,
        taint_state,
        body_sha256,
        expires_at,
    })
}

/// Exact monetary figure rendered on an ASPI-safe approval card (zero floating-point formatting).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedMoney {
    #[serde(with = "rust_decimal::serde::str")]
    pub amount: Decimal,
    pub currency: String,
    pub formatted: String,
}

impl RenderedMoney {
    fn from_money(money: &MoneyAmount) -> Self {
        let currency = money.currency.code().to_owned();
        let formatted = format!("{} {}", money.amount, currency);
        Self {
            amount: money.amount,
            currency,
            formatted,
        }
    }
}

/// Canonical filesystem path target rendered on an ASPI-safe approval card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedPathTarget {
    pub canonical: String,
    pub root: String,
    pub verified_beneath_root: bool,
}

/// Canonical URL target rendered on an ASPI-safe approval card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedUrlTarget {
    pub normalized: String,
    pub host_ascii: String,
    pub registrable_domain: Option<String>,
    pub port: u16,
    pub resolved_ips: Vec<String>,
}

/// Raw provenance ledger entry rendered on an ASPI-safe approval card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedProvenance {
    pub source_id: String,
    pub kind: String,
    pub trust: TrustLevel,
    pub sens: SensitivityLevel,
    pub observed_at: DateTime<Utc>,
}

/// Taint lattice summary and Rule-of-Two indicator rendered on an ASPI-safe approval card.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedTaintSummary {
    pub trust: TrustLevel,
    pub sens: SensitivityLevel,
    pub rule_of_two_triggered: bool,
    pub tainted_sources: Vec<String>,
}

/// Structured, plain-text, and Markdown ASPI-safe approval card for `icy-local` and `icy-cloud`.
///
/// Contains strictly canonical tool/target/money/taint/provenance/hash/expiry fields and ZERO
/// agent-authored summaries or justification prose.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedApprovalCard {
    pub call_id: Uuid,
    pub namespaced_tool: String,
    pub upstream: String,
    pub tool: String,
    pub canonical_args_json: String,
    pub paths: Vec<RenderedPathTarget>,
    pub urls: Vec<RenderedUrlTarget>,
    pub money: Option<RenderedMoney>,
    pub taint: RenderedTaintSummary,
    pub provenance: Vec<RenderedProvenance>,
    pub body_sha256_hex: String,
    pub body_sha256_short: String,
    pub expires_at: DateTime<Utc>,
    pub plain_text: String,
    pub markdown: String,
}

/// Renders an ASPI-safe [`RenderedApprovalCard`] strictly from an [`ApprovalEvent`].
///
/// Reusable by both `bins/icy-local` (audit/terminal) and `bins/icy-cloud` (Askama SSR, Discord
/// interactions, SMS dispatch). Never invents or accepts agent summary prose.
#[must_use]
pub fn render_aspi_safe_card(event: &ApprovalEvent) -> RenderedApprovalCard {
    let diff = &event.canonical_diff;
    let sorted_args = canonicalize_json_value(&diff.canonical_args);
    let raw_args_json = serde_json::to_string(&sorted_args).unwrap_or_else(|_| "{}".to_owned());
    let canonical_args_json = sanitize_display_json(&raw_args_json);

    let paths: Vec<RenderedPathTarget> = diff
        .resolved_paths
        .iter()
        .map(|p| RenderedPathTarget {
            canonical: p.canonical.clone(),
            root: p.root.clone(),
            verified_beneath_root: p.verified_beneath_root,
        })
        .collect();

    let urls: Vec<RenderedUrlTarget> = diff
        .resolved_urls
        .iter()
        .map(|u| RenderedUrlTarget {
            normalized: u.normalized.clone(),
            host_ascii: u.host_ascii.clone(),
            registrable_domain: u.registrable_domain.clone(),
            port: u.port,
            resolved_ips: u.resolved_ips.clone(),
        })
        .collect();

    let money = diff.money.as_ref().map(RenderedMoney::from_money);

    let taint = RenderedTaintSummary {
        trust: event.taint_state.trust,
        sens: event.taint_state.sens,
        rule_of_two_triggered: event.taint_state.violates_rule_of_two(),
        tainted_sources: event.taint_state.tainted_sources.clone(),
    };

    let provenance: Vec<RenderedProvenance> = event
        .provenance
        .iter()
        .map(|entry| RenderedProvenance {
            source_id: entry.source_id.clone(),
            kind: entry.kind.clone(),
            trust: entry.trust,
            sens: entry.sens,
            observed_at: entry.observed_at,
        })
        .collect();

    let body_sha256_hex = hex_encode_32(&event.body_sha256);
    let body_sha256_short = short_fingerprint(&event.body_sha256);
    let expires_rfc3339 = event.expires_at.to_rfc3339_opts(SecondsFormat::Secs, true);

    let plain_text = format_plain_text(
        event.call_id,
        &diff.namespaced_tool,
        &canonical_args_json,
        &paths,
        &urls,
        money.as_ref(),
        &taint,
        &provenance,
        &body_sha256_short,
        &expires_rfc3339,
    );

    let markdown = format_markdown(
        event.call_id,
        &diff.namespaced_tool,
        &canonical_args_json,
        &paths,
        &urls,
        money.as_ref(),
        &taint,
        &provenance,
        &body_sha256_short,
        &expires_rfc3339,
    );

    RenderedApprovalCard {
        call_id: event.call_id,
        namespaced_tool: diff.namespaced_tool.clone(),
        upstream: diff.upstream.clone(),
        tool: diff.tool.clone(),
        canonical_args_json,
        paths,
        urls,
        money,
        taint,
        provenance,
        body_sha256_hex,
        body_sha256_short,
        expires_at: event.expires_at,
        plain_text,
        markdown,
    }
}

/// Returns `true` for a character that shows nothing or reorders the text around it, so an approver
/// would read something other than what runs: BiDi controls (Trojan Source), line separators,
/// zero-width characters, blank letters, tag characters and variation selectors.
///
/// `U+FE0F` isn't listed, because ordinary emoji carry it.
#[must_use]
pub fn hides_text(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0E}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

/// Escapes control characters and characters that [hide text](hides_text) inside
/// compact JSON display strings using valid RFC 8259 `\uXXXX` escapes (leaving `body_sha256`
/// computation completely untouched).
fn sanitize_display_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        if ch.is_control() || hides_text(ch) {
            // JSON writes a character above U+FFFF as two escapes.
            for unit in ch.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escapes control characters and characters that [hide text](hides_text) so untrusted
/// strings cannot visually spoof or break out of single-line fields.
pub(crate) fn sanitize_single_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || hides_text(c) => {
                let _ = write!(out, "\\u{{{:04x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Renders a sanitized value inside a CommonMark inline code span immune to backtick breakout.
fn md_inline_code(input: &str) -> String {
    let sanitized = sanitize_single_line(input);
    let max_ticks = max_consecutive_char(&sanitized, '`');
    let fence: String = std::iter::repeat_n('`', max_ticks + 1).collect();
    let needs_pad =
        sanitized.starts_with('`') || sanitized.ends_with('`') || sanitized.starts_with(' ');
    if needs_pad {
        format!("{fence} {sanitized} {fence}")
    } else {
        format!("{fence}{sanitized}{fence}")
    }
}

/// Renders JSON inside a CommonMark fenced code block immune to triple-backtick breakout.
fn md_fenced_json(json: &str) -> String {
    let max_ticks = max_consecutive_char(json, '`');
    let fence_len = max_ticks.saturating_add(1).max(3);
    let fence: String = std::iter::repeat_n('`', fence_len).collect();
    format!("{fence}json\n{json}\n{fence}")
}

fn max_consecutive_char(s: &str, needle: char) -> usize {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for ch in s.chars() {
        if ch == needle {
            cur += 1;
            if cur > max_run {
                max_run = cur;
            }
        } else {
            cur = 0;
        }
    }
    max_run
}

fn trust_label(trust: TrustLevel) -> &'static str {
    match trust {
        TrustLevel::Trusted => "trusted",
        TrustLevel::Sanitized => "sanitized",
        TrustLevel::Derived => "derived",
        TrustLevel::Untrusted => "untrusted",
    }
}

fn sens_label(sens: SensitivityLevel) -> &'static str {
    match sens {
        SensitivityLevel::Public => "public",
        SensitivityLevel::Sensitive => "sensitive",
    }
}

#[allow(clippy::too_many_arguments)]
fn format_plain_text(
    call_id: Uuid,
    namespaced_tool: &str,
    canonical_args_json: &str,
    paths: &[RenderedPathTarget],
    urls: &[RenderedUrlTarget],
    money: Option<&RenderedMoney>,
    taint: &RenderedTaintSummary,
    provenance: &[RenderedProvenance],
    body_sha256_short: &str,
    expires_rfc3339: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "ICY APPROVAL REQUEST");
    let _ = writeln!(out, "Call ID: {call_id}");
    let _ = writeln!(out, "Tool: {}", sanitize_single_line(namespaced_tool));

    if let Some(m) = money {
        let _ = writeln!(out, "Amount: {}", sanitize_single_line(&m.formatted));
    }

    if !paths.is_empty() {
        let _ = writeln!(out, "Paths:");
        for p in paths {
            let status = if p.verified_beneath_root {
                "verified"
            } else {
                "UNVERIFIED"
            };
            let _ = writeln!(
                out,
                "  - {} (root: {}, {})",
                sanitize_single_line(&p.canonical),
                sanitize_single_line(&p.root),
                status
            );
        }
    }

    if !urls.is_empty() {
        let _ = writeln!(out, "URLs:");
        for u in urls {
            let ips = if u.resolved_ips.is_empty() {
                "none".to_owned()
            } else {
                u.resolved_ips
                    .iter()
                    .map(|ip| sanitize_single_line(ip))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let reg = u
                .registrable_domain
                .as_deref()
                .map(sanitize_single_line)
                .unwrap_or_else(|| "none".to_owned());
            let _ = writeln!(
                out,
                "  - {} (host: {}, domain: {}, port: {}, ips: [{}])",
                sanitize_single_line(&u.normalized),
                sanitize_single_line(&u.host_ascii),
                reg,
                u.port,
                ips
            );
        }
    }

    let _ = writeln!(out, "Args: {canonical_args_json}");

    let r2 = if taint.rule_of_two_triggered {
        "TRIGGERED"
    } else {
        "clear"
    };
    let _ = writeln!(
        out,
        "Taint: trust={}, sensitivity={}, rule_of_two={}",
        trust_label(taint.trust),
        sens_label(taint.sens),
        r2
    );
    if !taint.tainted_sources.is_empty() {
        let sources = taint
            .tainted_sources
            .iter()
            .map(|s| sanitize_single_line(s))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "Tainted Sources: {sources}");
    }

    let _ = writeln!(out, "Provenance:");
    if provenance.is_empty() {
        let _ = writeln!(out, "  - (none)");
    } else {
        for entry in provenance {
            let _ = writeln!(
                out,
                "  - {} [kind={}, trust={}, sensitivity={}, at={}]",
                sanitize_single_line(&entry.source_id),
                sanitize_single_line(&entry.kind),
                trust_label(entry.trust),
                sens_label(entry.sens),
                entry.observed_at.to_rfc3339_opts(SecondsFormat::Secs, true)
            );
        }
    }

    let _ = writeln!(out, "Body SHA-256: {body_sha256_short}");
    let _ = write!(out, "Expires: {expires_rfc3339}");
    out
}

#[allow(clippy::too_many_arguments)]
fn format_markdown(
    call_id: Uuid,
    namespaced_tool: &str,
    canonical_args_json: &str,
    paths: &[RenderedPathTarget],
    urls: &[RenderedUrlTarget],
    money: Option<&RenderedMoney>,
    taint: &RenderedTaintSummary,
    provenance: &[RenderedProvenance],
    body_sha256_short: &str,
    expires_rfc3339: &str,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### ICY Approval Request");
    let _ = writeln!(out, "- **Call ID:** `{call_id}`");
    let _ = writeln!(out, "- **Tool:** {}", md_inline_code(namespaced_tool));

    if let Some(m) = money {
        let _ = writeln!(out, "- **Amount:** {}", md_inline_code(&m.formatted));
    }

    if !paths.is_empty() {
        let _ = writeln!(out, "- **Paths:**");
        for p in paths {
            let status = if p.verified_beneath_root {
                "verified"
            } else {
                "UNVERIFIED"
            };
            let _ = writeln!(
                out,
                "  - {} (root: {}, {status})",
                md_inline_code(&p.canonical),
                md_inline_code(&p.root)
            );
        }
    }

    if !urls.is_empty() {
        let _ = writeln!(out, "- **URLs:**");
        for u in urls {
            let ips = if u.resolved_ips.is_empty() {
                "none".to_owned()
            } else {
                u.resolved_ips
                    .iter()
                    .map(|ip| md_inline_code(ip))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let reg = u
                .registrable_domain
                .as_deref()
                .map(md_inline_code)
                .unwrap_or_else(|| "`none`".to_owned());
            let _ = writeln!(
                out,
                "  - {} (host: {}, domain: {}, port: `{}`, ips: [{}])",
                md_inline_code(&u.normalized),
                md_inline_code(&u.host_ascii),
                reg,
                u.port,
                ips
            );
        }
    }

    let r2 = if taint.rule_of_two_triggered {
        "**TRIGGERED**"
    } else {
        "clear"
    };
    let _ = writeln!(
        out,
        "- **Taint:** trust=`{}`, sensitivity=`{}`, rule_of_two={}",
        trust_label(taint.trust),
        sens_label(taint.sens),
        r2
    );
    if !taint.tainted_sources.is_empty() {
        let sources = taint
            .tainted_sources
            .iter()
            .map(|s| md_inline_code(s))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "- **Tainted Sources:** {sources}");
    }

    let _ = writeln!(out, "- **Provenance:**");
    if provenance.is_empty() {
        let _ = writeln!(out, "  - _(none)_");
    } else {
        for entry in provenance {
            let _ = writeln!(
                out,
                "  - {} (kind: {}, trust: `{}`, sensitivity: `{}`, at: `{}`)",
                md_inline_code(&entry.source_id),
                md_inline_code(&entry.kind),
                trust_label(entry.trust),
                sens_label(entry.sens),
                entry.observed_at.to_rfc3339_opts(SecondsFormat::Secs, true)
            );
        }
    }

    let _ = writeln!(out, "- **Body SHA-256:** `{body_sha256_short}`");
    let _ = writeln!(out, "- **Expires:** `{expires_rfc3339}`");
    let _ = writeln!(out, "- **Canonical Args:**");
    let _ = write!(out, "{}", md_fenced_json(canonical_args_json));
    out
}
