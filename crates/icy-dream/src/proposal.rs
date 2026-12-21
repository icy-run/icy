//! ASPI-safe Diff Card JSON renderer, TTL expiry, `tool_schema_hash` drift auto-revocation,
//! explicit owner-signature approval transitions, and SQLite persistence (`dream_proposals`).
//!
//! Security Invariants:
//! - Proposals ALWAYS start in `DreamProposalStatus::Pending` with `owner_sig: None`.
//! - NEVER auto-commit `permit` rules without explicit owner signature.
//! - Diff cards contain STRICTLY canonical structured fields (zero agent/LLM prose).
//! - Tool-schema-hash drift or TTL expiry revokes/expires proposals back to `Verdict::Ask`.

use std::collections::BTreeMap;

use icy_ml_types::{
    BoundaryProbe, DreamProposal, DreamProposalStatus, LOCAL_ML_SCHEMA_SQL, SinkClass, Verdict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::error::DreamError;
use crate::gates::FourGateReport;
use crate::inducer::{InducedRule, RuleEffect};
use crate::trace::taint_mask_label;

/// Default TTL for pending Dream-Cycle proposals (7 days in milliseconds).
pub const DEFAULT_PROPOSAL_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Structured gate metadata embedded inside an ASPI-safe [`DreamDiffCard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffCardGateSummary {
    pub witness_regressions: u32,
    pub secret_path_regressions: u32,
    pub rule_of_two_ok: bool,
    pub symcc_ok: bool,
    pub symcc_checked_request_envs: usize,
    pub boundary_probes_ok: bool,
}

/// ASPI-safe Diff Card containing STRICTLY canonical fields (zero untrusted/agent prose).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamDiffCard {
    pub proposal_id: String,
    pub effect: RuleEffect,
    pub monotone_safe: bool,
    pub tool_name: String,
    pub sink_class: SinkClass,
    pub tool_schema_hash: String,
    pub path_scope: Option<String>,
    pub domain_scope: Option<String>,
    pub taint_constraint: String,
    pub positive_support: usize,
    pub gates: DiffCardGateSummary,
    pub boundary_probes: Vec<BoundaryProbe>,
    pub cedar_src: String,
    pub status: DreamProposalStatus,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub ttl_remaining_ms: i64,
}

/// Record emitted when a proposal is auto-revoked due to `tool_schema_hash` drift.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftRevocationEvent {
    pub proposal_id: String,
    pub tool_name: String,
    pub expected_schema_hash: String,
    pub observed_schema_hash: Option<String>,
    pub previous_status: DreamProposalStatus,
    pub fallback_verdict: Verdict,
}

/// Record emitted when a proposal expires past its TTL window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TtlExpiryEvent {
    pub proposal_id: String,
    pub previous_status: DreamProposalStatus,
    pub expires_at: i64,
    pub observed_now_ms: i64,
    pub fallback_verdict: Verdict,
}

/// Builds a deterministic content-addressed proposal ID (`dream-<16hex>`).
pub fn deterministic_proposal_id(rule: &InducedRule, cedar_src: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule.effect.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(rule.tool_name.as_bytes());
    hasher.update(b"|");
    hasher.update(rule.tool_schema_hash_hex.as_bytes());
    hasher.update(b"|");
    hasher.update(cedar_src.as_bytes());
    let digest = hasher.finalize();
    format!("dream-{}", hex::encode(&digest[..8]))
}

/// Formats the canonical, prose-free summary persisted in `DreamProposal::canonical_summary`.
pub fn format_canonical_summary(rule: &InducedRule) -> String {
    let path_tag = rule
        .path_scope()
        .map_or_else(|| "none".to_owned(), |s| s.canonical_label());
    let domain_tag = rule.domain().unwrap_or("none");
    let untrusted = rule.taint_untrusted_constraint().unwrap_or(false);
    let sensitive = rule.taint_sensitive_constraint().unwrap_or(false);
    let taint_mask = (if untrusted { 0b01 } else { 0 }) | (if sensitive { 0b10 } else { 0 });

    format!(
        "effect={} monotone_safe={} tool={} sink={} path={} domain={} taint={} schema_hash={} support={}",
        rule.effect.as_str(),
        rule.monotone_safe,
        rule.tool_name,
        rule.sink_class.as_str(),
        path_tag,
        domain_tag,
        taint_mask_label(taint_mask),
        rule.tool_schema_hash_hex,
        rule.positive_support
    )
}

/// Builds a `Pending` [`DreamProposal`] + ASPI-safe [`DreamDiffCard`] from a verified rule.
///
/// Enforces:
/// - `status == DreamProposalStatus::Pending` and `owner_sig == None` (NEVER auto-committed!).
/// - For `RuleEffect::Permit`, requires `report.all_passed()`.
pub fn build_pending_proposal(
    rule: &InducedRule,
    cedar_src: String,
    report: &FourGateReport,
    now_ms: i64,
    ttl_ms: i64,
) -> Result<(DreamProposal, DreamDiffCard), DreamError> {
    if rule.effect == RuleEffect::Permit && !report.all_passed() {
        return Err(DreamError::ProposalTransition(format!(
            "cannot build pending permit proposal: failed gates {:?}",
            report.failed_gates()
        )));
    }

    let safe_ttl = ttl_ms.max(1);
    let expires_at = now_ms.saturating_add(safe_ttl);
    let proposal_id = deterministic_proposal_id(rule, &cedar_src);
    let canonical_summary = format_canonical_summary(rule);

    let untrusted = rule.taint_untrusted_constraint().unwrap_or(false);
    let sensitive = rule.taint_sensitive_constraint().unwrap_or(false);
    let taint_mask = (if untrusted { 0b01 } else { 0 }) | (if sensitive { 0b10 } else { 0 });

    let card = DreamDiffCard {
        proposal_id: proposal_id.clone(),
        effect: rule.effect,
        monotone_safe: rule.monotone_safe,
        tool_name: rule.tool_name.clone(),
        sink_class: rule.sink_class,
        tool_schema_hash: rule.tool_schema_hash_hex.clone(),
        path_scope: rule.path_scope().map(|s| s.canonical_label()),
        domain_scope: rule.domain().map(ToOwned::to_owned),
        taint_constraint: taint_mask_label(taint_mask).to_owned(),
        positive_support: rule.positive_support,
        gates: DiffCardGateSummary {
            witness_regressions: report.gate1_witness.witness_regressions,
            secret_path_regressions: report.gate1_witness.secret_path_regressions,
            rule_of_two_ok: report.gate2_rule_of_two.passed,
            symcc_ok: report.gate3_symcc.passed,
            symcc_checked_request_envs: report.gate3_symcc.checked_request_envs,
            boundary_probes_ok: report.gate4_probes.passed,
        },
        boundary_probes: report.gate4_probes.probes.clone(),
        cedar_src: cedar_src.clone(),
        status: DreamProposalStatus::Pending,
        created_at_ms: now_ms,
        expires_at_ms: expires_at,
        ttl_remaining_ms: safe_ttl,
    };

    // Enforce ASPI cleanliness before returning.
    validate_aspi_diff_card(&card)?;

    let proposal = DreamProposal {
        proposal_id,
        cedar_src,
        canonical_summary,
        boundary_probes: report.gate4_probes.probes.clone(),
        rule_of_two_ok: report.gate2_rule_of_two.passed,
        symcc_ok: report.gate3_symcc.passed,
        witness_regressions: report.total_regressions(),
        status: DreamProposalStatus::Pending,
        owner_sig: None,
        expires_at,
    };

    Ok((proposal, card))
}

/// Builds a `Pending` monotone-safe narrowing proposal (`Forbid` / `Ask`).
pub fn build_monotone_narrowing_proposal(
    rule: &InducedRule,
    cedar_src: String,
    symcc_checked_envs: usize,
    now_ms: i64,
    ttl_ms: i64,
) -> Result<(DreamProposal, DreamDiffCard), DreamError> {
    if !rule.effect.is_monotone_safe() {
        return Err(DreamError::ProposalTransition(
            "expected monotone-safe Forbid/Ask effect".to_owned(),
        ));
    }

    let safe_ttl = ttl_ms.max(1);
    let expires_at = now_ms.saturating_add(safe_ttl);
    let proposal_id = deterministic_proposal_id(rule, &cedar_src);
    let canonical_summary = format_canonical_summary(rule);

    let untrusted = rule.taint_untrusted_constraint().unwrap_or(false);
    let sensitive = rule.taint_sensitive_constraint().unwrap_or(false);
    let taint_mask = (if untrusted { 0b01 } else { 0 }) | (if sensitive { 0b10 } else { 0 });

    let card = DreamDiffCard {
        proposal_id: proposal_id.clone(),
        effect: rule.effect,
        monotone_safe: true,
        tool_name: rule.tool_name.clone(),
        sink_class: rule.sink_class,
        tool_schema_hash: rule.tool_schema_hash_hex.clone(),
        path_scope: rule.path_scope().map(|s| s.canonical_label()),
        domain_scope: rule.domain().map(ToOwned::to_owned),
        taint_constraint: taint_mask_label(taint_mask).to_owned(),
        positive_support: rule.positive_support,
        gates: DiffCardGateSummary {
            witness_regressions: 0,
            secret_path_regressions: 0,
            rule_of_two_ok: true,
            symcc_ok: true,
            symcc_checked_request_envs: symcc_checked_envs,
            boundary_probes_ok: true,
        },
        boundary_probes: Vec::new(),
        cedar_src: cedar_src.clone(),
        status: DreamProposalStatus::Pending,
        created_at_ms: now_ms,
        expires_at_ms: expires_at,
        ttl_remaining_ms: safe_ttl,
    };

    validate_aspi_diff_card(&card)?;

    let proposal = DreamProposal {
        proposal_id,
        cedar_src,
        canonical_summary,
        boundary_probes: Vec::new(),
        rule_of_two_ok: true,
        symcc_ok: true,
        witness_regressions: 0,
        status: DreamProposalStatus::Pending,
        owner_sig: None,
        expires_at,
    };

    Ok((proposal, card))
}

/// Validates that a [`DreamDiffCard`] contains strictly canonical fields and zero agent prose,
/// control characters, or untrusted prompt-injection markers.
pub fn validate_aspi_diff_card(card: &DreamDiffCard) -> Result<(), DreamError> {
    validate_canonical_field("proposal_id", &card.proposal_id)?;
    validate_canonical_field("tool_name", &card.tool_name)?;
    validate_canonical_field("tool_schema_hash", &card.tool_schema_hash)?;
    if card.tool_schema_hash.len() != 64
        || !card
            .tool_schema_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(DreamError::AspiViolation(
            "tool_schema_hash must be 64 lowercase hex characters".to_owned(),
        ));
    }
    if let Some(p) = &card.path_scope {
        validate_canonical_field("path_scope", p)?;
    }
    if let Some(d) = &card.domain_scope {
        validate_canonical_field("domain_scope", d)?;
    }
    validate_canonical_field("taint_constraint", &card.taint_constraint)?;

    for probe in &card.boundary_probes {
        validate_canonical_field("probe.tool_name", &probe.tool_name)?;
        validate_canonical_field("probe.rationale_tag", &probe.rationale_tag)?;
        validate_canonical_probe_summary(&probe.canonical_args_summary)?;
    }

    Ok(())
}

/// Renders an ASPI-safe JSON representation of a [`DreamDiffCard`] after enforcing
/// canonical-only validation.
pub fn render_aspi_diff_card_json(card: &DreamDiffCard, now_ms: i64) -> Result<String, DreamError> {
    let mut updated = card.clone();
    updated.ttl_remaining_ms = (updated.expires_at_ms.saturating_sub(now_ms)).max(0);
    validate_aspi_diff_card(&updated)?;
    let json = serde_json::to_string_pretty(&updated)?;
    Ok(json)
}

/// Verifies a serialized diff card JSON string satisfies ASPI canonical-only invariants.
pub fn verify_aspi_diff_card_json(json: &str) -> Result<DreamDiffCard, DreamError> {
    let card: DreamDiffCard = serde_json::from_str(json)?;
    validate_aspi_diff_card(&card)?;
    Ok(card)
}

/// Transitions a `Pending` proposal to `Approved` ONLY when an explicit non-empty owner
/// signature is provided, the TTL has not expired, and all safety gates passed.
pub fn approve_proposal_with_signature(
    proposal: &mut DreamProposal,
    owner_sig: Vec<u8>,
    now_ms: i64,
) -> Result<(), DreamError> {
    if proposal.status != DreamProposalStatus::Pending {
        return Err(DreamError::ProposalTransition(format!(
            "cannot approve proposal in status {}",
            proposal.status
        )));
    }
    if owner_sig.is_empty() {
        return Err(DreamError::ProposalTransition(
            "owner_sig must be non-empty to approve a Dream-Cycle proposal".to_owned(),
        ));
    }
    if now_ms >= proposal.expires_at {
        proposal.status = DreamProposalStatus::Expired;
        proposal.owner_sig = None;
        return Err(DreamError::ProposalTransition(
            "cannot approve expired proposal (transitioned to Expired / ASK)".to_owned(),
        ));
    }
    if !proposal.rule_of_two_ok || !proposal.symcc_ok || proposal.witness_regressions != 0 {
        return Err(DreamError::ProposalTransition(
            "cannot approve proposal that did not pass all verification gates".to_owned(),
        ));
    }

    proposal.owner_sig = Some(owner_sig);
    proposal.status = DreamProposalStatus::Approved;
    Ok(())
}

/// Computes remaining TTL in milliseconds (saturating at `0` once expired).
#[inline]
pub fn ttl_remaining_ms(proposal: &DreamProposal, now_ms: i64) -> i64 {
    proposal.expires_at.saturating_sub(now_ms).max(0)
}

/// Expires any `Pending` or `Approved` proposal whose TTL has elapsed (`now_ms >= expires_at`),
/// clearing `owner_sig` and reverting its fallback verdict to `Verdict::Ask`.
pub fn expire_stale_proposals(proposals: &mut [DreamProposal], now_ms: i64) -> Vec<TtlExpiryEvent> {
    let mut events = Vec::new();
    for proposal in proposals {
        if matches!(
            proposal.status,
            DreamProposalStatus::Pending | DreamProposalStatus::Approved
        ) && now_ms >= proposal.expires_at
        {
            let prev = proposal.status;
            proposal.status = DreamProposalStatus::Expired;
            proposal.owner_sig = None;
            events.push(TtlExpiryEvent {
                proposal_id: proposal.proposal_id.clone(),
                previous_status: prev,
                expires_at: proposal.expires_at,
                observed_now_ms: now_ms,
                fallback_verdict: Verdict::Ask,
            });
        }
    }
    events
}

/// Auto-revokes any `Pending` or `Approved` proposal whose pinned `tool_schema_hash` has
/// drifted from `current_schema_hashes` (or whose tool is missing / metadata is corrupted),
/// setting `status = DreamProposalStatus::Revoked`, clearing `owner_sig`, and falling back to
/// `Verdict::Ask`.
pub fn revoke_drifted_proposals(
    proposals: &mut [DreamProposal],
    current_schema_hashes: &BTreeMap<String, [u8; 32]>,
) -> Vec<DriftRevocationEvent> {
    let mut events = Vec::new();

    for proposal in proposals {
        if !matches!(
            proposal.status,
            DreamProposalStatus::Pending | DreamProposalStatus::Approved
        ) {
            continue;
        }

        let extracted_tool = extract_summary_field(&proposal.canonical_summary, "tool");
        let extracted_hash = extract_summary_field(&proposal.canonical_summary, "schema_hash");
        let cedar_hash = extract_cedar_schema_hash(&proposal.cedar_src);

        let (tool_name, expected_hash, drifted, observed_hash) =
            match (extracted_tool, extracted_hash) {
                (Some(tool), Some(summary_hash)) => {
                    // Fail closed if Cedar source hash disagrees with canonical_summary hash.
                    let cedar_mismatch = cedar_hash.is_some_and(|ch| ch != summary_hash);
                    match current_schema_hashes.get(tool) {
                        Some(current_bytes) => {
                            let current_hex = hex::encode(current_bytes);
                            let is_drifted = cedar_mismatch || current_hex != summary_hash;
                            (
                                tool.to_owned(),
                                summary_hash.to_owned(),
                                is_drifted,
                                Some(current_hex),
                            )
                        }
                        None => (tool.to_owned(), summary_hash.to_owned(), true, None),
                    }
                }
                _ => (
                    extracted_tool.unwrap_or("unknown").to_owned(),
                    extracted_hash.unwrap_or("missing").to_owned(),
                    true,
                    None,
                ),
            };

        if drifted {
            let prev = proposal.status;
            proposal.status = DreamProposalStatus::Revoked;
            proposal.owner_sig = None;
            events.push(DriftRevocationEvent {
                proposal_id: proposal.proposal_id.clone(),
                tool_name,
                expected_schema_hash: expected_hash,
                observed_schema_hash: observed_hash,
                previous_status: prev,
                fallback_verdict: Verdict::Ask,
            });
        }
    }

    events
}

/// Fail-closed runtime eligibility check for a [`DreamProposal`].
///
/// Returns `Verdict::Allow` ONLY when:
/// - `status == Approved` and `owner_sig` is present and non-empty,
/// - `now_ms < expires_at`,
/// - all gates (`rule_of_two_ok`, `symcc_ok`, `witness_regressions == 0`) passed,
/// - `tool_schema_hash` matches `current_schema_hashes`.
///
/// In all other cases (Pending, Rejected, Revoked, Expired, drifted hash, missing signature),
/// strictly returns `Verdict::Ask`.
pub fn effective_verdict_for_proposal(
    proposal: &DreamProposal,
    now_ms: i64,
    current_schema_hashes: &BTreeMap<String, [u8; 32]>,
) -> Verdict {
    if proposal.status != DreamProposalStatus::Approved {
        return Verdict::Ask;
    }
    if proposal.owner_sig.as_ref().is_none_or(Vec::is_empty) {
        return Verdict::Ask;
    }
    if now_ms >= proposal.expires_at {
        return Verdict::Ask;
    }
    if !proposal.rule_of_two_ok || !proposal.symcc_ok || proposal.witness_regressions != 0 {
        return Verdict::Ask;
    }

    let Some(tool) = extract_summary_field(&proposal.canonical_summary, "tool") else {
        return Verdict::Ask;
    };
    let Some(expected_hash) = extract_summary_field(&proposal.canonical_summary, "schema_hash")
    else {
        return Verdict::Ask;
    };
    if extract_cedar_schema_hash(&proposal.cedar_src) != Some(expected_hash) {
        return Verdict::Ask;
    }
    let Some(current_bytes) = current_schema_hashes.get(tool) else {
        return Verdict::Ask;
    };
    if hex::encode(current_bytes) != expected_hash {
        return Verdict::Ask;
    }

    Verdict::Allow
}

/// Initializes the frozen `icy-local` SQLite schema (`LOCAL_ML_SCHEMA_SQL`) on `pool`.
pub async fn init_dream_sqlite_schema(pool: &SqlitePool) -> Result<(), DreamError> {
    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL).execute(pool).await?;
    Ok(())
}

/// Persists (inserts or replaces) a [`DreamProposal`] row into SQLite table `dream_proposals`.
pub async fn persist_dream_proposal(
    pool: &SqlitePool,
    proposal: &DreamProposal,
) -> Result<(), DreamError> {
    let probes_json = serde_json::to_string(&proposal.boundary_probes)?;
    sqlx::query(
        r#"
        INSERT OR REPLACE INTO dream_proposals (
            proposal_id,
            cedar_src,
            canonical_summary,
            boundary_probes_json,
            rule_of_two_ok,
            symcc_ok,
            witness_regressions,
            status,
            owner_sig,
            expires_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        "#,
    )
    .bind(&proposal.proposal_id)
    .bind(&proposal.cedar_src)
    .bind(&proposal.canonical_summary)
    .bind(probes_json)
    .bind(i64::from(proposal.rule_of_two_ok))
    .bind(i64::from(proposal.symcc_ok))
    .bind(i64::from(proposal.witness_regressions))
    .bind(proposal.status.as_str())
    .bind(proposal.owner_sig.as_deref())
    .bind(proposal.expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Loads all [`DreamProposal`] rows from SQLite table `dream_proposals`, ordered by `proposal_id`.
pub async fn load_dream_proposals(pool: &SqlitePool) -> Result<Vec<DreamProposal>, DreamError> {
    let rows = sqlx::query(
        r#"
        SELECT
            proposal_id,
            cedar_src,
            canonical_summary,
            boundary_probes_json,
            rule_of_two_ok,
            symcc_ok,
            witness_regressions,
            status,
            owner_sig,
            expires_at
        FROM dream_proposals
        ORDER BY proposal_id ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let probes_raw: String = row.try_get("boundary_probes_json")?;
        let boundary_probes: Vec<BoundaryProbe> = serde_json::from_str(&probes_raw)?;
        let status_raw: String = row.try_get("status")?;
        let status = status_raw
            .parse::<DreamProposalStatus>()
            .map_err(|e| DreamError::ProposalTransition(e.to_string()))?;
        let rule_of_two_int: i64 = row.try_get("rule_of_two_ok")?;
        let symcc_int: i64 = row.try_get("symcc_ok")?;
        let regressions_int: i64 = row.try_get("witness_regressions")?;
        let witness_regressions = u32::try_from(regressions_int).unwrap_or(u32::MAX);

        out.push(DreamProposal {
            proposal_id: row.try_get("proposal_id")?,
            cedar_src: row.try_get("cedar_src")?,
            canonical_summary: row.try_get("canonical_summary")?,
            boundary_probes,
            rule_of_two_ok: rule_of_two_int != 0,
            symcc_ok: symcc_int != 0,
            witness_regressions,
            status,
            owner_sig: row.try_get("owner_sig")?,
            expires_at: row.try_get("expires_at")?,
        });
    }

    Ok(out)
}

/// Extracts a `key=value` token from a canonical space-separated summary string.
pub fn extract_summary_field<'a>(summary: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    summary
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
}

fn extract_cedar_schema_hash(cedar_src: &str) -> Option<&str> {
    let marker = r#"context.tool_schema_hash == ""#;
    let start = cedar_src.find(marker)?.checked_add(marker.len())?;
    let rest = cedar_src.get(start..)?;
    let end = rest.find('"')?;
    rest.get(..end)
}

fn validate_canonical_field(name: &str, value: &str) -> Result<(), DreamError> {
    if value.is_empty() || value.len() > 256 {
        return Err(DreamError::AspiViolation(format!(
            "canonical field {name} has invalid length {}",
            value.len()
        )));
    }
    if value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii())
    {
        return Err(DreamError::AspiViolation(format!(
            "canonical field {name} contains non-canonical whitespace/control/non-ASCII chars"
        )));
    }
    Ok(())
}

fn validate_canonical_probe_summary(summary: &str) -> Result<(), DreamError> {
    if summary.is_empty() || summary.len() > 512 {
        return Err(DreamError::AspiViolation(
            "boundary probe summary has invalid length".to_owned(),
        ));
    }
    if summary.chars().any(|c| c.is_control() || !c.is_ascii()) {
        return Err(DreamError::AspiViolation(
            "boundary probe summary contains control or non-ASCII characters".to_owned(),
        ));
    }
    // Every token must be a canonical `key=value` pair with zero free-form sentences.
    const ALLOWED_KEYS: &[&str] = &["sink", "path", "domain", "untrusted", "sensitive", "schema"];
    for token in summary.split(' ') {
        let Some((k, v)) = token.split_once('=') else {
            return Err(DreamError::AspiViolation(format!(
                "boundary probe contains non-canonical prose token: {token}"
            )));
        };
        if !ALLOWED_KEYS.contains(&k) || v.is_empty() {
            return Err(DreamError::AspiViolation(format!(
                "boundary probe contains disallowed key: {k}"
            )));
        }
    }
    Ok(())
}
