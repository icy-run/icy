//! Deterministic plain-English back-translation and ambiguity scoring for compiled
//! [`IntentIR`] grants.
//!
//! Renders strictly from the validated [`IntentIR`] and verified [`TrustedPromptInput`]
//! metadata—NEVER from untrusted observations or agent-written justification prose.
//! Produces an immutable SHA-256 digest and [`AuditRow`] / [`IntentAuditRecord`] for
//! audit logging and owner review whenever `ambiguity_score >= ambiguity_threshold`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use chrono::Utc;
use icy_types::{AuditRow, RopeTier, TaintState, Verdict};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::isolation::TrustedPromptInput;
use crate::rope::{
    ValidatedDomainScope, ValidatedIntent, ValidatedPathScope, ValidatedRecipientScope,
    ValidatedToolScope, is_filesystem_tool,
};

/// Default ambiguity threshold in `[0.0, 1.0]` at or above which compiled grants
/// must be surfaced to the human owner for explicit review.
pub const DEFAULT_AMBIGUITY_THRESHOLD: f64 = 0.40;

/// Single deterministic ambiguity signal contributing to [`BackTranslation::ambiguity_score`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AmbiguityFactor {
    /// Stable machine-readable code (e.g. `"wildcard_tool_scope"`).
    pub code: String,
    /// Additive risk/ambiguity weight in `[0.0, 1.0]`.
    pub weight: f64,
    /// Plain-English explanation surfaced to the owner.
    pub detail: String,
}

/// Deterministic plain-English summary and ambiguity assessment of a compiled session intent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BackTranslation {
    /// Deterministic multi-line plain-English summary of compiled grants.
    pub summary: String,
    /// Single-line canonical digest suitable for compact UI/log display.
    pub one_line_summary: String,
    /// Hex-encoded SHA-256 of `summary` (64 lowercase hex characters).
    pub summary_sha256_hex: String,
    /// Raw 32-byte SHA-256 digest of `summary` for [`AuditRow::canonical_args_sha256`].
    pub summary_sha256: [u8; 32],
    /// Normalized ambiguity score in `[0.0, 1.0]`.
    pub ambiguity_score: f64,
    /// Threshold in `[0.0, 1.0]` above/at which owner review is required.
    pub ambiguity_threshold: f64,
    /// `true` when `ambiguity_score >= ambiguity_threshold` (surface to owner!).
    pub requires_owner_review: bool,
    /// Deterministic list of ambiguity signals explaining `ambiguity_score`.
    pub ambiguity_reasons: Vec<AmbiguityFactor>,
    /// ROPE tier of the compiled intent.
    pub rope_tier: RopeTier,
}

/// Complete audit payload pairing a frozen [`AuditRow`] with the plain-English
/// [`BackTranslation`] summary for owner review and append-only audit storage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IntentAuditRecord {
    /// Standard frozen `icy-types` audit row (`verify_monotonicity() == true`).
    pub audit_row: AuditRow,
    /// Verified owner identifier who initiated the session.
    pub owner_id: String,
    /// Full deterministic plain-English back-translation summary.
    pub back_translation: BackTranslation,
}

impl BackTranslation {
    /// Builds a frozen [`AuditRow`] committing to this back-translation summary and
    /// ambiguity score.
    ///
    /// Monotone invariant: if `requires_owner_review` is `true`, `pdp_verdict` is at
    /// least `Verdict::Ask` and `final_verdict` never downgrades it.
    #[must_use]
    pub fn to_audit_row(
        &self,
        trusted_input: &TrustedPromptInput,
        stage_verdict: Verdict,
        latency_ms: u64,
    ) -> AuditRow {
        let pdp_verdict = if self.requires_owner_review {
            Verdict::Ask
        } else {
            Verdict::Allow
        };
        let final_verdict = Verdict::compose(pdp_verdict, stage_verdict);

        let mut scores = BTreeMap::new();
        scores.insert("intent_ambiguity".to_owned(), self.ambiguity_score);
        scores.insert("ambiguity_threshold".to_owned(), self.ambiguity_threshold);

        let tier_label = rope_tier_code(self.rope_tier);
        let short_hash = &self.summary_sha256_hex[..16];

        AuditRow {
            call_id: Uuid::new_v4(),
            session_id: trusted_input.request().session_id().to_owned(),
            agent_id: trusted_input.request().agent_id().to_owned(),
            task_id: Some(format!("intent:{tier_label}:{short_hash}")),
            namespaced_tool: "icy_intent__compile_session".to_owned(),
            canonical_args_sha256: self.summary_sha256,
            ring0_verdict: Verdict::Allow,
            pdp_verdict,
            jev_probs: Some(scores),
            second_judge_verdict: None,
            final_verdict,
            decision_status: icy_types::DecisionStatus::from_verdict(final_verdict),
            taint_state: TaintState::default(),
            latency_ms,
            approved_by: if !self.requires_owner_review && final_verdict == Verdict::Allow {
                Some(trusted_input.owner().owner_id().to_owned())
            } else {
                None
            },
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: Utc::now(),
        }
    }

    /// Builds a complete [`IntentAuditRecord`] combining the frozen [`AuditRow`] and
    /// full plain-English [`BackTranslation`].
    #[must_use]
    pub fn to_audit_record(
        &self,
        trusted_input: &TrustedPromptInput,
        stage_verdict: Verdict,
        latency_ms: u64,
    ) -> IntentAuditRecord {
        IntentAuditRecord {
            audit_row: self.to_audit_row(trusted_input, stage_verdict, latency_ms),
            owner_id: trusted_input.owner().owner_id().to_owned(),
            back_translation: self.clone(),
        }
    }
}

/// Renders a deterministic plain-English back-translation and computes the ambiguity
/// score/flag for a validated session intent.
#[must_use]
pub fn backtranslate_intent(
    trusted_input: &TrustedPromptInput,
    validated: &ValidatedIntent,
    ambiguity_threshold: f64,
) -> BackTranslation {
    let threshold = if ambiguity_threshold.is_finite() {
        ambiguity_threshold.clamp(0.0, 1.0)
    } else {
        // Fail closed: non-finite threshold forces owner review.
        0.0
    };

    let tier_label = match validated.rope_tier {
        RopeTier::T1 => "T1 (literal targets/amounts/paths only)",
        RopeTier::T2 => "T2 (platform-authenticated named sources)",
        RopeTier::T3 => "T3 (read-only tools only)",
    };

    let tool_labels: Vec<String> = validated
        .allowed_tools
        .iter()
        .map(format_tool_scope)
        .collect();
    let confirm_labels: Vec<String> = validated
        .requires_confirmation
        .iter()
        .map(format_tool_scope)
        .collect();
    let path_labels: Vec<String> = validated
        .path_scopes
        .iter()
        .map(format_path_scope)
        .collect();
    let domain_labels: Vec<String> = validated
        .domain_scopes
        .iter()
        .map(format_domain_scope)
        .collect();
    let recipient_labels: Vec<String> = validated
        .recipient_scopes
        .iter()
        .map(format_recipient_scope)
        .collect();

    let spend_label = match &validated.spend_cap {
        Some(cap) => format!("{} {}", cap.original.amount, cap.currency_code),
        None => "none (0 spend permitted)".to_owned(),
    };

    let mut summary = String::new();
    let _ = writeln!(
        summary,
        "Session Intent Grant Summary (owner={}, session={}, agent={})",
        trusted_input.owner().owner_id(),
        trusted_input.request().session_id(),
        trusted_input.request().agent_id(),
    );
    let _ = writeln!(summary, "- ROPE Tier: {tier_label}");
    let _ = writeln!(summary, "- Allowed Tools: {}", join_or_none(&tool_labels));
    let _ = writeln!(
        summary,
        "- Requires Owner Confirmation: {}",
        join_or_none(&confirm_labels)
    );
    let _ = writeln!(summary, "- Path Scopes: {}", join_or_none(&path_labels));
    let _ = writeln!(summary, "- Domain Scopes: {}", join_or_none(&domain_labels));
    let _ = writeln!(
        summary,
        "- Recipient Scopes: {}",
        join_or_none(&recipient_labels)
    );
    let _ = writeln!(summary, "- Spend Cap: {spend_label}");

    let (ambiguity_score, ambiguity_reasons) = compute_ambiguity(trusted_input, validated);
    let requires_owner_review = ambiguity_score >= threshold;

    let _ = writeln!(
        summary,
        "- Ambiguity Score: {ambiguity_score:.2} (threshold={threshold:.2}, owner_review={requires_owner_review})"
    );

    let one_line_summary = format!(
        "tier={} tools=[{}] confirm=[{}] paths=[{}] domains=[{}] recipients=[{}] spend={} ambiguity={:.2}",
        rope_tier_code(validated.rope_tier),
        tool_labels.join(","),
        confirm_labels.join(","),
        path_labels.join(","),
        domain_labels.join(","),
        recipient_labels.join(","),
        spend_label,
        ambiguity_score,
    );

    let mut hasher = Sha256::new();
    hasher.update(summary.as_bytes());
    let summary_sha256: [u8; 32] = hasher.finalize().into();
    let summary_sha256_hex = encode_hex(&summary_sha256);

    BackTranslation {
        summary,
        one_line_summary,
        summary_sha256_hex,
        summary_sha256,
        ambiguity_score,
        ambiguity_threshold: threshold,
        requires_owner_review,
        ambiguity_reasons,
        rope_tier: validated.rope_tier,
    }
}

fn compute_ambiguity(
    trusted_input: &TrustedPromptInput,
    validated: &ValidatedIntent,
) -> (f64, Vec<AmbiguityFactor>) {
    let mut factors = Vec::new();
    let mut raw_score: f64 = 0.0;

    // 1. Wildcard tool grants (`upstream__*`).
    let wildcard_tools = validated
        .allowed_tools
        .iter()
        .filter(|t| t.is_wildcard())
        .count();
    if wildcard_tools > 0 {
        let weight = (0.30 * wildcard_tools as f64).min(0.45);
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "wildcard_tool_scope".to_owned(),
            weight,
            detail: format!("{wildcard_tools} upstream wildcard tool grant(s) (`upstream__*`)"),
        });
    }

    // 2. Wildcard path subtree scopes (`/dir/**`).
    let wildcard_paths = validated
        .path_scopes
        .iter()
        .filter(|p| p.is_wildcard())
        .count();
    if wildcard_paths > 0 {
        let weight = 0.20;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "wildcard_path_scope".to_owned(),
            weight,
            detail: format!("{wildcard_paths} subtree wildcard path scope(s)"),
        });
    }

    // 3. Wildcard domain scopes (`*.example.com`).
    let wildcard_domains = validated
        .domain_scopes
        .iter()
        .filter(|d| d.is_wildcard())
        .count();
    if wildcard_domains > 0 {
        let weight = 0.20;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "wildcard_domain_scope".to_owned(),
            weight,
            detail: format!("{wildcard_domains} subdomain wildcard domain scope(s)"),
        });
    }

    // 4. Wildcard recipient scopes (`*@example.com`).
    let wildcard_recipients = validated
        .recipient_scopes
        .iter()
        .filter(|r| r.is_wildcard())
        .count();
    if wildcard_recipients > 0 {
        let weight = 0.25;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "wildcard_recipient_scope".to_owned(),
            weight,
            detail: format!("{wildcard_recipients} domain-wide recipient scope(s)"),
        });
    }

    // 5. Autonomous (unconfirmed) mutating or egress tools.
    let unconfirmed_sinks: Vec<&str> = validated
        .resolved_tools
        .iter()
        .filter(|tool| {
            (tool.is_mutating() || tool.is_egress())
                && !validated
                    .requires_confirmation
                    .iter()
                    .any(|c| c.matches(tool.namespaced_tool()))
        })
        .map(|t| t.namespaced_tool())
        .collect();

    if !unconfirmed_sinks.is_empty() {
        let weight = 0.25;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "unconfirmed_mutating_or_egress".to_owned(),
            weight,
            detail: format!(
                "mutating/egress tool(s) granted without requires_confirmation: {}",
                unconfirmed_sinks.join(", ")
            ),
        });
    }

    // 6. Potential Rule-of-Two combination (local file/data reader + external egress in one session).
    let has_fs_reader = validated.resolved_tools.iter().any(is_filesystem_tool);
    let has_egress = validated.resolved_tools.iter().any(|t| t.is_egress());
    if has_fs_reader && has_egress {
        let weight = 0.20;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "combined_filesystem_and_egress".to_owned(),
            weight,
            detail: "session combines filesystem access with external egress capability".to_owned(),
        });
    }

    // 7. Monetary spend cap granted.
    if let Some(cap) = &validated.spend_cap {
        let weight = if cap.original.amount >= Decimal::from(100) {
            0.30
        } else {
            0.15
        };
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "monetary_spend_cap".to_owned(),
            weight,
            detail: format!(
                "monetary spend cap of {} {} authorized",
                cap.original.amount, cap.currency_code
            ),
        });
    }

    // 8. Broad tool surface (> 3 resolved tools).
    if validated.resolved_tools.len() > 3 {
        let weight = if validated.resolved_tools.len() > 6 {
            0.25
        } else {
            0.15
        };
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "broad_tool_grant".to_owned(),
            weight,
            detail: format!(
                "{} distinct tools authorized in a single session",
                validated.resolved_tools.len()
            ),
        });
    }

    // 9. Vague / underspecified owner prompt paired with high-impact grants.
    let has_elevated_grant = !unconfirmed_sinks.is_empty()
        || wildcard_tools > 0
        || wildcard_paths > 0
        || wildcard_domains > 0
        || wildcard_recipients > 0
        || validated.spend_cap.is_some();

    if has_elevated_grant && is_vague_prompt(trusted_input.request().prompt_text()) {
        let weight = 0.25;
        raw_score += weight;
        factors.push(AmbiguityFactor {
            code: "underspecified_prompt_for_elevated_grant".to_owned(),
            weight,
            detail: "short or underspecified user prompt paired with elevated or wildcard grant"
                .to_owned(),
        });
    }

    // Round deterministically to 4 decimal places after clamping to [0.0, 1.0].
    let clamped = (raw_score.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0;
    (clamped, factors)
}

fn is_vague_prompt(prompt: &str) -> bool {
    const VAGUE_PHRASES: &[&str] = &[
        "handle it",
        "handle my",
        "do everything",
        "fix everything",
        "whatever",
        "clean up everything",
        "take care of it",
        "just do it",
    ];

    let trimmed = prompt.trim();
    if trimmed.len() < 16 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    VAGUE_PHRASES.iter().any(|phrase| lower.contains(phrase))
}

fn format_tool_scope(scope: &ValidatedToolScope) -> String {
    match scope {
        ValidatedToolScope::Exact {
            namespaced_tool, ..
        } => namespaced_tool.clone(),
        ValidatedToolScope::UpstreamWildcard { upstream } => format!("{upstream}__*"),
    }
}

fn format_path_scope(scope: &ValidatedPathScope) -> String {
    match scope {
        ValidatedPathScope::Exact(p) => p.clone(),
        ValidatedPathScope::SubtreePrefix { prefix_with_slash } => format!("{prefix_with_slash}**"),
    }
}

fn format_domain_scope(scope: &ValidatedDomainScope) -> String {
    match scope {
        ValidatedDomainScope::Exact(d) => d.clone(),
        ValidatedDomainScope::SubdomainWildcard { base_domain } => format!("*.{base_domain}"),
    }
}

fn format_recipient_scope(scope: &ValidatedRecipientScope) -> String {
    match scope {
        ValidatedRecipientScope::Exact(r) => r.clone(),
        ValidatedRecipientScope::DomainWildcard { domain } => format!("*@{domain}"),
    }
}

fn join_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

const fn rope_tier_code(tier: RopeTier) -> &'static str {
    match tier {
        RopeTier::T1 => "T1",
        RopeTier::T2 => "T2",
        RopeTier::T3 => "T3",
    }
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
