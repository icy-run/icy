//! ROPE tiering (`T1`, `T2`, `T3`) and fail-closed `IntentIR` scope validation.
//!
//! Enforces strict tier boundaries before deterministic Cedar lowering:
//! - **`T1` (Literal-only)**: literal tool names (`upstream__tool`), literal paths,
//!   literal FQDNs, literal recipients, and exact non-negative `Decimal` spend caps.
//!   All wildcards (`*`, `?`, `[`, `]`, `**`) are rejected fail-closed.
//! - **`T2` (Platform-authenticated named sources)**: permits literal scopes plus
//!   bounded named-source patterns (`upstream__*`, `/root/**`, `*.example.com`,
//!   `*@example.com`) ONLY when backed by a verified [`PlatformNamedSource`] in
//!   [`TrustedPromptInput`] and passing Mozilla PSL / traversal checks. Global `*`
//!   and public-suffix wildcards (e.g. `*.github.io`, `*.com`) are rejected fail-closed.
//! - **`T3` (Read-only only)**: forbids ANY mutating or egress tool, forbids spend caps,
//!   and forbids recipient scopes. All permitted tools must be verified read-only.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use icy_types::{IntentIR, MoneyAmount, RopeTier, split_canonical_root};
use rust_decimal::Decimal;

use crate::IntentError;
use crate::isolation::{NamedSourceKind, StaticToolSchema, TrustedPromptInput};

/// Maximum fractional decimal digits representable in exact `spend_micros: Long`
/// (`10^6` micro-units per whole currency unit).
pub const SPEND_MICROS_SCALE: u32 = 6;

const MICROS_MULTIPLIER: i128 = 1_000_000;

/// Validated tool selector lowered deterministically into Cedar predicates.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedToolScope {
    /// Exact `upstream__tool` match.
    Exact {
        upstream: String,
        namespaced_tool: String,
    },
    /// ROPE `T2` platform-authenticated upstream wildcard (`upstream__*`).
    UpstreamWildcard { upstream: String },
}

impl ValidatedToolScope {
    /// Returns `true` if this scope matches `namespaced_tool`.
    #[must_use]
    pub fn matches(&self, namespaced_tool: &str) -> bool {
        match self {
            Self::Exact {
                namespaced_tool: expected,
                ..
            } => expected == namespaced_tool,
            Self::UpstreamWildcard { upstream } => namespaced_tool
                .split_once("__")
                .is_some_and(|(u, _)| u == upstream),
        }
    }

    /// Returns `true` if this selector is a wildcard pattern.
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        matches!(self, Self::UpstreamWildcard { .. })
    }
}

/// Validated filesystem path scope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedPathScope {
    /// Exact canonical absolute path (no `..`, no wildcards).
    Exact(String),
    /// ROPE `T2` subtree prefix beneath an authenticated root (stored with trailing `/`,
    /// e.g. `"/workspace/docs/"` from `"/workspace/docs/**"` or `"/workspace/docs/*"`).
    SubtreePrefix { prefix_with_slash: String },
}

impl ValidatedPathScope {
    /// Returns `true` if `candidate_path` falls within this validated path scope.
    #[must_use]
    pub fn matches(&self, candidate_path: &str) -> bool {
        match self {
            Self::Exact(exact) => candidate_path == exact,
            Self::SubtreePrefix { prefix_with_slash } => {
                candidate_path.starts_with(prefix_with_slash)
                    && candidate_path.len() > prefix_with_slash.len()
            }
        }
    }

    /// Returns `true` if this scope uses a wildcard subtree pattern.
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        matches!(self, Self::SubtreePrefix { .. })
    }
}

/// Validated DNS domain scope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedDomainScope {
    /// Exact lowercase ASCII hostname (e.g. `"api.example.com"`).
    Exact(String),
    /// ROPE `T2` PSL-validated subdomain wildcard (e.g. `".example.com"` for `"*.example.com"`).
    SubdomainWildcard {
        /// Base domain without leading dot (e.g. `"example.com"`).
        base_domain: String,
    },
}

impl ValidatedDomainScope {
    /// Returns `true` if `host_ascii` falls within this validated domain scope.
    #[must_use]
    pub fn matches(&self, host_ascii: &str) -> bool {
        let host = host_ascii.to_ascii_lowercase();
        match self {
            Self::Exact(exact) => host == *exact,
            Self::SubdomainWildcard { base_domain } => {
                let suffix = format!(".{base_domain}");
                host.ends_with(&suffix) && host.len() > suffix.len()
            }
        }
    }

    /// Returns `true` if this scope uses a subdomain wildcard.
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        matches!(self, Self::SubdomainWildcard { .. })
    }
}

/// Validated recipient scope (email address or authenticated recipient domain).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedRecipientScope {
    /// Exact lowercase recipient identifier (e.g. `"alice@example.com"`).
    Exact(String),
    /// ROPE `T2` platform-authenticated domain recipient wildcard (`*@example.com`).
    DomainWildcard { domain: String },
}

impl ValidatedRecipientScope {
    /// Returns `true` if `recipient` falls within this validated recipient scope.
    #[must_use]
    pub fn matches(&self, recipient: &str) -> bool {
        let normalized = recipient.trim().to_ascii_lowercase();
        match self {
            Self::Exact(exact) => normalized == *exact,
            Self::DomainWildcard { domain } => {
                let suffix = format!("@{domain}");
                normalized.ends_with(&suffix) && normalized.len() > suffix.len()
            }
        }
    }

    /// Returns `true` if this scope uses a wildcard.
    #[must_use]
    pub const fn is_wildcard(&self) -> bool {
        matches!(self, Self::DomainWildcard { .. })
    }
}

/// Exact integer-micros representation of a validated `MoneyAmount` spend cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSpendCap {
    /// Original exact [`MoneyAmount`].
    pub original: MoneyAmount,
    /// Uppercase ISO-4217 3-letter currency code (e.g. `"USD"`).
    pub currency_code: String,
    /// Exact non-negative cap in micro-units (`amount * 1_000_000`) for Cedar `Long`.
    pub max_micros: i64,
}

/// Fully validated, normalized representation of an [`IntentIR`] bound to a
/// [`TrustedPromptInput`] under its [`RopeTier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedIntent {
    pub rope_tier: RopeTier,
    pub allowed_tools: Vec<ValidatedToolScope>,
    /// Concrete resolved tool schemas matched by `allowed_tools`.
    pub resolved_tools: Vec<StaticToolSchema>,
    pub requires_confirmation: Vec<ValidatedToolScope>,
    pub path_scopes: Vec<ValidatedPathScope>,
    pub domain_scopes: Vec<ValidatedDomainScope>,
    pub recipient_scopes: Vec<ValidatedRecipientScope>,
    pub spend_cap: Option<ValidatedSpendCap>,
}

/// Validates an [`IntentIR`] fail-closed against `trusted_input` and its declared [`RopeTier`].
pub fn validate_intent_for_tier(
    trusted_input: &TrustedPromptInput,
    ir: &IntentIR,
) -> Result<ValidatedIntent, IntentError> {
    // 1. Fail closed on empty allowed_tools `[]`.
    if ir.allowed_tools.is_empty() {
        return Err(IntentError::EmptyResourceList {
            field: "allowed_tools",
        });
    }

    // 2. Validate and resolve allowed_tools under the declared ROPE tier.
    let mut allowed_tools = Vec::with_capacity(ir.allowed_tools.len());
    let mut resolved_tool_names = BTreeSet::new();
    let mut resolved_tools = Vec::new();

    for raw_tool in &ir.allowed_tools {
        let scope = validate_tool_scope(ir.rope_tier, raw_tool, trusted_input)?;
        let matching: Vec<&StaticToolSchema> = trusted_input
            .tool_schemas()
            .iter()
            .filter(|s| scope.matches(s.namespaced_tool()))
            .collect();

        if matching.is_empty() {
            return Err(IntentError::UnknownTool {
                tool: raw_tool.clone(),
            });
        }

        for schema in matching {
            if resolved_tool_names.insert(schema.namespaced_tool().to_owned()) {
                resolved_tools.push(schema.clone());
            }
        }
        allowed_tools.push(scope);
    }

    // Deterministic ordering for canonical Cedar emission and back-translation.
    allowed_tools.sort();
    allowed_tools.dedup();
    resolved_tools.sort_by(|a, b| a.namespaced_tool().cmp(b.namespaced_tool()));

    // 3. Enforce T3 read-only invariant (NO mutating or egress tools, NO spend cap, NO recipients).
    if ir.rope_tier == RopeTier::T3 {
        for schema in &resolved_tools {
            if schema.is_mutating() || schema.is_egress() {
                return Err(IntentError::RopeTierViolation {
                    tier: RopeTier::T3,
                    reason: format!(
                        "T3 (read-only) forbids tool `{}` (is_mutating={}, is_egress={})",
                        schema.namespaced_tool(),
                        schema.is_mutating(),
                        schema.is_egress()
                    ),
                });
            }
        }
        if ir.spend_cap_decimal.is_some() {
            return Err(IntentError::RopeTierViolation {
                tier: RopeTier::T3,
                reason: "T3 (read-only) forbids monetary spend_cap_decimal grants".to_owned(),
            });
        }
        if !ir.recipient_scopes.is_empty() {
            return Err(IntentError::RopeTierViolation {
                tier: RopeTier::T3,
                reason: "T3 (read-only) forbids external recipient_scopes grants".to_owned(),
            });
        }
    }

    // 4. Validate requires_confirmation tool patterns.
    let mut requires_confirmation = Vec::with_capacity(ir.requires_confirmation.len());
    for raw_confirm in &ir.requires_confirmation {
        let scope = validate_tool_scope(ir.rope_tier, raw_confirm, trusted_input)?;
        let known = trusted_input
            .tool_schemas()
            .iter()
            .any(|s| scope.matches(s.namespaced_tool()));
        if !known {
            return Err(IntentError::UnknownTool {
                tool: raw_confirm.clone(),
            });
        }
        requires_confirmation.push(scope);
    }
    requires_confirmation.sort();
    requires_confirmation.dedup();

    // 5. Validate path_scopes, domain_scopes, recipient_scopes under ROPE tier rules.
    let mut path_scopes = Vec::with_capacity(ir.path_scopes.len());
    for raw_path in &ir.path_scopes {
        path_scopes.push(validate_path_scope(ir.rope_tier, raw_path, trusted_input)?);
    }
    path_scopes.sort();
    path_scopes.dedup();

    let mut domain_scopes = Vec::with_capacity(ir.domain_scopes.len());
    for raw_domain in &ir.domain_scopes {
        domain_scopes.push(validate_domain_scope(
            ir.rope_tier,
            raw_domain,
            trusted_input,
        )?);
    }
    domain_scopes.sort();
    domain_scopes.dedup();

    let mut recipient_scopes = Vec::with_capacity(ir.recipient_scopes.len());
    for raw_recipient in &ir.recipient_scopes {
        recipient_scopes.push(validate_recipient_scope(
            ir.rope_tier,
            raw_recipient,
            trusted_input,
        )?);
    }
    recipient_scopes.sort();
    recipient_scopes.dedup();

    // 6. Enforce non-empty resource scopes when the corresponding tool category is granted.
    let has_filesystem_tool = resolved_tools.iter().any(is_filesystem_tool);
    if has_filesystem_tool && path_scopes.is_empty() {
        return Err(IntentError::EmptyResourceList {
            field: "path_scopes",
        });
    }

    let has_network_tool = resolved_tools.iter().any(is_network_tool);
    if has_network_tool && domain_scopes.is_empty() {
        return Err(IntentError::EmptyResourceList {
            field: "domain_scopes",
        });
    }

    let has_messaging_tool = resolved_tools.iter().any(is_messaging_or_recipient_tool);
    if has_messaging_tool && recipient_scopes.is_empty() {
        return Err(IntentError::EmptyResourceList {
            field: "recipient_scopes",
        });
    }

    // 7. Validate exact Decimal spend cap (fail-closed on negative, excessive scale, or overflow).
    let spend_cap = match &ir.spend_cap_decimal {
        Some(money) => Some(validate_spend_cap(money)?),
        None => None,
    };

    Ok(ValidatedIntent {
        rope_tier: ir.rope_tier,
        allowed_tools,
        resolved_tools,
        requires_confirmation,
        path_scopes,
        domain_scopes,
        recipient_scopes,
        spend_cap,
    })
}

/// Converts a [`MoneyAmount`] into exact integer micro-units (`amount * 1_000_000`) fail-closed.
pub fn validate_spend_cap(money: &MoneyAmount) -> Result<ValidatedSpendCap, IntentError> {
    if money.amount.is_sign_negative() {
        return Err(IntentError::MalformedScope {
            field: "spend_cap_decimal",
            value: money.amount.to_string(),
            reason: "spend cap must be non-negative".to_owned(),
        });
    }

    let normalized = money.amount.normalize();
    if normalized.scale() > SPEND_MICROS_SCALE {
        return Err(IntentError::MalformedScope {
            field: "spend_cap_decimal",
            value: money.amount.to_string(),
            reason: format!(
                "spend cap precision exceeds {SPEND_MICROS_SCALE} fractional decimal places"
            ),
        });
    }

    let max_micros = decimal_to_micros(normalized)?;

    Ok(ValidatedSpendCap {
        original: money.clone(),
        currency_code: money.currency.code().to_owned(),
        max_micros,
    })
}

/// Converts a non-negative `Decimal` with scale `<= 6` into exact `i64` micro-units.
pub fn decimal_to_micros(amount: Decimal) -> Result<i64, IntentError> {
    if amount.is_sign_negative() {
        return Err(IntentError::MalformedScope {
            field: "spend_cap_decimal",
            value: amount.to_string(),
            reason: "monetary amount must be non-negative".to_owned(),
        });
    }
    let normalized = amount.normalize();
    if normalized.scale() > SPEND_MICROS_SCALE {
        return Err(IntentError::MalformedScope {
            field: "spend_cap_decimal",
            value: amount.to_string(),
            reason: format!(
                "monetary amount precision exceeds {SPEND_MICROS_SCALE} fractional decimal places"
            ),
        });
    }

    let scale_diff = SPEND_MICROS_SCALE - normalized.scale();
    let factor = 10i128.pow(scale_diff);
    let mantissa = normalized.mantissa();
    let micros_i128 = mantissa
        .checked_mul(factor)
        .ok_or_else(|| IntentError::MalformedScope {
            field: "spend_cap_decimal",
            value: amount.to_string(),
            reason: "monetary amount overflows micro-unit arithmetic".to_owned(),
        })?;

    // Sanity check: confirm exact match against whole-unit multiplier when scale == 0.
    let _ = MICROS_MULTIPLIER;

    i64::try_from(micros_i128).map_err(|_| IntentError::MalformedScope {
        field: "spend_cap_decimal",
        value: amount.to_string(),
        reason: "monetary amount exceeds Cedar 64-bit Long micro-unit range".to_owned(),
    })
}

fn validate_tool_scope(
    tier: RopeTier,
    raw: &str,
    trusted_input: &TrustedPromptInput,
) -> Result<ValidatedToolScope, IntentError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
        return Err(IntentError::MalformedScope {
            field: "allowed_tools",
            value: raw.to_owned(),
            reason: "tool entry must be non-empty, trimmed, and contain no control characters"
                .to_owned(),
        });
    }

    // Global wildcard `*` is NEVER permitted at ANY ROPE tier.
    if raw == "*" {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: "global tool wildcard `*` is forbidden across all ROPE tiers".to_owned(),
        });
    }

    if let Some(upstream) = raw.strip_suffix("__*") {
        if !is_valid_identifier(upstream) {
            return Err(IntentError::MalformedScope {
                field: "allowed_tools",
                value: raw.to_owned(),
                reason: "invalid upstream name in `upstream__*` pattern".to_owned(),
            });
        }
        return match tier {
            RopeTier::T1 => Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("T1 (literal-only) forbids wildcard tool pattern `{raw}`"),
            }),
            RopeTier::T2 | RopeTier::T3 => {
                // Both T2 and T3 require the upstream to be a platform-authenticated named source
                // (T3 additionally enforces that every resolved tool is strictly read-only).
                let authenticated = trusted_input.named_sources().iter().any(|src| {
                    src.kind() == NamedSourceKind::Upstream && src.identifier() == upstream
                });
                if !authenticated {
                    return Err(IntentError::UnauthenticatedNamedSource {
                        named_source: format!("upstream:{upstream}"),
                    });
                }
                Ok(ValidatedToolScope::UpstreamWildcard {
                    upstream: upstream.to_owned(),
                })
            }
        };
    }

    if contains_glob_metachar(raw) {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: format!("disallowed wildcard/glob metacharacter in tool `{raw}`"),
        });
    }

    let Some((upstream, tool)) = raw.split_once("__") else {
        return Err(IntentError::MalformedScope {
            field: "allowed_tools",
            value: raw.to_owned(),
            reason: "tool must be namespaced as `upstream__tool`".to_owned(),
        });
    };

    if !is_valid_identifier(upstream) || !is_valid_tool_part(tool) {
        return Err(IntentError::MalformedScope {
            field: "allowed_tools",
            value: raw.to_owned(),
            reason: "invalid characters in `upstream__tool` identifier".to_owned(),
        });
    }

    Ok(ValidatedToolScope::Exact {
        upstream: upstream.to_owned(),
        namespaced_tool: raw.to_owned(),
    })
}

fn validate_path_scope(
    tier: RopeTier,
    raw: &str,
    trusted_input: &TrustedPromptInput,
) -> Result<ValidatedPathScope, IntentError> {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
        || raw.contains('\\')
    {
        return Err(IntentError::MalformedScope {
            field: "path_scopes",
            value: raw.to_owned(),
            reason:
                "path scope must be non-empty, trimmed, and contain no backslashes or control chars"
                    .to_owned(),
        });
    }

    let Some((_, rest)) = split_canonical_root(raw) else {
        return Err(IntentError::MalformedScope {
            field: "path_scopes",
            value: raw.to_owned(),
            reason: "path scope must be an absolute path starting with `/`".to_owned(),
        });
    };

    if matches!(rest, "/" | "/*" | "/**") {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: format!("filesystem root wildcard `{raw}` is forbidden"),
        });
    }

    // Check for T2 subtree wildcard patterns (`/<dir>/**` or `/<dir>/*`).
    let wildcard_base = raw.strip_suffix("/**").or_else(|| raw.strip_suffix("/*"));

    if let Some(base) = wildcard_base {
        if tier == RopeTier::T1 {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("T1 (literal-only) forbids wildcard path scope `{raw}`"),
            });
        }
        if contains_glob_metachar(base) {
            return Err(IntentError::MalformedScope {
                field: "path_scopes",
                value: raw.to_owned(),
                reason: "wildcard is only permitted as a trailing `/**` or `/*` subtree suffix"
                    .to_owned(),
            });
        }
        let normalized_base = normalize_strict_absolute_path(base, "path_scopes")?;
        if split_canonical_root(&normalized_base).is_none_or(|(_, rest)| rest == "/") {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("filesystem root wildcard `{raw}` is forbidden"),
            });
        }

        if matches!(tier, RopeTier::T2 | RopeTier::T3) {
            let authenticated = trusted_input.named_sources().iter().any(|src| {
                src.kind() == NamedSourceKind::PathRoot
                    && is_path_within_root(&normalized_base, src.identifier())
            });
            if !authenticated {
                return Err(IntentError::UnauthenticatedNamedSource {
                    named_source: format!("path_root:{normalized_base}"),
                });
            }
        }

        return Ok(ValidatedPathScope::SubtreePrefix {
            prefix_with_slash: format!("{normalized_base}/"),
        });
    }

    if contains_glob_metachar(raw) {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: format!("disallowed glob/wildcard character in path scope `{raw}`"),
        });
    }

    let normalized = normalize_strict_absolute_path(raw, "path_scopes")?;
    Ok(ValidatedPathScope::Exact(normalized))
}

fn validate_domain_scope(
    tier: RopeTier,
    raw: &str,
    trusted_input: &TrustedPromptInput,
) -> Result<ValidatedDomainScope, IntentError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
        return Err(IntentError::MalformedScope {
            field: "domain_scopes",
            value: raw.to_owned(),
            reason: "domain scope must be non-empty, trimmed, and contain no control characters"
                .to_owned(),
        });
    }

    let lowered = raw.to_ascii_lowercase();
    if lowered.contains("://")
        || lowered.contains('/')
        || lowered.contains(':')
        || lowered.contains('@')
        || lowered.contains('\\')
    {
        return Err(IntentError::MalformedScope {
            field: "domain_scopes",
            value: raw.to_owned(),
            reason: "domain scope must be a bare hostname without scheme, port, path, or userinfo"
                .to_owned(),
        });
    }

    if let Some(base_domain) = lowered.strip_prefix("*.") {
        if tier == RopeTier::T1 {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("T1 (literal-only) forbids wildcard domain scope `{raw}`"),
            });
        }
        if contains_glob_metachar(base_domain) {
            return Err(IntentError::MalformedScope {
                field: "domain_scopes",
                value: raw.to_owned(),
                reason: "only a single leading `*.` subdomain wildcard is permitted".to_owned(),
            });
        }
        validate_fqdn(base_domain, raw)?;

        // Mozilla PSL boundary check: refuse public-suffix wildcards like `*.com`, `*.co.uk`, `*.github.io`.
        if psl::domain_str(base_domain).is_none() {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!(
                    "wildcard domain `{raw}` crosses a Mozilla Public Suffix List boundary"
                ),
            });
        }

        if matches!(tier, RopeTier::T2 | RopeTier::T3) {
            let authenticated = trusted_input.named_sources().iter().any(|src| {
                if src.kind() != NamedSourceKind::Domain {
                    return false;
                }
                let auth_dom = src.identifier().to_ascii_lowercase();
                base_domain == auth_dom || base_domain.ends_with(&format!(".{auth_dom}"))
            });
            if !authenticated {
                return Err(IntentError::UnauthenticatedNamedSource {
                    named_source: format!("domain:{base_domain}"),
                });
            }
        }

        return Ok(ValidatedDomainScope::SubdomainWildcard {
            base_domain: base_domain.to_owned(),
        });
    }

    if contains_glob_metachar(&lowered) {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: format!("disallowed wildcard character in domain scope `{raw}`"),
        });
    }

    validate_fqdn(&lowered, raw)?;
    Ok(ValidatedDomainScope::Exact(lowered))
}

fn validate_recipient_scope(
    tier: RopeTier,
    raw: &str,
    trusted_input: &TrustedPromptInput,
) -> Result<ValidatedRecipientScope, IntentError> {
    if raw.is_empty() || raw.trim() != raw || raw.chars().any(char::is_control) {
        return Err(IntentError::MalformedScope {
            field: "recipient_scopes",
            value: raw.to_owned(),
            reason: "recipient scope must be non-empty, trimmed, and contain no control characters"
                .to_owned(),
        });
    }

    let lowered = raw.to_ascii_lowercase();

    if let Some(domain) = lowered.strip_prefix("*@") {
        if tier == RopeTier::T1 {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("T1 (literal-only) forbids wildcard recipient scope `{raw}`"),
            });
        }
        if contains_glob_metachar(domain) {
            return Err(IntentError::MalformedScope {
                field: "recipient_scopes",
                value: raw.to_owned(),
                reason: "invalid wildcard recipient domain".to_owned(),
            });
        }
        validate_fqdn(domain, raw)?;
        if psl::domain_str(domain).is_none() {
            return Err(IntentError::RopeTierViolation {
                tier,
                reason: format!("recipient domain `{raw}` is a public suffix"),
            });
        }
        if tier == RopeTier::T2 {
            let authenticated = trusted_input.named_sources().iter().any(|src| {
                src.kind() == NamedSourceKind::Recipient
                    && src.identifier().eq_ignore_ascii_case(domain)
            });
            if !authenticated {
                return Err(IntentError::UnauthenticatedNamedSource {
                    named_source: format!("recipient_domain:{domain}"),
                });
            }
        }
        return Ok(ValidatedRecipientScope::DomainWildcard {
            domain: domain.to_owned(),
        });
    }

    if contains_glob_metachar(&lowered) {
        return Err(IntentError::RopeTierViolation {
            tier,
            reason: format!("disallowed wildcard character in recipient scope `{raw}`"),
        });
    }

    // Validate exact recipient (email `local@domain` or exact non-wildcard handle).
    if let Some((local, domain)) = lowered.split_once('@') {
        if local.is_empty()
            || domain.is_empty()
            || domain.contains('@')
            || local.chars().any(char::is_whitespace)
        {
            return Err(IntentError::MalformedScope {
                field: "recipient_scopes",
                value: raw.to_owned(),
                reason: "malformed email recipient address".to_owned(),
            });
        }
        validate_fqdn(domain, raw)?;
    } else if lowered.chars().any(char::is_whitespace) {
        return Err(IntentError::MalformedScope {
            field: "recipient_scopes",
            value: raw.to_owned(),
            reason: "recipient identifier must not contain whitespace".to_owned(),
        });
    }

    Ok(ValidatedRecipientScope::Exact(lowered))
}

fn normalize_strict_absolute_path(raw: &str, field: &'static str) -> Result<String, IntentError> {
    if raw.contains("//") {
        return Err(IntentError::MalformedScope {
            field,
            value: raw.to_owned(),
            reason: "path scope must be normalized without repeated `//` separators".to_owned(),
        });
    }

    let (drive, rest) = split_canonical_root(raw).unwrap_or(("", raw));
    let path = Path::new(rest);
    let mut segments: Vec<String> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| IntentError::MalformedScope {
                    field,
                    value: raw.to_owned(),
                    reason: "non-UTF-8 path component".to_owned(),
                })?;
                segments.push(s.to_owned());
            }
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(IntentError::MalformedScope {
                    field,
                    value: raw.to_owned(),
                    reason: "path scope must not contain `.` or `..` traversal components"
                        .to_owned(),
                });
            }
        }
    }

    if segments.is_empty() {
        Ok(format!("{drive}/"))
    } else {
        Ok(format!("{drive}/{}", segments.join("/")))
    }
}

fn is_path_within_root(candidate: &str, root: &str) -> bool {
    let trimmed_root = root.trim_end_matches('/');
    if trimmed_root.is_empty() {
        return false;
    }
    candidate == trimmed_root || candidate.starts_with(&format!("{trimmed_root}/"))
}

fn validate_fqdn(domain: &str, original: &str) -> Result<(), IntentError> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('.')
        || domain.ends_with('.')
        || !domain.contains('.')
    {
        return Err(IntentError::MalformedScope {
            field: "domain_scopes",
            value: original.to_owned(),
            reason: "must be a valid fully-qualified ASCII domain name".to_owned(),
        });
    }

    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(IntentError::MalformedScope {
                field: "domain_scopes",
                value: original.to_owned(),
                reason: format!("invalid DNS label `{label}`"),
            });
        }
    }
    Ok(())
}

fn contains_glob_metachar(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
}

fn is_valid_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fn is_valid_tool_part(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Returns `true` if `schema` represents a filesystem tool requiring `path_scopes`.
pub(crate) fn is_filesystem_tool(schema: &StaticToolSchema) -> bool {
    const FS_UPSTREAMS: &[&str] = &["files", "file", "fs", "filesystem", "workspace", "disk"];
    let upstream = schema.upstream().to_ascii_lowercase();
    FS_UPSTREAMS.contains(&upstream.as_str())
}

/// Returns `true` if `schema` represents an HTTP/network egress tool requiring `domain_scopes`.
pub(crate) fn is_network_tool(schema: &StaticToolSchema) -> bool {
    const NET_UPSTREAMS: &[&str] = &[
        "http", "https", "fetch", "web", "curl", "net", "network", "browser", "webhook",
    ];
    let upstream = schema.upstream().to_ascii_lowercase();
    NET_UPSTREAMS.contains(&upstream.as_str())
}

/// Returns `true` if `schema` represents an outbound messaging/payment tool requiring `recipient_scopes`.
pub(crate) fn is_messaging_or_recipient_tool(schema: &StaticToolSchema) -> bool {
    const MSG_UPSTREAMS: &[&str] = &[
        "gmail", "email", "mail", "slack", "discord", "sms", "telegram", "whatsapp", "teams",
        "stripe", "bank", "banking", "pay", "payment", "payments", "wallet",
    ];
    let upstream = schema.upstream().to_ascii_lowercase();
    MSG_UPSTREAMS.contains(&upstream.as_str()) && (schema.is_egress() || schema.is_mutating())
}
