//! Deterministic [`IntentIR`] → Cedar v4.16.0 compiler and zero-SMT hot-path evaluator.
//!
//! Security Invariants (`ORCHESTRATOR.md` §1):
//! - LLMs NEVER emit raw Cedar, SQL, or TOML policy code. Only grammar-constrained
//!   [`IntentIR`] JSON (parsed strictly with `#[serde(deny_unknown_fields)]`) is accepted
//!   and lowered deterministically by this compiler.
//! - [`IntentCompiler::compile_session`] and [`IntentCompiler::compile_delegated_session`]
//!   accept ONLY `&TrustedPromptInput` (enforced at the Rust type level) and prove formal
//!   containment via `cedar-policy-symcc = "0.10.0"` + `cvc5` strictly at session-start
//!   and sub-agent delegation boundaries.
//! - [`CompiledSessionPolicy::evaluate_call`] and [`CompiledSessionPolicy::compose_with_pdp`]
//!   are strictly synchronous, pure `cedar-policy` v4.16.0 hot-path evaluators with ZERO
//!   SMT calls.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema,
};
use icy_config::{
    CEDAR_AGENT_ENTITY_TYPE, CEDAR_INVOKE_ACTION, CEDAR_TOOL_ENTITY_TYPE, CedarEvalContext,
    CompiledPolicyBundle, ToolMetadata,
};
use icy_pdp::PdpDecision;
use icy_types::{CanonicalCall, IntentIR, RopeTier, Verdict, split_canonical_root};
use serde::{Deserialize, Serialize};

use crate::IntentError;
use crate::backtranslate::{BackTranslation, DEFAULT_AMBIGUITY_THRESHOLD, backtranslate_intent};
use crate::isolation::TrustedPromptInput;
use crate::prover::{
    ContainmentProof, add_named_policy, build_intent_floor_policy_set, build_intent_schema,
    prove_delegation_contained, prove_session_contained_in_bundle_policies,
    prove_session_contained_in_floor, validate_strict,
};
use crate::rope::{
    ValidatedDomainScope, ValidatedIntent, ValidatedPathScope, ValidatedRecipientScope,
    ValidatedToolScope, decimal_to_micros, is_filesystem_tool, is_messaging_or_recipient_tool,
    is_network_tool, validate_intent_for_tier,
};

const SESSION_PERMIT_INTENT_ID: &str = "icy_session_permit_intent";
const SESSION_FORBID_CONFIRMATION_ID: &str = "icy_session_forbid_requires_confirmation";
const SESSION_FORBID_FLOOR_RULE_OF_TWO_ID: &str = "icy_session_forbid_rule_of_two";
const SESSION_FORBID_FLOOR_SPEND_ID: &str = "icy_session_forbid_spend_exceeded";
const SESSION_FORBID_FLOOR_TEMPORAL_ID: &str = "icy_session_forbid_temporal_triggered";

const SESSION_FORBID_FLOOR_RULE_OF_TWO_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.rule_of_two && (resource.is_egress || resource.is_mutating)
};
"#;

const SESSION_FORBID_FLOOR_SPEND_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.spend_exceeded
};
"#;

const SESSION_FORBID_FLOOR_TEMPORAL_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.temporal_triggered
};
"#;

/// Strictly parses grammar-constrained [`IntentIR`] JSON from a model or caller.
///
/// Fails closed on syntax errors, unknown fields (`#[serde(deny_unknown_fields)]`),
/// missing required fields, or raw Cedar/SQL/TOML payloads.
pub fn parse_intent_ir_json(raw_json: &str) -> Result<IntentIR, IntentError> {
    let trimmed = raw_json.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(IntentError::Validation(
            "IntentIR payload must be a strict JSON object (raw Cedar/SQL/TOML is forbidden)"
                .to_owned(),
        ));
    }
    let ir: IntentIR = serde_json::from_str(trimmed)?;
    Ok(ir)
}

/// Configuration knobs for [`IntentCompiler`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntentCompilerConfig {
    /// Ambiguity threshold in `[0.0, 1.0]` at or above which back-translation flags
    /// `requires_owner_review = true`.
    pub ambiguity_threshold: f64,
}

impl Default for IntentCompilerConfig {
    fn default() -> Self {
        Self {
            ambiguity_threshold: DEFAULT_AMBIGUITY_THRESHOLD,
        }
    }
}

/// Pure hot-path evaluation outcome returned by [`CompiledSessionPolicy::evaluate_call`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEvalOutcome {
    /// Monotone fail-closed verdict (`Allow`, `Ask`, or `Deny`).
    pub verdict: Verdict,
    /// `true` if the tool is permitted by the session graph but requires owner confirmation.
    pub requires_confirmation: bool,
    /// Determining Cedar policy IDs or deterministic deny/ask reasons (sorted).
    pub reasons: Vec<String>,
}

/// Trusted Intent Compiler lowering grammar-constrained [`IntentIR`] from
/// [`TrustedPromptInput`] into Cedar v4.16.0 policies with formal `cedar-policy-symcc`
/// containment proofs at session-start and sub-agent delegation boundaries.
#[derive(Clone, Debug)]
pub struct IntentCompiler {
    config: IntentCompilerConfig,
    schema: Schema,
    floor_policies: PolicySet,
}

impl IntentCompiler {
    /// Creates a new [`IntentCompiler`] initialized with the canonical intent Cedar schema
    /// and strict-validated offline safety floor `π_0`.
    pub fn new(config: IntentCompilerConfig) -> Result<Self, IntentError> {
        if !config.ambiguity_threshold.is_finite()
            || !(0.0..=1.0).contains(&config.ambiguity_threshold)
        {
            return Err(IntentError::Validation(format!(
                "ambiguity_threshold must be finite and within [0.0, 1.0], got {}",
                config.ambiguity_threshold
            )));
        }
        let schema = build_intent_schema()?;
        let floor_policies = build_intent_floor_policy_set()?;
        Ok(Self {
            config,
            schema,
            floor_policies,
        })
    }

    /// Creates a new [`IntentCompiler`] with default settings.
    pub fn with_defaults() -> Result<Self, IntentError> {
        Self::new(IntentCompilerConfig::default())
    }

    /// Returns a reference to the canonical intent Cedar [`Schema`].
    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Returns a reference to the offline safety floor policy set `π_0`.
    #[must_use]
    pub const fn floor_policies(&self) -> &PolicySet {
        &self.floor_policies
    }

    /// Returns the compiler configuration.
    #[must_use]
    pub const fn config(&self) -> &IntentCompilerConfig {
        &self.config
    }

    /// Deterministically lowers a validated [`IntentIR`] into an unverified Cedar v4.16.0
    /// [`PolicySet`] (strict-validated against [`Self::schema`]).
    ///
    /// Note: production sessions MUST go through [`Self::compile_session`] or
    /// [`Self::compile_delegated_session`] so `cedar-policy-symcc` proves formal containment.
    pub fn lower_to_cedar_policy_set(
        &self,
        trusted_input: &TrustedPromptInput,
        intent_ir: &IntentIR,
    ) -> Result<(ValidatedIntent, PolicySet), IntentError> {
        let validated = validate_intent_for_tier(trusted_input, intent_ir)?;
        let (_, unmasked) = lower_validated_intent_pair(&self.schema, &validated)?;
        Ok((validated, unmasked))
    }

    /// **Session-Start Boundary**:
    /// 1. Validates `intent_ir` against `trusted_input` and its declared ROPE tier (`T1`/`T2`/`T3`).
    /// 2. Deterministically lowers `intent_ir` into BOTH `permit_only_policies` (without
    ///    `requires_confirmation` forbids, eliminating vacuous `∅ ⊆ ∅` proofs) and
    ///    `unmasked_policies` (with `requires_confirmation` forbids).
    /// 3. Formally proves `A(P_permit_only) ⊆ A(π_0)` via `cedar-policy-symcc` + `cvc5`.
    /// 4. Optionally proves `A(P_permit_only) ⊆ A(bundle.allow_policies)` when an `icy.toml`
    ///    [`CompiledPolicyBundle`] is supplied (preventing forbidden tools from hiding behind
    ///    `requires_confirmation`).
    /// 5. Renders deterministic plain-English back-translation and ambiguity flags.
    /// 6. Returns a [`CompiledSessionPolicy`] whose hot-path evaluation executes ZERO SMT calls.
    pub async fn compile_session(
        &self,
        trusted_input: &TrustedPromptInput,
        intent_ir: &IntentIR,
        config_bundle: Option<&CompiledPolicyBundle>,
    ) -> Result<CompiledSessionPolicy, IntentError> {
        let validated = validate_intent_for_tier(trusted_input, intent_ir)?;
        let (permit_only_policies, unmasked_policies) =
            lower_validated_intent_pair(&self.schema, &validated)?;

        // 1. Formally prove A(P_permit_only) ⊆ A(π_0) against the offline safety floor
        //    (using permit-only policies so `requires_confirmation` forbids never mask widening).
        let floor_proof = prove_session_contained_in_floor(
            &self.schema,
            &permit_only_policies,
            &self.floor_policies,
        )
        .await?;

        // 2. Optionally prove containment within icy.toml compiled allow policies
        //    (using permit-only policies so a bundle-denied tool cannot pass vacuously via
        //    `requires_confirmation`).
        let bundle_proof = if let Some(bundle) = config_bundle {
            Some(
                prove_session_contained_in_bundle_policies(
                    &self.schema,
                    &permit_only_policies,
                    &bundle.allow_policies,
                )
                .await?,
            )
        } else {
            None
        };

        // 3. Build defense-in-depth runtime Cedar policy set.
        let runtime_policies = append_defense_in_depth_forbids(&self.schema, &unmasked_policies)?;

        // 4. Deterministic plain-English back-translation and ambiguity scoring.
        let back_translation =
            backtranslate_intent(trusted_input, &validated, self.config.ambiguity_threshold);

        CompiledSessionPolicy::build(
            trusted_input,
            intent_ir.clone(),
            validated,
            self.schema.clone(),
            permit_only_policies,
            unmasked_policies,
            runtime_policies,
            floor_proof,
            None,
            bundle_proof,
            back_translation,
        )
    }

    /// Convenience session-start entry point that parses strict JSON `IntentIR` first
    /// (`#[serde(deny_unknown_fields)]`) before running [`Self::compile_session`].
    pub async fn compile_session_from_json(
        &self,
        trusted_input: &TrustedPromptInput,
        raw_intent_json: &str,
        config_bundle: Option<&CompiledPolicyBundle>,
    ) -> Result<CompiledSessionPolicy, IntentError> {
        let ir = parse_intent_ir_json(raw_intent_json)?;
        self.compile_session(trusted_input, &ir, config_bundle)
            .await
    }

    /// **Sub-Agent Delegation Boundary**:
    /// Compiles a child sub-agent's [`IntentIR`] and formally proves ALL THREE:
    /// 1. `A(P_child_permit_only) ⊆ A(π_0)` (offline safety floor containment),
    /// 2. `A(P_child_permit_only) ⊆ A(P_parent_permit_only)` (strict scope/tool/spend
    ///    containment even for tools listed in `requires_confirmation`, preventing vacuous
    ///    `∅ ⊆ ∅` widening), AND
    /// 3. `A(P_child_unmasked) ⊆ A(P_parent_unmasked)` (prevents child from dropping
    ///    parent's `requires_confirmation` gates).
    ///
    /// Rejects ANY child policy that widens tools, paths, domains, recipients, spend cap,
    /// confirmation gates, or ROPE read-only restrictions fail-closed.
    pub async fn compile_delegated_session(
        &self,
        trusted_input: &TrustedPromptInput,
        child_intent_ir: &IntentIR,
        parent: &CompiledSessionPolicy,
    ) -> Result<CompiledSessionPolicy, IntentError> {
        // Defense-in-depth: a child delegated from a T3 (read-only) parent must remain T3.
        if parent.rope_tier() == RopeTier::T3 && child_intent_ir.rope_tier != RopeTier::T3 {
            return Err(IntentError::RopeTierViolation {
                tier: child_intent_ir.rope_tier,
                reason:
                    "sub-agent delegated from a T3 (read-only) parent cannot escalate out of T3"
                        .to_owned(),
            });
        }

        let validated = validate_intent_for_tier(trusted_input, child_intent_ir)?;
        let (child_permit_only, child_unmasked_policies) =
            lower_validated_intent_pair(&self.schema, &validated)?;

        // 1. Formally prove A(P_child_permit_only) ⊆ A(π_0).
        let floor_proof = prove_session_contained_in_floor(
            &self.schema,
            &child_permit_only,
            &self.floor_policies,
        )
        .await?;

        // 2. Formally prove A(P_child_permit_only) ⊆ A(P_parent_permit_only) so confirmed
        //    tools cannot widen scopes/recipients/spend via vacuous `∅ ⊆ ∅`.
        let _permit_parent_proof = prove_delegation_contained(
            &self.schema,
            &child_permit_only,
            parent.permit_only_policies(),
        )
        .await?;

        // 3. Formally prove A(P_child_unmasked) ⊆ A(P_parent_unmasked) so child cannot
        //    drop parent's `requires_confirmation` forbids.
        let parent_proof = prove_delegation_contained(
            &self.schema,
            &child_unmasked_policies,
            parent.unmasked_allow_policies(),
        )
        .await?;

        let runtime_policies =
            append_defense_in_depth_forbids(&self.schema, &child_unmasked_policies)?;
        let back_translation =
            backtranslate_intent(trusted_input, &validated, self.config.ambiguity_threshold);

        CompiledSessionPolicy::build(
            trusted_input,
            child_intent_ir.clone(),
            validated,
            self.schema.clone(),
            child_permit_only,
            child_unmasked_policies,
            runtime_policies,
            floor_proof,
            Some(parent_proof),
            None,
            back_translation,
        )
    }
}

/// Formally verified session policy compiled from [`TrustedPromptInput`] and [`IntentIR`].
///
/// **Zero Hot-Path SMT Guarantee:**
/// This struct intentionally holds ONLY a reused `cedar_policy::Authorizer`, compiled
/// Cedar `PolicySet`s, and validated scope metadata—NO `cedar-policy-symcc` compiler or
/// solver handle. Every runtime evaluation method is synchronous (`fn`, never `async fn`),
/// structurally guaranteeing zero SMT calls on the per-call hot path.
#[derive(Debug)]
pub struct CompiledSessionPolicy {
    session_id: String,
    agent_id: String,
    owner_id: String,
    intent_ir: IntentIR,
    validated: ValidatedIntent,
    schema: Schema,
    permit_only_policies: PolicySet,
    unmasked_allow_policies: PolicySet,
    runtime_allow_policies: PolicySet,
    tool_registry: BTreeMap<String, ToolMetadata>,
    floor_proof: ContainmentProof,
    parent_proof: Option<ContainmentProof>,
    bundle_proof: Option<ContainmentProof>,
    back_translation: BackTranslation,
    authorizer: Authorizer,
    agent_entity_type: EntityTypeName,
    tool_entity_type: EntityTypeName,
    invoke_action_uid: EntityUid,
}

impl CompiledSessionPolicy {
    #[allow(clippy::too_many_arguments)]
    fn build(
        trusted_input: &TrustedPromptInput,
        intent_ir: IntentIR,
        validated: ValidatedIntent,
        schema: Schema,
        permit_only_policies: PolicySet,
        unmasked_allow_policies: PolicySet,
        runtime_allow_policies: PolicySet,
        floor_proof: ContainmentProof,
        parent_proof: Option<ContainmentProof>,
        bundle_proof: Option<ContainmentProof>,
        back_translation: BackTranslation,
    ) -> Result<Self, IntentError> {
        let mut tool_registry = BTreeMap::new();
        for tool_schema in trusted_input.tool_schemas() {
            tool_registry.insert(
                tool_schema.namespaced_tool().to_owned(),
                tool_schema.to_tool_metadata(),
            );
        }

        let agent_entity_type = EntityTypeName::from_str(CEDAR_AGENT_ENTITY_TYPE)
            .map_err(|e| IntentError::CedarEval(format!("invalid agent entity type: {e}")))?;
        let tool_entity_type = EntityTypeName::from_str(CEDAR_TOOL_ENTITY_TYPE)
            .map_err(|e| IntentError::CedarEval(format!("invalid tool entity type: {e}")))?;
        let invoke_action_uid = EntityUid::from_str(CEDAR_INVOKE_ACTION)
            .map_err(|e| IntentError::CedarEval(format!("invalid invoke action UID: {e}")))?;

        Ok(Self {
            session_id: trusted_input.request().session_id().to_owned(),
            agent_id: trusted_input.request().agent_id().to_owned(),
            owner_id: trusted_input.owner().owner_id().to_owned(),
            intent_ir,
            validated,
            schema,
            permit_only_policies,
            unmasked_allow_policies,
            runtime_allow_policies,
            tool_registry,
            floor_proof,
            parent_proof,
            bundle_proof,
            back_translation,
            authorizer: Authorizer::new(),
            agent_entity_type,
            tool_entity_type,
            invoke_action_uid,
        })
    }

    /// Returns the bound session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the bound agent identifier.
    #[must_use]
    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// Returns the verified owner identifier.
    #[must_use]
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    /// Returns the ROPE tier of this compiled session.
    #[must_use]
    pub const fn rope_tier(&self) -> RopeTier {
        self.validated.rope_tier
    }

    /// Returns the original [`IntentIR`].
    #[must_use]
    pub const fn intent_ir(&self) -> &IntentIR {
        &self.intent_ir
    }

    /// Returns the canonical Cedar [`Schema`].
    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Returns the permit-only Cedar policy set (without `requires_confirmation` forbids),
    /// proved against `π_0`, any `icy.toml` bundle, and any parent session.
    #[must_use]
    pub const fn permit_only_policies(&self) -> &PolicySet {
        &self.permit_only_policies
    }

    /// Returns the unmasked Cedar policy set (including `requires_confirmation` forbids)
    /// formally proved against any parent session to prevent confirmation-gate removal.
    #[must_use]
    pub const fn unmasked_allow_policies(&self) -> &PolicySet {
        &self.unmasked_allow_policies
    }

    /// Returns the runtime defense-in-depth Cedar policy set used on the hot path.
    #[must_use]
    pub const fn runtime_allow_policies(&self) -> &PolicySet {
        &self.runtime_allow_policies
    }

    /// Returns the session-start `A(P_session) ⊆ A(π_0)` proof report.
    #[must_use]
    pub const fn floor_proof(&self) -> &ContainmentProof {
        &self.floor_proof
    }

    /// Returns the sub-agent delegation `A(P_child) ⊆ A(P_parent)` proof report, if delegated.
    #[must_use]
    pub const fn parent_proof(&self) -> Option<&ContainmentProof> {
        self.parent_proof.as_ref()
    }

    /// Returns the `icy.toml` bundle containment proof report, if verified against a bundle.
    #[must_use]
    pub const fn bundle_proof(&self) -> Option<&ContainmentProof> {
        self.bundle_proof.as_ref()
    }

    /// Returns the deterministic plain-English back-translation and ambiguity report.
    #[must_use]
    pub const fn back_translation(&self) -> &BackTranslation {
        &self.back_translation
    }

    /// Pure, synchronous **per-call hot-path** evaluation using ONLY `cedar-policy` v4.16.0.
    ///
    /// Executes ZERO SMT calls (`cedar-policy-symcc` is never invoked here).
    /// Fails closed on session/agent mismatch, unknown tool, unverified path escape,
    /// missing required resource target, spend cap overflow, or Cedar deny/error.
    pub fn evaluate_call(
        &self,
        call: &CanonicalCall,
        ctx: &CedarEvalContext,
        recipient_or_payee: Option<&str>,
    ) -> Result<SessionEvalOutcome, IntentError> {
        // 1. Verify session & principal binding fail-closed.
        if call.session_id != self.session_id {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Deny,
                requires_confirmation: false,
                reasons: vec![format!(
                    "session_mismatch: call session `{}` != compiled session `{}`",
                    call.session_id, self.session_id
                )],
            });
        }
        if call.agent_id != self.agent_id || ctx.agent_id != self.agent_id {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Deny,
                requires_confirmation: false,
                reasons: vec![format!(
                    "agent_mismatch: call agent `{}` / ctx `{}` != compiled agent `{}`",
                    call.agent_id, ctx.agent_id, self.agent_id
                )],
            });
        }
        if ctx.taint_untrusted && ctx.taint_sensitive && !ctx.rule_of_two {
            return Err(IntentError::Validation(
                "inconsistent CedarEvalContext: taint_untrusted && taint_sensitive requires rule_of_two = true"
                    .to_owned(),
            ));
        }
        if format!("{}__{}", call.upstream, call.tool) != call.namespaced_tool {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Deny,
                requires_confirmation: false,
                reasons: vec!["malformed_namespaced_tool_mismatch".to_owned()],
            });
        }

        // 2. Fail closed on unverified or malformed canonical paths and URLs.
        for path in &call.resolved_paths {
            if !path.verified_beneath_root
                || split_canonical_root(&path.canonical).is_none()
                || path.canonical.contains('\0')
                || path.canonical.contains('\\')
                || path
                    .canonical
                    .split('/')
                    .any(|seg| seg == "." || seg == "..")
            {
                return Ok(SessionEvalOutcome {
                    verdict: Verdict::Deny,
                    requires_confirmation: false,
                    reasons: vec![format!("unverified_path_escape: `{}`", path.canonical)],
                });
            }
        }
        for url in &call.resolved_urls {
            if url.host_ascii.is_empty()
                || url.host_ascii.starts_with('.')
                || url.host_ascii.ends_with('.')
                || url
                    .host_ascii
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Ok(SessionEvalOutcome {
                    verdict: Verdict::Deny,
                    requires_confirmation: false,
                    reasons: vec![format!(
                        "malformed_canonical_url_host: `{}`",
                        url.host_ascii
                    )],
                });
            }
        }

        // 3. Look up tool metadata fail-closed (unregistered tools default to egress+mutating).
        let tool_meta = self
            .tool_registry
            .get(&call.namespaced_tool)
            .cloned()
            .unwrap_or_else(|| ToolMetadata {
                upstream: call.upstream.clone(),
                tool: call.tool.clone(),
                namespaced_name: call.namespaced_tool.clone(),
                is_egress: true,
                is_mutating: true,
            });

        // 4. Fail closed if a filesystem/network/messaging tool lacks canonical target scopes.
        let matching_schema = self
            .validated
            .resolved_tools
            .iter()
            .find(|s| s.namespaced_tool() == call.namespaced_tool);

        if let Some(schema) = matching_schema {
            if is_filesystem_tool(schema) && call.resolved_paths.is_empty() {
                return Ok(SessionEvalOutcome {
                    verdict: Verdict::Deny,
                    requires_confirmation: false,
                    reasons: vec!["missing_canonical_path_for_filesystem_tool".to_owned()],
                });
            }
            if is_network_tool(schema) && call.resolved_urls.is_empty() {
                return Ok(SessionEvalOutcome {
                    verdict: Verdict::Deny,
                    requires_confirmation: false,
                    reasons: vec!["missing_canonical_url_for_network_tool".to_owned()],
                });
            }
            if is_messaging_or_recipient_tool(schema)
                && recipient_or_payee.is_none_or(|r| r.trim().is_empty())
            {
                return Ok(SessionEvalOutcome {
                    verdict: Verdict::Deny,
                    requires_confirmation: false,
                    reasons: vec!["missing_recipient_for_messaging_tool".to_owned()],
                });
            }
        }

        // 5. Extract exact spend micros + currency fail-closed.
        let (spend_micros, spend_currency) = match &call.money {
            Some(money) => match decimal_to_micros(money.amount) {
                Ok(micros) => (micros, money.currency.code().to_owned()),
                Err(_) => {
                    return Ok(SessionEvalOutcome {
                        verdict: Verdict::Deny,
                        requires_confirmation: false,
                        reasons: vec!["invalid_or_negative_monetary_amount".to_owned()],
                    });
                }
            },
            None => (0i64, String::new()),
        };

        // 6. Evaluate every canonical path / URL / recipient tuple against Cedar v4.16.0.
        let paths: Vec<&str> = if call.resolved_paths.is_empty() {
            vec![""]
        } else {
            call.resolved_paths
                .iter()
                .map(|p| p.canonical.as_str())
                .collect()
        };
        let domains: Vec<String> = if call.resolved_urls.is_empty() {
            vec![String::new()]
        } else {
            call.resolved_urls
                .iter()
                .map(|u| u.host_ascii.to_ascii_lowercase())
                .collect()
        };
        let recipient = match recipient_or_payee {
            None => String::new(),
            Some(raw) => {
                if !is_valid_runtime_recipient(raw) {
                    return Ok(SessionEvalOutcome {
                        verdict: Verdict::Deny,
                        requires_confirmation: false,
                        reasons: vec![format!("malformed_recipient_or_payee: `{raw}`")],
                    });
                }
                raw.to_ascii_lowercase()
            }
        };

        let mut all_reasons = Vec::new();
        let mut combined_verdict = Verdict::Allow;
        let mut requires_confirmation = false;

        for target_path in &paths {
            for target_domain in &domains {
                let outcome = self.evaluate_single_cedar_tuple(
                    &tool_meta,
                    ctx,
                    target_path,
                    target_domain,
                    &recipient,
                    spend_micros,
                    &spend_currency,
                )?;
                combined_verdict = combined_verdict.compose(outcome.verdict);
                requires_confirmation |= outcome.requires_confirmation;
                all_reasons.extend(outcome.reasons);
            }
        }

        all_reasons.sort();
        all_reasons.dedup();

        Ok(SessionEvalOutcome {
            verdict: combined_verdict,
            requires_confirmation,
            reasons: all_reasons,
        })
    }

    /// Composes a [`PdpDecision`] from `icy-pdp` with this compiled session policy on
    /// the monotone verdict lattice (`Verdict::compose(pdp_decision.final_verdict, session_verdict)`).
    ///
    /// Strictly synchronous, ZERO SMT calls, and NEVER downgrades `pdp_decision.final_verdict`.
    pub fn compose_with_pdp(
        &self,
        pdp_decision: &PdpDecision,
        call: &CanonicalCall,
        ctx: &CedarEvalContext,
        recipient_or_payee: Option<&str>,
    ) -> Result<Verdict, IntentError> {
        let session_outcome = self.evaluate_call(call, ctx, recipient_or_payee)?;
        Ok(Verdict::compose(
            pdp_decision.final_verdict,
            session_outcome.verdict,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_single_cedar_tuple(
        &self,
        tool_meta: &ToolMetadata,
        ctx: &CedarEvalContext,
        target_path: &str,
        target_domain: &str,
        target_recipient: &str,
        spend_micros: i64,
        spend_currency: &str,
    ) -> Result<SessionEvalOutcome, IntentError> {
        let principal_uid = EntityUid::from_type_name_and_id(
            self.agent_entity_type.clone(),
            EntityId::new(&self.agent_id),
        );
        let resource_uid = EntityUid::from_type_name_and_id(
            self.tool_entity_type.clone(),
            EntityId::new(&tool_meta.namespaced_name),
        );

        let context = Context::from_pairs([
            (
                "scope_verified".to_owned(),
                RestrictedExpression::new_bool(ctx.scope_verified),
            ),
            (
                "taint_untrusted".to_owned(),
                RestrictedExpression::new_bool(ctx.taint_untrusted),
            ),
            (
                "taint_sensitive".to_owned(),
                RestrictedExpression::new_bool(ctx.taint_sensitive),
            ),
            (
                "rule_of_two".to_owned(),
                RestrictedExpression::new_bool(ctx.rule_of_two),
            ),
            (
                "spend_exceeded".to_owned(),
                RestrictedExpression::new_bool(ctx.spend_exceeded),
            ),
            (
                "new_payee".to_owned(),
                RestrictedExpression::new_bool(ctx.new_payee),
            ),
            (
                "temporal_triggered".to_owned(),
                RestrictedExpression::new_bool(ctx.temporal_triggered),
            ),
            (
                "undeclared_text".to_owned(),
                RestrictedExpression::new_bool(ctx.undeclared_text),
            ),
            (
                "agent_id".to_owned(),
                RestrictedExpression::new_string(ctx.agent_id.clone()),
            ),
            (
                "target_path".to_owned(),
                RestrictedExpression::new_string(target_path.to_owned()),
            ),
            (
                "target_domain".to_owned(),
                RestrictedExpression::new_string(target_domain.to_owned()),
            ),
            (
                "target_recipient".to_owned(),
                RestrictedExpression::new_string(target_recipient.to_owned()),
            ),
            (
                "spend_micros".to_owned(),
                RestrictedExpression::new_long(spend_micros),
            ),
            (
                "spend_currency".to_owned(),
                RestrictedExpression::new_string(spend_currency.to_owned()),
            ),
        ])
        .map_err(|e| IntentError::CedarEval(format!("invalid Cedar context: {e}")))?;

        let agent_entity = Entity::with_uid(principal_uid.clone());
        let mut tool_attrs = HashMap::with_capacity(4);
        tool_attrs.insert(
            "upstream".to_owned(),
            RestrictedExpression::new_string(tool_meta.upstream.clone()),
        );
        tool_attrs.insert(
            "namespaced_name".to_owned(),
            RestrictedExpression::new_string(tool_meta.namespaced_name.clone()),
        );
        tool_attrs.insert(
            "is_egress".to_owned(),
            RestrictedExpression::new_bool(tool_meta.is_egress),
        );
        tool_attrs.insert(
            "is_mutating".to_owned(),
            RestrictedExpression::new_bool(tool_meta.is_mutating),
        );
        let tool_entity = Entity::new(resource_uid.clone(), tool_attrs, HashSet::new())
            .map_err(|e| IntentError::CedarEval(format!("failed to construct Tool entity: {e}")))?;

        let entities = Entities::from_entities([agent_entity, tool_entity], Some(&self.schema))
            .map_err(|e| IntentError::CedarEval(format!("invalid Cedar entity store: {e}")))?;

        let request = Request::new(
            principal_uid,
            self.invoke_action_uid.clone(),
            resource_uid,
            context,
            Some(&self.schema),
        )
        .map_err(|e| IntentError::CedarEval(format!("invalid Cedar request: {e}")))?;

        let resp = self
            .authorizer
            .is_authorized(&request, &self.runtime_allow_policies, &entities);

        let mut reasons: Vec<String> = resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        reasons.sort();

        if resp.diagnostics().errors().next().is_some() {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Deny,
                requires_confirmation: false,
                reasons: vec!["cedar_eval_error_fail_closed".to_owned()],
            });
        }

        if resp.decision() == Decision::Allow {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Allow,
                requires_confirmation: false,
                reasons,
            });
        }

        // Denied by allow_policies: distinguish explicit `requires_confirmation` / floor Ask
        // from out-of-scope Deny.
        if ctx.spend_exceeded {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Deny,
                requires_confirmation: false,
                reasons,
            });
        }

        let matched_confirmation = reasons
            .iter()
            .any(|id| id == SESSION_FORBID_CONFIRMATION_ID);
        let matched_floor_ask = reasons.iter().any(|id| {
            id == SESSION_FORBID_FLOOR_RULE_OF_TWO_ID || id == SESSION_FORBID_FLOOR_TEMPORAL_ID
        });

        // Only escalate to `Ask` for confirmation if the call is otherwise strictly within
        // compiled tool/path/domain/recipient/spend scopes!
        if matched_confirmation
            && self.is_within_compiled_scopes(
                &tool_meta.namespaced_name,
                target_path,
                target_domain,
                target_recipient,
                spend_micros,
                spend_currency,
            )
        {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Ask,
                requires_confirmation: true,
                reasons,
            });
        }

        if matched_floor_ask
            && self.is_within_compiled_scopes(
                &tool_meta.namespaced_name,
                target_path,
                target_domain,
                target_recipient,
                spend_micros,
                spend_currency,
            )
        {
            return Ok(SessionEvalOutcome {
                verdict: Verdict::Ask,
                requires_confirmation: false,
                reasons,
            });
        }

        if reasons.is_empty() {
            reasons.push("out_of_compiled_intent_scope".to_owned());
        }

        Ok(SessionEvalOutcome {
            verdict: Verdict::Deny,
            requires_confirmation: false,
            reasons,
        })
    }

    fn is_within_compiled_scopes(
        &self,
        namespaced_tool: &str,
        target_path: &str,
        target_domain: &str,
        target_recipient: &str,
        spend_micros: i64,
        spend_currency: &str,
    ) -> bool {
        let tool_ok = self
            .validated
            .allowed_tools
            .iter()
            .any(|t| t.matches(namespaced_tool));
        if !tool_ok {
            return false;
        }

        let path_ok = target_path.is_empty()
            || self
                .validated
                .path_scopes
                .iter()
                .any(|p| p.matches(target_path));
        if !path_ok {
            return false;
        }

        let domain_ok = target_domain.is_empty()
            || self
                .validated
                .domain_scopes
                .iter()
                .any(|d| d.matches(target_domain));
        if !domain_ok {
            return false;
        }

        let recipient_ok = target_recipient.is_empty()
            || self
                .validated
                .recipient_scopes
                .iter()
                .any(|r| r.matches(target_recipient));
        if !recipient_ok {
            return false;
        }

        match &self.validated.spend_cap {
            None => spend_micros == 0 && spend_currency.is_empty(),
            Some(cap) => {
                (spend_micros == 0 && spend_currency.is_empty())
                    || (spend_micros >= 0
                        && spend_micros <= cap.max_micros
                        && spend_currency == cap.currency_code)
            }
        }
    }
}

fn lower_validated_intent_pair(
    schema: &Schema,
    validated: &ValidatedIntent,
) -> Result<(PolicySet, PolicySet), IntentError> {
    let mut permit_only = PolicySet::new();

    let tool_predicate = build_tool_predicate(&validated.allowed_tools)?;
    let path_predicate = build_path_predicate(&validated.path_scopes);
    let domain_predicate = build_domain_predicate(&validated.domain_scopes);
    let recipient_predicate = build_recipient_predicate(&validated.recipient_scopes);
    let spend_predicate = build_spend_predicate(validated.spend_cap.as_ref());

    let mut guards = vec![tool_predicate];
    if validated.rope_tier == RopeTier::T3 {
        guards.push("(!resource.is_egress && !resource.is_mutating)".to_owned());
    }
    guards.push(path_predicate);
    guards.push(domain_predicate);
    guards.push(recipient_predicate);
    guards.push(spend_predicate);
    // Offline safety floor π_0 preconditions.
    guards
        .push("!(context.rule_of_two && (resource.is_egress || resource.is_mutating))".to_owned());
    guards.push(
        "!((context.taint_untrusted && context.taint_sensitive) && (resource.is_egress || resource.is_mutating))"
            .to_owned(),
    );
    guards.push("!context.spend_exceeded".to_owned());
    guards.push("!context.temporal_triggered".to_owned());
    guards.push("!context.undeclared_text".to_owned());

    let permit_src = format!(
        "permit (\n    principal,\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {}\n}};",
        guards.join("\n    && ")
    );
    add_named_policy(&mut permit_only, SESSION_PERMIT_INTENT_ID, &permit_src)?;
    validate_strict(
        schema,
        &permit_only,
        "compiled IntentIR permit-only policy set",
    )?;

    let mut unmasked = permit_only.clone();
    if !validated.requires_confirmation.is_empty() {
        let confirm_pred = build_tool_predicate(&validated.requires_confirmation)?;
        let forbid_src = format!(
            "forbid (\n    principal,\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {confirm_pred}\n}};"
        );
        add_named_policy(&mut unmasked, SESSION_FORBID_CONFIRMATION_ID, &forbid_src)?;
        validate_strict(schema, &unmasked, "compiled IntentIR session policy set")?;
    }

    Ok((permit_only, unmasked))
}

fn append_defense_in_depth_forbids(
    schema: &Schema,
    unmasked: &PolicySet,
) -> Result<PolicySet, IntentError> {
    let mut runtime = unmasked.clone();
    add_named_policy(
        &mut runtime,
        SESSION_FORBID_FLOOR_RULE_OF_TWO_ID,
        SESSION_FORBID_FLOOR_RULE_OF_TWO_SRC,
    )?;
    add_named_policy(
        &mut runtime,
        SESSION_FORBID_FLOOR_SPEND_ID,
        SESSION_FORBID_FLOOR_SPEND_SRC,
    )?;
    add_named_policy(
        &mut runtime,
        SESSION_FORBID_FLOOR_TEMPORAL_ID,
        SESSION_FORBID_FLOOR_TEMPORAL_SRC,
    )?;
    validate_strict(schema, &runtime, "runtime session policy set")?;
    Ok(runtime)
}

fn build_tool_predicate(scopes: &[ValidatedToolScope]) -> Result<String, IntentError> {
    if scopes.is_empty() {
        return Err(IntentError::EmptyResourceList {
            field: "allowed_tools",
        });
    }
    let terms: Vec<String> = scopes
        .iter()
        .map(|scope| match scope {
            // Include BOTH `resource.upstream` and `resource.namespaced_name` so Cedar SymCC
            // formally proves `Exact(u, u__t) => UpstreamWildcard(u)` across delegation boundaries!
            ValidatedToolScope::Exact {
                upstream,
                namespaced_tool,
            } => format!(
                "(resource.upstream == {} && resource.namespaced_name == {})",
                cedar_string_literal(upstream),
                cedar_string_literal(namespaced_tool)
            ),
            ValidatedToolScope::UpstreamWildcard { upstream } => {
                format!("resource.upstream == {}", cedar_string_literal(upstream))
            }
        })
        .collect();
    Ok(format!("({})", terms.join(" || ")))
}

fn build_path_predicate(scopes: &[ValidatedPathScope]) -> String {
    if scopes.is_empty() {
        return r#"context.target_path == """#.to_owned();
    }
    let mut terms = vec![r#"context.target_path == """#.to_owned()];
    for scope in scopes {
        match scope {
            ValidatedPathScope::Exact(p) => {
                terms.push(format!(
                    "context.target_path == {}",
                    cedar_string_literal(p)
                ));
            }
            ValidatedPathScope::SubtreePrefix { prefix_with_slash } => {
                let pattern = format!("{}*", cedar_like_escape(prefix_with_slash));
                terms.push(format!(
                    "(context.target_path like {} && context.target_path != {})",
                    cedar_string_literal(&pattern),
                    cedar_string_literal(prefix_with_slash)
                ));
            }
        }
    }
    format!("({})", terms.join(" || "))
}

fn build_domain_predicate(scopes: &[ValidatedDomainScope]) -> String {
    if scopes.is_empty() {
        return r#"context.target_domain == """#.to_owned();
    }
    let mut terms = vec![r#"context.target_domain == """#.to_owned()];
    for scope in scopes {
        match scope {
            ValidatedDomainScope::Exact(d) => {
                terms.push(format!(
                    "context.target_domain == {}",
                    cedar_string_literal(d)
                ));
            }
            ValidatedDomainScope::SubdomainWildcard { base_domain } => {
                let pattern = format!("*.{}", cedar_like_escape(base_domain));
                let bare_dot = format!(".{base_domain}");
                terms.push(format!(
                    "(context.target_domain like {} && context.target_domain != {})",
                    cedar_string_literal(&pattern),
                    cedar_string_literal(&bare_dot)
                ));
            }
        }
    }
    format!("({})", terms.join(" || "))
}

fn build_recipient_predicate(scopes: &[ValidatedRecipientScope]) -> String {
    if scopes.is_empty() {
        return r#"context.target_recipient == """#.to_owned();
    }
    let mut terms = vec![r#"context.target_recipient == """#.to_owned()];
    for scope in scopes {
        match scope {
            ValidatedRecipientScope::Exact(r) => {
                terms.push(format!(
                    "context.target_recipient == {}",
                    cedar_string_literal(r)
                ));
            }
            ValidatedRecipientScope::DomainWildcard { domain } => {
                let pattern = format!("*@{}", cedar_like_escape(domain));
                let bare_at = format!("@{domain}");
                terms.push(format!(
                    "(context.target_recipient like {} && context.target_recipient != {})",
                    cedar_string_literal(&pattern),
                    cedar_string_literal(&bare_at)
                ));
            }
        }
    }
    format!("({})", terms.join(" || "))
}

fn is_valid_runtime_recipient(raw: &str) -> bool {
    if raw.is_empty()
        || raw.trim() != raw
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some((local, domain)) = raw.split_once('@') {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    } else {
        true
    }
}

fn build_spend_predicate(spend_cap: Option<&crate::rope::ValidatedSpendCap>) -> String {
    match spend_cap {
        None => r#"(context.spend_micros == 0 && context.spend_currency == "")"#.to_owned(),
        Some(cap) => format!(
            r#"((context.spend_micros == 0 && context.spend_currency == "") || (context.spend_micros >= 0 && context.spend_micros <= {} && context.spend_currency == {}))"#,
            cap.max_micros,
            cedar_string_literal(&cap.currency_code)
        ),
    }
}

fn cedar_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn cedar_like_escape(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len());
    for ch in literal.chars() {
        match ch {
            '*' => out.push_str(r"\*"),
            '\\' => out.push_str(r"\\"),
            c => out.push(c),
        }
    }
    out
}
