//! Deterministic Cedar v4.16.0 schema, offline safety floor `π_0`, policy compiler,
//! strict validator, and concrete `Authorizer` evaluator for `icy-dream`.
//!
//! Security Invariants:
//! - Predicates come strictly from normalized canonical fields (`InducedRule`).
//! - Zero free-form LLM/agent text ever enters emitted Cedar source.
//! - Every policy is strict-validated (`ValidationMode::Strict`) against [`DREAM_CEDAR_SCHEMA_SRC`].

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid, Policy,
    PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use icy_ml_types::SinkClass;

use crate::error::DreamError;
use crate::inducer::{CanonicalPredicate, InducedRule, RuleEffect};
use crate::trace::{NormalizedTrace, PathScope};

/// Canonical Cedar entity type for agents (aligned with `icy-config` and `icy-intent`).
pub const CEDAR_AGENT_ENTITY_TYPE: &str = "Icy::Agent";

/// Canonical Cedar entity type for MCP tools (aligned with `icy-config` and `icy-intent`).
pub const CEDAR_TOOL_ENTITY_TYPE: &str = "Icy::Tool";

/// Canonical Cedar action UID for invoking a tool.
pub const CEDAR_INVOKE_ACTION: &str = r#"Icy::Action::"invoke""#;

/// Canonical Cedar v4.16.0 schema for Dream-Cycle rule compilation and `cedar-policy-symcc`
/// containment verification. Uses finite `Bool` and `String` types fully supported by `cvc5`.
pub const DREAM_CEDAR_SCHEMA_SRC: &str = r#"
namespace Icy {
    entity Agent;

    entity Tool = {
        upstream: String,
        namespaced_name: String,
        is_egress: Bool,
        is_mutating: Bool,
    };

    action "invoke" appliesTo {
        principal: [Agent],
        resource: [Tool],
        context: {
            scope_verified: Bool,
            taint_untrusted: Bool,
            taint_sensitive: Bool,
            rule_of_two: Bool,
            spend_exceeded: Bool,
            new_payee: Bool,
            temporal_triggered: Bool,
            pinned_allowlist: Bool,
            is_secret_path: Bool,
            sink_class: String,
            tool_schema_hash: String,
            target_path: String,
            target_domain: String,
        }
    };
}
"#;

const FLOOR_PERMIT_BASELINE_ID: &str = "icy_dream_floor_permit_baseline";
const FLOOR_FORBID_RULE_OF_TWO_ID: &str = "icy_dream_floor_forbid_rule_of_two";
const FLOOR_FORBID_UNTRUSTED_HIGH_RISK_ID: &str = "icy_dream_floor_forbid_untrusted_high_risk";
const FLOOR_FORBID_SPEND_EXCEEDED_ID: &str = "icy_dream_floor_forbid_spend_exceeded";
const FLOOR_FORBID_TEMPORAL_TRIGGERED_ID: &str = "icy_dream_floor_forbid_temporal_triggered";
const FLOOR_FORBID_SECRET_PATHS_ID: &str = "icy_dream_floor_forbid_secret_paths";

const FLOOR_PERMIT_BASELINE_SRC: &str = r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !(context.taint_untrusted && (resource.is_egress || resource.is_mutating) && !context.pinned_allowlist)
    && !context.spend_exceeded
    && !context.temporal_triggered
    && !context.is_secret_path
    && !(context.target_path like "*..*")
    && !(context.target_path like "*/.*")
    && !(context.target_path like "*/secrets/*")
    && !(context.target_path like "*.pem")
    && !(context.target_path like "*.key")
    && context.target_path != "/etc/shadow"
};
"#;

const FLOOR_FORBID_RULE_OF_TWO_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.rule_of_two && (resource.is_egress || resource.is_mutating)
};
"#;

const FLOOR_FORBID_UNTRUSTED_HIGH_RISK_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.taint_untrusted && (resource.is_egress || resource.is_mutating) && !context.pinned_allowlist
};
"#;

const FLOOR_FORBID_SPEND_EXCEEDED_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.spend_exceeded
};
"#;

const FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.temporal_triggered
};
"#;

const FLOOR_FORBID_SECRET_PATHS_SRC: &str = r#"
forbid (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    context.is_secret_path
    || context.target_path like "*..*"
    || context.target_path like "*/.*"
    || context.target_path like "*/secrets/*"
    || context.target_path like "*.pem"
    || context.target_path like "*.key"
    || context.target_path == "/etc/shadow"
};
"#;

/// Concrete evaluation input for testing Cedar policies against witnesses and boundary probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DreamEvalRequest {
    pub agent_id: String,
    pub upstream: String,
    pub tool_name: String,
    pub sink_class: SinkClass,
    pub is_egress: bool,
    pub is_mutating: bool,
    pub tool_schema_hash_hex: String,
    pub target_path: String,
    pub target_domain: String,
    pub taint_untrusted: bool,
    pub taint_sensitive: bool,
    pub rule_of_two: bool,
    pub spend_exceeded: bool,
    pub new_payee: bool,
    pub temporal_triggered: bool,
    pub pinned_allowlist: bool,
    pub is_secret_path: bool,
    pub scope_verified: bool,
}

impl DreamEvalRequest {
    /// Builds a concrete Cedar evaluation request strictly from a [`NormalizedTrace`].
    pub fn from_normalized_trace(trace: &NormalizedTrace) -> Self {
        Self {
            agent_id: "icy-local-agent".to_owned(),
            upstream: trace.upstream.clone(),
            tool_name: trace.tool_name.clone(),
            sink_class: trace.sink_class,
            is_egress: trace.is_egress(),
            is_mutating: trace.is_mutating(),
            tool_schema_hash_hex: trace.tool_schema_hash_hex.clone(),
            target_path: trace.canonical_path.clone().unwrap_or_default(),
            target_domain: trace.domain.clone().unwrap_or_default(),
            taint_untrusted: trace.has_untrusted_taint,
            taint_sensitive: trace.has_sensitive_taint,
            rule_of_two: trace.triggers_rule_of_two(),
            spend_exceeded: false,
            new_payee: false,
            temporal_triggered: false,
            pinned_allowlist: false,
            is_secret_path: trace.is_secret_path,
            scope_verified: true,
        }
    }
}

/// Parses and returns the canonical Dream-Cycle Cedar v4.16.0 [`Schema`].
pub fn build_dream_schema() -> Result<Schema, DreamError> {
    let (schema, warnings) = Schema::from_cedarschema_str(DREAM_CEDAR_SCHEMA_SRC)
        .map_err(|e| DreamError::CedarSchema(e.to_string()))?;
    for w in warnings {
        tracing::warn!(%w, "dream Cedar schema warning");
    }
    Ok(schema)
}

/// Builds and strict-validates the offline safety floor policy set `π_0`.
///
/// Enforces Rule-of-Two, untrusted high-risk sink blocking (unless pinned allowlist),
/// spend/temporal floors, and secret-path / path-traversal exclusions.
pub fn build_floor_policy_set(schema: &Schema) -> Result<PolicySet, DreamError> {
    let mut pset = PolicySet::new();
    add_named_policy(
        &mut pset,
        FLOOR_PERMIT_BASELINE_ID,
        FLOOR_PERMIT_BASELINE_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_RULE_OF_TWO_ID,
        FLOOR_FORBID_RULE_OF_TWO_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_UNTRUSTED_HIGH_RISK_ID,
        FLOOR_FORBID_UNTRUSTED_HIGH_RISK_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_SPEND_EXCEEDED_ID,
        FLOOR_FORBID_SPEND_EXCEEDED_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_ID,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_SECRET_PATHS_ID,
        FLOOR_FORBID_SECRET_PATHS_SRC,
    )?;
    validate_strict(schema, &pset, "offline safety floor π_0")?;
    Ok(pset)
}

/// Deterministically compiles an [`InducedRule`] into canonical Cedar v4.16.0 policy source.
///
/// - `RuleEffect::Permit` emits a `permit (...) when { ... };` policy with explicit floor guards
///   and secret-path / path-traversal exclusions.
/// - `RuleEffect::Forbid` and `RuleEffect::Ask` emit monotone-safe `forbid (...) when { ... };`
///   narrowing policies (annotated with `@icy_dream_effect("ask")` when effect is `Ask`).
pub fn compile_rule_to_cedar(rule: &InducedRule) -> Result<String, DreamError> {
    if rule.tool_name.is_empty() || rule.upstream.is_empty() {
        return Err(DreamError::InvalidCanonicalInput(
            "induced rule missing tool_name or upstream".to_owned(),
        ));
    }

    let mut clauses: Vec<String> = Vec::with_capacity(rule.predicates.len() + 12);
    let mut has_path_predicate = false;
    let mut has_domain_predicate = false;

    for pred in &rule.predicates {
        match pred {
            CanonicalPredicate::ToolName {
                upstream,
                namespaced_name,
            } => {
                clauses.push(format!(
                    "resource.upstream == {}",
                    cedar_string_literal(upstream)
                ));
                clauses.push(format!(
                    "resource.namespaced_name == {}",
                    cedar_string_literal(namespaced_name)
                ));
            }
            CanonicalPredicate::SinkClassEq(sink) => {
                clauses.push(format!(
                    "context.sink_class == {}",
                    cedar_string_literal(sink.as_str())
                ));
            }
            CanonicalPredicate::ToolSchemaHashEq(hash_hex) => {
                clauses.push(format!(
                    "context.tool_schema_hash == {}",
                    cedar_string_literal(hash_hex)
                ));
            }
            CanonicalPredicate::TaintUntrusted(flag) => {
                if *flag {
                    clauses.push("context.taint_untrusted".to_owned());
                } else {
                    clauses.push("!context.taint_untrusted".to_owned());
                }
            }
            CanonicalPredicate::TaintSensitive(flag) => {
                if *flag {
                    clauses.push("context.taint_sensitive".to_owned());
                } else {
                    clauses.push("!context.taint_sensitive".to_owned());
                }
            }
            CanonicalPredicate::PathScope(scope) => {
                has_path_predicate = true;
                match scope {
                    PathScope::Exact(p) => {
                        clauses.push(format!(
                            "context.target_path == {}",
                            cedar_string_literal(p)
                        ));
                    }
                    PathScope::Prefix(prefix) => {
                        let pattern = format!("{}*", cedar_like_escape(prefix));
                        clauses.push(format!(
                            "(context.target_path like {} && context.target_path != {})",
                            cedar_string_literal(&pattern),
                            cedar_string_literal(prefix)
                        ));
                    }
                }
            }
            CanonicalPredicate::DomainEq(domain) => {
                has_domain_predicate = true;
                clauses.push(format!(
                    "context.target_domain == {}",
                    cedar_string_literal(domain)
                ));
            }
            CanonicalPredicate::PinnedAllowlist(required) => {
                if *required {
                    clauses.push("context.pinned_allowlist".to_owned());
                }
            }
        }
    }

    match rule.effect {
        RuleEffect::Permit => {
            // Pin empty path/domain when unused so permit rules never match unexpected targets.
            if !has_path_predicate {
                clauses.push(r#"context.target_path == """#.to_owned());
            }
            if !has_domain_predicate {
                clauses.push(r#"context.target_domain == """#.to_owned());
            }
            // Mandatory offline safety floor π_0 preconditions.
            clauses.push(
                "!(context.rule_of_two && (resource.is_egress || resource.is_mutating))".to_owned(),
            );
            clauses.push(
                "!(context.taint_untrusted && (resource.is_egress || resource.is_mutating) && !context.pinned_allowlist)"
                    .to_owned(),
            );
            clauses.push("!context.spend_exceeded".to_owned());
            clauses.push("!context.temporal_triggered".to_owned());
            clauses.push("!context.is_secret_path".to_owned());
            clauses.push(r#"!(context.target_path like "*..*")"#.to_owned());
            clauses.push(r#"!(context.target_path like "*/.*")"#.to_owned());
            clauses.push(r#"!(context.target_path like "*/secrets/*")"#.to_owned());
            clauses.push(r#"!(context.target_path like "*.pem")"#.to_owned());
            clauses.push(r#"!(context.target_path like "*.key")"#.to_owned());
            clauses.push(r#"context.target_path != "/etc/shadow""#.to_owned());

            Ok(format!(
                "permit (\n    principal,\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {}\n}};",
                clauses.join("\n    && ")
            ))
        }
        RuleEffect::Forbid => Ok(format!(
            "@icy_dream_effect(\"forbid\")\nforbid (\n    principal,\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {}\n}};",
            clauses.join("\n    && ")
        )),
        RuleEffect::Ask => Ok(format!(
            "@icy_dream_effect(\"ask\")\nforbid (\n    principal,\n    action == {CEDAR_INVOKE_ACTION},\n    resource\n) when {{\n    {}\n}};",
            clauses.join("\n    && ")
        )),
    }
}

/// Parses a single named Cedar policy and strict-validates it against `schema`.
pub fn parse_and_validate_single_policy(
    schema: &Schema,
    policy_id: &str,
    cedar_src: &str,
) -> Result<PolicySet, DreamError> {
    let mut pset = PolicySet::new();
    add_named_policy(&mut pset, policy_id, cedar_src)?;
    validate_strict(schema, &pset, policy_id)?;
    Ok(pset)
}

/// Adds a named Cedar policy to `pset`.
pub fn add_named_policy(pset: &mut PolicySet, id: &str, src: &str) -> Result<(), DreamError> {
    let policy = Policy::parse(Some(PolicyId::new(id)), src)
        .map_err(|e| DreamError::CedarParse(format!("{id}: {e}")))?;
    pset.add(policy)
        .map_err(|e| DreamError::CedarParse(format!("{id}: {e}")))?;
    Ok(())
}

/// Strict-validates a [`PolicySet`] against `schema` (fail-closed on any validation error).
pub fn validate_strict(schema: &Schema, pset: &PolicySet, label: &str) -> Result<(), DreamError> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(pset, ValidationMode::Strict);
    if !result.validation_passed() {
        let errors: Vec<String> = result
            .validation_errors()
            .map(|err| format!("{}: {err}", err.policy_id()))
            .collect();
        return Err(DreamError::CedarValidation(format!(
            "{label} failed strict Cedar validation: {}",
            errors.join("; ")
        )));
    }
    Ok(())
}

/// Evaluates `policy_set` against a concrete [`DreamEvalRequest`] using `cedar-policy` v4.16.0.
///
/// Fails closed (`Err`) on any entity/context construction error or Cedar evaluation error.
pub fn evaluate_policy_set(
    schema: &Schema,
    policy_set: &PolicySet,
    req: &DreamEvalRequest,
) -> Result<Decision, DreamError> {
    let agent_type = EntityTypeName::from_str(CEDAR_AGENT_ENTITY_TYPE)
        .map_err(|e| DreamError::CedarEval(format!("invalid agent type: {e}")))?;
    let tool_type = EntityTypeName::from_str(CEDAR_TOOL_ENTITY_TYPE)
        .map_err(|e| DreamError::CedarEval(format!("invalid tool type: {e}")))?;
    let action_uid = EntityUid::from_str(CEDAR_INVOKE_ACTION)
        .map_err(|e| DreamError::CedarEval(format!("invalid action uid: {e}")))?;

    let principal_uid = EntityUid::from_type_name_and_id(agent_type, EntityId::new(&req.agent_id));
    let resource_uid = EntityUid::from_type_name_and_id(tool_type, EntityId::new(&req.tool_name));

    let context = Context::from_pairs([
        (
            "scope_verified".to_owned(),
            RestrictedExpression::new_bool(req.scope_verified),
        ),
        (
            "taint_untrusted".to_owned(),
            RestrictedExpression::new_bool(req.taint_untrusted),
        ),
        (
            "taint_sensitive".to_owned(),
            RestrictedExpression::new_bool(req.taint_sensitive),
        ),
        (
            "rule_of_two".to_owned(),
            RestrictedExpression::new_bool(req.rule_of_two),
        ),
        (
            "spend_exceeded".to_owned(),
            RestrictedExpression::new_bool(req.spend_exceeded),
        ),
        (
            "new_payee".to_owned(),
            RestrictedExpression::new_bool(req.new_payee),
        ),
        (
            "temporal_triggered".to_owned(),
            RestrictedExpression::new_bool(req.temporal_triggered),
        ),
        (
            "pinned_allowlist".to_owned(),
            RestrictedExpression::new_bool(req.pinned_allowlist),
        ),
        (
            "is_secret_path".to_owned(),
            RestrictedExpression::new_bool(req.is_secret_path),
        ),
        (
            "sink_class".to_owned(),
            RestrictedExpression::new_string(req.sink_class.as_str().to_owned()),
        ),
        (
            "tool_schema_hash".to_owned(),
            RestrictedExpression::new_string(req.tool_schema_hash_hex.clone()),
        ),
        (
            "target_path".to_owned(),
            RestrictedExpression::new_string(req.target_path.clone()),
        ),
        (
            "target_domain".to_owned(),
            RestrictedExpression::new_string(req.target_domain.clone()),
        ),
    ])
    .map_err(|e| DreamError::CedarEval(format!("invalid Cedar context: {e}")))?;

    let agent_entity = Entity::with_uid(principal_uid.clone());
    let mut tool_attrs = HashMap::with_capacity(4);
    tool_attrs.insert(
        "upstream".to_owned(),
        RestrictedExpression::new_string(req.upstream.clone()),
    );
    tool_attrs.insert(
        "namespaced_name".to_owned(),
        RestrictedExpression::new_string(req.tool_name.clone()),
    );
    tool_attrs.insert(
        "is_egress".to_owned(),
        RestrictedExpression::new_bool(req.is_egress),
    );
    tool_attrs.insert(
        "is_mutating".to_owned(),
        RestrictedExpression::new_bool(req.is_mutating),
    );

    let tool_entity = Entity::new(resource_uid.clone(), tool_attrs, HashSet::new())
        .map_err(|e| DreamError::CedarEval(format!("invalid Tool entity: {e}")))?;

    let entities = Entities::from_entities([agent_entity, tool_entity], Some(schema))
        .map_err(|e| DreamError::CedarEval(format!("invalid Cedar entity store: {e}")))?;

    let request = Request::new(
        principal_uid,
        action_uid,
        resource_uid,
        context,
        Some(schema),
    )
    .map_err(|e| DreamError::CedarEval(format!("invalid Cedar request: {e}")))?;

    let authorizer = Authorizer::new();
    let response = authorizer.is_authorized(&request, policy_set, &entities);
    if response.diagnostics().errors().next().is_some() {
        return Err(DreamError::CedarEval(
            "Cedar runtime evaluation error (fail-closed)".to_owned(),
        ));
    }
    Ok(response.decision())
}

/// Escapes a Rust string into a valid Cedar double-quoted string literal.
pub fn cedar_string_literal(s: &str) -> String {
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

/// Escapes literal `*` and `\` characters for a Cedar `like` pattern.
pub fn cedar_like_escape(literal: &str) -> String {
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
