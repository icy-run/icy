//! Formal containment proving via `cedar-policy-symcc = "0.10.0"` and `cvc5`.
//!
//! Runs STRICTLY at:
//! 1. Session-start boundary: [`prove_session_contained_in_floor`] (`A(P_session) ⊆ A(π_0)`),
//! 2. Sub-agent delegation boundary: [`prove_delegation_contained`] (`A(P_child) ⊆ A(P_parent)`).
//!
//! ZERO SMT calls are ever performed on the per-call hot path. Any widening policy,
//! schema validation error, solver error, or vacuous proof fails closed.

use std::fmt;

use cedar_policy::{Policy, PolicyId, PolicySet, Schema, ValidationMode, Validator};
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet, CompiledSchema};

use crate::IntentError;

/// Canonical Cedar v4.16.0 schema for intent compilation and formal containment proving.
///
/// Strictly extends `icy_config::CEDAR_SCHEMA_SRC` with typed scope and spend attributes
/// (`target_path`, `target_domain`, `target_recipient`, `spend_micros`, `spend_currency`)
/// while preserving all `Icy::Agent`, `Icy::Tool`, and `Icy::Action::"invoke"` attributes
/// verbatim so `icy-config` floor policies (`π_0`) and `icy.toml` allow policies strict-validate
/// directly under this schema.
pub const INTENT_CEDAR_SCHEMA_SRC: &str = r#"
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
            undeclared_text: Bool,
            agent_id: String,
            target_path: String,
            target_domain: String,
            target_recipient: String,
            spend_micros: Long,
            spend_currency: String,
        }
    };
}
"#;

const FLOOR_PERMIT_BASELINE_ID: &str = "icy_intent_floor_permit_baseline";
const FLOOR_FORBID_RULE_OF_TWO_ID: &str = "icy_intent_floor_forbid_rule_of_two";
const FLOOR_FORBID_SPEND_EXCEEDED_ID: &str = "icy_intent_floor_forbid_spend_exceeded";
const FLOOR_FORBID_TEMPORAL_TRIGGERED_ID: &str = "icy_intent_floor_forbid_temporal_triggered";

const FLOOR_PERMIT_BASELINE_SRC: &str = r#"
permit (
    principal,
    action == Icy::Action::"invoke",
    resource
) when {
    !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
    && !context.spend_exceeded
    && !context.temporal_triggered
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

/// Classification of the formal containment boundary that was verified.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ContainmentKind {
    /// Session-start proof: `A(P_session) ⊆ A(π_0)`.
    SessionInFloor,
    /// Sub-agent delegation proof: `A(P_child) ⊆ A(P_parent)`.
    DelegationInParent,
    /// Policy-bundle containment proof: `A(P_session) ⊆ A(P_config)`.
    SessionInConfigBundle,
}

/// Summary of a completed `cedar-policy-symcc` + `cvc5` containment proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainmentProof {
    /// Boundary kind that was formally verified.
    pub kind: ContainmentKind,
    /// Number of Cedar `RequestEnv` combinations verified by `cvc5`.
    pub checked_request_envs: usize,
    /// Always `true` for a completed proof; proves verification ran at a lifecycle boundary.
    pub verified_at_boundary: bool,
}

/// Diagnostic counterexample returned when `cedar-policy-symcc` + `cvc5` proves that
/// a candidate policy widens the bounding policy (`A(candidate) ⊈ A(bound)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContainmentViolation {
    /// Boundary at which the widening violation occurred.
    pub kind: ContainmentKind,
    /// Cedar `RequestEnv` where the counterexample was found.
    pub request_env: String,
    /// Concrete counterexample request and entity store recovered from `cvc5`.
    pub counterexample: String,
    /// Human-readable description of the violation.
    pub detail: String,
}

impl fmt::Display for ContainmentViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (kind={:?}, env={}): counterexample:\n{}",
            self.detail, self.kind, self.request_env, self.counterexample
        )
    }
}

impl std::error::Error for ContainmentViolation {}

/// Parses and returns the canonical Cedar v4.16.0 intent schema ([`INTENT_CEDAR_SCHEMA_SRC`]).
pub fn build_intent_schema() -> Result<Schema, IntentError> {
    let (schema, warnings) =
        Schema::from_cedarschema_str(INTENT_CEDAR_SCHEMA_SRC).map_err(Box::new)?;
    for warning in warnings {
        tracing::warn!(%warning, "intent Cedar schema warning");
    }
    Ok(schema)
}

/// Builds and strict-validates the offline safety floor policy set `π_0` against
/// [`INTENT_CEDAR_SCHEMA_SRC`].
///
/// Mirrors `icy_config::build_floor_policy_set()` verbatim: forbids Rule-of-Two on
/// egress/mutating sinks, forbids `spend_exceeded`, and forbids `temporal_triggered`.
pub fn build_intent_floor_policy_set() -> Result<PolicySet, IntentError> {
    let schema = build_intent_schema()?;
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
        FLOOR_FORBID_SPEND_EXCEEDED_ID,
        FLOOR_FORBID_SPEND_EXCEEDED_SRC,
    )?;
    add_named_policy(
        &mut pset,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_ID,
        FLOOR_FORBID_TEMPORAL_TRIGGERED_SRC,
    )?;
    validate_strict(&schema, &pset, "intent offline floor π_0")?;
    Ok(pset)
}

/// Formally proves at **session start** that every request permitted by `session_policies`
/// is also permitted by the offline safety floor `floor_policies`:
///
/// `A(P_session) ⊆ A(π_0)`
///
/// Rejects any widening policy fail-closed with a concrete `cvc5` counterexample.
pub async fn prove_session_contained_in_floor(
    schema: &Schema,
    session_policies: &PolicySet,
    floor_policies: &PolicySet,
) -> Result<ContainmentProof, IntentError> {
    prove_containment(
        schema,
        session_policies,
        floor_policies,
        ContainmentKind::SessionInFloor,
        "session policy widens offline safety floor π_0",
    )
    .await
}

/// Formally proves at a **sub-agent delegation boundary** that every request permitted by
/// `child_policies` is also permitted by `parent_policies`:
///
/// `A(P_child) ⊆ A(P_parent)`
///
/// Rejects any child policy that widens tools, paths, domains, recipients, spend cap,
/// confirmation requirements, or floor guards fail-closed with a concrete `cvc5` counterexample.
pub async fn prove_delegation_contained(
    schema: &Schema,
    child_policies: &PolicySet,
    parent_policies: &PolicySet,
) -> Result<ContainmentProof, IntentError> {
    prove_containment(
        schema,
        child_policies,
        parent_policies,
        ContainmentKind::DelegationInParent,
        "delegated child policy widens parent session policy",
    )
    .await
}

/// Formally proves that a session policy set is contained within a bounding Cedar policy set
/// (for example, an `icy.toml` `CompiledPolicyBundle::allow_policies`).
pub async fn prove_session_contained_in_bundle_policies(
    schema: &Schema,
    session_policies: &PolicySet,
    bundle_allow_policies: &PolicySet,
) -> Result<ContainmentProof, IntentError> {
    prove_containment(
        schema,
        session_policies,
        bundle_allow_policies,
        ContainmentKind::SessionInConfigBundle,
        "session policy widens compiled icy.toml allow policies",
    )
    .await
}

/// Core SymCC containment prover: strict-validates both policy sets against `schema`,
/// compiles them via `cedar-policy-symcc = "0.10.0"`, and invokes local `cvc5` to verify
/// `A(narrower) ⊆ A(bound)` across every `RequestEnv` in `schema`.
pub(crate) async fn prove_containment(
    schema: &Schema,
    narrower: &PolicySet,
    bound: &PolicySet,
    kind: ContainmentKind,
    violation_detail: &str,
) -> Result<ContainmentProof, IntentError> {
    validate_strict(schema, narrower, "candidate (narrower) policy set")?;
    validate_strict(schema, bound, "bounding policy set")?;

    let compiled_schema = CompiledSchema::new(schema).map_err(Box::new)?;
    let solver = LocalSolver::cvc5()
        .map_err(|err| IntentError::Symcc(Box::new(cedar_policy_symcc::err::Error::from(err))))?;
    let mut compiler = CedarSymCompiler::new(solver).map_err(Box::new)?;

    let mut checked_request_envs: usize = 0;

    for req_env in schema.request_envs() {
        let compiled_narrower =
            CompiledPolicySet::compile(narrower, &req_env, &compiled_schema).map_err(Box::new)?;
        let compiled_bound =
            CompiledPolicySet::compile(bound, &req_env, &compiled_schema).map_err(Box::new)?;

        tracing::debug!(
            request_env = ?req_env,
            kind = ?kind,
            "running SymCC containment check A(narrower) ⊆ A(bound)"
        );

        let counterexample = compiler
            .check_implies_with_counterexample_opt(&compiled_narrower, &compiled_bound)
            .await
            .map_err(Box::new)?;

        if let Some(env) = counterexample {
            return Err(IntentError::ContainmentViolation(Box::new(
                ContainmentViolation {
                    kind,
                    request_env: format!("{req_env:?}"),
                    counterexample: env.to_string(),
                    detail: violation_detail.to_owned(),
                },
            )));
        }

        checked_request_envs += 1;
    }

    if checked_request_envs == 0 {
        return Err(IntentError::Validation(
            "Cedar schema produced zero RequestEnvs; refusing vacuous containment proof".to_owned(),
        ));
    }

    tracing::info!(
        kind = ?kind,
        checked_request_envs,
        "SymCC proved formal containment"
    );

    Ok(ContainmentProof {
        kind,
        checked_request_envs,
        verified_at_boundary: true,
    })
}

/// Strict-validates a Cedar [`PolicySet`] against `schema` (fail-closed on any validation error).
pub(crate) fn validate_strict(
    schema: &Schema,
    pset: &PolicySet,
    label: &str,
) -> Result<(), IntentError> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(pset, ValidationMode::Strict);
    if !result.validation_passed() {
        let errors: Vec<String> = result
            .validation_errors()
            .map(|err| format!("{}: {err}", err.policy_id()))
            .collect();
        return Err(IntentError::CedarValidation(format!(
            "{label} failed strict Cedar validation: {}",
            errors.join("; ")
        )));
    }
    Ok(())
}

pub(crate) fn add_named_policy(
    pset: &mut PolicySet,
    id: &str,
    src: &str,
) -> Result<(), IntentError> {
    let policy = Policy::parse(Some(PolicyId::new(id)), src).map_err(Box::new)?;
    pset.add(policy).map_err(Box::new)?;
    Ok(())
}
