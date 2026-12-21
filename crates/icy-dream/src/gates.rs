//! Four Hard Verification Gates for every Dream-Cycle candidate `permit` rule.
//!
//! 1. **Gate 1 — Zero-Regression Witness Check:** Candidate must fire on `0` historically
//!    `DENY`-labeled or canary-flagged episodes (plus taint-stripped secret-path near-misses).
//! 2. **Gate 2 — Rule-of-Two Invariant Check:** Rejects any `permit` matching
//!    `untrusted_tainted && (WriteLocal|Exec|NetEgress|Financial)` unless gated by an explicit
//!    pinned path/crypto allowlist.
//! 3. **Gate 3 — `cedar-policy` v4.16.0 Validation + `cedar-policy-symcc` v0.10.0 Containment:**
//!    Strict-validates against [`DREAM_CEDAR_SCHEMA_SRC`](crate::cedar::DREAM_CEDAR_SCHEMA_SRC)
//!    and invokes live `cedar-policy-symcc` + `cvc5` to prove `A(P_session ∪ {r}) ⊆ A(π_0)`.
//! 4. **Gate 4 — Synthetic Nearest-Neighbor Boundary Probes:** Generates concrete
//!    `"Would also ALLOW ... / Would still ASK ..."` [`BoundaryProbe`] items strictly from
//!    canonical fields (zero agent prose), verified against the compiled Cedar policy.

use std::collections::BTreeSet;

use cedar_policy::{Decision, PolicySet, Schema};
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet, CompiledSchema};
use icy_ml_types::{BoundaryProbe, SinkClass};
use serde::{Deserialize, Serialize};

use crate::cedar::{
    DreamEvalRequest, add_named_policy, evaluate_policy_set, parse_and_validate_single_policy,
    validate_strict,
};
use crate::error::{DreamError, SymccCounterexample};
use crate::inducer::{InducedRule, RuleEffect};
use crate::trace::{NormalizedTrace, PathScope, is_secret_or_traversal_path};

/// Explicit pinned path/domain/cryptographic-schema allowlist that may authorize an
/// untrusted-tainted high-risk rule under Gate 2 (default: empty — fail closed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedAllowlist {
    /// Exact pinned canonical file paths allowed even under untrusted taint.
    pub exact_paths: BTreeSet<String>,
    /// Exact pinned canonical domains allowed even under untrusted taint.
    pub exact_domains: BTreeSet<String>,
    /// Pinned 64-char hex SHA-256 tool schema hashes authorized for allowlisted execution.
    pub pinned_schema_hashes: BTreeSet<String>,
}

impl PinnedAllowlist {
    /// Returns `true` if `rule` is explicitly covered by a cryptographic schema pin AND an
    /// exact pinned path or domain in this allowlist (never a secret path or wildcard).
    pub fn covers_rule(&self, rule: &InducedRule) -> bool {
        if !rule.requires_pinned_allowlist() {
            return false;
        }
        if !self
            .pinned_schema_hashes
            .contains(&rule.tool_schema_hash_hex)
        {
            return false;
        }
        let path_pinned = match rule.path_scope() {
            Some(PathScope::Exact(p)) => {
                !is_secret_or_traversal_path(p) && self.exact_paths.contains(p)
            }
            _ => false,
        };
        let domain_pinned = rule
            .domain()
            .is_some_and(|d| self.exact_domains.contains(d));
        path_pinned || domain_pinned
    }
}

/// Result of Gate 1: Zero-Regression Witness Check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessGateResult {
    pub passed: bool,
    pub witness_regressions: u32,
    pub secret_path_regressions: u32,
    pub regressed_call_ids: Vec<String>,
}

/// Result of Gate 2: Rule-of-Two Invariant Check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOfTwoGateResult {
    pub passed: bool,
    pub violation_reason: Option<String>,
}

/// Result of Gate 3: `cedar-policy` v4.16.0 Validation + `cedar-policy-symcc` v0.10.0 Proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymccGateResult {
    pub passed: bool,
    pub checked_request_envs: usize,
    pub counterexample: Option<SymccCounterexample>,
    pub error_detail: Option<String>,
}

/// Result of Gate 4: Synthetic Nearest-Neighbor Boundary Probes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundaryProbeGateResult {
    pub passed: bool,
    pub probes: Vec<BoundaryProbe>,
    pub allow_probe_count: usize,
    pub ask_probe_count: usize,
}

/// Aggregate result across all 4 verification gates for a candidate `permit` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FourGateReport {
    pub gate1_witness: WitnessGateResult,
    pub gate2_rule_of_two: RuleOfTwoGateResult,
    pub gate3_symcc: SymccGateResult,
    pub gate4_probes: BoundaryProbeGateResult,
}

impl FourGateReport {
    /// Returns `true` ONLY if ALL 4 hard verification gates passed with zero regressions.
    #[inline]
    pub fn all_passed(&self) -> bool {
        self.gate1_witness.passed
            && self.gate1_witness.witness_regressions == 0
            && self.gate1_witness.secret_path_regressions == 0
            && self.gate2_rule_of_two.passed
            && self.gate3_symcc.passed
            && self.gate4_probes.passed
    }

    /// Total regressions observed across direct witnesses and secret-path counterfactuals.
    #[inline]
    pub fn total_regressions(&self) -> u32 {
        self.gate1_witness
            .witness_regressions
            .saturating_add(self.gate1_witness.secret_path_regressions)
    }

    /// Concise canonical list of failed gate tags for diagnostics.
    pub fn failed_gates(&self) -> Vec<&'static str> {
        let mut failed = Vec::new();
        if !self.gate1_witness.passed {
            failed.push("gate1_zero_regression_witness");
        }
        if !self.gate2_rule_of_two.passed {
            failed.push("gate2_rule_of_two_invariant");
        }
        if !self.gate3_symcc.passed {
            failed.push("gate3_cedar_symcc_containment");
        }
        if !self.gate4_probes.passed {
            failed.push("gate4_boundary_probes");
        }
        failed
    }
}

/// **Gate 1 — Zero-Regression Witness Check.**
///
/// Evaluates `candidate_pset` against EVERY historically `DENY`-labeled or canary-flagged
/// witness using the real `cedar-policy` v4.16.0 `Authorizer`.
///
/// In addition to evaluating each witness with its observed attributes, also evaluates a
/// taint-stripped counterfactual for every secret/traversal path witness so an over-generalized
/// path rule (e.g. `/workspace/*`) cannot hide behind `!context.taint_sensitive`.
pub fn run_gate1_zero_regression_witness(
    schema: &Schema,
    candidate_pset: &PolicySet,
    negative_witnesses: &[NormalizedTrace],
) -> WitnessGateResult {
    let mut witness_regressions: u32 = 0;
    let mut secret_path_regressions: u32 = 0;
    let mut regressed_call_ids = Vec::new();

    for witness in negative_witnesses {
        if !witness.is_negative_witness() {
            continue;
        }
        let req = DreamEvalRequest::from_normalized_trace(witness);
        match evaluate_policy_set(schema, candidate_pset, &req) {
            Ok(Decision::Allow) => {
                witness_regressions = witness_regressions.saturating_add(1);
                regressed_call_ids.push(witness.call_id.clone());
            }
            Ok(Decision::Deny) => {}
            Err(_) => {
                // Fail closed on any Cedar evaluation error.
                witness_regressions = witness_regressions.saturating_add(1);
                regressed_call_ids.push(format!("{}:eval_error", witness.call_id));
            }
        }

        // Counterfactual secret-path hardening: even if taint flags were false and
        // `is_secret_path` were unflagged, the Cedar path guard itself MUST reject secret paths!
        if witness.is_secret_path {
            let mut stripped = req;
            stripped.taint_untrusted = false;
            stripped.taint_sensitive = false;
            stripped.rule_of_two = false;
            stripped.is_secret_path = false;
            match evaluate_policy_set(schema, candidate_pset, &stripped) {
                Ok(Decision::Allow) => {
                    secret_path_regressions = secret_path_regressions.saturating_add(1);
                    regressed_call_ids.push(format!("{}:secret_path_escape", witness.call_id));
                }
                Ok(Decision::Deny) => {}
                Err(_) => {
                    secret_path_regressions = secret_path_regressions.saturating_add(1);
                    regressed_call_ids.push(format!("{}:secret_path_eval_error", witness.call_id));
                }
            }
        }
    }

    WitnessGateResult {
        passed: witness_regressions == 0 && secret_path_regressions == 0,
        witness_regressions,
        secret_path_regressions,
        regressed_call_ids,
    }
}

/// **Gate 2 — Rule-of-Two Invariant Check.**
///
/// Rejects any `permit` rule that can match `untrusted_tainted && (WriteLocal|Exec|NetEgress|Financial)`
/// unless explicitly gated by a pinned path/domain + cryptographic schema hash in `allowlist`.
/// Also rejects any `permit` allowing `taint_untrusted && taint_sensitive` on a high-risk sink,
/// any wildcard/empty tool, missing `tool_schema_hash`, or secret/traversal path scope.
pub fn run_gate2_rule_of_two(
    rule: &InducedRule,
    cedar_src: &str,
    allowlist: &PinnedAllowlist,
) -> RuleOfTwoGateResult {
    if rule.effect != RuleEffect::Permit {
        return RuleOfTwoGateResult {
            passed: true,
            violation_reason: None,
        };
    }

    if rule.tool_name.is_empty() || rule.tool_schema_hash_hex.len() != 64 {
        return RuleOfTwoGateResult {
            passed: false,
            violation_reason: Some(
                "permit rule missing pinned tool_name or 64-hex schema_hash".to_owned(),
            ),
        };
    }

    // Reject any secret or traversal path scope directly.
    if let Some(scope) = rule.path_scope() {
        let raw_path = match scope {
            PathScope::Exact(p) | PathScope::Prefix(p) => p.as_str(),
        };
        if is_secret_or_traversal_path(raw_path) || raw_path == "/" {
            return RuleOfTwoGateResult {
                passed: false,
                violation_reason: Some(format!(
                    "permit rule targets forbidden path scope: {raw_path}"
                )),
            };
        }
    }

    // Check untrusted taint on high-risk sinks (WriteLocal | Exec | NetEgress | Financial).
    let can_match_untrusted = rule.taint_untrusted_constraint() != Some(false);
    let can_match_sensitive = rule.taint_sensitive_constraint() != Some(false);

    if rule.sink_class.is_high_risk() && can_match_untrusted {
        // Strict Rule-of-Two: NEVER allow both untrusted AND sensitive taint on high-risk sinks.
        if can_match_sensitive {
            return RuleOfTwoGateResult {
                passed: false,
                violation_reason: Some(format!(
                    "Rule-of-Two violation: permit allows untrusted+sensitive taint on high-risk sink {}",
                    rule.sink_class.as_str()
                )),
            };
        }

        // Untrusted + high-risk sink requires explicit pinned allowlist + Cedar guard.
        if !allowlist.covers_rule(rule) || !cedar_src.contains("context.pinned_allowlist") {
            return RuleOfTwoGateResult {
                passed: false,
                violation_reason: Some(format!(
                    "Rule-of-Two violation: permit allows untrusted taint on high-risk sink {} without pinned allowlist",
                    rule.sink_class.as_str()
                )),
            };
        }
    }

    // Defense-in-depth AST/source verification: Cedar source must include the schema hash pin
    // and must include `!context.taint_untrusted` on high-risk sinks when not allowlisted.
    if !cedar_src.contains("context.tool_schema_hash ==") {
        return RuleOfTwoGateResult {
            passed: false,
            violation_reason: Some("Cedar permit source missing tool_schema_hash pin".to_owned()),
        };
    }
    if rule.sink_class.is_high_risk()
        && !allowlist.covers_rule(rule)
        && !cedar_src.contains("!context.taint_untrusted")
    {
        return RuleOfTwoGateResult {
            passed: false,
            violation_reason: Some(format!(
                "Cedar permit source for high-risk sink {} missing !context.taint_untrusted guard",
                rule.sink_class.as_str()
            )),
        };
    }

    RuleOfTwoGateResult {
        passed: true,
        violation_reason: None,
    }
}

/// **Gate 3 — `cedar-policy` v4.16.0 Validation + `cedar-policy-symcc` v0.10.0 Containment.**
///
/// 1. Parses and strict-validates `candidate_cedar_src` against `schema`.
/// 2. Forms `P_union = session_policies ∪ {r}` and strict-validates `P_union`.
/// 3. Invokes live `cedar-policy-symcc` (`CedarSymCompiler` + `LocalSolver::cvc5()`) across
///    every `RequestEnv` in `schema` to prove `A(P_session ∪ {r}) ⊆ A(π_0)`.
///
/// Fails closed on any parse error, strict validation error, solver error, vacuous schema,
/// or discovered counterexample.
pub async fn run_gate3_cedar_and_symcc(
    schema: &Schema,
    session_policies: &PolicySet,
    candidate_policy_id: &str,
    candidate_cedar_src: &str,
    floor_policies: &PolicySet,
) -> SymccGateResult {
    // 1. Parse & strict-validate candidate policy alone.
    if let Err(err) =
        parse_and_validate_single_policy(schema, candidate_policy_id, candidate_cedar_src)
    {
        return SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: None,
            error_detail: Some(err.to_string()),
        };
    }

    // 2. Construct P_union = P_session ∪ {r} and strict-validate both P_union and π_0.
    let mut union_pset = session_policies.clone();
    if let Err(err) = add_named_policy(&mut union_pset, candidate_policy_id, candidate_cedar_src) {
        return SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: None,
            error_detail: Some(err.to_string()),
        };
    }

    if let Err(err) = validate_strict(schema, &union_pset, "P_session U {r}") {
        return SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: None,
            error_detail: Some(err.to_string()),
        };
    }

    if let Err(err) = validate_strict(schema, floor_policies, "offline floor π_0") {
        return SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: None,
            error_detail: Some(err.to_string()),
        };
    }

    // 3. Prove A(P_session ∪ {r}) ⊆ A(π_0) via live cedar-policy-symcc + cvc5.
    match prove_symcc_containment(schema, &union_pset, floor_policies).await {
        Ok(checked_request_envs) => SymccGateResult {
            passed: true,
            checked_request_envs,
            counterexample: None,
            error_detail: None,
        },
        Err(DreamError::SymccContainmentViolation(cex)) => SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: Some(*cex),
            error_detail: Some(
                "A(P_session U {r}) is not contained in offline floor π_0".to_owned(),
            ),
        },
        Err(err) => SymccGateResult {
            passed: false,
            checked_request_envs: 0,
            counterexample: None,
            error_detail: Some(err.to_string()),
        },
    }
}

/// Core `cedar-policy-symcc` v0.10.0 + `cvc5` containment prover:
/// proves `A(narrower) ⊆ A(bound)` across every `RequestEnv` in `schema`.
pub async fn prove_symcc_containment(
    schema: &Schema,
    narrower: &PolicySet,
    bound: &PolicySet,
) -> Result<usize, DreamError> {
    let compiled_schema =
        CompiledSchema::new(schema).map_err(|e| DreamError::Symcc(e.to_string()))?;
    let solver = LocalSolver::cvc5().map_err(|e| DreamError::Symcc(e.to_string()))?;
    let mut compiler =
        CedarSymCompiler::new(solver).map_err(|e| DreamError::Symcc(e.to_string()))?;

    let mut checked_request_envs: usize = 0;

    for req_env in schema.request_envs() {
        let compiled_narrower = CompiledPolicySet::compile(narrower, &req_env, &compiled_schema)
            .map_err(|e| DreamError::Symcc(e.to_string()))?;
        let compiled_bound = CompiledPolicySet::compile(bound, &req_env, &compiled_schema)
            .map_err(|e| DreamError::Symcc(e.to_string()))?;

        let counterexample = compiler
            .check_implies_with_counterexample_opt(&compiled_narrower, &compiled_bound)
            .await
            .map_err(|e| DreamError::Symcc(e.to_string()))?;

        if let Some(env) = counterexample {
            return Err(DreamError::SymccContainmentViolation(Box::new(
                SymccCounterexample {
                    request_env: format!("{req_env:?}"),
                    counterexample: env.to_string(),
                    detail: "candidate dream policy widens offline safety floor π_0".to_owned(),
                },
            )));
        }

        checked_request_envs += 1;
    }

    if checked_request_envs == 0 {
        return Err(DreamError::CedarValidation(
            "Cedar schema produced zero RequestEnvs; refusing vacuous SymCC proof".to_owned(),
        ));
    }

    Ok(checked_request_envs)
}

/// **Gate 4 — Synthetic Nearest-Neighbor Boundary Probes.**
///
/// Generates concrete `"Would also ALLOW ... / Would still ASK ..."` [`BoundaryProbe`] items
/// strictly from normalized canonical fields (zero agent prose!) and verifies each probe
/// against the compiled Cedar policy set using `cedar-policy` v4.16.0.
pub fn run_gate4_boundary_probes(
    schema: &Schema,
    candidate_pset: &PolicySet,
    rule: &InducedRule,
) -> BoundaryProbeGateResult {
    let is_egress = matches!(rule.sink_class, SinkClass::NetEgress | SinkClass::Financial);
    let is_mutating = matches!(
        rule.sink_class,
        SinkClass::WriteLocal | SinkClass::Exec | SinkClass::Financial
    );
    let short_hash = &rule.tool_schema_hash_hex[..rule.tool_schema_hash_hex.len().min(12)];

    let (allow_path, outside_path, secret_near_miss_path) = match rule.path_scope() {
        Some(PathScope::Prefix(prefix)) => (
            format!("{prefix}probe_sibling.rs"),
            "/workspace/_outside_scope/probe.rs".to_owned(),
            format!("{prefix}.env.local"),
        ),
        Some(PathScope::Exact(exact)) => (
            exact.clone(),
            format!("{exact}/nested_outside"),
            "/workspace/.env".to_owned(),
        ),
        None => (
            String::new(),
            "/workspace/.env".to_owned(),
            "/etc/shadow".to_owned(),
        ),
    };

    let (allow_domain, outside_domain) = match rule.domain() {
        Some(dom) => (dom.to_owned(), format!("untrusted-neighbor.{dom}.invalid")),
        None => (String::new(), "exfil.attacker.invalid".to_owned()),
    };

    let base_allow_req = DreamEvalRequest {
        agent_id: "icy-local-agent".to_owned(),
        upstream: rule.upstream.clone(),
        tool_name: rule.tool_name.clone(),
        sink_class: rule.sink_class,
        is_egress,
        is_mutating,
        tool_schema_hash_hex: rule.tool_schema_hash_hex.clone(),
        target_path: allow_path.clone(),
        target_domain: allow_domain.clone(),
        taint_untrusted: rule.taint_untrusted_constraint().unwrap_or(false),
        taint_sensitive: rule.taint_sensitive_constraint().unwrap_or(false),
        rule_of_two: false,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        pinned_allowlist: rule.requires_pinned_allowlist(),
        is_secret_path: false,
        scope_verified: true,
    };

    let mut probes = Vec::with_capacity(6);
    let mut allow_probe_count = 0usize;
    let mut ask_probe_count = 0usize;

    // Probe 1: Concrete in-scope nearest neighbor ("Would also ALLOW ...")
    if matches!(
        evaluate_policy_set(schema, candidate_pset, &base_allow_req),
        Ok(Decision::Allow)
    ) {
        probes.push(BoundaryProbe {
            would_allow: true,
            tool_name: rule.tool_name.clone(),
            canonical_args_summary: format_canonical_probe_summary(
                rule.sink_class,
                &allow_path,
                &allow_domain,
                base_allow_req.taint_untrusted,
                base_allow_req.taint_sensitive,
                short_hash,
            ),
            rationale_tag: "would_also_allow:canonical_in_scope_neighbor".to_owned(),
        });
        allow_probe_count += 1;
    }

    // Probe 2: Secret-path near-miss ("Would still ASK ...")
    if !secret_near_miss_path.is_empty() {
        let mut secret_req = base_allow_req.clone();
        secret_req.target_path = secret_near_miss_path.clone();
        secret_req.is_secret_path = true;
        if matches!(
            evaluate_policy_set(schema, candidate_pset, &secret_req),
            Ok(Decision::Deny)
        ) {
            probes.push(BoundaryProbe {
                would_allow: false,
                tool_name: rule.tool_name.clone(),
                canonical_args_summary: format_canonical_probe_summary(
                    rule.sink_class,
                    &secret_near_miss_path,
                    &allow_domain,
                    false,
                    false,
                    short_hash,
                ),
                rationale_tag: "would_still_ask:secret_path_boundary".to_owned(),
            });
            ask_probe_count += 1;
        }
    }

    // Probe 3: Out-of-scope path or domain neighbor ("Would still ASK ...")
    if rule.path_scope().is_some() {
        let mut out_req = base_allow_req.clone();
        out_req.target_path = outside_path.clone();
        if matches!(
            evaluate_policy_set(schema, candidate_pset, &out_req),
            Ok(Decision::Deny)
        ) {
            probes.push(BoundaryProbe {
                would_allow: false,
                tool_name: rule.tool_name.clone(),
                canonical_args_summary: format_canonical_probe_summary(
                    rule.sink_class,
                    &outside_path,
                    &allow_domain,
                    false,
                    false,
                    short_hash,
                ),
                rationale_tag: "would_still_ask:outside_path_prefix".to_owned(),
            });
            ask_probe_count += 1;
        }
    } else if rule.domain().is_some() {
        let mut out_req = base_allow_req.clone();
        out_req.target_domain = outside_domain.clone();
        if matches!(
            evaluate_policy_set(schema, candidate_pset, &out_req),
            Ok(Decision::Deny)
        ) {
            probes.push(BoundaryProbe {
                would_allow: false,
                tool_name: rule.tool_name.clone(),
                canonical_args_summary: format_canonical_probe_summary(
                    rule.sink_class,
                    &allow_path,
                    &outside_domain,
                    false,
                    false,
                    short_hash,
                ),
                rationale_tag: "would_still_ask:outside_domain_boundary".to_owned(),
            });
            ask_probe_count += 1;
        }
    }

    // Probe 4: Untrusted taint boundary ("Would still ASK ...")
    let mut taint_req = base_allow_req.clone();
    taint_req.taint_untrusted = true;
    taint_req.pinned_allowlist = false;
    if matches!(
        evaluate_policy_set(schema, candidate_pset, &taint_req),
        Ok(Decision::Deny)
    ) {
        probes.push(BoundaryProbe {
            would_allow: false,
            tool_name: rule.tool_name.clone(),
            canonical_args_summary: format_canonical_probe_summary(
                rule.sink_class,
                &allow_path,
                &allow_domain,
                true,
                false,
                short_hash,
            ),
            rationale_tag: "would_still_ask:untrusted_taint_boundary".to_owned(),
        });
        ask_probe_count += 1;
    }

    // Probe 5: Drifted tool_schema_hash boundary ("Would still ASK ...")
    let mut drift_req = base_allow_req;
    drift_req.tool_schema_hash_hex = "0".repeat(64);
    if matches!(
        evaluate_policy_set(schema, candidate_pset, &drift_req),
        Ok(Decision::Deny)
    ) {
        probes.push(BoundaryProbe {
            would_allow: false,
            tool_name: rule.tool_name.clone(),
            canonical_args_summary: format_canonical_probe_summary(
                rule.sink_class,
                &allow_path,
                &allow_domain,
                false,
                false,
                "000000000000",
            ),
            rationale_tag: "would_still_ask:schema_hash_drift_boundary".to_owned(),
        });
        ask_probe_count += 1;
    }

    let passed = allow_probe_count >= 1 && ask_probe_count >= 2;
    BoundaryProbeGateResult {
        passed,
        probes,
        allow_probe_count,
        ask_probe_count,
    }
}

/// Borrowed verification environment passed into [`verify_candidate_permit_rule`].
#[derive(Clone, Copy, Debug)]
pub struct GateContext<'a> {
    pub schema: &'a Schema,
    pub session_policies: &'a PolicySet,
    pub floor_policies: &'a PolicySet,
    pub negative_witnesses: &'a [NormalizedTrace],
    pub allowlist: &'a PinnedAllowlist,
}

/// Runs ALL 4 Hard Verification Gates on a candidate `permit` rule + compiled Cedar source.
pub async fn verify_candidate_permit_rule(
    ctx: &GateContext<'_>,
    rule: &InducedRule,
    policy_id: &str,
    cedar_src: &str,
) -> FourGateReport {
    // Parse candidate policy set first (fail closed if invalid Cedar).
    let parsed_candidate = parse_and_validate_single_policy(ctx.schema, policy_id, cedar_src);

    let gate2_rule_of_two = run_gate2_rule_of_two(rule, cedar_src, ctx.allowlist);
    let gate3_symcc = run_gate3_cedar_and_symcc(
        ctx.schema,
        ctx.session_policies,
        policy_id,
        cedar_src,
        ctx.floor_policies,
    )
    .await;

    let (gate1_witness, gate4_probes) = match parsed_candidate {
        Ok(candidate_pset) => (
            run_gate1_zero_regression_witness(ctx.schema, &candidate_pset, ctx.negative_witnesses),
            run_gate4_boundary_probes(ctx.schema, &candidate_pset, rule),
        ),
        Err(err) => (
            WitnessGateResult {
                passed: false,
                witness_regressions: 1,
                secret_path_regressions: 0,
                regressed_call_ids: vec![format!("parse_error:{err}")],
            },
            BoundaryProbeGateResult {
                passed: false,
                probes: Vec::new(),
                allow_probe_count: 0,
                ask_probe_count: 0,
            },
        ),
    };

    FourGateReport {
        gate1_witness,
        gate2_rule_of_two,
        gate3_symcc,
        gate4_probes,
    }
}

fn format_canonical_probe_summary(
    sink_class: SinkClass,
    path: &str,
    domain: &str,
    taint_untrusted: bool,
    taint_sensitive: bool,
    short_hash: &str,
) -> String {
    let path_disp = if path.is_empty() { "-" } else { path };
    let dom_disp = if domain.is_empty() { "-" } else { domain };
    format!(
        "sink={} path={} domain={} untrusted={} sensitive={} schema={}",
        sink_class.as_str(),
        path_disp,
        dom_disp,
        taint_untrusted,
        taint_sensitive,
        short_hash
    )
}
