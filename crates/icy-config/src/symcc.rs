//! Load-time formal containment verification using `cedar-policy-symcc = "0.10.0"` and `cvc5`.
//!
//! Proves `A(candidate_allow_policies) ⊆ A(π_0)` strictly at policy-load time—NEVER on the
//! per-call hot path.

use cedar_policy::{PolicySet, Schema};
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet, CompiledSchema};

use crate::error::{ConfigError, FloorViolation};

/// Summary of a successful load-time `cedar-policy-symcc` containment proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymccProofReport {
    /// Number of Cedar `RequestEnv` combinations verified against `π_0`.
    pub checked_request_envs: usize,
    /// Always `true` for a completed proof; guarantees verification ran at policy-load time.
    pub verified_at_load: bool,
}

/// Formally proves that every request permitted by `candidate_allow_pset` is also permitted by
/// `floor_pset` (`A(candidate_allow_pset) ⊆ A(floor_pset)`), across every `RequestEnv` in `schema`.
///
/// Uses `cedar-policy-symcc` backed by a local `cvc5` solver process (`CVC5` env var or `cvc5` on
/// `PATH`). Fails closed on any solver error, timeout, `unknown` response, or discovered
/// counterexample.
pub async fn verify_bounded_by_floor(
    schema: &Schema,
    candidate_allow_pset: &PolicySet,
    floor_pset: &PolicySet,
) -> Result<SymccProofReport, ConfigError> {
    verify_bounded_by_floor_with_context(
        schema,
        candidate_allow_pset,
        floor_pset,
        "candidate allow policy set relaxes offline floor π_0",
    )
    .await
}

/// Internal variant allowing callers to attach a specific policy-source label to floor violations.
pub(crate) async fn verify_bounded_by_floor_with_context(
    schema: &Schema,
    candidate_allow_pset: &PolicySet,
    floor_pset: &PolicySet,
    context_label: &str,
) -> Result<SymccProofReport, ConfigError> {
    let compiled_schema = CompiledSchema::new(schema).map_err(Box::new)?;
    let solver = LocalSolver::cvc5()
        .map_err(|err| ConfigError::Symcc(Box::new(cedar_policy_symcc::err::Error::from(err))))?;
    let mut compiler = CedarSymCompiler::new(solver).map_err(Box::new)?;

    let mut checked_request_envs: usize = 0;

    for req_env in schema.request_envs() {
        let compiled_candidate =
            CompiledPolicySet::compile(candidate_allow_pset, &req_env, &compiled_schema)
                .map_err(Box::new)?;
        let compiled_floor =
            CompiledPolicySet::compile(floor_pset, &req_env, &compiled_schema).map_err(Box::new)?;

        tracing::debug!(
            request_env = ?req_env,
            context = context_label,
            "running SymCC floor containment check A(candidate) ⊆ A(π_0)"
        );

        let counterexample = compiler
            .check_implies_with_counterexample_opt(&compiled_candidate, &compiled_floor)
            .await
            .map_err(Box::new)?;

        if let Some(env) = counterexample {
            return Err(ConfigError::FloorViolation(Box::new(FloorViolation {
                request_env: format!("{req_env:?}"),
                counterexample: env.to_string(),
                detail: context_label.to_string(),
            })));
        }

        checked_request_envs += 1;
    }

    if checked_request_envs == 0 {
        return Err(ConfigError::Validation(
            "Cedar schema produced zero RequestEnvs; refusing vacuous floor proof".to_string(),
        ));
    }

    tracing::info!(
        checked_request_envs,
        context = context_label,
        "SymCC proved A(candidate) ⊆ A(π_0)"
    );

    Ok(SymccProofReport {
        checked_request_envs,
        verified_at_load: true,
    })
}
