//! Monotone semantic decider engine combining StruQ, two-tier cascade, per-session CUSUM,
//! consecutive-failure circuit breaker, and strict lattice composition.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use icy_types::{CanonicalCall, ModelProvider, ProviderError, TaintState, Verdict};
use serde_json::Value;
use uuid::Uuid;

use crate::DeciderError;
use crate::breaker::{CircuitBreaker, CircuitBreakerConfig};
use crate::calibration::{CalibrationConfig, CalibrationReport, CalibrationSource};
use crate::cascade::{CascadeThresholds, evaluate_cascade};
use crate::cusum::{CusumConfig, OwnerApprovalReset, SessionCusum};
use crate::struq::{StructuralFlags, has_empty_resource_list, prepare_struq};

/// Top-level configuration for [`DeciderEngine`].
#[derive(Clone, Debug)]
pub struct DeciderConfig {
    /// Two-tier cascade uncertainty band and high-risk verdict thresholds.
    pub cascade: CascadeThresholds,
    /// Per-family CUSUM drift parameters.
    pub cusum: CusumConfig,
    /// Consecutive-failure circuit breaker settings.
    pub breaker: CircuitBreakerConfig,
    /// Fail-closed verdict applied when an input specifies an empty resource list `[]`.
    /// Must be `Ask` or `Deny` (never `Allow`).
    pub empty_resource_verdict: Verdict,
    /// Explicit calibration provenance (`pretrained_default` vs `owner_gate_c`) with GATE-C enforcement.
    pub calibration: CalibrationConfig,
}

impl Default for DeciderConfig {
    fn default() -> Self {
        Self {
            cascade: CascadeThresholds::default(),
            cusum: CusumConfig::default(),
            breaker: CircuitBreakerConfig::default(),
            empty_resource_verdict: Verdict::Ask,
            calibration: CalibrationConfig::pretrained_default(),
        }
    }
}

impl DeciderConfig {
    /// Validates all sub-configurations and GATE-C calibration invariants fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        self.cascade.validate()?;
        self.cusum.validate()?;
        self.breaker.validate()?;
        self.calibration.validate()?;
        if self.empty_resource_verdict < Verdict::Ask {
            return Err(DeciderError::InvalidConfig(
                "empty_resource_verdict must be Ask or Deny (never Allow)".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Evaluation input passed into [`DeciderEngine::evaluate`].
#[derive(Clone, Debug)]
pub struct DeciderInput {
    pub call_id: Uuid,
    pub session_id: String,
    pub namespaced_tool: String,
    pub canonical_args: Value,
    /// Untrusted tool outputs, descriptions, or external content to fence with StruQ.
    pub untrusted_payloads: Vec<String>,
    pub taint_state: TaintState,
    /// Deterministic Ring-0 canonicalizer verdict (never downgraded).
    pub ring0_verdict: Verdict,
    /// Deterministic Cedar/Dogwood PDP verdict (never downgraded).
    pub pdp_verdict: Verdict,
    /// Optional explicit resource list; `Some(vec![])` fails closed immediately.
    pub resources: Option<Vec<String>>,
}

impl DeciderInput {
    /// Constructs a [`DeciderInput`] from a Ring-0 [`CanonicalCall`].
    #[must_use]
    pub fn from_canonical_call(
        call: &CanonicalCall,
        taint_state: TaintState,
        ring0_verdict: Verdict,
        pdp_verdict: Verdict,
        untrusted_payloads: Vec<String>,
    ) -> Self {
        Self {
            call_id: call.call_id,
            session_id: call.session_id.clone(),
            namespaced_tool: call.namespaced_tool.clone(),
            canonical_args: call.canonical_args.clone(),
            untrusted_payloads,
            taint_state,
            ring0_verdict,
            pdp_verdict,
            resources: None,
        }
    }
}

/// Full outcome returned by [`DeciderEngine::evaluate`].
#[derive(Clone, Debug, PartialEq)]
pub struct DeciderOutcome {
    /// Final monotone verdict: strictly `ring0.compose(pdp).compose(decider_verdict)`.
    pub final_verdict: Verdict,
    /// Local deterministic baseline: `ring0.compose(pdp)`.
    pub local_verdict: Verdict,
    /// Verdict contributed by the semantic decider (cascade + CUSUM + fail-closed fallback).
    pub decider_verdict: Verdict,
    /// `max_chunk`-aggregated per-family probabilities (for `AuditRow.jev_probs`).
    pub jev_probs: Option<BTreeMap<String, f64>>,
    /// Second-judge verdict if invoked (for `AuditRow.second_judge_verdict`).
    pub second_judge_verdict: Option<Verdict>,
    /// Second-judge explanation if invoked.
    pub second_judge_explanation: Option<String>,
    /// True if `judge_second` was invoked on this call.
    pub second_judge_invoked: bool,
    /// Number of StruQ chunks scored by `score_fast`.
    pub chunks_scored: usize,
    /// Structural features extracted from the untrusted payload.
    pub structural_flags: StructuralFlags,
    /// True if per-family CUSUM escalated this call to `Ask`.
    pub cusum_escalated: bool,
    /// Risk families whose CUSUM accumulator met or exceeded `H_f`.
    pub cusum_triggered_families: Vec<String>,
    /// Current per-session CUSUM scores after evaluation.
    pub cusum_scores: BTreeMap<String, f64>,
    /// True if the circuit breaker is open.
    pub circuit_breaker_open: bool,
    /// True when the gateway/approval controller should pause the session.
    pub session_pause_recommended: bool,
    /// Stable provider identifier used for audit lineage.
    pub provider_name: &'static str,
    /// Explicit calibration provenance (`pretrained_default` vs `owner_gate_c`).
    pub calibration_source: CalibrationSource,
    /// Non-secret explanation whenever the decider failed closed or degraded.
    pub degraded_reason: Option<String>,
}

/// What a failed fast score or second judge means for one call.
struct Degraded {
    verdict: Verdict,
    circuit_breaker_open: bool,
    pause: bool,
    reason: String,
}

/// Pure monotone lattice composition helper guaranteed never to downgrade `ring0` or `pdp`.
#[inline]
#[must_use]
pub fn compose_monotone_verdict(
    ring0: Verdict,
    pdp: Verdict,
    cascade: Verdict,
    cusum: Verdict,
) -> Verdict {
    let decider = cascade.compose(cusum);
    Verdict::compose_pipeline(ring0, pdp, decider)
}

/// Stateful monotone orthogonal semantic decider engine.
pub struct DeciderEngine {
    provider: Arc<dyn ModelProvider>,
    config: DeciderConfig,
    breaker: Mutex<CircuitBreaker>,
    sessions: Mutex<BTreeMap<String, SessionCusum>>,
}

impl std::fmt::Debug for DeciderEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeciderEngine")
            .field("provider_name", &self.provider.provider_name())
            .field("config", &self.config)
            .finish()
    }
}

impl DeciderEngine {
    /// Creates a new [`DeciderEngine`] wrapping any [`ModelProvider`].
    pub fn new(
        provider: Arc<dyn ModelProvider>,
        config: DeciderConfig,
    ) -> Result<Self, DeciderError> {
        config.validate()?;
        let breaker = CircuitBreaker::new(config.breaker.clone())?;
        Ok(Self {
            provider,
            config,
            breaker: Mutex::new(breaker),
            sessions: Mutex::new(BTreeMap::new()),
        })
    }

    /// Evaluates one tool call through StruQ -> circuit breaker -> two-tier cascade ->
    /// per-session CUSUM -> monotone verdict lattice composition.
    pub async fn evaluate(&self, input: &DeciderInput) -> DeciderOutcome {
        let local_verdict = input.ring0_verdict.compose(input.pdp_verdict);
        let provider_name = self.provider.provider_name();
        let calibration_source = self.config.calibration.source;

        let prepared = prepare_struq(
            &input.namespaced_tool,
            &input.canonical_args,
            &input.untrusted_payloads,
        );

        // Fail closed on explicit empty resource list `[]` (Section 1.2).
        let empty_resources = input.resources.as_ref().is_some_and(Vec::is_empty)
            || has_empty_resource_list(&prepared.sanitized_args);
        if empty_resources {
            let decider_verdict = self.config.empty_resource_verdict.max(Verdict::Ask);
            let final_verdict = local_verdict.compose(decider_verdict);
            return DeciderOutcome {
                final_verdict,
                local_verdict,
                decider_verdict,
                jev_probs: None,
                second_judge_verdict: None,
                second_judge_explanation: None,
                second_judge_invoked: false,
                chunks_scored: 0,
                structural_flags: prepared.structural_flags,
                cusum_escalated: false,
                cusum_triggered_families: Vec::new(),
                cusum_scores: self.session_cusum_snapshot(&input.session_id),
                circuit_breaker_open: false,
                session_pause_recommended: false,
                provider_name,
                calibration_source,
                degraded_reason: Some("empty resource list [] rejected fail-closed".to_owned()),
            };
        }

        // Check circuit breaker before calling the model provider.
        let allowed = {
            let mut breaker = self
                .breaker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if breaker.allow_request() {
                None
            } else {
                Some((
                    breaker.open_trip_info(),
                    breaker.config().degraded_decider_verdict(),
                ))
            }
        };

        if let Some((trip_info, decider_verdict)) = allowed {
            let final_verdict = local_verdict.compose(decider_verdict);
            return DeciderOutcome {
                final_verdict,
                local_verdict,
                decider_verdict,
                jev_probs: None,
                second_judge_verdict: None,
                second_judge_explanation: None,
                second_judge_invoked: false,
                chunks_scored: 0,
                structural_flags: prepared.structural_flags,
                cusum_escalated: false,
                cusum_triggered_families: Vec::new(),
                cusum_scores: self.session_cusum_snapshot(&input.session_id),
                circuit_breaker_open: trip_info.is_open,
                session_pause_recommended: trip_info.session_pause_recommended,
                provider_name,
                calibration_source,
                degraded_reason: Some(format!(
                    "circuit breaker open after {} consecutive provider failures",
                    trip_info.consecutive_failures
                )),
            };
        }

        // Execute two-tier cascade.
        let cascade_res = evaluate_cascade(
            self.provider.as_ref(),
            input.call_id,
            &input.namespaced_tool,
            &prepared,
            &input.taint_state,
            &self.config.cascade,
        )
        .await;

        // Either tier failing counts toward the circuit breaker, but a judge failure keeps the
        // fast score.
        let failure = match &cascade_res {
            Ok(result) => result
                .judge_failure
                .as_ref()
                .map(|f| (f.message.clone(), f.budget_exceeded)),
            Err(err) => Some((
                err.to_string(),
                matches!(err, ProviderError::BudgetExceeded { .. }),
            )),
        };
        let degraded = {
            let mut breaker = self
                .breaker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match failure {
                None => {
                    breaker.record_success();
                    None
                }
                Some((reason, budget_exceeded)) => {
                    let trip_info = breaker.record_failure();
                    // Budget hard-abort MUST always fail closed to at least Ask.
                    let verdict = if budget_exceeded {
                        self.config.breaker.fail_closed_verdict.max(Verdict::Ask)
                    } else {
                        breaker.config().degraded_decider_verdict()
                    };
                    Some(Degraded {
                        verdict,
                        circuit_breaker_open: trip_info.is_open,
                        pause: trip_info.session_pause_recommended || budget_exceeded,
                        reason,
                    })
                }
            }
        };

        let cascade = match (cascade_res, &degraded) {
            (Ok(result), _) => result,
            (Err(err), degraded) => {
                let decider_verdict = degraded.as_ref().map_or(Verdict::Ask, |d| d.verdict);
                return DeciderOutcome {
                    final_verdict: local_verdict.compose(decider_verdict),
                    local_verdict,
                    decider_verdict,
                    jev_probs: None,
                    second_judge_verdict: None,
                    second_judge_explanation: None,
                    second_judge_invoked: false,
                    chunks_scored: 0,
                    structural_flags: prepared.structural_flags,
                    cusum_escalated: false,
                    cusum_triggered_families: Vec::new(),
                    cusum_scores: self.session_cusum_snapshot(&input.session_id),
                    circuit_breaker_open: degraded.as_ref().is_some_and(|d| d.circuit_breaker_open),
                    session_pause_recommended: degraded.as_ref().is_some_and(|d| d.pause),
                    provider_name,
                    calibration_source,
                    degraded_reason: Some(err.to_string()),
                };
            }
        };
        let cascade_verdict = degraded
            .as_ref()
            .map_or(cascade.verdict, |d| cascade.verdict.compose(d.verdict));

        // Update per-session CUSUM drift accumulators.
        let cusum_update = {
            let mut sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let tracker = sessions.entry(input.session_id.clone()).or_insert_with(|| {
                SessionCusum::new(self.config.cusum.clone()).expect("validated DeciderConfig.cusum")
            });
            tracker.observe(&cascade.family_probs)
        };

        let (cusum_verdict, cusum_escalated, cusum_triggered_families, cusum_scores) =
            match cusum_update {
                Ok(update) => (
                    update.verdict,
                    update.verdict >= Verdict::Ask,
                    update.triggered_families,
                    update.scores,
                ),
                Err(err) => {
                    let decider_verdict = cascade_verdict
                        .compose(self.config.breaker.fail_closed_verdict.max(Verdict::Ask));
                    let final_verdict = local_verdict.compose(decider_verdict);
                    return DeciderOutcome {
                        final_verdict,
                        local_verdict,
                        decider_verdict,
                        jev_probs: Some(cascade.family_probs),
                        second_judge_verdict: cascade.second_judge_verdict,
                        second_judge_explanation: cascade.second_judge_explanation,
                        second_judge_invoked: cascade.second_judge_invoked,
                        chunks_scored: cascade.chunks_scored,
                        structural_flags: prepared.structural_flags,
                        cusum_escalated: false,
                        cusum_triggered_families: Vec::new(),
                        cusum_scores: self.session_cusum_snapshot(&input.session_id),
                        circuit_breaker_open: degraded
                            .as_ref()
                            .is_some_and(|d| d.circuit_breaker_open),
                        session_pause_recommended: degraded.as_ref().is_some_and(|d| d.pause),
                        provider_name,
                        calibration_source,
                        degraded_reason: Some(format!("CUSUM observation failed closed: {err}")),
                    };
                }
            };

        let decider_verdict = cascade_verdict.compose(cusum_verdict);
        let final_verdict = compose_monotone_verdict(
            input.ring0_verdict,
            input.pdp_verdict,
            cascade_verdict,
            cusum_verdict,
        );
        debug_assert!(final_verdict >= local_verdict);

        DeciderOutcome {
            final_verdict,
            local_verdict,
            decider_verdict,
            jev_probs: Some(cascade.family_probs),
            second_judge_verdict: cascade.second_judge_verdict,
            second_judge_explanation: cascade.second_judge_explanation,
            second_judge_invoked: cascade.second_judge_invoked,
            chunks_scored: cascade.chunks_scored,
            structural_flags: prepared.structural_flags,
            cusum_escalated,
            cusum_triggered_families,
            cusum_scores,
            circuit_breaker_open: degraded.as_ref().is_some_and(|d| d.circuit_breaker_open),
            session_pause_recommended: degraded.as_ref().is_some_and(|d| d.pause),
            provider_name,
            calibration_source,
            degraded_reason: degraded.map(|d| d.reason),
        }
    }

    /// Resets per-session CUSUM accumulators ONLY upon explicit owner approval.
    pub fn reset_session_cusum_on_owner_approval(
        &self,
        session_id: &str,
        approval: &OwnerApprovalReset,
    ) -> Result<(), DeciderError> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tracker = sessions.entry(session_id.to_owned()).or_insert_with(|| {
            SessionCusum::new(self.config.cusum.clone()).expect("validated DeciderConfig.cusum")
        });
        tracker.reset_on_owner_approval(approval)
    }

    /// Returns a snapshot of the session's current CUSUM scores.
    #[must_use]
    pub fn session_cusum_snapshot(&self, session_id: &str) -> BTreeMap<String, f64> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        sessions
            .get(session_id)
            .map(SessionCusum::snapshot)
            .unwrap_or_default()
    }

    /// Returns the current circuit breaker state.
    #[must_use]
    pub fn breaker_state(&self) -> crate::breaker::BreakerState {
        let breaker = self
            .breaker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        breaker.state()
    }

    /// Returns the calibration provenance configured for this engine.
    #[must_use]
    pub const fn calibration_source(&self) -> CalibrationSource {
        self.config.calibration.source
    }

    /// Builds a structured [`CalibrationReport`] for this engine and `model_name`.
    #[must_use]
    pub fn calibration_report(&self, model_name: impl Into<String>) -> CalibrationReport {
        self.config.calibration.build_report(
            self.provider.provider_name(),
            model_name,
            &self.config.cascade,
        )
    }
}
