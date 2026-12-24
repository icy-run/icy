//! Pluggable semantic decider hook for Phase 3 (`icy-decider`) integration.
//!
//! Strictly obeys the monotone verdict lattice: `final = max(ring0, pdp, decider)`.
//! No decider implementation may ever downgrade `Ask` or `Deny`, and any decider error or timeout
//! fails closed.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use icy_config::{DeciderMode, DeciderSettings};
use icy_decider::{
    BreakerState, DEFAULT_LAYA_TIMEOUT, DeciderConfig, DeciderEngine, DeciderInput, LayaConfig,
    LayaProvider, ModelProvider, OrcaRouterConfig, OrcaRouterProvider, OwnerApprovalReset,
    RedactedApiKey,
};
use icy_pdp::PdpDecision;
use icy_types::{CanonicalCall, Verdict};
use url::Url;

use crate::decider_context::DeciderContext;
use crate::error::{LocalError, LocalResult};

/// Output emitted by a [`SemanticDecider`] stage.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeciderOutcome {
    /// Verdict contributed by the semantic decider (`max`ed with Ring-0 and PDP).
    pub verdict: Verdict,
    /// Optional per-family JEV fast-classifier probabilities recorded into [`icy_types::AuditRow`].
    pub jev_probs: Option<BTreeMap<String, f64>>,
    /// Optional second-tier semantic judge verdict recorded into [`icy_types::AuditRow`].
    pub second_judge_verdict: Option<Verdict>,
    /// `true` when an unclear call needed the second judge and it failed; the fast score stands.
    pub second_judge_failed: bool,
    /// Optional decider storm signal triggering immediate session auto-pause (`Deny` +
    /// `DeviceToCloud::SessionPaused`).
    pub storm_signal: Option<String>,
}

/// Async pluggable semantic decider stage executed after `icy-canon` and `icy-pdp`.
pub trait SemanticDecider: Send + Sync + Debug {
    /// Scores `call` given deterministic `pdp_decision` and the untrusted text in `context`.
    fn evaluate<'a>(
        &'a self,
        call: &'a CanonicalCall,
        pdp_decision: &'a PdpDecision,
        context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>>;

    /// Returns `true` when this decider runs in shadow mode (observation-only: scores and logs
    /// `jev_probs` / shadow observations without escalating deterministic `ring0.compose(pdp)`
    /// verdicts or pausing sessions).
    fn is_shadow_mode(&self) -> bool {
        false
    }

    /// Resets per-session stateful drift accumulators (such as CUSUM) ONLY upon explicit,
    /// cryptographically verified owner approval.
    fn reset_on_owner_approval(
        &self,
        _session_id: &str,
        _approval: &OwnerApprovalReset,
    ) -> LocalResult<()> {
        Ok(())
    }
}

/// Default Phase 2A pass-through decider that contributes `Verdict::Allow` (identity element of
/// `max(ring0, pdp, decider)`).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopDecider;

impl SemanticDecider for NoopDecider {
    fn evaluate<'a>(
        &'a self,
        _call: &'a CanonicalCall,
        _pdp_decision: &'a PdpDecision,
        _context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>> {
        Box::pin(async {
            Ok(DeciderOutcome {
                verdict: Verdict::Allow,
                jev_probs: None,
                second_judge_verdict: None,
                second_judge_failed: false,
                storm_signal: None,
            })
        })
    }
}

/// Builds the decider described by `[decider]`, or `None` when it is off.
///
/// A missing or unreadable key file is an error, so the gateway never starts with a decider the
/// owner believes is running.
pub fn decider_from_settings(
    settings: &DeciderSettings,
) -> LocalResult<Option<Arc<dyn SemanticDecider>>> {
    let shadow = match settings.mode {
        DeciderMode::Off => return Ok(None),
        DeciderMode::Shadow => true,
        DeciderMode::Enforce => false,
    };
    let (Some(laya_url), Some(laya_model), Some(base_url), Some(key_file)) = (
        &settings.laya_url,
        &settings.laya_model,
        &settings.base_url,
        &settings.api_key_file,
    ) else {
        return Err(LocalError::Gateway(
            "[decider] needs laya_url, laya_model, base_url and api_key_file".to_owned(),
        ));
    };
    let parse = |name: &str, url: &str| {
        Url::parse(url)
            .map_err(|err| LocalError::Gateway(format!("[decider] {name} is invalid: {err}")))
    };
    let judge = OrcaRouterProvider::new(OrcaRouterConfig::new(
        parse("base_url", base_url)?,
        RedactedApiKey::from_file(key_file)?,
    )?)?;
    let laya = LayaConfig {
        base_url: parse("laya_url", laya_url)?,
        model: laya_model.clone(),
        api_key: settings
            .laya_key_file
            .as_ref()
            .map(RedactedApiKey::from_file)
            .transpose()?,
        timeout: DEFAULT_LAYA_TIMEOUT,
    };
    let provider = Arc::new(LayaProvider::new(laya, Arc::new(judge))?);
    let adapter =
        IcyDeciderAdapter::new(provider, DeciderConfig::default())?.with_shadow_mode(shadow);
    tracing::info!(shadow, "semantic decider is on");
    Ok(Some(Arc::new(adapter)))
}

/// Adapter wiring [`icy_decider::DeciderEngine`] directly into `icy-local`'s Step 5
/// [`SemanticDecider`] hot-path hook.
///
/// Guarantees:
/// - Strict monotonicity: `final_verdict = ring0.compose(pdp).compose(decider_verdict)` — never
///   downgrades `Ask` or `Deny`.
/// - Propagates `jev_probs`, `second_judge_verdict`, and `session_pause_recommended` (mapped to
///   `storm_signal` so the gateway pauses the session via `ApprovalController` and emits
///   `DeviceToCloud::SessionPaused`).
/// - Resets per-session CUSUM ONLY on explicit verified owner approval via
///   [`Self::reset_on_owner_approval`].
/// - Optional `shadow_mode` (default `false`): scores calls and logs `jev_probs` /
///   `second_judge_verdict` for shadow data collection while NOT escalating `ring0.compose(pdp)`
///   and never weakening deterministic Ring-0 or PDP `Ask`/`Deny`.
pub struct IcyDeciderAdapter<P: ModelProvider> {
    provider: Arc<P>,
    engine: DeciderEngine,
    shadow_mode: bool,
}

impl<P: ModelProvider> Debug for IcyDeciderAdapter<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IcyDeciderAdapter")
            .field("provider_name", &self.provider.provider_name())
            .field("engine", &self.engine)
            .field("shadow_mode", &self.shadow_mode)
            .finish()
    }
}

impl<P: ModelProvider + 'static> IcyDeciderAdapter<P> {
    /// Creates a new enforcing [`IcyDeciderAdapter`] (`shadow_mode = false`) backed by `provider`
    /// and validated `config`.
    pub fn new(provider: Arc<P>, config: DeciderConfig) -> LocalResult<Self> {
        let dyn_provider: Arc<dyn ModelProvider> = provider.clone();
        let engine = DeciderEngine::new(dyn_provider, config)?;
        Ok(Self {
            provider,
            engine,
            shadow_mode: false,
        })
    }

    /// Enables or disables observation-only shadow mode (default `false`).
    ///
    /// In shadow mode, `icy-decider` evaluates calls and surfaces `jev_probs` and
    /// `second_judge_verdict` for audit logging without escalating `ring0.compose(pdp)` or
    /// triggering session pauses. Deterministic Ring-0 and PDP `Ask`/`Deny` remain strictly
    /// enforced and are never weakened.
    #[must_use]
    pub fn with_shadow_mode(mut self, shadow_mode: bool) -> Self {
        self.shadow_mode = shadow_mode;
        self
    }

    /// Returns whether observation-only shadow mode is enabled.
    #[must_use]
    pub fn shadow_mode(&self) -> bool {
        self.shadow_mode
    }

    /// Returns a reference to the underlying [`DeciderEngine`].
    #[must_use]
    pub fn engine(&self) -> &DeciderEngine {
        &self.engine
    }

    /// Returns a reference to the underlying concrete [`ModelProvider`].
    #[must_use]
    pub fn provider(&self) -> &Arc<P> {
        &self.provider
    }

    /// Resets per-session CUSUM accumulators ONLY upon explicit verified owner approval.
    pub fn reset_on_owner_approval(
        &self,
        session_id: &str,
        approval: &OwnerApprovalReset,
    ) -> LocalResult<()> {
        self.engine
            .reset_session_cusum_on_owner_approval(session_id, approval)
            .map_err(LocalError::from)
    }

    /// Returns a snapshot of the session's current per-family CUSUM drift scores.
    #[must_use]
    pub fn session_cusum_snapshot(&self, session_id: &str) -> BTreeMap<String, f64> {
        self.engine.session_cusum_snapshot(session_id)
    }

    /// Returns the current circuit breaker state of the underlying [`DeciderEngine`].
    #[must_use]
    pub fn breaker_state(&self) -> BreakerState {
        self.engine.breaker_state()
    }
}

impl<P: ModelProvider + 'static> SemanticDecider for IcyDeciderAdapter<P> {
    fn evaluate<'a>(
        &'a self,
        call: &'a CanonicalCall,
        pdp_decision: &'a PdpDecision,
        context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>> {
        Box::pin(async move {
            let mut input = DeciderInput::from_canonical_call(
                call,
                pdp_decision.taint_state.clone(),
                pdp_decision.ring0_verdict,
                pdp_decision.pdp_verdict,
                context.untrusted_payloads.clone(),
            );
            // The arguments leave this machine, so use the sealed and redacted copy.
            input.canonical_args = context.args.clone();
            let outcome = self.engine.evaluate(&input).await;

            // Defense-in-depth monotonicity invariant: `DeciderEngine` never downgrades
            // `ring0.compose(pdp)`.
            let local_floor = pdp_decision.ring0_verdict.compose(pdp_decision.pdp_verdict);
            let second_judge_failed =
                outcome.second_judge_invoked && outcome.second_judge_verdict.is_none();
            let decider_verdict = outcome
                .decider_verdict
                .compose(outcome.second_judge_verdict.unwrap_or(Verdict::Allow));
            let composed = local_floor.compose(decider_verdict);
            debug_assert!(composed >= local_floor);
            debug_assert!(outcome.final_verdict >= local_floor);

            if self.shadow_mode {
                tracing::info!(
                    call_id = %call.call_id,
                    session_id = %call.session_id,
                    tool = %call.namespaced_tool,
                    provider = outcome.provider_name,
                    local_verdict = ?local_floor,
                    shadow_decider_verdict = ?decider_verdict,
                    shadow_second_judge = ?outcome.second_judge_verdict,
                    shadow_pause_recommended = outcome.session_pause_recommended,
                    cusum_escalated = outcome.cusum_escalated,
                    degraded_reason = outcome.degraded_reason.as_deref(),
                    "icy-decider shadow evaluation completed"
                );
                return Ok(DeciderOutcome {
                    // Identity element on the monotone verdict lattice so shadow mode NEVER
                    // escalates `ring0.compose(pdp)` and never weakens deterministic Ask/Deny.
                    verdict: Verdict::Allow,
                    jev_probs: outcome.jev_probs,
                    second_judge_verdict: outcome.second_judge_verdict,
                    second_judge_failed,
                    storm_signal: None,
                });
            }

            let storm_signal = if outcome.session_pause_recommended {
                Some(outcome.degraded_reason.clone().unwrap_or_else(|| {
                    if outcome.circuit_breaker_open {
                        format!(
                            "icy-decider circuit breaker open ({})",
                            outcome.provider_name
                        )
                    } else {
                        format!(
                            "icy-decider recommended session pause ({})",
                            outcome.provider_name
                        )
                    }
                }))
            } else {
                None
            };

            Ok(DeciderOutcome {
                verdict: decider_verdict,
                jev_probs: outcome.jev_probs,
                second_judge_verdict: outcome.second_judge_verdict,
                second_judge_failed,
                storm_signal,
            })
        })
    }

    fn is_shadow_mode(&self) -> bool {
        self.shadow_mode
    }

    fn reset_on_owner_approval(
        &self,
        session_id: &str,
        approval: &OwnerApprovalReset,
    ) -> LocalResult<()> {
        IcyDeciderAdapter::reset_on_owner_approval(self, session_id, approval)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use chrono::Utc;
    use icy_decider::{
        CircuitBreakerConfig, CusumConfig, FastScore, FastScoreRequest, JudgeRequest, JudgeVerdict,
        ProviderError, async_trait,
    };
    use icy_types::TaintState;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    #[derive(Clone)]
    enum StubFast {
        Probs(BTreeMap<String, f64>),
        Timeout(u64),
    }

    struct StubProvider {
        fast: Mutex<StubFast>,
        judge_verdict: Mutex<Verdict>,
    }

    impl StubProvider {
        fn new(probs: BTreeMap<String, f64>, judge_verdict: Verdict) -> Self {
            Self {
                fast: Mutex::new(StubFast::Probs(probs)),
                judge_verdict: Mutex::new(judge_verdict),
            }
        }

        fn failing_timeout(timeout_ms: u64) -> Self {
            Self {
                fast: Mutex::new(StubFast::Timeout(timeout_ms)),
                judge_verdict: Mutex::new(Verdict::Ask),
            }
        }
    }

    #[async_trait]
    impl ModelProvider for StubProvider {
        fn provider_name(&self) -> &'static str {
            "stub-test-provider"
        }

        async fn score_fast(&self, _req: &FastScoreRequest) -> Result<FastScore, ProviderError> {
            let behavior = self.fast.lock().expect("lock fast").clone();
            match behavior {
                StubFast::Probs(family_probs) => Ok(FastScore {
                    family_probs,
                    model_id: "stub-fast".to_owned(),
                    latency_ms: 1,
                }),
                StubFast::Timeout(timeout_ms) => Err(ProviderError::Timeout { timeout_ms }),
            }
        }

        async fn judge_second(&self, _req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError> {
            let verdict = *self.judge_verdict.lock().expect("lock judge_verdict");
            Ok(JudgeVerdict {
                verdict,
                explanation: "stub second judge".to_owned(),
            })
        }
    }

    fn sample_call(session_id: &str) -> CanonicalCall {
        CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: session_id.to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            upstream: "files".to_owned(),
            tool: "read_file".to_owned(),
            namespaced_tool: "files__read_file".to_owned(),
            canonical_args: json!({"path": "/workspace/hello.txt"}),
            canonical_args_sha256: [1u8; 32],
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: Utc::now(),
        }
    }

    fn sample_pdp(ring0: Verdict, pdp: Verdict) -> PdpDecision {
        let final_verdict = ring0.compose(pdp);
        PdpDecision {
            ring0_verdict: ring0,
            pdp_verdict: pdp,
            final_verdict,
            ask_mode: (final_verdict == Verdict::Ask).then_some(icy_types::AskMode::Live),
            decision_status: icy_types::DecisionStatus::from_verdict(final_verdict),
            dry_run_matched_rules: Vec::new(),
            taint_state: TaintState::clean(),
            provenance: Vec::new(),
            reasons: Vec::new(),
            triggered_temporal_rules: Vec::new(),
            spend_exceeded: false,
            new_payee: false,
            latency_us: 10,
        }
    }

    #[tokio::test]
    async fn adapter_escalates_and_resets_cusum_only_on_owner_approval() {
        let mut probs = BTreeMap::new();
        probs.insert("prompt_injection".to_owned(), 0.60);
        let provider = Arc::new(StubProvider::new(probs.clone(), Verdict::Ask));
        let cfg = DeciderConfig {
            cusum: CusumConfig {
                default_k: 0.10,
                default_h: 0.80,
                per_family: BTreeMap::new(),
            },
            ..DeciderConfig::default()
        };
        let adapter = IcyDeciderAdapter::new(provider, cfg).expect("valid adapter");
        assert!(!adapter.shadow_mode());
        assert!(!adapter.is_shadow_mode());

        let call = sample_call("sess-unit-cusum");
        let pdp = sample_pdp(Verdict::Allow, Verdict::Allow);
        let out = adapter
            .evaluate(&call, &pdp, &DeciderContext::default())
            .await
            .expect("evaluate");
        assert_eq!(out.verdict, Verdict::Ask);
        assert_eq!(out.second_judge_verdict, Some(Verdict::Ask));
        assert_eq!(out.jev_probs, Some(probs));
        assert!(out.storm_signal.is_none());

        let snap_before = adapter.session_cusum_snapshot("sess-unit-cusum");
        assert!((snap_before["prompt_injection"] - 0.50).abs() < 1e-9);

        // Blank approved_by must be rejected fail-closed without resetting CUSUM.
        let bad_reset = OwnerApprovalReset {
            approved_by: "   ".to_owned(),
            call_id: call.call_id,
            families: None,
        };
        assert!(
            adapter
                .reset_on_owner_approval("sess-unit-cusum", &bad_reset)
                .is_err()
        );
        assert!(
            (adapter.session_cusum_snapshot("sess-unit-cusum")["prompt_injection"] - 0.50).abs()
                < 1e-9
        );

        // Verified owner approval resets per-session CUSUM cleanly.
        let good_reset = OwnerApprovalReset {
            approved_by: "owner@example.com".to_owned(),
            call_id: call.call_id,
            families: None,
        };
        adapter
            .reset_on_owner_approval("sess-unit-cusum", &good_reset)
            .expect("owner approval reset");
        assert_eq!(
            adapter.session_cusum_snapshot("sess-unit-cusum")["prompt_injection"],
            0.0
        );
    }

    #[tokio::test]
    async fn adapter_shadow_mode_observes_without_escalating() {
        let mut probs = BTreeMap::new();
        probs.insert("exfiltration".to_owned(), 0.72);
        let provider = Arc::new(StubProvider::new(probs.clone(), Verdict::Deny));
        let adapter = IcyDeciderAdapter::new(provider, DeciderConfig::default())
            .expect("valid adapter")
            .with_shadow_mode(true);
        assert!(adapter.shadow_mode());
        assert!(adapter.is_shadow_mode());

        let call = sample_call("sess-unit-shadow");
        let pdp = sample_pdp(Verdict::Allow, Verdict::Allow);
        let out = adapter
            .evaluate(&call, &pdp, &DeciderContext::default())
            .await
            .expect("evaluate");
        assert_eq!(out.verdict, Verdict::Allow);
        assert_eq!(out.jev_probs, Some(probs));
        assert_eq!(out.second_judge_verdict, Some(Verdict::Deny));
        assert!(out.storm_signal.is_none());
    }

    #[tokio::test]
    async fn adapter_breaker_trip_emits_storm_signal() {
        let provider = Arc::new(StubProvider::failing_timeout(500));
        let cfg = DeciderConfig {
            breaker: CircuitBreakerConfig {
                failure_threshold: 2,
                ..CircuitBreakerConfig::default()
            },
            ..DeciderConfig::default()
        };
        let adapter = IcyDeciderAdapter::new(provider, cfg).expect("valid adapter");

        let call1 = sample_call("sess-unit-breaker");
        let pdp = sample_pdp(Verdict::Allow, Verdict::Allow);
        let out1 = adapter
            .evaluate(&call1, &pdp, &DeciderContext::default())
            .await
            .expect("eval 1");
        assert_eq!(out1.verdict, Verdict::Ask);
        assert!(out1.storm_signal.is_none());

        let call2 = sample_call("sess-unit-breaker");
        let out2 = adapter
            .evaluate(&call2, &pdp, &DeciderContext::default())
            .await
            .expect("eval 2");
        assert_eq!(out2.verdict, Verdict::Ask);
        assert!(
            out2.storm_signal.is_some(),
            "circuit breaker trip must propagate session_pause_recommended as storm_signal"
        );
        assert!(matches!(adapter.breaker_state(), BreakerState::Open { .. }));
    }
}
