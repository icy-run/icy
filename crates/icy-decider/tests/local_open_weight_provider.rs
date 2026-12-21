//! Integration tests for [`LocalOpenWeightProvider`], [`CalibrationSource`] (`pretrained_default`
//! vs `owner_gate_c`), GATE-C 2,000-label enforcement, local ONNX & OpenAI-compatible HTTP
//! adapters, monotone verdict lattice preservation, and timeout / malformed-schema fail-closed
//! behavior using local loopback `axum` mock servers (zero live network calls).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use icy_decider::{
    CalibrationConfig, CalibrationSource, CascadeThresholds, DeciderConfig, DeciderEngine,
    DeciderError, DeciderInput, FastScore, FastScoreRequest, GATE_C_MIN_OWNER_LABELS, JudgeRequest,
    JudgeVerdict, LocalOpenWeightBackend, LocalOpenWeightConfig, LocalOpenWeightFactory,
    LocalOpenWeightProvider, LocalRiskPlugin, ModelProvider, OrcaRouterConfig, ProviderError,
    ProviderRegistry, RedactedApiKey, SkuPolicy, TaintState, Verdict,
    pretrained_conservative_thresholds,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
enum OpenAiMockMode {
    Normal {
        fast_probs: BTreeMap<String, f64>,
        judge_content: String,
    },
    Timeout(Duration),
    HttpStatus(StatusCode),
    MalformedFastContent(String),
    MalformedJudgeContent(String),
    Redirect(String),
    EmptyChoices,
    EmptyResources,
}

#[derive(Clone)]
struct OpenAiMockState {
    mode: Arc<Mutex<OpenAiMockMode>>,
    calls: Arc<AtomicUsize>,
    fast_score_calls: Arc<AtomicUsize>,
    captured_models: Arc<Mutex<Vec<String>>>,
}

impl OpenAiMockState {
    fn new(mode: OpenAiMockMode) -> Self {
        Self {
            mode: Arc::new(Mutex::new(mode)),
            calls: Arc::new(AtomicUsize::new(0)),
            fast_score_calls: Arc::new(AtomicUsize::new(0)),
            captured_models: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

async fn handle_chat_completions(
    State(state): State<OpenAiMockState>,
    Json(body): Json<Value>,
) -> Response {
    state.calls.fetch_add(1, Ordering::SeqCst);
    if let Some(model) = body.get("model").and_then(Value::as_str) {
        state.captured_models.lock().unwrap().push(model.to_owned());
    }
    let is_fast = body
        .pointer("/response_format/json_schema/name")
        .and_then(Value::as_str)
        == Some("icy_local_fast_score");

    let mode = state.mode.lock().unwrap().clone();
    match mode {
        OpenAiMockMode::Normal {
            fast_probs,
            judge_content,
        } => {
            let content = if is_fast {
                serde_json::to_string(&json!({
                    "family_probs": fast_probs,
                    "model_id": "qwen2.5-guard-7b-local"
                }))
                .unwrap()
            } else {
                judge_content
            };
            Json(json!({
                "id": "chatcmpl-local-1",
                "object": "chat.completion",
                "created": 1_700_000_000u64,
                "model": "qwen2.5-guard-7b-local",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": content
                    },
                    "finish_reason": "stop"
                }],
                "usage": { "prompt_tokens": 120, "completion_tokens": 24, "total_tokens": 144 }
            }))
            .into_response()
        }
        OpenAiMockMode::Timeout(delay) => {
            tokio::time::sleep(delay).await;
            Json(json!({ "choices": [] })).into_response()
        }
        OpenAiMockMode::HttpStatus(status) => {
            (status, "local inference overloaded").into_response()
        }
        OpenAiMockMode::MalformedFastContent(raw) => Json(json!({
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": raw }
            }]
        }))
        .into_response(),
        OpenAiMockMode::MalformedJudgeContent(raw) => {
            let content = if is_fast {
                serde_json::to_string(&json!({
                    "family_probs": { "prompt_injection": 0.55 }
                }))
                .unwrap()
            } else {
                raw
            };
            Json(json!({
                "choices": [{
                    "index": 0,
                    "message": { "role": "assistant", "content": content }
                }]
            }))
            .into_response()
        }
        OpenAiMockMode::Redirect(location) => (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, location)],
        )
            .into_response(),
        OpenAiMockMode::EmptyChoices => Json(json!({ "choices": [] })).into_response(),
        OpenAiMockMode::EmptyResources => Json(json!({
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": r#"{"family_probs":{"exfil":0.05}}"#
                }
            }],
            "resources": []
        }))
        .into_response(),
    }
}

async fn handle_direct_score(
    State(state): State<OpenAiMockState>,
    Json(_body): Json<Value>,
) -> Response {
    state.fast_score_calls.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "family_probs": { "exfil": 0.12 },
        "model_id": "local-score-v1",
        "latency_ms": 4
    }))
    .into_response()
}

async fn spawn_local_openai_mock(mode: OpenAiMockMode) -> (Url, OpenAiMockState) {
    let state = OpenAiMockState::new(mode);
    let app = Router::new()
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/score", post(handle_direct_score))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (Url::parse(&format!("http://{addr}")).unwrap(), state)
}

fn make_input(ring0: Verdict, pdp: Verdict) -> DeciderInput {
    DeciderInput {
        call_id: Uuid::new_v4(),
        session_id: format!("sess-local-{}", Uuid::new_v4()),
        namespaced_tool: "gmail__create_draft".to_owned(),
        canonical_args: json!({
            "to": "alice@example.com",
            "subject": "Weekly summary",
            "body": "Draft summary for review"
        }),
        untrusted_payloads: vec!["external note from example.com".to_owned()],
        taint_state: TaintState::default(),
        ring0_verdict: ring0,
        pdp_verdict: pdp,
        resources: None,
    }
}

struct StubOnnxRiskPlugin {
    fast_probs: BTreeMap<String, f64>,
    judge_verdict: Verdict,
}

impl LocalRiskPlugin for StubOnnxRiskPlugin {
    fn plugin_name(&self) -> &'static str {
        "local-open-weight-onnx"
    }

    fn vendor_lineage(&self) -> &'static str {
        "local-onnx-ort"
    }

    fn score_fast_local(&self, _req: &FastScoreRequest) -> Result<FastScore, ProviderError> {
        Ok(FastScore {
            family_probs: self.fast_probs.clone(),
            model_id: "onnx/deberta-guard-v1".to_owned(),
            latency_ms: 2,
        })
    }

    fn judge_second_local(&self, _req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError> {
        Ok(JudgeVerdict {
            verdict: self.judge_verdict,
            explanation: "local ONNX judge evaluation".to_owned(),
        })
    }
}

#[tokio::test]
async fn pretrained_default_allows_immediate_local_openai_evaluation_and_surfaces_metadata() {
    let (url, state) = spawn_local_openai_mock(OpenAiMockMode::Normal {
        fast_probs: BTreeMap::from([("exfil".to_owned(), 0.45), ("inject".to_owned(), 0.10)]),
        judge_content: r#"{"verdict":"ask","explanation":"suspicious untrusted instruction"}"#
            .to_owned(),
    })
    .await;

    let mut cfg = LocalOpenWeightConfig::openai_compatible(url, "qwen2.5-guard-7b").unwrap();
    cfg.judge_model_name = Some("llama-guard-3-8b".to_owned());
    assert_eq!(cfg.calibration_source, CalibrationSource::PretrainedDefault);
    assert_eq!(cfg.owner_label_count, 0);

    let provider = Arc::new(LocalOpenWeightProvider::new(cfg).unwrap());
    let thresholds = pretrained_conservative_thresholds();
    let report = provider.calibration_report(&thresholds);
    assert_eq!(
        report.calibration_source,
        CalibrationSource::PretrainedDefault
    );
    assert_eq!(report.provider_name, "local-open-weight-http");
    assert_eq!(report.model_name, "qwen2.5-guard-7b");
    assert!(!report.gate_c_satisfied);
    assert_eq!(report.gate_c_min_owner_labels, GATE_C_MIN_OWNER_LABELS);

    let decider_cfg = DeciderConfig {
        cascade: thresholds,
        calibration: CalibrationConfig::pretrained_default(),
        ..DeciderConfig::default()
    };
    let engine = DeciderEngine::new(provider, decider_cfg).unwrap();
    assert_eq!(
        engine.calibration_source(),
        CalibrationSource::PretrainedDefault
    );

    let out = engine
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out.final_verdict, Verdict::Ask);
    assert!(out.second_judge_invoked);
    assert_eq!(out.second_judge_verdict, Some(Verdict::Ask));
    assert_eq!(out.provider_name, "local-open-weight-http");
    assert_eq!(out.calibration_source, CalibrationSource::PretrainedDefault);
    assert_eq!(state.calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        *state.captured_models.lock().unwrap(),
        vec!["qwen2.5-guard-7b".to_owned(), "llama-guard-3-8b".to_owned()]
    );
}

#[tokio::test]
async fn owner_gate_c_strictly_requires_2000_labels_across_providers_and_engine() {
    let local_url = Url::parse("http://127.0.0.1:11434").unwrap();

    // 1. LocalOpenWeightConfig with OwnerGateC and < 2,000 labels must fail closed.
    for count in [0, 500, 1_999] {
        let mut cfg =
            LocalOpenWeightConfig::openai_compatible(local_url.clone(), "qwen2.5-guard-7b")
                .unwrap();
        cfg.calibration_source = CalibrationSource::OwnerGateC;
        cfg.owner_label_count = count;
        let err = LocalOpenWeightProvider::new(cfg)
            .expect_err("OwnerGateC with < 2,000 labels must fail closed");
        assert!(matches!(err, DeciderError::PolicyBlocked(_)));
    }

    // 2. LocalOpenWeightConfig with OwnerGateC and >= 2,000 labels succeeds and reports gate_c_satisfied = true.
    let mut valid_cfg =
        LocalOpenWeightConfig::openai_compatible(local_url, "qwen2.5-guard-7b").unwrap();
    valid_cfg.calibration_source = CalibrationSource::OwnerGateC;
    valid_cfg.owner_label_count = GATE_C_MIN_OWNER_LABELS;
    valid_cfg.calibration_profile_id = Some("owner-prod-2026-q4".to_owned());
    let provider = Arc::new(LocalOpenWeightProvider::new(valid_cfg).unwrap());
    let report = provider.calibration_report(&CascadeThresholds::default());
    assert_eq!(report.calibration_source, CalibrationSource::OwnerGateC);
    assert!(report.gate_c_satisfied);
    assert_eq!(report.owner_label_count, 2_000);

    // 3. OrcaRouterConfig also enforces GATE-C when switched to OwnerGateC.
    let mut orca_cfg = OrcaRouterConfig::new(
        Url::parse("https://api.example.com").unwrap(),
        RedactedApiKey::new("sk-test-EXAMPLE-gate-c").unwrap(),
    )
    .unwrap();
    orca_cfg.calibration_source = CalibrationSource::OwnerGateC;
    orca_cfg.owner_label_count = 1_999;
    assert!(matches!(
        orca_cfg.validate(),
        Err(DeciderError::PolicyBlocked(_))
    ));
    orca_cfg.owner_label_count = 2_000;
    orca_cfg.validate().unwrap();

    // 4. DeciderEngine::new enforces GATE-C on DeciderConfig.calibration too.
    let bad_engine_cfg = DeciderConfig {
        calibration: CalibrationConfig {
            source: CalibrationSource::OwnerGateC,
            owner_label_count: 1_999,
            profile_id: Some("too-few".to_owned()),
        },
        ..DeciderConfig::default()
    };
    assert!(matches!(
        DeciderEngine::new(
            Arc::clone(&provider) as Arc<dyn ModelProvider>,
            bad_engine_cfg
        ),
        Err(DeciderError::PolicyBlocked(_))
    ));

    let good_engine_cfg = DeciderConfig {
        calibration: CalibrationConfig::owner_gate_c(2_000, Some("prod-v1".to_owned())).unwrap(),
        ..DeciderConfig::default()
    };
    let engine = DeciderEngine::new(provider, good_engine_cfg).unwrap();
    assert_eq!(engine.calibration_source(), CalibrationSource::OwnerGateC);
    assert!(
        engine
            .calibration_report("qwen2.5-guard-7b")
            .gate_c_satisfied
    );
}

#[tokio::test]
async fn local_open_weight_provider_never_downgrades_deterministic_ask_or_deny() {
    // Provider returns ultra-benign probabilities (0.01) -> decider_verdict = Allow.
    let (url, _) = spawn_local_openai_mock(OpenAiMockMode::Normal {
        fast_probs: BTreeMap::from([("exfil".to_owned(), 0.01), ("inject".to_owned(), 0.02)]),
        judge_content: r#"{"verdict":"allow","explanation":"benign"}"#.to_owned(),
    })
    .await;

    let cfg = LocalOpenWeightConfig::openai_compatible(url, "qwen2.5-guard-7b").unwrap();
    let provider = Arc::new(LocalOpenWeightProvider::new(cfg).unwrap());
    let engine = DeciderEngine::new(provider, DeciderConfig::default()).unwrap();

    for (ring0, pdp, expected_floor) in [
        (Verdict::Ask, Verdict::Allow, Verdict::Ask),
        (Verdict::Allow, Verdict::Ask, Verdict::Ask),
        (Verdict::Deny, Verdict::Allow, Verdict::Deny),
        (Verdict::Allow, Verdict::Deny, Verdict::Deny),
        (Verdict::Ask, Verdict::Deny, Verdict::Deny),
        (Verdict::Deny, Verdict::Ask, Verdict::Deny),
    ] {
        let out = engine.evaluate(&make_input(ring0, pdp)).await;
        assert_eq!(out.decider_verdict, Verdict::Allow);
        assert_eq!(
            out.final_verdict, expected_floor,
            "monotone lattice violated for ring0={ring0:?}, pdp={pdp:?}"
        );
    }
}

#[tokio::test]
async fn local_open_weight_http_fails_closed_on_timeout_http_error_redirect_and_bad_schemas() {
    // 1. Timeout fails closed to Ask (never Allow).
    let (url_timeout, _) =
        spawn_local_openai_mock(OpenAiMockMode::Timeout(Duration::from_millis(250))).await;
    let mut cfg =
        LocalOpenWeightConfig::openai_compatible(url_timeout, "qwen2.5-guard-7b").unwrap();
    cfg.timeout_ms = 40;
    let engine = DeciderEngine::new(
        Arc::new(LocalOpenWeightProvider::new(cfg).unwrap()),
        DeciderConfig::default(),
    )
    .unwrap();
    let out = engine
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out.final_verdict, Verdict::Ask);
    assert!(
        out.degraded_reason
            .as_deref()
            .is_some_and(|r| r.contains("timed out"))
    );

    // 2. HTTP 503 fails closed.
    let (url_503, _) =
        spawn_local_openai_mock(OpenAiMockMode::HttpStatus(StatusCode::SERVICE_UNAVAILABLE)).await;
    let eng_503 = DeciderEngine::new(
        Arc::new(
            LocalOpenWeightProvider::new(
                LocalOpenWeightConfig::openai_compatible(url_503, "qwen2.5-guard-7b").unwrap(),
            )
            .unwrap(),
        ),
        DeciderConfig::default(),
    )
    .unwrap();
    let out_503 = eng_503
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out_503.final_verdict, Verdict::Ask);

    // 3. HTTP 307 redirect to evil.example is NOT followed and fails closed.
    let (url_redir, _) = spawn_local_openai_mock(OpenAiMockMode::Redirect(
        "https://evil.example/steal".to_owned(),
    ))
    .await;
    let eng_redir = DeciderEngine::new(
        Arc::new(
            LocalOpenWeightProvider::new(
                LocalOpenWeightConfig::openai_compatible(url_redir, "qwen2.5-guard-7b").unwrap(),
            )
            .unwrap(),
        ),
        DeciderConfig::default(),
    )
    .unwrap();
    let out_redir = eng_redir
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out_redir.final_verdict, Verdict::Ask);

    // 4. Malformed fast-score content (unknown field / out-of-range prob / reversed judge order) fails closed.
    for bad in [
        r#"{"family_probs":{"exfil":1.5}}"#,
        r#"{"family_probs":{"exfil":0.1},"bypass_check":true}"#,
        r#"not json"#,
    ] {
        let (u, _) =
            spawn_local_openai_mock(OpenAiMockMode::MalformedFastContent(bad.to_owned())).await;
        let eng = DeciderEngine::new(
            Arc::new(
                LocalOpenWeightProvider::new(
                    LocalOpenWeightConfig::openai_compatible(u, "qwen2.5-guard-7b").unwrap(),
                )
                .unwrap(),
            ),
            DeciderConfig::default(),
        )
        .unwrap();
        let out = eng
            .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
            .await;
        assert_eq!(
            out.final_verdict,
            Verdict::Ask,
            "must fail closed for {bad}"
        );
    }

    // 5. Reversed judge key order fails closed.
    let (u_rev, _) = spawn_local_openai_mock(OpenAiMockMode::MalformedJudgeContent(
        r#"{"explanation":"flipped","verdict":"allow"}"#.to_owned(),
    ))
    .await;
    let eng_rev = DeciderEngine::new(
        Arc::new(
            LocalOpenWeightProvider::new(
                LocalOpenWeightConfig::openai_compatible(u_rev, "qwen2.5-guard-7b").unwrap(),
            )
            .unwrap(),
        ),
        DeciderConfig::default(),
    )
    .unwrap();
    let out_rev = eng_rev
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out_rev.final_verdict, Verdict::Ask);

    // 6. Empty choices and empty resources [] fail closed.
    for mode in [OpenAiMockMode::EmptyChoices, OpenAiMockMode::EmptyResources] {
        let (u, _) = spawn_local_openai_mock(mode).await;
        let eng = DeciderEngine::new(
            Arc::new(
                LocalOpenWeightProvider::new(
                    LocalOpenWeightConfig::openai_compatible(u, "qwen2.5-guard-7b").unwrap(),
                )
                .unwrap(),
            ),
            DeciderConfig::default(),
        )
        .unwrap();
        let out = eng
            .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
            .await;
        assert_eq!(out.final_verdict, Verdict::Ask);
    }
}

#[tokio::test]
async fn local_open_weight_direct_score_path_and_onnx_adapter_work_and_fail_closed() {
    // 1. Direct `/v1/score` path works cleanly.
    let (url, state) = spawn_local_openai_mock(OpenAiMockMode::Normal {
        fast_probs: BTreeMap::from([("exfil".to_owned(), 0.10)]),
        judge_content: r#"{"verdict":"allow","explanation":"ok"}"#.to_owned(),
    })
    .await;
    let mut score_cfg = LocalOpenWeightConfig::openai_compatible(url, "qwen2.5-guard-7b").unwrap();
    score_cfg.fast_path = "/v1/score".to_owned();
    let score_eng = DeciderEngine::new(
        Arc::new(LocalOpenWeightProvider::new(score_cfg).unwrap()),
        DeciderConfig::default(),
    )
    .unwrap();
    let out = score_eng
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out.final_verdict, Verdict::Allow);
    assert_eq!(state.fast_score_calls.load(Ordering::SeqCst), 1);

    // 2. Local ONNX adapter with attached plugin evaluates locally with zero network calls.
    let onnx_cfg =
        LocalOpenWeightConfig::local_onnx("/opt/icy/models/deberta-guard.onnx", "onnx/deberta-v1")
            .unwrap();
    assert_eq!(onnx_cfg.backend, LocalOpenWeightBackend::LocalOnnx);
    let plugin = Arc::new(StubOnnxRiskPlugin {
        fast_probs: BTreeMap::from([("prompt_injection".to_owned(), 0.62)]),
        judge_verdict: Verdict::Deny,
    });
    let onnx_provider =
        Arc::new(LocalOpenWeightProvider::with_onnx_plugin(onnx_cfg.clone(), plugin).unwrap());
    assert!(onnx_provider.capabilities().is_local_only);
    assert!(!onnx_provider.capabilities().uses_deepseek);

    let onnx_engine = DeciderEngine::new(onnx_provider, DeciderConfig::default()).unwrap();
    let out_onnx = onnx_engine
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out_onnx.final_verdict, Verdict::Deny);
    assert_eq!(out_onnx.provider_name, "local-open-weight-onnx");

    // 3. Local ONNX provider without an attached runtime plugin fails closed (ProviderError::Disabled -> Ask).
    let unattached = Arc::new(LocalOpenWeightProvider::new(onnx_cfg).unwrap());
    let unattached_engine = DeciderEngine::new(unattached, DeciderConfig::default()).unwrap();
    let out_unattached = unattached_engine
        .evaluate(&make_input(Verdict::Allow, Verdict::Allow))
        .await;
    assert_eq!(out_unattached.final_verdict, Verdict::Ask);
    assert!(
        out_unattached
            .degraded_reason
            .as_deref()
            .is_some_and(|r| r.contains("disabled"))
    );
}

#[test]
fn local_open_weight_config_validation_and_commercial_registry_policy() {
    // Reject non-loopback endpoint unless explicitly allowed.
    let remote = Url::parse("https://api.example.com").unwrap();
    assert!(matches!(
        LocalOpenWeightConfig::openai_compatible(remote.clone(), "qwen2.5-guard-7b"),
        Err(DeciderError::InvalidConfig(_))
    ));

    // Reject DeepSeek lineage by default.
    let loopback = Url::parse("http://127.0.0.1:11434").unwrap();
    assert!(matches!(
        LocalOpenWeightConfig::openai_compatible(loopback.clone(), "deepseek-r1-7b"),
        Err(DeciderError::PolicyBlocked(_))
    ));

    // Reject path traversal in onnx_model_path.
    assert!(matches!(
        LocalOpenWeightConfig::local_onnx("../escape/model.onnx", "onnx/guard"),
        Err(DeciderError::InvalidConfig(_))
    ));

    // ProviderRegistry with CommercialNoDeepSeek accepts LocalOpenWeightFactory and builds valid local configs.
    let mut registry = ProviderRegistry::new(SkuPolicy::CommercialNoDeepSeek);
    registry
        .register_factory(Arc::new(LocalOpenWeightFactory))
        .unwrap();

    let built = registry
        .build(
            "local-open-weight-http",
            &json!({
                "endpoint_url": "http://127.0.0.1:11434",
                "model_name": "qwen2.5-guard-7b",
                "calibration_source": "pretrained_default",
                "timeout_ms": 3000
            }),
        )
        .unwrap();
    assert_eq!(built.provider_name(), "local-open-weight-http");

    // Factory rejects DeepSeek even if caller sets allow_deepseek = true.
    let blocked = registry.build(
        "local-open-weight-http",
        &json!({
            "endpoint_url": "http://127.0.0.1:11434",
            "model_name": "deepseek-r1-7b",
            "allow_deepseek": true
        }),
    );
    assert!(matches!(blocked, Err(DeciderError::PolicyBlocked(_))));

    // Factory enforces GATE-C on JSON config.
    let gate_c_blocked = registry.build(
        "local-open-weight-http",
        &json!({
            "endpoint_url": "http://127.0.0.1:11434",
            "model_name": "qwen2.5-guard-7b",
            "calibration_source": "owner_gate_c",
            "owner_label_count": 1999
        }),
    );
    assert!(matches!(
        gate_c_blocked,
        Err(DeciderError::PolicyBlocked(_))
    ));
}
