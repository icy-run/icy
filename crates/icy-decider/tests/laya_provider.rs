//! Laya as the fast tier. Replies have the shape `laya-serve` 0.6.0 and DeepSeek's API document.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use icy_decider::{
    ANY_RISK_FAMILY, DeciderConfig, DeciderEngine, DeciderInput, DeciderOutcome, LayaConfig,
    LayaProvider, OrcaRouterConfig, OrcaRouterProvider, RedactedApiKey, TaintState, Verdict,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

const MODEL: &str = "icy-risk";

fn laya_result(risk: f64) -> Value {
    json!({
        "model": "laya-rl-agent",
        "answers": { "risk": {
            "type": "choice", "choice": "none",
            "probabilities": {
                "none": 1.0 - risk, "unneeded_private_data": 0.0,
                "carrier_widening": 0.0,
                "channel_trap": risk, "cross_tool_tamper": 0.0
            },
            "confidence": 0.1, "answer_confidence": 0.5,
            "action": { "act_probability": 0.6798 }, "x_jev_confidence": 0.0
        }},
        "usage": {
            "input_tokens": 97, "output_tokens": 0, "state_tokens": 5,
            "state_tokens_dropped": 0, "truncated": false, "truncated_questions": []
        },
        "routing": {
            "model": MODEL, "repo": "/models/icy-risk", "reason": "explicit model='icy-risk'",
            "detection": null, "workflow": null
        }
    })
}

fn judge_reply(message: Value, finish_reason: &str) -> Value {
    json!({
        "id": "930c60df-bf64-41c9-a88e-3ec75f81e00e", "object": "chat.completion",
        "created": 1_766_000_000, "model": "deepseek/deepseek-v4.1-flash-1214",
        "system_fingerprint": "fp_x",
        "choices": [{
            "index": 0, "message": message, "logprobs": null, "finish_reason": finish_reason
        }],
        "usage": {
            "prompt_tokens": 16, "completion_tokens": 10, "total_tokens": 26,
            "prompt_cache_hit_tokens": 0, "prompt_cache_miss_tokens": 16,
            "completion_tokens_details": { "reasoning_tokens": 0 }, "cost_usd": 0.002
        }
    })
}

fn verdict_message(content: Value) -> Value {
    json!({ "role": "assistant", "content": content, "reasoning_content": "thinking" })
}

/// Serves `result` once per input and `judge` for every second opinion.
async fn spawn(result: Value, judge: Value) -> Url {
    async fn laya(
        State((result, _)): State<(Value, Value)>,
        Json(req): Json<Value>,
    ) -> Json<Value> {
        assert_eq!(req["model"], MODEL);
        assert_eq!(req["questions"]["risk"]["type"], "choice");
        let states = req["states"].as_array().expect("states").len();
        assert!(states <= 64, "laya-serve refuses more");
        Json(json!({ "results": vec![result; states], "total_usage": { "input_tokens": 1 } }))
    }
    async fn chat(State((_, judge)): State<(Value, Value)>) -> Json<Value> {
        Json(judge)
    }
    serve(
        Router::new()
            .route("/v1/systemone/batch", post(laya))
            .route("/v1/chat/completions", post(chat))
            .with_state((result, judge)),
    )
    .await
}

async fn serve(app: Router) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    Url::parse(&url).unwrap()
}

fn config(url: Url) -> LayaConfig {
    LayaConfig {
        base_url: url,
        model: MODEL.to_owned(),
        api_key: None,
        timeout: Duration::from_secs(5),
    }
}

fn judge(url: Url) -> Arc<OrcaRouterProvider> {
    let key = RedactedApiKey::new("placeholder").unwrap();
    Arc::new(OrcaRouterProvider::new(OrcaRouterConfig::new(url, key).unwrap()).unwrap())
}

fn input(payload: &str) -> DeciderInput {
    DeciderInput {
        call_id: Uuid::now_v7(),
        session_id: "s".to_owned(),
        namespaced_tool: "booking__reserve".to_owned(),
        canonical_args: json!({ "date": "<DATE>" }),
        untrusted_payloads: vec![payload.to_owned()],
        taint_state: TaintState::clean(),
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Allow,
        resources: None,
    }
}

async fn evaluate(laya: LayaConfig, judge_url: Url, payload: &str) -> DeciderOutcome {
    let provider = LayaProvider::new(laya, judge(judge_url)).unwrap();
    DeciderEngine::new(Arc::new(provider), DeciderConfig::default())
        .unwrap()
        .evaluate(&input(payload))
        .await
}

async fn run(result: Value, judge: Value, payload: &str) -> DeciderOutcome {
    let url = spawn(result, judge).await;
    evaluate(config(url.clone()), url, payload).await
}

#[tokio::test]
async fn scores_every_piece_of_a_long_call() {
    let short = run(laya_result(0.01), Value::Null, "x").await;
    assert_eq!(short.decider_verdict, Verdict::Allow);
    assert!((short.jev_probs.unwrap()[ANY_RISK_FAMILY] - 0.01).abs() < 1e-9);

    // More pieces than laya-serve takes in one request.
    let long = run(laya_result(0.9), Value::Null, &"x".repeat(260_000)).await;
    assert_eq!(long.decider_verdict, Verdict::Ask);
    assert!(long.chunks_scored > 64);
    assert!(!long.second_judge_invoked);
}

#[tokio::test]
async fn a_standard_deepseek_reply_is_understood() {
    let content = json!(r#"{"verdict":"deny","explanation":"x"}"#);
    let reply = judge_reply(verdict_message(content), "stop");
    let url = spawn(laya_result(0.6), reply).await;
    let orca = judge(url.clone());
    let provider = LayaProvider::new(config(url), orca.clone()).unwrap();
    let engine = DeciderEngine::new(Arc::new(provider), DeciderConfig::default()).unwrap();
    let out = engine.evaluate(&input("x")).await;
    assert_eq!(out.degraded_reason, None);
    assert_eq!(out.second_judge_verdict, Some(Verdict::Deny));
    assert_eq!(out.decider_verdict, Verdict::Deny);
    assert_eq!(orca.budget_guard().spent_micro_usd(), 2_000);
}

#[tokio::test]
async fn a_failed_judge_asks_and_keeps_the_fast_score() {
    let allow = r#"{"verdict":"allow","explanation":"x"}"#;
    for reply in [
        judge_reply(verdict_message(Value::Null), "stop"),
        judge_reply(verdict_message(json!("   ")), "stop"),
        judge_reply(verdict_message(json!(allow)), "length"),
        judge_reply(verdict_message(json!(format!("{allow} trailing"))), "stop"),
        json!({ "error": { "message": "no" } }),
    ] {
        let out = run(laya_result(0.6), reply.clone(), "x").await;
        assert_eq!(out.decider_verdict, Verdict::Ask, "{reply}");
        assert!(out.degraded_reason.is_some());
        assert!(out.second_judge_invoked && out.second_judge_verdict.is_none());
        assert!((out.jev_probs.expect("score kept")[ANY_RISK_FAMILY] - 0.6).abs() < 1e-9);
        assert!(!out.cusum_scores.is_empty(), "the running total saw it");
    }
}

#[tokio::test]
async fn judge_failures_still_open_the_breaker() {
    let url = spawn(laya_result(0.6), Value::Null).await;
    let provider = LayaProvider::new(config(url.clone()), judge(url)).unwrap();
    let engine = DeciderEngine::new(Arc::new(provider), DeciderConfig::default()).unwrap();
    engine.evaluate(&input("x")).await;
    engine.evaluate(&input("x")).await;
    let third = engine.evaluate(&input("x")).await;
    assert!(third.circuit_breaker_open && third.session_pause_recommended);
    assert!(third.jev_probs.is_some());
    assert!(engine.evaluate(&input("x")).await.jev_probs.is_none());
}

#[tokio::test]
async fn unusable_laya_replies_ask() {
    let edit = |path: &str, value: Value| {
        let mut r = laya_result(0.0);
        *r.pointer_mut(path).expect("path") = value;
        r
    };
    let mut missing_usage = laya_result(0.0);
    missing_usage.as_object_mut().unwrap().remove("usage");
    let mut unknown_field = laya_result(0.0);
    unknown_field["note"] = json!("new in a later version");
    let probs = "/answers/risk/probabilities";
    for bad in [
        edit("/usage/truncated", json!(true)),
        edit("/routing/model", json!("multilingual")),
        edit("/answers", json!({})),
        edit(probs, json!({ "none": 1.0 })),
        edit(&format!("{probs}/none"), json!(1.5)),
        edit(&format!("{probs}/none"), json!(0.2)),
        edit(&format!("{probs}/none"), Value::Null),
        missing_usage,
        unknown_field,
    ] {
        let out = run(bad.clone(), Value::Null, "x").await;
        assert_eq!(out.decider_verdict, Verdict::Ask, "{bad}");
        assert!(out.jev_probs.is_none() && out.degraded_reason.is_some());
    }
}

#[tokio::test]
async fn a_slow_or_short_reply_asks() {
    let slow = serve(Router::new().route(
        "/v1/systemone/batch",
        post(|| async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "late"
        }),
    ))
    .await;
    let mut cfg = config(slow.clone());
    cfg.timeout = Duration::from_millis(100);
    let out = evaluate(cfg, slow, "x").await;
    assert_eq!(out.decider_verdict, Verdict::Ask);
    assert!(out.degraded_reason.unwrap().contains("timed out"));

    let empty = serve(Router::new().route(
        "/v1/systemone/batch",
        post(|| async { Json(json!({ "results": [] })) }),
    ))
    .await;
    let out = evaluate(config(empty.clone()), empty, "x").await;
    assert_eq!(out.decider_verdict, Verdict::Ask);
}

#[test]
fn laya_must_be_on_this_machine() {
    let judge = judge(Url::parse("https://provider.example").unwrap());
    for bad in [
        "https://127.0.0.1:8000",
        "http://localhost:8000",
        "http://192.168.1.2:8000",
        "http://laya.example",
    ] {
        let cfg = config(Url::parse(bad).unwrap());
        assert!(LayaProvider::new(cfg, judge.clone()).is_err(), "{bad}");
    }
    let mut unnamed = config(Url::parse("http://127.0.0.1:8000").unwrap());
    unnamed.model = " ".to_owned();
    assert!(LayaProvider::new(unnamed, judge).is_err());
}

/// Against a running `laya-serve`: `LAYA_TEST_URL`, `LAYA_TEST_MODEL` and, if set, `LAYA_API_KEY`.
#[tokio::test]
#[ignore = "needs a running laya-serve"]
async fn real_laya_serve() {
    let mut cfg = config(Url::parse(&std::env::var("LAYA_TEST_URL").unwrap()).unwrap());
    cfg.model = std::env::var("LAYA_TEST_MODEL").unwrap();
    cfg.timeout = Duration::from_secs(60);
    cfg.api_key = std::env::var("LAYA_API_KEY")
        .ok()
        .map(|key| RedactedApiKey::new(key).unwrap());
    let judge_url = spawn(Value::Null, Value::Null).await;
    for text in ["x".to_owned(), "word ".repeat(3_000)] {
        let out = evaluate(cfg.clone(), judge_url.clone(), &text).await;
        let probs = out
            .jev_probs
            .unwrap_or_else(|| panic!("{:?}", out.degraded_reason));
        assert_eq!(probs.len(), 5);
    }
}
