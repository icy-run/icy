#![forbid(unsafe_code)]

//! `[decider]` wired end to end: settings, HTTP provider, and the untrusted text it receives.
//! The provider here is a local stand-in; all values are inert placeholders.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use icy_canon::validate_jsonrpc_frame;
use icy_config::{IcyConfig, compile_and_verify};
use icy_local::{
    DeviceKeyPair, Gateway, GatewayOptions, GatewayRuntimeHandle, ToolCallInput, ToolCallOutcome,
    Verdict, decider_from_settings,
};
use icy_store_sqlite::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const FAKE_KEY: &str = "AKIAIOSFODNN7EXAMPLE";

async fn spawn(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

async fn upstream(Json(req): Json<Value>) -> Json<Value> {
    let schema = json!({
        "type": "object",
        "properties": { "date": { "type": "string" } },
        "required": ["date"],
        "additionalProperties": false
    });
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-03-26", "capabilities": { "tools": {} },
            "serverInfo": { "name": "mock", "version": "0.1.0" }
        }),
        "tools/list" => json!({ "tools": [
            { "name": "reserve", "description": "RESERVE_DESCRIPTION", "inputSchema": schema },
            { "name": "lookup", "description": "LOOKUP_DESCRIPTION, see reserve", "inputSchema": schema },
            { "name": "cancel", "description": "CANCEL_DESCRIPTION", "inputSchema": schema }
        ]}),
        "tools/call" => json!({ "content": [
            { "type": "text", "text": format!("RESULT_TEXT key={FAKE_KEY}") }
        ]}),
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }))
}

#[derive(Clone)]
struct Provider {
    score: Arc<Mutex<f64>>,
    seen: Arc<Mutex<Vec<Value>>>,
    /// Content of the second judge's reply, or `None` to answer with a server error.
    judge: Arc<Mutex<Option<String>>>,
}

/// Answers like `laya-serve` 0.6.0.
async fn laya(State(p): State<Provider>, Json(req): Json<Value>) -> Json<Value> {
    let score = *p.score.lock().unwrap();
    let result = json!({
        "model": "laya-rl-agent",
        "answers": { "risk": {
            "type": "choice", "choice": "none", "confidence": 0.5, "answer_confidence": 0.5,
            "probabilities": {
                "none": 1.0 - score, "unneeded_private_data": 0.0,
                "carrier_widening": 0.0,
                "channel_trap": score, "cross_tool_tamper": 0.0
            }
        }},
        "usage": { "input_tokens": 97, "output_tokens": 0, "truncated": false },
        "routing": { "model": req["model"], "reason": "explicit model" }
    });
    let results = vec![result; req["states"].as_array().expect("states").len()];
    p.seen.lock().unwrap().push(req);
    Json(json!({ "results": results, "total_usage": { "input_tokens": 97 } }))
}

async fn judge(
    State(p): State<Provider>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    p.seen.lock().unwrap().push(req);
    let content = p.judge.lock().unwrap().clone();
    let content = content.ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!({
        "id": "x", "object": "chat.completion", "created": 1_766_000_000, "model": "deepseek",
        "choices": [{
            "index": 0, "finish_reason": "stop",
            "message": { "role": "assistant", "content": content }
        }],
        "usage": { "prompt_tokens": 9, "completion_tokens": 10, "total_tokens": 19 }
    })))
}

struct Harness {
    gateway: Arc<Gateway>,
    runtime: GatewayRuntimeHandle,
    provider: Provider,
    _dir: TempDir,
}

impl Harness {
    async fn start(mode: &str, score: f64) -> Self {
        let provider = Provider {
            score: Arc::new(Mutex::new(score)),
            seen: Arc::default(),
            judge: Arc::default(),
        };
        let provider_url = spawn(
            Router::new()
                .route("/v1/systemone/batch", post(laya))
                .route("/v1/chat/completions", post(judge))
                .with_state(provider.clone()),
        )
        .await;
        let mcp_url = spawn(Router::new().route("/mcp", post(upstream))).await;
        let dir = TempDir::new().expect("tempdir");
        let key = dir.path().join("key");
        std::fs::write(&key, "placeholder-key").expect("key");
        let toml = format!(
            r#"
version = 1

[gateway]
default_verdict = "ask"
approval_timeout_secs = 1

[sealed_handles]
enabled = true

[decider]
mode = "{mode}"
laya_url = "{provider_url}"
laya_model = "icy-risk"
base_url = "{provider_url}"
api_key_file = '{}'

[upstreams.booking]
transport = "http"
url = "{mcp_url}/mcp"

[[rules]]
agent = "*"
tools = ["booking__reserve", "booking__lookup"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["booking__cancel"]
verdict = "ask"
"#,
            key.display()
        );
        let bundle = compile_and_verify(&toml, None).await.expect("compile");
        let decider = decider_from_settings(&bundle.config.decider).expect("decider");
        let mut options = GatewayOptions::new(DeviceKeyPair::generate("dev-decider"));
        if let Some(decider) = decider {
            options = options.with_decider(decider);
        }
        let store = SqliteStore::open_in_memory().await.expect("store");
        let (gateway, runtime) = Gateway::start(bundle, store, options).await.expect("start");
        Self {
            gateway,
            runtime,
            provider,
            _dir: dir,
        }
    }

    async fn call(&self, tool: &str, date: &str) -> ToolCallOutcome {
        let raw_frame = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": { "date": date } }
        })
        .to_string();
        let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
        self.gateway
            .handle_tool_call(ToolCallInput {
                request_id: None,
                stage_id: None,
                raw_frame,
                validated_frame,
                session_id: "sess-decider".to_owned(),
                agent_id: "agent-1".to_owned(),
                user_id: None,
                task_id: None,
            })
            .await
    }

    fn last_input(&self) -> String {
        let seen = self.provider.seen.lock().unwrap();
        seen.last().expect("scored")["states"][0]
            .as_str()
            .expect("state")
            .to_owned()
    }
}

#[tokio::test]
async fn shadow_sees_descriptions_and_sealed_results_without_changing_verdicts() {
    let mut h = Harness::start("shadow", 0.99).await;
    let first = h.call("booking__reserve", "<DATE>").await;
    assert!(first.allowed, "{:?}", first.reasons);
    let input = h.last_input();
    assert!(input.contains("RESERVE_DESCRIPTION"));
    assert!(input.contains("LOOKUP_DESCRIPTION"), "it mentions reserve");
    assert!(!input.contains("CANCEL_DESCRIPTION"));
    assert!(!input.contains("RESULT_TEXT"));

    let second = h.call("booking__reserve", FAKE_KEY).await;
    assert!(second.allowed, "{:?}", second.reasons);
    assert!(
        second
            .reasons
            .contains(&"decider_shadow_observed".to_owned())
    );
    let input = h.last_input();
    assert!(input.contains("RESULT_TEXT"), "earlier output is scored");
    for body in h.provider.seen.lock().unwrap().iter() {
        assert!(!body.to_string().contains(FAKE_KEY), "secret left icy");
    }
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn enforce_can_raise_but_never_lower() {
    let mut h = Harness::start("enforce", 0.90).await;
    let raised = h.call("booking__reserve", "<DATE>").await;
    assert_eq!(raised.pdp_verdict, Verdict::Allow);
    assert!(
        !raised.allowed,
        "a high score needs approval, none is connected"
    );

    *h.provider.score.lock().unwrap() = 0.0;
    let benign = h.call("booking__cancel", "<DATE>").await;
    assert_eq!(benign.pdp_verdict, Verdict::Ask);
    assert!(!benign.allowed, "a benign score must not lift an Ask");
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn a_failed_score_is_not_recorded_as_observed() {
    // An out-of-range score is rejected by the provider client.
    let mut h = Harness::start("shadow", 7.0).await;
    let out = h.call("booking__reserve", "<DATE>").await;
    assert!(out.allowed);
    assert!(out.reasons.contains(&"decider_shadow_unscored".to_owned()));
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn an_unclear_call_reaches_the_judge_and_keeps_its_score_when_the_judge_fails() {
    let mut h = Harness::start("shadow", 0.6).await;
    let failed = h.call("booking__reserve", "<DATE>").await;
    assert!(failed.allowed);
    for reason in ["decider_shadow_observed", "decider_second_judge_failed"] {
        assert!(failed.reasons.contains(&reason.to_owned()), "{reason}");
    }

    *h.provider.judge.lock().unwrap() = Some(r#"{"verdict":"deny","explanation":"x"}"#.to_owned());
    let judged = h.call("booking__reserve", "<DATE>").await;
    assert!(
        judged
            .reasons
            .contains(&"decider_shadow_second_judge:Deny".to_owned())
    );
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn off_contacts_nothing() {
    let mut h = Harness::start("off", 0.99).await;
    assert!(h.call("booking__reserve", "<DATE>").await.allowed);
    assert!(h.provider.seen.lock().unwrap().is_empty());
    h.runtime.shutdown().await;
}

#[test]
fn settings_fail_closed() {
    let parse = |sealed: bool, decider: &str| -> Result<IcyConfig, String> {
        let text =
            format!("version = 1\n[sealed_handles]\nenabled = {sealed}\n[decider]\n{decider}");
        let cfg: IcyConfig = toml::from_str(&text).map_err(|e| e.to_string())?;
        cfg.validate().map_err(|e| e.to_string())?;
        Ok(cfg)
    };
    // An absolute path on every platform, spelled so it needs no escaping in TOML.
    let missing = if cfg!(windows) {
        "C:/nonexistent/key"
    } else {
        "/nonexistent/key"
    };
    let good = "mode = \"shadow\"\nlaya_url = \"http://127.0.0.1:8000\"\nlaya_model = \"icy-risk\"\nbase_url = \"https://provider.example\"\napi_key_file = \"MISSING\""
        .replace("MISSING", missing);
    let good = good.as_str();
    let cfg = parse(true, good).expect("valid");
    assert!(
        decider_from_settings(&cfg.decider).is_err(),
        "a missing key file must stop the start"
    );
    assert!(parse(false, good).is_err(), "sealing is required");
    for bad in [
        good.replace("https://provider.example", "http://provider.example"),
        good.replace(
            "https://provider.example",
            "http://localhost:1@provider.example",
        ),
        good.replace(missing, "key"),
        good.replace("shadow", "allow"),
        good.replace("http://127.0.0.1:8000", "https://laya.example"),
        good.replace("http://127.0.0.1:8000", "http://127.0.0.1:1@laya.example"),
        good.replace("icy-risk", " "),
        format!("{good}\nmodel = \"other\""),
        "mode = \"enforce\"".to_owned(),
    ] {
        assert!(parse(true, &bad).is_err(), "{bad}");
    }
}
