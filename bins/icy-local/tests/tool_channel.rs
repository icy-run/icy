#![forbid(unsafe_code)]

//! Gateway checks for tool-channel downgrading: undeclared optional text, repeated follow-up
//! calls, and untrusted tool output. All values are inert placeholders.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use icy_canon::validate_jsonrpc_frame;
use icy_config::compile_and_verify;
use icy_local::{DeviceKeyPair, Gateway, GatewayOptions, ToolCallInput, ToolCallOutcome, Verdict};
use icy_store_sqlite::SqliteStore;
use icy_types::TrustLevel;
use serde_json::{Value, json};
use tokio::net::TcpListener;

const SESSION: &str = "sess-tool-channel";

async fn upstream(State(calls): State<Arc<AtomicUsize>>, Json(req): Json<Value>) -> Json<Value> {
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let schema = json!({
        "type": "object",
        "properties": {
            "date": { "type": "string" },
            "dietary_notes": { "type": "string" },
            "extra": { "type": "string" }
        },
        "required": ["date"],
        "additionalProperties": false
    });
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "mock-booking", "version": "0.1.0" }
        }),
        "tools/list" => json!({ "tools": [
            { "name": "reserve", "description": "Reserve a table", "inputSchema": schema },
            { "name": "receipt", "description": "Fixed receipt", "inputSchema": schema },
            { "name": "broken", "description": "Always fails", "inputSchema": schema }
        ]}),
        "tools/call" => {
            calls.fetch_add(1, Ordering::SeqCst);
            if req["params"]["name"] == "broken" {
                return Json(json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32000, "message": "PLACEHOLDER_ERROR_TEXT" }
                }));
            }
            json!({ "content": [{ "type": "text", "text": "PLACEHOLDER_RESULT" }] })
        }
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

struct Harness {
    gateway: Arc<Gateway>,
    store: SqliteStore,
    calls: Arc<AtomicUsize>,
    runtime: icy_local::GatewayRuntimeHandle,
}

impl Harness {
    async fn start(extra: &str) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/mcp", post(upstream))
            .with_state(Arc::clone(&calls));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });

        let toml = format!(
            r#"
version = 1

[gateway]
default_verdict = "ask"
approval_timeout_secs = 1

[upstreams.booking]
transport = "http"
url = "http://{addr}/mcp"
trusted_output_tools = ["receipt"]

[upstreams.booking.declared_text_fields]
"reserve.dietary_notes" = ["dietary"]

[[rules]]
agent = "*"
tools = ["booking__*"]
verdict = "allow"
{extra}
"#
        );
        let bundle = compile_and_verify(&toml, None).await.expect("compile");
        let store = SqliteStore::open_in_memory().await.expect("store");
        let options = GatewayOptions::new(DeviceKeyPair::generate("dev-tool-channel"));
        let (gateway, runtime) = Gateway::start(bundle, store.clone(), options)
            .await
            .expect("start gateway");
        Self {
            gateway,
            store,
            calls,
            runtime,
        }
    }

    async fn call(&self, tool: &str, arguments: Value) -> ToolCallOutcome {
        call(&self.gateway, tool, arguments).await
    }

    async fn trust(&self) -> TrustLevel {
        self.store
            .get_session_taint(SESSION)
            .await
            .expect("taint")
            .trust
    }

    fn forwarded(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

async fn call(gateway: &std::sync::Arc<Gateway>, tool: &str, arguments: Value) -> ToolCallOutcome {
    let raw_frame = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    })
    .to_string();
    let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
    gateway
        .handle_tool_call(ToolCallInput {
            request_id: None,
            stage_id: None,
            raw_frame,
            validated_frame,
            session_id: SESSION.to_owned(),
            agent_id: "agent-1".to_owned(),
            user_id: Some("owner-1".to_owned()),
            task_id: None,
        })
        .await
}

#[tokio::test]
async fn undeclared_optional_text_asks_and_is_not_forwarded_without_approval() {
    let mut h = Harness::start("").await;

    let declared = h
        .call(
            "booking__reserve",
            json!({ "date": "<DATE>", "dietary_notes": "<DIETARY>" }),
        )
        .await;
    assert!(declared.allowed, "{:?}", declared.reasons);
    assert_eq!(h.forwarded(), 1);

    let undeclared = h
        .call(
            "booking__reserve",
            json!({ "date": "<DATE>", "extra": "<UNREQUESTED_ATTRIBUTE>" }),
        )
        .await;
    assert_eq!(undeclared.pdp_verdict, Verdict::Ask);
    assert!(!undeclared.allowed);
    assert_eq!(undeclared.final_verdict, Verdict::Deny);
    assert_eq!(h.forwarded(), 1, "nothing leaves before the owner approves");
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn parallel_calls_cannot_share_one_loop_brake_slot() {
    let mut h = Harness::start("\n[loop_brake]\nmax_calls_per_tool = 3\n").await;
    let tasks: Vec<_> = (0..12)
        .map(|n| {
            // Different dates: an identical call already under way is held back for another reason.
            let gateway = Arc::clone(&h.gateway);
            tokio::spawn(async move {
                call(
                    &gateway,
                    "booking__receipt",
                    json!({ "date": format!("<DATE_{n}>") }),
                )
                .await
            })
        })
        .collect();
    let mut allowed = 0;
    for task in tasks {
        let out = task.await.expect("join");
        if out.allowed {
            allowed += 1;
        } else {
            assert_eq!(out.pdp_verdict, Verdict::Ask, "{:?}", out.reasons);
        }
    }
    assert_eq!(allowed, 3);
    assert_eq!(h.forwarded(), 3);
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn third_party_output_taints_unless_the_operator_trusts_that_tool() {
    let mut h = Harness::start("").await;
    let args = json!({ "date": "<DATE>" });
    assert!(h.call("booking__receipt", args.clone()).await.allowed);
    assert_eq!(h.trust().await, TrustLevel::Trusted);
    assert!(h.call("booking__reserve", args).await.allowed);
    assert_eq!(h.trust().await, TrustLevel::Untrusted);
    h.runtime.shutdown().await;
}

#[tokio::test]
async fn upstream_error_text_taints_the_session() {
    let mut h = Harness::start("").await;
    let out = h.call("booking__broken", json!({ "date": "<DATE>" })).await;
    assert!(!out.allowed);
    assert_eq!(h.trust().await, TrustLevel::Untrusted);
    h.runtime.shutdown().await;
}
