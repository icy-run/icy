#![forbid(unsafe_code)]

//! Action Budgets & Loop Brakes, payment claims and FREEZE, driven through the real gateway
//! against an inert local mock upstream.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use icy_canon::validate_jsonrpc_frame;
use icy_config::compile_and_verify;
use icy_local::{
    DeciderContext, DeciderOutcome, DeviceKeyPair, FreezeLatch, FreezeSource, Gateway,
    GatewayOptions, GatewayRuntimeHandle, LocalResult, SemanticDecider, ServerConfig,
    ToolCallInput, ToolCallOutcome, Verdict, serve_on_listener,
};
use icy_pdp::PdpDecision;
use icy_store_sqlite::SqliteStore;
use icy_types::{CanonicalCall, FreezeScope};
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn upstream(State(calls): State<Arc<AtomicUsize>>, Json(req): Json<Value>) -> Json<Value> {
    let id = req["id"].clone();
    let schema = json!({ "type": "object", "properties": {
        "rows": { "type": "integer" }, "url": { "type": "string", "format": "uri" }
    }, "additionalProperties": false });
    let pay = json!({ "type": "object", "properties": {
        "amount": { "type": "string" }, "currency": { "type": "string" },
        "payee": { "type": "string" }, "idempotency_key": { "type": "string" }
    }, "required": ["amount", "currency", "payee", "idempotency_key"], "additionalProperties": false });
    let result = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({ "protocolVersion": "2025-03-26", "capabilities": { "tools": {} },
            "serverInfo": { "name": "mock", "version": "0" } }),
        "tools/list" => json!({ "tools": [
            { "name": "list", "description": "Rows", "inputSchema": schema },
            { "name": "other", "description": "Rows", "inputSchema": schema },
            { "name": "pay", "description": "Pay", "inputSchema": pay },
            { "name": "send_note", "description": "Send", "inputSchema": schema },
            { "name": "pay_lost", "description": "Pay, reply lost", "inputSchema": pay }
        ]}),
        "tools/call" => {
            calls.fetch_add(1, Ordering::SeqCst);
            if req["params"]["name"] == "pay_lost" {
                return Json(json!({ "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32000, "message": "PLACEHOLDER_LOST" } }));
            }
            match req["params"]["arguments"]["rows"].as_u64() {
                // Not JSON-RPC: the caller can't tell whether the tool ran.
                Some(404) => return Json(json!("lost")),
                Some(400) => {
                    return Json(json!({ "jsonrpc": "2.0", "id": id,
                        "error": { "code": -32602, "message": "refused" } }));
                }
                _ => {}
            }
            let rows = req["params"]["arguments"]["rows"].as_u64().unwrap_or(1);
            let rows: Vec<Value> = (0..rows).map(|n| json!({ "n": n })).collect();
            json!({ "content": [{ "type": "text", "text": json!(rows).to_string() }] })
        }
        _ => json!({}),
    };
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

struct Harness {
    gateway: Arc<Gateway>,
    calls: Arc<AtomicUsize>,
    _runtime: GatewayRuntimeHandle,
}

impl Harness {
    async fn start(extra: &str) -> Self {
        let store = SqliteStore::open_in_memory().await.expect("store");
        Self::start_with(extra, store, |o| o).await
    }

    async fn start_with(
        extra: &str,
        store: SqliteStore,
        options: impl FnOnce(GatewayOptions) -> GatewayOptions,
    ) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let app = Router::new()
            .route("/mcp", post(upstream))
            .with_state(Arc::clone(&calls));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let tmp = std::env::temp_dir();
        let toml = format!(
            r#"
version = 1
[gateway]
default_verdict = "ask"
approval_timeout_secs = 1
[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "100.00"
new_payee_requires_ask = false
[upstreams.mock]
transport = "http"
url = "http://{addr}/mcp"
allowed_roots = [{tmp:?}]
[[rules]]
agent = "*"
tools = ["mock__*"]
verdict = "allow"
[loop_brake]
{extra}
"#
        );
        let bundle = compile_and_verify(&toml, None).await.expect("compile");
        let base = GatewayOptions::new(DeviceKeyPair::generate("dev-budgets"));
        let (gateway, runtime) = Gateway::start(bundle, store, options(base))
            .await
            .expect("start");
        Self {
            gateway,
            calls,
            _runtime: runtime,
        }
    }

    async fn call(&self, agent: &str, session: &str, tool: &str, args: Value) -> ToolCallOutcome {
        let raw_frame = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": args } })
        .to_string();
        let validated_frame = validate_jsonrpc_frame(&raw_frame).expect("frame");
        self.gateway
            .handle_tool_call(ToolCallInput {
                request_id: None,
                stage_id: None,
                raw_frame,
                validated_frame,
                session_id: session.to_owned(),
                agent_id: agent.to_owned(),
                user_id: Some("owner-1".to_owned()),
                task_id: None,
            })
            .await
    }

    fn forwarded(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn has(out: &ToolCallOutcome, needle: &str) -> bool {
    out.reasons.iter().any(|r| r.contains(needle))
}

#[tokio::test]
async fn new_sessions_and_other_tools_do_not_reset_the_agent_budget() {
    let h = Harness::start("max_calls_per_agent = 4").await;
    for n in 0..4 {
        let tool = if n % 2 == 0 {
            "mock__list"
        } else {
            "mock__other"
        };
        let out = h.call("a", &format!("s{n}"), tool, json!({})).await;
        assert!(out.allowed, "{:?}", out.reasons);
    }
    let over = h.call("a", "s-new", "mock__list", json!({})).await;
    assert!(!over.allowed && has(&over, "icy_agent_call_brake"));
    assert!(h.call("b", "s-b", "mock__list", json!({})).await.allowed);
    assert_eq!(h.forwarded(), 5);
}

#[tokio::test]
async fn refused_attempts_escalate_then_freeze_the_agent_across_sessions() {
    let h = Harness::start("max_refused_per_agent = 3\nfreeze_after_refused = 5").await;
    let refused = json!({ "url": "http://127.0.0.1/" });
    for n in 0..3 {
        let tool = if n == 0 { "nowhere__x" } else { "mock__list" };
        let out = h.call("a", &format!("s{n}"), tool, refused.clone()).await;
        assert_eq!(out.final_verdict, Verdict::Deny);
    }
    let escalated = h.call("a", "s-new", "mock__list", json!({})).await;
    assert_eq!(escalated.pdp_verdict, Verdict::Ask);
    assert!(has(&escalated, "icy_refusal_brake"));
    for _ in 0..2 {
        h.call("a", "s-new", "mock__list", refused.clone()).await;
    }
    let frozen = h.call("a", "s-newer", "mock__list", json!({})).await;
    assert_eq!(frozen.error_code.as_deref(), Some("ICY_FROZEN"));
    assert!(h.call("b", "s-b", "mock__list", json!({})).await.allowed);
    assert_eq!(h.forwarded(), 1);
}

#[tokio::test]
async fn oversized_results_are_withheld() {
    let h = Harness::start("max_response_bytes = 200").await;
    assert!(
        h.call("a", "s", "mock__list", json!({ "rows": 2 }))
            .await
            .allowed
    );
    let out = h.call("a", "s", "mock__list", json!({ "rows": 500 })).await;
    assert!(!out.allowed && out.upstream_result.is_none());
}

#[tokio::test]
async fn a_result_over_the_export_budget_is_withheld_and_follow_ups_ask() {
    let h = Harness::start("max_export_rows = 10").await;
    let read = |session: &'static str| h.call("a", session, "mock__list", json!({ "rows": 6 }));
    assert!(read("s1").await.allowed);
    let crossing = read("s2").await;
    assert!(!crossing.allowed && crossing.upstream_result.is_none());
    let follow_up = read("s3").await;
    assert_eq!(follow_up.pdp_verdict, Verdict::Ask);
    assert!(has(&follow_up, "icy_export_brake"));
    assert_eq!(h.forwarded(), 2, "the follow-up read never left");
}

#[tokio::test]
async fn a_payment_is_sent_once_per_key_even_after_a_lost_reply_and_a_restart() {
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store.clone(), |o| o).await;
    let pay = |key: &str| json!({ "amount": "5.00", "currency": "USD", "payee": "p", "idempotency_key": key });
    assert!(h.call("a", "s", "mock__pay", pay("k1")).await.allowed);
    assert!(!h.call("a", "s", "mock__pay", pay("k1")).await.allowed);
    assert_eq!(h.forwarded(), 1);
    assert!(!h.call("a", "s", "mock__pay_lost", pay("k2")).await.allowed);
    assert!(!h.call("a", "s", "mock__pay_lost", pay("k2")).await.allowed);
    assert_eq!(h.forwarded(), 2);

    let restarted = Harness::start_with("", store, |o| o).await;
    let retry = restarted.call("a", "s", "mock__pay_lost", pay("k2")).await;
    assert!(!retry.allowed, "{:?}", retry.reasons);
    assert_eq!(restarted.forwarded(), 0);
}

#[tokio::test]
async fn a_call_whose_result_was_lost_asks_before_it_is_repeated() {
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store.clone(), |o| o).await;
    let rows = |n: u64| json!({ "rows": n });

    // Answered and refused calls can be repeated, and so can a read whose result was lost.
    for _ in 0..2 {
        for (tool, n) in [("send_note", 1), ("send_note", 400), ("list", 404)] {
            let out = h.call("a", "s", &format!("mock__{tool}"), rows(n)).await;
            assert_eq!(
                out.pdp_verdict,
                Verdict::Allow,
                "{tool} {n}: {:?}",
                out.reasons
            );
        }
    }
    assert_eq!(h.forwarded(), 6);

    let first = h.call("a", "s", "mock__send_note", rows(404)).await;
    assert_eq!(first.pdp_verdict, Verdict::Allow);
    assert_eq!(h.forwarded(), 7);

    // Asked, in a new session and after a restart too. Nobody answers, so it isn't sent.
    let repeat = h.call("a", "other", "mock__send_note", rows(404)).await;
    assert_eq!(repeat.pdp_verdict, Verdict::Ask);
    assert!(has(&repeat, "repeats_unanswered_call") && !repeat.allowed);
    assert_eq!(h.forwarded(), 7);
    let restarted = Harness::start_with("", store, |o| o).await;
    let repeat = restarted.call("a", "s", "mock__send_note", rows(404)).await;
    assert_eq!(repeat.pdp_verdict, Verdict::Ask);
    assert_eq!(restarted.forwarded(), 0);

    // A different note is a different call.
    assert!(
        restarted
            .call("a", "s", "mock__send_note", rows(2))
            .await
            .allowed
    );
}

/// Stands in for a FREEZE that lands while a call is being scored.
#[derive(Debug)]
struct FreezeWhileScoring(Arc<FreezeLatch>);

impl SemanticDecider for FreezeWhileScoring {
    fn evaluate<'a>(
        &'a self,
        _call: &'a CanonicalCall,
        _pdp: &'a PdpDecision,
        _context: &'a DeciderContext,
    ) -> Pin<Box<dyn Future<Output = LocalResult<DeciderOutcome>> + Send + 'a>> {
        Box::pin(async {
            self.0.apply_local(
                FreezeScope::Global,
                true,
                FreezeSource::LocalCli,
                Utc::now(),
            )?;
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

#[tokio::test]
async fn a_freeze_that_lands_mid_evaluation_stops_an_allowed_call() {
    let latch = Arc::new(FreezeLatch::new());
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store, |o| {
        o.with_freeze_latch(Arc::clone(&latch))
            .with_decider(Arc::new(FreezeWhileScoring(Arc::clone(&latch))))
    })
    .await;
    let out = h.call("a", "s", "mock__list", json!({})).await;
    assert_eq!(out.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(out.final_verdict, Verdict::Deny);
    assert_eq!(h.forwarded(), 0);

    // The same for a call an editor's hook only asks about.
    latch
        .apply_local(
            FreezeScope::Global,
            false,
            FreezeSource::LocalCli,
            Utc::now(),
        )
        .expect("thaw");
    let req = serde_json::from_value(json!({
        "session_id": "s", "agent_id": "a", "namespaced_tool": "mock__other", "args": {}
    }))
    .expect("check request");
    let out = h.gateway.handle_check(req, None).await;
    assert_eq!(out.error_code.as_deref(), Some("ICY_FROZEN"));
    assert_eq!(out.verdict, Verdict::Deny);
}

#[tokio::test]
async fn only_the_owner_token_can_lift_a_freeze() {
    for (token, sent, expected) in [
        (None, None, 401),
        (Some("owner"), None, 401),
        (Some("owner"), Some("agent"), 401),
        (Some("owner"), Some("owner"), 200),
    ] {
        let h = Harness::start("").await;
        h.gateway
            .apply_local_freeze(FreezeScope::Global, true, FreezeSource::LocalCli)
            .await
            .expect("freeze");
        let config =
            ServerConfig::for_gateway(&h.gateway).with_admin_token(token.map(str::to_owned));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let gateway = Arc::clone(&h.gateway);
        tokio::spawn(serve_on_listener(
            listener,
            gateway,
            config,
            std::future::pending(),
        ));
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let mut req = client
            .post(format!("http://{addr}/admin/unfreeze"))
            .json(&json!({ "scope": FreezeScope::Global }));
        if let Some(sent) = sent {
            req = req.bearer_auth(sent);
        }
        assert_eq!(req.send().await.expect("send").status().as_u16(), expected);
        let still_frozen = h.gateway.freeze_latch().is_global_frozen();
        assert_eq!(still_frozen, expected != 200);
    }
}

#[tokio::test]
async fn icys_own_files_are_refused_inside_an_allowed_root() {
    let root = tempfile::tempdir().expect("root");
    let home = root.path().join(".icy");
    std::fs::create_dir(&home).expect("icy home");
    std::fs::write(home.join("admin_token"), "secret").expect("token");
    std::fs::write(root.path().join("notes.txt"), "hi").expect("notes");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let h = Harness::start_with("", store, |mut o| {
        o.protected_paths = vec![home.clone()];
        o
    })
    .await;

    let token = json!({ "path": home.join("admin_token") });
    let out = h.call("agent-1", "s1", "mock__list", token).await;
    assert_eq!(out.final_verdict, Verdict::Deny);
    assert!(has(&out, "icy_state_path"), "{:?}", out.reasons);
    assert_eq!(h.forwarded(), 0);

    let notes = json!({ "path": root.path().join("notes.txt") });
    let out = h.call("agent-1", "s1", "mock__list", notes).await;
    assert!(!has(&out, "icy_state_path"), "{:?}", out.reasons);
}

#[tokio::test]
async fn an_agent_cant_pick_another_user_for_its_spend_cap() {
    let token = "worker-token-0123456789abcdef";
    let digest = icy_local::ingress::auth::sha256_token_hex(token);
    let h = Harness::start(&format!(
        "[agents.worker]\ntoken_sha256 = \"{digest}\"\nuser_id = \"owner\"\n"
    ))
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(serve_on_listener(
        listener,
        Arc::clone(&h.gateway),
        ServerConfig::for_gateway(&h.gateway),
        std::future::pending(),
    ));
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let mcp = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "mock__list", "arguments": {} } });
    let check = json!({ "session_id": "s", "agent_id": "worker",
        "namespaced_tool": "mock__list", "args": {} });
    for (path, body) in [("mcp", mcp), ("v1/check", check)] {
        for (user, expected) in [("owner", 200), ("fresh", 403)] {
            let res = client
                .post(format!("http://{addr}/{path}"))
                .bearer_auth(token)
                .header("X-Icy-User-Id", user)
                .json(&body)
                .send()
                .await
                .expect("send");
            assert_eq!(res.status().as_u16(), expected, "{path} {user}");
        }
    }
    assert_eq!(h.forwarded(), 1);
}
