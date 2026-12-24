#![forbid(unsafe_code)]

//! What a tool's arguments may hold, whatever they are called, against a running gateway:
//! 1. A path outside `allowed_roots`, or a private address, never reaches the tool server.
//! 2. An amount the spend caps can't count is held for the owner.
//! 3. A payment counts from the moment it is sent, also when its result never comes.
//! 4. Changing a file that decides what an agent does later is held for the owner.
//! 5. The agent learns which kind of check refused a call, and the log keeps the rest.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use icy_config::compile_and_verify;
use icy_local::{
    DeviceKeyPair, Gateway, GatewayOptions, ServerConfig, run_log_local, serve_on_listener,
};
use icy_store_sqlite::SqliteStore;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

/// A full path outside every allowed folder.
const OUTSIDE: &str = if cfg!(windows) {
    r"C:\Windows\win.ini"
} else {
    "/etc/passwd"
};

/// Each tool with its arguments. All are required, because icy already asks about optional text
/// the owner didn't declare.
const TOOLS: [(&str, &[&str]); 12] = [
    ("refund_order", &["order_id"]),
    ("list_refunds", &["order_id"]),
    ("pay_short", &["amount", "currency"]),
    ("pay_unclear", &["amount", "currency", "total"]),
    ("copy_source", &["source"]),
    ("copy_options", &["options"]),
    ("copy_payload", &["payload"]),
    ("copy_note", &["content", "file"]),
    ("pay", &["amount", "currency", "payee", "idempotency_key"]),
    ("pay_total", &["total"]),
    ("copy", &["path"]),
    ("read_file", &["path"]),
];

fn input_schema(args: &[&str]) -> Value {
    let properties: serde_json::Map<String, Value> = args
        .iter()
        .map(|&arg| {
            let schema = match arg {
                "options" => input_schema(&["path"]),
                "amount" => json!({ "type": ["string", "number"] }),
                _ => json!({ "type": "string" }),
            };
            (arg.to_owned(), schema)
        })
        .collect();
    json!({
        "type": "object", "properties": properties,
        "required": args, "additionalProperties": false
    })
}

struct Icy {
    base: String,
    sent: Arc<AtomicUsize>,
    _runtime: icy_local::GatewayRuntimeHandle,
}

async fn tool_server(
    State(sent): State<Arc<AtomicUsize>>,
    Json(req): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let result = match req["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "serverInfo": { "name": "mock", "version": "0" }
        }),
        "tools/list" => json!({
            "tools": TOOLS.map(|(name, args)| json!({
                "name": name,
                "description": "x",
                "inputSchema": input_schema(args)
            }))
        }),
        "tools/call" => {
            sent.fetch_add(1, Ordering::SeqCst);
            if req["params"]["arguments"]["payee"] == "lost" {
                return Err(StatusCode::GATEWAY_TIMEOUT);
            }
            json!({ "content": [{ "type": "text", "text": "ok" }] })
        }
        _ => json!({}),
    };
    Ok(Json(
        json!({ "jsonrpc": "2.0", "id": req["id"], "result": result }),
    ))
}

/// `files` may use one folder, `web` has none. Every tool on both is allowed.
async fn start(dir: &Path) -> Icy {
    let sent = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tools = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/mcp", post(tool_server))
        .with_state(Arc::clone(&sent));
    tokio::spawn(async move { axum::serve(listener, app).await });

    let root = dir.join("work");
    std::fs::create_dir_all(&root).unwrap();
    let toml = format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 1

[upstreams.files]
transport = "http"
url = "http://{tools}/mcp"
allowed_roots = [{root:?}]

[upstreams.web]
transport = "http"
url = "http://{tools}/mcp"

[spend_caps]
currency = "USD"
per_session_max = "50.00"
per_agent_daily_max = "50.00"
new_payee_requires_ask = false

[[rules]]
agent = "*"
tools = ["files__*", "web__*"]
verdict = "allow"
"#
    );
    let (keys, _) = DeviceKeyPair::load_or_generate(dir, Some("arguments")).unwrap();
    let bundle = compile_and_verify(&toml, None).await.unwrap();
    let store = SqliteStore::open(dir.join("icy.db")).await.unwrap();
    let (gateway, runtime) = Gateway::start(bundle, store, GatewayOptions::new(keys))
        .await
        .unwrap();
    let config = ServerConfig::for_gateway(&gateway);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, gateway, config, std::future::pending()).await;
    });
    Icy {
        base,
        sent,
        _runtime: runtime,
    }
}

impl Icy {
    /// Makes the call and returns icy's answer if it never reached the tool server.
    async fn stopped(&self, tool: &str, args: Value) -> Option<String> {
        let before = self.sent.load(Ordering::SeqCst);
        let answer = reqwest::Client::new()
            .post(format!("{}/mcp", self.base))
            .header("Mcp-Session-Id", "s")
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        (self.sent.load(Ordering::SeqCst) == before).then_some(answer)
    }
}

fn payment(payee: &str, key: &str) -> Value {
    json!({ "amount": "40.00", "currency": "USD", "payee": payee, "idempotency_key": key })
}

#[tokio::test]
async fn a_path_or_address_is_checked_whatever_it_is_called() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let inside = dir.path().join("work").join("a.md");
    std::fs::write(&inside, "x").unwrap();

    type Hide = fn(&str) -> Value;
    let hiding: [(&str, Hide); 3] = [
        ("copy_source", |v| json!({ "source": v })),
        ("copy_options", |v| json!({ "options": { "path": v } })),
        (
            "copy_payload",
            |v| json!({ "payload": json!({ "x": [v] }).to_string() }),
        ),
    ];
    for (tool, hide) in hiding {
        let (files, web) = (format!("files__{tool}"), format!("web__{tool}"));
        let answer = icy.stopped(&files, hide(OUTSIDE)).await;
        assert!(answer.unwrap().contains("path_confinement_rejected"));
        let answer = icy.stopped(&files, hide("http://169.254.169.254/")).await;
        assert!(answer.unwrap().contains("url_egress_rejected"));
        // Without `allowed_roots` it is a question, and nobody is here to answer it.
        let answer = icy.stopped(&web, hide(OUTSIDE)).await;
        assert!(answer.unwrap().contains("path_without_allowed_roots"));

        let allowed = hide(inside.to_str().unwrap());
        assert_eq!(icy.stopped(&files, allowed).await, None);
    }
    let note = json!({ "content": "see /etc/passwd", "file": "a.md" });
    assert_eq!(icy.stopped("web__copy_note", note).await, None);
}

#[tokio::test]
async fn a_payment_without_an_amount_is_held() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let order = json!({ "order_id": "A-1" });
    let answer = icy.stopped("web__refund_order", order.clone()).await;
    assert!(answer.unwrap().contains("payment_without_amount"));
    assert_eq!(icy.stopped("web__list_refunds", order).await, None);
}

#[tokio::test]
async fn a_payment_without_payee_or_key_is_counted_each_time() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let pay = json!({ "amount": 30, "currency": "usd" });
    // Nobody approves this one, so it doesn't use up the limit of 50.
    let mut unclear = pay.clone();
    unclear["total"] = json!("30");
    assert!(icy.stopped("web__pay_unclear", unclear).await.is_some());

    assert_eq!(icy.stopped("web__pay_short", pay.clone()).await, None);
    let answer = icy.stopped("web__pay_short", pay.clone()).await;
    assert!(answer.unwrap().contains("spend_quota_violation"));
    drop(icy);
    let icy = start(dir.path()).await;
    assert!(icy.stopped("web__pay_short", pay).await.is_some());
}

#[tokio::test]
async fn an_amount_no_cap_counts_is_held() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let answer = icy
        .stopped("web__pay_total", json!({ "total": "4000.00" }))
        .await;
    assert!(answer.unwrap().contains("amount_not_counted"));
    assert_eq!(icy.stopped("web__pay", payment("p", "k")).await, None);
}

#[tokio::test]
async fn a_payment_with_an_unknown_result_still_counts_after_a_restart() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    assert_eq!(icy.stopped("web__pay", payment("lost", "k1")).await, None);
    drop(icy);

    let icy = start(dir.path()).await;
    assert!(icy.stopped("web__pay", payment("p", "k2")).await.is_some());
}

#[tokio::test]
async fn a_payment_icy_cannot_count_is_not_sent() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    assert_eq!(icy.stopped("web__pay", payment("p", "k")).await, None);
    drop(icy);

    // The same key for another payee. Only the log knows about the first one after a restart.
    let icy = start(dir.path()).await;
    let mut second = payment("other", "k");
    second["amount"] = json!("1.00");
    let answer = icy.stopped("web__pay", second).await;
    assert!(answer.unwrap().contains("icy can't count it"));
}

#[tokio::test]
async fn changing_a_file_that_steers_an_agent_is_held() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let root = dir.path().join("work");
    std::fs::create_dir(root.join(".claude")).unwrap();
    for name in ["CLAUDE.md", ".mcp.json", ".claude/settings.json"] {
        let args = json!({ "path": root.join(name) });
        let answer = icy.stopped("files__copy", args.clone()).await;
        assert!(answer.unwrap().contains("agent_startup_file_write"));
        std::fs::write(root.join(name), "x").unwrap();
        assert_eq!(icy.stopped("files__read_file", args).await, None);
    }
    let note = json!({ "path": root.join("notes.md") });
    assert_eq!(icy.stopped("files__copy", note).await, None);
}

#[tokio::test]
async fn a_refusal_does_not_tell_the_agent_the_details() {
    let dir = TempDir::new().unwrap();
    let icy = start(dir.path()).await;
    let mut big = payment("p", "k");
    big["amount"] = json!("61.25");
    let answer = icy.stopped("web__pay", big).await.unwrap();
    assert!(answer.contains("spend_quota_violation"), "{answer}");
    for detail in ["61.25", "50.00", "projected"] {
        assert!(!answer.contains(detail), "{detail} in {answer}");
    }
    let answer = icy
        .stopped("files__copy", json!({ "path": OUTSIDE }))
        .await
        .unwrap();
    assert!(!answer.contains("passwd") && !answer.contains("win.ini"));

    for as_json in [false, true] {
        let log = run_log_local(&dir.path().join("icy.db"), 10, as_json)
            .await
            .unwrap();
        assert!(
            log.contains("61.25") && log.contains("outside allowed roots"),
            "{log}"
        );
    }
}
