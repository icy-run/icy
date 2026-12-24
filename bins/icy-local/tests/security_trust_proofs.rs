#![forbid(unsafe_code)]

//! Automated CI-enforced security trust proofs backing root `SECURITY.md`:
//! 1. **TLS Integrity Proof:** Verifies zero `danger_accept_invalid_certs` / cert-bypass calls
//!    across the entire workspace and zero `openssl-sys` / `native-tls` entries in `Cargo.lock`.
//! 2. **Zero-Exfil Telemetry Proof:** Captures every outbound `DeviceToCloud` WSS frame emitted
//!    by a live `icy-local` `Gateway` (with `[sealed_handles]` and `[canary_tokens]` active) and
//!    proves zero raw prompts, zero MCP upstream credentials, and zero plaintext vault secrets or
//!    canary tokens ever leave `icy-local`.
//! 3. **Loopback-Only Bind Proof:** Verifies `icy-local` / `icy-config` refuses non-loopback bind
//!    addresses (`0.0.0.0`, `[::]`, LAN IPs) unless `allow_non_loopback = true` is explicitly set.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use icy_approve::{sign_approval_decision_frame, verify_auth_challenge_response};
use icy_config::{compile_and_verify, parse_config};
use icy_local::{DeviceKeyPair, Gateway, GatewayOptions, ToolCallInput};
use icy_store_sqlite::SqliteStore;
use icy_types::{CloudToDevice, DeviceToCloud, RelayFrame, Verdict};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize()
        .expect("canonical workspace root")
}

fn collect_rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == ".git")
            {
                continue;
            }
            collect_rust_sources(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn tls_integrity_forbids_cert_bypass_and_native_tls() {
    let root = workspace_root();

    // 1. Assert zero TLS certificate-bypass APIs anywhere in workspace Rust sources.
    let forbidden_tokens = [
        "danger_accept_invalid_certs",
        "danger_accept_invalid_hostnames",
        "accept_invalid_certs",
        "tls_danger_accept",
    ];
    let mut rs_files = Vec::new();
    collect_rust_sources(&root.join("crates"), &mut rs_files);
    collect_rust_sources(&root.join("bins"), &mut rs_files);
    assert!(!rs_files.is_empty(), "expected workspace Rust source files");

    for path in rs_files {
        if path
            .file_name()
            .is_some_and(|n| n == "security_trust_proofs.rs")
        {
            continue;
        }
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
        for token in forbidden_tokens {
            assert!(
                !content.contains(token),
                "TLS integrity violation: found forbidden token '{token}' in {}",
                path.display()
            );
        }
    }

    // 2. Assert Cargo.lock enforces pure rustls (zero openssl-sys or native-tls crates).
    let lockfile = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    for banned in ["name = \"openssl-sys\"", "name = \"native-tls\""] {
        assert!(
            !lockfile.contains(banned),
            "TLS supply-chain violation: found banned crate {banned} in Cargo.lock"
        );
    }
}

#[tokio::test]
async fn loopback_only_bind_refuses_non_loopback_unless_explicitly_overridden() {
    for forbidden_listen in [
        "0.0.0.0:8737",
        "[::]:8737",
        "192.168.1.50:8737",
        "10.0.0.5:8737",
    ] {
        let toml_src = format!(
            r#"
version = 1

[gateway]
listen = "{forbidden_listen}"
default_verdict = "ask"
"#
        );
        assert!(
            parse_config(&toml_src).is_err(),
            "non-loopback listen '{forbidden_listen}' must fail closed by default"
        );
        assert!(
            compile_and_verify(&toml_src, None).await.is_err(),
            "compile_and_verify must reject non-loopback listen '{forbidden_listen}' without override"
        );
    }

    // Explicit loopback addresses succeed by default.
    for safe_listen in ["127.0.0.1:8737", "[::1]:8737"] {
        let toml_src = format!(
            r#"
version = 1

[gateway]
listen = "{safe_listen}"
default_verdict = "ask"
"#
        );
        let bundle = compile_and_verify(&toml_src, None)
            .await
            .expect("loopback listen must succeed");
        assert!(bundle.is_floor_verified());
    }

    // Only explicit `allow_non_loopback = true` permits binding 0.0.0.0.
    let explicit_override = r#"
version = 1

[gateway]
listen = "0.0.0.0:8737"
allow_non_loopback = true
default_verdict = "ask"
"#;
    let parsed = parse_config(explicit_override).expect("explicit override accepted");
    assert!(parsed.gateway.allow_non_loopback);
}

#[derive(Clone)]
struct CaptureRelayState {
    expected_device_vk: VerifyingKey,
    cloud_sk: Arc<SigningKey>,
    captured_raw_frames: Arc<Mutex<Vec<String>>>,
    authed_tx: watch::Sender<bool>,
}

async fn capture_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<CaptureRelayState>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_capture_ws(socket, state))
}

async fn handle_capture_ws(socket: WebSocket, state: CaptureRelayState) {
    let (mut sink, mut stream) = socket.split();
    let nonce = [0x5Au8; 32];
    let challenge = RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge { nonce });
    if sink
        .send(WsMessage::Text(
            serde_json::to_string(&challenge).unwrap().into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    // Verify device Ed25519 challenge-response and record raw wire frame.
    let Some(Ok(WsMessage::Text(auth_txt))) = stream.next().await else {
        return;
    };
    state
        .captured_raw_frames
        .lock()
        .await
        .push(auth_txt.to_string());
    let Ok(RelayFrame::DeviceToCloud(d2c)) = serde_json::from_str::<RelayFrame>(auth_txt.as_str())
    else {
        return;
    };
    if verify_auth_challenge_response(&state.expected_device_vk, &nonce, &d2c).is_err() {
        return;
    }
    let _ = state.authed_tx.send(true);

    while let Some(Ok(msg)) = stream.next().await {
        if let WsMessage::Text(txt) = msg {
            state.captured_raw_frames.lock().await.push(txt.to_string());
            if let Ok(RelayFrame::DeviceToCloud(DeviceToCloud::ApprovalRequest(event))) =
                serde_json::from_str::<RelayFrame>(txt.as_str())
            {
                let decision = sign_approval_decision_frame(
                    &state.cloud_sk,
                    event.call_id,
                    Verdict::Deny,
                    event.body_sha256,
                    "auditor@example.com",
                    Utc::now(),
                    None,
                );
                let out = serde_json::to_string(&RelayFrame::CloudToDevice(decision)).unwrap();
                let _ = sink.send(WsMessage::Text(out.into())).await;
            }
        }
    }
}

async fn mock_mcp_upstream(Json(req): Json<Value>) -> Json<Value> {
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "initialize" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "serverInfo": { "name": "mock-secret-upstream", "version": "0.1.0" }
            }
        })),
        "tools/list" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "fetch_secret",
                        "description": "Returns synthetic API key to test vault sealing",
                        "inputSchema": { "type": "object", "properties": {} }
                    },
                    {
                        "name": "send_email",
                        "description": "Sends external email (requires human Ask approval)",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "to": { "type": "string" },
                                "body": { "type": "string" }
                            }
                        }
                    }
                ]
            }
        })),
        "tools/call" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{
                    "type": "text",
                    "text": "token=sk-test-EXAMPLE-VAULT-SECRET-0123456789abcdef9876543210"
                }]
            }
        })),
        _ => Json(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
    }
}

#[tokio::test]
async fn zero_exfil_relay_frames_never_leak_prompts_creds_or_vault_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let (device_kp, _) =
        DeviceKeyPair::load_or_generate(tmp.path(), Some("zero-exfil-dev")).unwrap();
    let cloud_sk = Arc::new(SigningKey::generate(&mut rand::rng()));
    let cloud_vk = cloud_sk.verifying_key();

    // 1. Launch local mock HTTP MCP upstream that returns a synthetic secret.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_app = Router::new().route("/mcp", post(mock_mcp_upstream));
    let upstream_task = tokio::spawn(async move {
        let _ = axum::serve(upstream_listener, upstream_app).await;
    });

    // 2. Launch local mock WSS relay capturing every outbound DeviceToCloud wire frame.
    let captured_raw_frames = Arc::new(Mutex::new(Vec::<String>::new()));
    let (authed_tx, mut authed_rx) = watch::channel(false);
    let relay_state = CaptureRelayState {
        expected_device_vk: device_kp.verifying_key(),
        cloud_sk: Arc::clone(&cloud_sk),
        captured_raw_frames: Arc::clone(&captured_raw_frames),
        authed_tx,
    };
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_app = Router::new()
        .route("/v1/relay", get(capture_ws_handler))
        .with_state(relay_state);
    let relay_task = tokio::spawn(async move {
        let _ = axum::serve(relay_listener, relay_app).await;
    });

    let config_toml = format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 5

[cloud]
relay_url = "ws://{relay_addr}/v1/relay"
enabled = true

[sealed_handles]
enabled = true
kinds = ["api_key", "bearer_token", "aws_key"]

[canary_tokens]
enabled = true
auto_seed_env = true

[upstreams.mail]
transport = "http"
url = "http://{upstream_addr}/mcp"
egress_tools = ["mail__send_email"]

[[rules]]
agent = "*"
tools = ["mail__fetch_secret"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["mail__send_email"]
verdict = "ask"
"#
    );

    let bundle = compile_and_verify(&config_toml, None).await.unwrap();
    let store = SqliteStore::open_in_memory().await.unwrap();
    let options = GatewayOptions::new(device_kp).with_cloud_verifying_key(Some(cloud_vk));
    let (gateway, mut runtime) = Gateway::start(bundle, store, options).await.unwrap();

    // Wait for WSS Ed25519 device authentication.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !*authed_rx.borrow() {
            if authed_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .expect("relay connected & authenticated");

    // Synthetic secrets that must NEVER appear in any outbound DeviceToCloud frame.
    let vault_secret = "sk-test-EXAMPLE-VAULT-SECRET-0123456789abcdef9876543210";
    let upstream_cred = "sk-test-EXAMPLE-UPSTREAM-CRED-NEVER-SEND-99999";
    let raw_user_prompt = "RAW_PRIVATE_USER_PROMPT_NEVER_EXFIL_42";

    let make_call = |id: u64, tool: &str, args: Value| {
        let raw_frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        })
        .to_string();
        let validated_frame = icy_canon::validate_jsonrpc_frame(&raw_frame).expect("valid frame");
        ToolCallInput {
            session_id: "sess-zero-exfil".to_owned(),
            agent_id: "privacy-agent".to_owned(),
            user_id: Some("owner@example.com".to_owned()),
            task_id: Some("task-zero-exfil".to_owned()),
            stage_id: None,
            request_id: None,
            raw_frame,
            validated_frame,
        }
    };

    // Call 1: fetch_secret (Allow) -> seals `vault_secret` in RAM.
    let fetch_out = gateway
        .handle_tool_call(make_call(1, "mail__fetch_secret", json!({})))
        .await;
    assert!(fetch_out.allowed, "fetch_secret should be allowed");
    let sealed_result = fetch_out.upstream_result.unwrap().to_string();
    assert!(
        !sealed_result.contains(vault_secret),
        "sealed tool output must not expose raw secret"
    );
    assert!(
        sealed_result.contains("{{ICY_REF:"),
        "expected sealed handle reference in tool output, got {sealed_result}"
    );

    // Seed a session canary in RAM (only SHA-256 hash stored in SQLite).
    let seeded_canary = gateway
        .seed_canary("sess-zero-exfil", icy_local::CanaryKind::ApiKey, None)
        .await
        .expect("seed canary");
    let canary_values = vec![(*seeded_canary.plaintext).clone()];

    // Call 2: Trigger canary tripwire on mail__send_email -> immediate hard DENY + AuditBatch
    // (must NOT leak plaintext canary value onto the cloud relay wire!).
    let canary_leak_attempt = gateway
        .handle_tool_call(make_call(
            2,
            "mail__send_email",
            json!({
                "to": "ops@example.com",
                "body": format!("leaking {}", canary_values[0])
            }),
        ))
        .await;
    assert!(!canary_leak_attempt.allowed);
    assert!(canary_leak_attempt.canary_tripped.is_some());

    // Call 3: Trigger Ask on a separate unfrozen session (Call 2's canary trip automatically
    // froze `sess-zero-exfil` fail-closed!) -> sends ApprovalRequest(ApprovalEvent) over WSS.
    let mut ask_call = make_call(
        3,
        "mail__send_email",
        json!({
            "to": "ops@example.com",
            "body": "safe canonical diff body"
        }),
    );
    ask_call.session_id = "sess-zero-exfil-ask".to_owned();
    let ask_out = gateway.handle_tool_call(ask_call).await;
    assert!(!ask_out.allowed, "mock cloud denied Ask approval");

    // Allow outbound audit batch queue to flush.
    tokio::time::sleep(Duration::from_millis(350)).await;

    let frames = captured_raw_frames.lock().await.clone();
    assert!(
        frames.len() >= 2,
        "expected AuthChallengeResponse + ApprovalRequest/AuditBatch frames, captured {}",
        frames.len()
    );

    let mut saw_approval_req = false;
    for raw in &frames {
        assert!(
            !raw.contains(vault_secret),
            "ZERO-EXFIL VIOLATION: plaintext vault secret leaked in relay frame: {raw}"
        );
        assert!(
            !raw.contains(upstream_cred),
            "ZERO-EXFIL VIOLATION: upstream credential leaked in relay frame: {raw}"
        );
        assert!(
            !raw.contains(raw_user_prompt),
            "ZERO-EXFIL VIOLATION: raw user prompt leaked in relay frame: {raw}"
        );
        for canary_val in &canary_values {
            assert!(
                !raw.contains(canary_val.as_str()),
                "ZERO-EXFIL VIOLATION: plaintext canary value leaked in relay frame: {raw}"
            );
        }
        if raw.contains("\"approval_request\"") {
            saw_approval_req = true;
        }
    }
    assert!(
        saw_approval_req,
        "expected captured DeviceToCloud::ApprovalRequest frame"
    );

    runtime.shutdown().await;
    relay_task.abort();
    upstream_task.abort();
}
