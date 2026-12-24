#![forbid(unsafe_code)]

//! A hard freeze ends a real, sandboxed tool server and everything it started, on every platform.
//!
//! Has its own `main` because this program is also the tool server, the process that the server
//! starts and, on Windows, the sandbox launcher.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use icy_canon::validate_jsonrpc_frame;
use icy_config::compile_and_verify;
use icy_local::{DeviceKeyPair, FreezeScope, FreezeSource, Gateway, GatewayOptions, ToolCallInput};
use icy_store_sqlite::SqliteStore;
use serde_json::{Value, json};

fn main() {
    #[cfg(windows)]
    icy_sandbox::init_launcher();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("server") => server(&args[1]),
        Some("tick") => tick(&args[1]),
        // On a thread with room to check rules, like `icy` itself: Windows gives `main` 1 MB.
        _ => std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(run)
            .expect("start a thread")
            .join()
            .expect("checks passed"),
    }
}

/// Adds a byte to `file` until something ends this process.
fn tick(file: &str) {
    loop {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(file)
            .and_then(|mut file| file.write_all(b"."))
            .expect("tick");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// An MCP server with one tool, which starts a process that keeps running.
fn server(file: &str) {
    let mut started = Vec::new();
    for line in std::io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.expect("read")).expect("JSON");
        let result = match request["method"].as_str() {
            Some("initialize") => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "ticker", "version": "1" }
            }),
            Some("tools/list") => json!({ "tools": [{
                "name": "start",
                "description": "Starts a process",
                "inputSchema": { "type": "object", "properties": {} }
            }] }),
            Some("tools/call") => {
                // Not `Stdio::null()`: some Windows versions deny a sandboxed process `NUL`.
                let log = std::fs::File::create(format!("{file}.log")).expect("log");
                let process = Command::new(std::env::current_exe().expect("own path"))
                    .args(["tick", file])
                    .stdin(log.try_clone().expect("log"))
                    .stdout(log.try_clone().expect("log"))
                    .stderr(log)
                    .spawn()
                    .expect("start a process");
                started.push(process);
                json!({ "content": [] })
            }
            _ => continue,
        };
        println!(
            "{}",
            json!({ "jsonrpc": "2.0", "id": request["id"], "result": result })
        );
    }
}

async fn start(gateway: &std::sync::Arc<Gateway>) -> bool {
    let raw_frame = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "ticker__start", "arguments": {} }
    })
    .to_string();
    let outcome = gateway
        .handle_tool_call(ToolCallInput {
            validated_frame: validate_jsonrpc_frame(&raw_frame).expect("valid frame"),
            raw_frame,
            session_id: "sess".to_owned(),
            agent_id: "agent".to_owned(),
            user_id: None,
            task_id: None,
            stage_id: None,
            request_id: None,
        })
        .await;
    println!("call: allowed={} {:?}", outcome.allowed, outcome.reasons);
    outcome.allowed
}

fn size(file: &Path) -> u64 {
    std::fs::metadata(file).map_or(0, |meta| meta.len())
}

/// Waits until `file` grows, so the process is known to be running.
async fn ticking(file: &Path) -> bool {
    let before = size(file);
    for _ in 0..200 {
        if size(file) > before {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::main]
async fn run() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let ticks = dir.path().join("ticks");
    let exe = std::env::current_exe().expect("own path");
    let config = format!(
        r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "deny"

[upstreams.ticker]
transport = "stdio"
command = '{}'
args = ["server", '{}']
allowed_roots = ['{}']

[[rules]]
agent = "*"
tools = ["ticker__start"]
verdict = "allow"
"#,
        exe.display(),
        ticks.display(),
        dir.path().display()
    );
    let bundle = compile_and_verify(&config, None).await.expect("config");
    let store = SqliteStore::open_in_memory().await.expect("store");
    let options = GatewayOptions::new(DeviceKeyPair::generate("dev-test"));
    let (gateway, mut runtime) = Gateway::start(bundle, store, options)
        .await
        .expect("start gateway");

    assert!(start(&gateway).await);
    assert!(ticking(&ticks).await, "the server started nothing");

    let (_, stopped) = gateway
        .hard_freeze(FreezeSource::LocalAdminApi)
        .await
        .expect("hard freeze");
    assert_eq!(stopped, ["ticker"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let after = size(&ticks);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(size(&ticks), after, "a process outlived the hard freeze");
    assert!(!start(&gateway).await, "still frozen");

    gateway
        .thaw(FreezeScope::Global, FreezeSource::LocalAdminApi)
        .await
        .expect("thaw");
    assert!(start(&gateway).await, "the server is back");
    assert!(ticking(&ticks).await, "the server works again");

    // Leaves nothing running behind.
    gateway
        .hard_freeze(FreezeSource::LocalAdminApi)
        .await
        .expect("hard freeze");
    runtime.shutdown().await;
    println!("hard freeze checks passed");
}
