use std::hint::black_box;

use chrono::{TimeZone, Utc};
use criterion::{Criterion, criterion_group, criterion_main};
use icy_config::compile_and_verify;
use icy_pdp::{CanonicalCall, CedarEvalContext, PdpEngine, PdpRequest, SqliteStore, Verdict};
use icy_types::CanonicalPath;
use serde_json::json;
use uuid::Uuid;

const BENCH_POLICY_TOML: &str = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 120
fatigue_cap_15m = 10

[upstreams.files]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
allowed_roots = ["/workspace"]

[upstreams.gmail]
transport = "http"
url = "http://127.0.0.1:9101/mcp"

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
new_payee_requires_ask = true

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory", "files__write_file"]
verdict = "allow"

[[rules]]
agent = "inbox-agent"
tools = ["gmail__send"]
verdict = "ask"

[[rules]]
agent = "*"
tools = ["shell__exec", "files__delete_file"]
verdict = "deny"

[[temporal_rules]]
name = "burst_reads_session"
agent = "*"
tools = ["files__read_file"]
watch_tools = ["files__read_file"]
window_secs = 60
threshold = 50
scope = "session"
verdict = "ask"
"#;

fn bench_pdp(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let engine = rt.block_on(async {
        let bundle = compile_and_verify(BENCH_POLICY_TOML, None)
            .await
            .expect("compile_and_verify");
        let store = SqliteStore::open_in_memory()
            .await
            .expect("open in-memory store");
        PdpEngine::new(bundle, store).expect("init PdpEngine")
    });

    let cedar_ctx = CedarEvalContext {
        scope_verified: true,
        taint_untrusted: false,
        taint_sensitive: false,
        rule_of_two: false,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        undeclared_text: false,
        agent_id: "worker-1".to_owned(),
    };

    // 1. Pure Cedar v4.16.0 hot-path evaluation (target < 50 µs).
    c.bench_function("pdp_cedar_only_allow", |b| {
        b.iter(|| {
            let outcome = engine
                .evaluate_cedar_only(
                    black_box("worker-1"),
                    black_box("files__read_file"),
                    black_box(&cedar_ctx),
                )
                .expect("cedar allow eval");
            black_box(outcome)
        });
    });

    c.bench_function("pdp_cedar_only_deny", |b| {
        b.iter(|| {
            let outcome = engine
                .evaluate_cedar_only(
                    black_box("worker-1"),
                    black_box("shell__exec"),
                    black_box(&cedar_ctx),
                )
                .expect("cedar deny eval");
            black_box(outcome)
        });
    });

    // 2. Full async PdpEngine::evaluate with in-memory SQLite + temporal query + taint lookup + Cedar.
    let fixed_now = Utc
        .with_ymd_and_hms(2026, 12, 19, 14, 0, 0)
        .single()
        .expect("valid timestamp");

    let full_call = CanonicalCall {
        call_id: Uuid::new_v4(),
        session_id: "sess-bench".to_owned(),
        agent_id: "worker-1".to_owned(),
        task_id: None,
        upstream: "files".to_owned(),
        tool: "read_file".to_owned(),
        namespaced_tool: "files__read_file".to_owned(),
        canonical_args: json!({"path": "/workspace/src/main.rs"}),
        canonical_args_sha256: [0x11; 32],
        resolved_paths: vec![CanonicalPath {
            original: "/workspace/src/main.rs".to_owned(),
            canonical: "/workspace/src/main.rs".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        }],
        resolved_urls: Vec::new(),
        money: None,
        scope_verified: true,
        received_at: fixed_now,
    };
    let full_req = PdpRequest::new(full_call, Verdict::Allow);

    c.bench_function("pdp_full_evaluate_sqlite_temporal_taint_cedar", |b| {
        b.to_async(&rt).iter(|| async {
            let decision = engine
                .evaluate(black_box(&full_req))
                .await
                .expect("full PDP evaluate");
            black_box(decision)
        });
    });
}

criterion_group!(benches, bench_pdp);
criterion_main!(benches);
