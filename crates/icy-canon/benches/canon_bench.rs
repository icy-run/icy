use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use criterion::{Criterion, criterion_group, criterion_main};
use icy_canon::{
    CanonError, CanonRequest, DnsLookup, FsConfinement, OwnerScopePolicy, OwnerScopeVerifier,
    Ring0Canonicalizer, SpendPolicy, SpendRequest, SpendWindowTracker, ToolDefinition,
    ToolPinRegistry, UrlGuard, UrlGuardPolicy, parse_money_amount_json, validate_jsonrpc_frame,
};
use iso_currency::Currency;
use rust_decimal::Decimal;
use serde_json::json;
use tempfile::TempDir;

struct StaticPublicDns;

impl DnsLookup for StaticPublicDns {
    fn lookup<'a>(
        &'a self,
        _host_ascii: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, CanonError>> + Send + 'a>> {
        Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]) })
    }
}

fn bench_ring0_canonicalizer(c: &mut Criterion) {
    let tmp = TempDir::new().expect("create temp workspace");
    let sub_dir = tmp.path().join("build");
    std::fs::create_dir_all(&sub_dir).expect("create build dir");
    let existing_file = sub_dir.join("artifact.o");
    std::fs::write(&existing_file, b"ok").expect("write test file");

    let fs_guard = FsConfinement::new([tmp.path()]).expect("init FsConfinement");
    let existing_str = existing_file.to_str().expect("utf8 path").to_owned();
    let new_leaf_str = sub_dir
        .join("pending_output.o")
        .to_str()
        .expect("utf8 path")
        .to_owned();

    c.bench_function("fs_openat2_existing", |b| {
        b.iter(|| {
            let res = fs_guard.resolve_path(black_box(&existing_str));
            black_box(res).expect("resolve existing")
        });
    });

    c.bench_function("fs_openat2_not_yet_created", |b| {
        b.iter(|| {
            let res = fs_guard.resolve_path(black_box(&new_leaf_str));
            black_box(res).expect("resolve pending leaf")
        });
    });

    c.bench_function("fs_component_walk_existing", |b| {
        b.iter(|| {
            let res = fs_guard.resolve_path_component_walk(black_box(&existing_str));
            black_box(res).expect("component walk existing")
        });
    });

    let url_policy = UrlGuardPolicy {
        allowed_domains: vec!["*.alice.github.io".to_owned(), "api.example.com".to_owned()],
        require_https: true,
        ..UrlGuardPolicy::default()
    };
    let url_guard =
        Arc::new(UrlGuard::with_dns_lookup(url_policy, Arc::new(StaticPublicDns)).expect("guard"));

    c.bench_function("url_normalize_psl_policy", |b| {
        b.iter(|| {
            let res = url_guard.validate_url_syntax_and_policy(black_box(
                "https://docs.alice.github.io/v1/items?limit=10",
            ));
            black_box(res).expect("url syntax+psl")
        });
    });

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime");

    c.bench_function("url_validate_and_resolve_pinned", |b| {
        b.iter(|| {
            let res = rt.block_on(
                url_guard.validate_and_resolve(black_box("https://api.example.com/v1/status")),
            );
            black_box(res).expect("url validate+resolve")
        });
    });

    let spend_policy = SpendPolicy {
        currency: Currency::USD,
        per_session_max: Decimal::new(10_000, 2),
        per_agent_daily_max: Decimal::new(25_000, 2),
        per_user_daily_max: Some(Decimal::new(50_000, 2)),
        new_payee_requires_ask: true,
        daily_window_secs: 86_400,
        known_payees: ["vendor@example.com".to_owned()].into_iter().collect(),
    };
    let tracker = SpendWindowTracker::new(spend_policy).expect("spend tracker");
    let fixed_now = Utc
        .with_ymd_and_hms(2026, 12, 19, 12, 0, 0)
        .single()
        .expect("timestamp");
    let raw_money = r#"{"amount":"24.50","currency":"USD"}"#;

    c.bench_function("money_parse_and_spend_check", |b| {
        b.iter(|| {
            let money = parse_money_amount_json(black_box(raw_money)).expect("money");
            let req = SpendRequest {
                idempotency_key: "idem-bench-1".to_owned(),
                session_id: "sess-1".to_owned(),
                agent_id: "agent-1".to_owned(),
                user_id: Some("user-1".to_owned()),
                payee: "vendor@example.com".to_owned(),
                amount: money,
                timestamp: fixed_now,
            };
            black_box(tracker.check(&req))
        });
    });

    let tool_def = ToolDefinition {
        upstream: "files".to_owned(),
        name: "write_artifact".to_owned(),
        description: "Writes a build artifact inside workspace".to_owned(),
        input_schema: json!({
            "type": "object",
            "required": ["path", "url"],
            "properties": {
                "path": { "type": "string" },
                "url": { "type": "string" }
            },
            "additionalProperties": false
        }),
    };
    let mut registry = ToolPinRegistry::new();
    registry
        .register(tool_def.clone(), fixed_now)
        .expect("register pin");
    let raw_frame = format!(
        r#"{{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{{"name":"files__write_artifact","arguments":{{"url":"https://api.example.com/v1/status","path":"{existing_str}"}}}}}}"#
    );

    c.bench_function("mcp_jsonrpc_validate_and_pin_verify", |b| {
        b.iter(|| {
            let frame = validate_jsonrpc_frame(black_box(&raw_frame)).expect("valid frame");
            let ver = registry.verify(black_box(&tool_def)).expect("pin verify");
            let args = serde_json::Value::Object(
                frame
                    .tool_call
                    .as_ref()
                    .expect("tool call")
                    .arguments
                    .clone(),
            );
            registry
                .validate_call_arguments("files__write_artifact", &args)
                .expect("valid args");
            black_box((frame, ver))
        });
    });

    let mut scope_policy = OwnerScopePolicy::with_workspace_root(tmp.path());
    scope_policy.own_branch_prefixes = vec!["feat/".to_owned()];
    scope_policy.own_emails.insert("dev@icy.run".to_owned());
    let scope_verifier = OwnerScopeVerifier::new(scope_policy).expect("scope verifier");

    let fs_for_canon = FsConfinement::new([tmp.path()]).expect("fs for canon");
    let canonicalizer = Ring0Canonicalizer::builder()
        .fs(fs_for_canon)
        .url_guard(Arc::clone(&url_guard))
        .tool_pins(registry)
        .owner_scope(scope_verifier)
        .require_pinned_tools(true)
        .build()
        .expect("build canonicalizer");

    let mut full_req = CanonRequest::new(
        "sess-bench",
        "agent-bench",
        "files",
        "write_artifact",
        format!(r#"{{"url":"https://api.example.com/v1/status","path":"{existing_str}"}}"#),
    );
    full_req.raw_jsonrpc_frame = Some(raw_frame);
    full_req.tool_definition = Some(tool_def);
    full_req.candidate_paths = vec![existing_str];
    full_req.candidate_urls = vec!["https://api.example.com/v1/status".to_owned()];
    full_req.received_at = Some(fixed_now);

    c.bench_function("ring0_full_canonicalize_call", |b| {
        b.iter(|| {
            let outcome = rt.block_on(canonicalizer.canonicalize_call(black_box(&full_req)));
            black_box(outcome)
        });
    });
}

criterion_group!(benches, bench_ring0_canonicalizer);
criterion_main!(benches);
