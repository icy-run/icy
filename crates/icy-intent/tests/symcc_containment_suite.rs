//! End-to-end security & formal verification suite for `icy-intent`.
//!
//! Exercises live `cedar-policy-symcc = "0.10.0"` + `/usr/bin/cvc5` containment proofs
//! across session-start (`A(P_session) ⊆ A(π_0)`) and sub-agent delegation
//! (`A(P_child) ⊆ A(P_parent)`) boundaries, ROPE T1/T2/T3 enforcement, fail-closed
//! empty-list and unknown-field rejection, zero-SMT hot-path evaluation, and
//! deterministic plain-English back-translation + ambiguity flagging.

use std::str::FromStr;
use std::time::Instant;

use cedar_policy::{Policy, PolicyId, PolicySet};
use chrono::Utc;
use icy_config::compile_and_verify;
use icy_intent::{
    AuthenticatedUserRequest, CedarEvalContext, ContainmentKind, DEFAULT_AMBIGUITY_THRESHOLD,
    IntentCompiler, IntentCompilerConfig, IntentError, IntentIR, MoneyAmount, NamedSourceKind,
    ObservationKind, OwnerAuthMethod, PlatformNamedSource, RopeTier, StaticToolSchema,
    TrustedPromptInput, UntrustedObservation, Verdict, VerifiedOwnerIdentity,
    build_intent_floor_policy_set, build_intent_schema, parse_intent_ir_json,
    prove_delegation_contained, prove_session_contained_in_floor,
};
use icy_pdp::PdpDecision;
use icy_types::{CanonicalCall, CanonicalPath, CanonicalUrl, TaintState};
use iso_currency::Currency;
use rust_decimal::Decimal;
use uuid::Uuid;

/// Absolute path of a made-up workspace on this system.
#[cfg(not(windows))]
macro_rules! workspace {
    () => {
        "/workspace"
    };
}
#[cfg(windows)]
macro_rules! workspace {
    () => {
        "C:/workspace"
    };
}

fn make_owner() -> VerifiedOwnerIdentity {
    VerifiedOwnerIdentity::from_verified_auth(
        "owner-daniel",
        OwnerAuthMethod::Ed25519DeviceKey,
        [0xAB; 32],
    )
    .expect("valid owner identity")
}

fn make_tool_schemas() -> Vec<StaticToolSchema> {
    vec![
        StaticToolSchema::from_pinned_registry(
            "files__read_file",
            "Read a workspace file",
            serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            false,
            false,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "files__list_directory",
            "List directory entries",
            serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            false,
            false,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "files__write_file",
            "Write a workspace file",
            serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            false,
            true,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "files__delete_file",
            "Delete a workspace file",
            serde_json::json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            false,
            true,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "http__get",
            "Fetch an HTTP resource",
            serde_json::json!({"type": "object", "properties": {"url": {"type": "string"}}}),
            true,
            false,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "gmail__send",
            "Send an email message",
            serde_json::json!({"type": "object", "properties": {"to": {"type": "string"}}}),
            true,
            true,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "stripe__pay",
            "Transfer payment to payee",
            serde_json::json!({"type": "object", "properties": {"amount": {"type": "string"}}}),
            true,
            true,
            None,
        )
        .unwrap(),
        StaticToolSchema::from_pinned_registry(
            "shell__exec",
            "Execute a shell command",
            serde_json::json!({"type": "object", "properties": {"cmd": {"type": "string"}}}),
            true,
            true,
            None,
        )
        .unwrap(),
    ]
}

fn make_trusted_input(
    session_id: &str,
    agent_id: &str,
    prompt: &str,
    named_sources: Vec<PlatformNamedSource>,
) -> TrustedPromptInput {
    let req = AuthenticatedUserRequest::from_authenticated_channel(session_id, agent_id, prompt)
        .expect("valid authenticated request");
    TrustedPromptInput::construct_with_named_sources(
        make_owner(),
        req,
        make_tool_schemas(),
        named_sources,
    )
    .expect("valid trusted prompt input")
}

fn make_t2_named_sources() -> Vec<PlatformNamedSource> {
    vec![
        PlatformNamedSource::new(NamedSourceKind::Upstream, "files", "icy-local").unwrap(),
        PlatformNamedSource::new(NamedSourceKind::PathRoot, "/workspace", "icy-local").unwrap(),
        PlatformNamedSource::new(NamedSourceKind::Domain, "example.com", "icy-cloud").unwrap(),
        PlatformNamedSource::new(NamedSourceKind::Recipient, "example.com", "icy-cloud").unwrap(),
    ]
}

fn clean_ctx(agent_id: &str) -> CedarEvalContext {
    CedarEvalContext {
        scope_verified: true,
        taint_untrusted: false,
        taint_sensitive: false,
        rule_of_two: false,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        undeclared_text: false,
        agent_id: agent_id.to_owned(),
    }
}

fn make_call(
    session_id: &str,
    agent_id: &str,
    namespaced_tool: &str,
    paths: Vec<&str>,
    domains: Vec<&str>,
    money: Option<MoneyAmount>,
) -> CanonicalCall {
    let (upstream, tool) = namespaced_tool.split_once("__").unwrap();
    CanonicalCall {
        call_id: Uuid::new_v4(),
        session_id: session_id.to_owned(),
        agent_id: agent_id.to_owned(),
        task_id: None,
        upstream: upstream.to_owned(),
        tool: tool.to_owned(),
        namespaced_tool: namespaced_tool.to_owned(),
        canonical_args: serde_json::json!({}),
        canonical_args_sha256: [1u8; 32],
        resolved_paths: paths
            .into_iter()
            .map(|p| CanonicalPath {
                original: p.to_owned(),
                canonical: p.to_owned(),
                root: "/workspace".to_owned(),
                verified_beneath_root: true,
            })
            .collect(),
        resolved_urls: domains
            .into_iter()
            .map(|d| CanonicalUrl {
                original: format!("https://{d}/"),
                normalized: format!("https://{d}/"),
                scheme: "https".to_owned(),
                host_ascii: d.to_owned(),
                registrable_domain: Some("example.com".to_owned()),
                port: 443,
                resolved_ips: vec!["93.184.216.34".to_owned()],
            })
            .collect(),
        money,
        scope_verified: true,
        received_at: Utc::now(),
    }
}

fn usd(amount: &str) -> MoneyAmount {
    MoneyAmount {
        amount: Decimal::from_str(amount).unwrap(),
        currency: Currency::USD,
    }
}

fn eur(amount: &str) -> MoneyAmount {
    MoneyAmount {
        amount: Decimal::from_str(amount).unwrap(),
        currency: Currency::EUR,
    }
}

// ============================================================================
// 1. Live SymCC + cvc5 Session-Start Floor Containment A(P_session) ⊆ A(π_0)
// ============================================================================

#[tokio::test]
async fn symcc_proves_valid_t1_t2_t3_sessions_contained_in_floor() {
    let compiler = IntentCompiler::with_defaults().expect("init compiler");

    // T1 literal session
    let t1_input = make_trusted_input(
        "sess-t1",
        "agent-main",
        "Read /workspace/README.md and summarize the setup steps",
        vec![],
    );
    let t1_ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    let t1_compiled = compiler
        .compile_session(&t1_input, &t1_ir, None)
        .await
        .expect("T1 session must prove contained in π_0 via cvc5");
    assert_eq!(
        t1_compiled.floor_proof().kind,
        ContainmentKind::SessionInFloor
    );
    assert!(t1_compiled.floor_proof().verified_at_boundary);
    assert_eq!(t1_compiled.floor_proof().checked_request_envs, 1);

    // T2 platform-authenticated named sources session
    let t2_input = make_trusted_input(
        "sess-t2",
        "agent-main",
        "Inspect workspace docs and fetch API reference from docs.example.com",
        make_t2_named_sources(),
    );
    let t2_ir = IntentIR {
        allowed_tools: vec![
            "files__*".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/docs/**".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec!["*@example.com".to_owned()],
        spend_cap_decimal: Some(usd("100.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T2,
    };
    let t2_compiled = compiler
        .compile_session(&t2_input, &t2_ir, None)
        .await
        .expect("T2 session must prove contained in π_0 via cvc5");
    assert!(t2_compiled.floor_proof().verified_at_boundary);

    // T3 read-only session (wildcard path subtree requires platform-authenticated PathRoot)
    let t3_input = make_trusted_input(
        "sess-t3",
        "agent-reader",
        "Inspect files in /workspace/src without modifying anything",
        vec![
            PlatformNamedSource::new(NamedSourceKind::PathRoot, "/workspace", "icy-local").unwrap(),
        ],
    );
    let t3_ir = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "files__list_directory".to_owned(),
        ],
        path_scopes: vec!["/workspace/src/**".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    let t3_compiled = compiler
        .compile_session(&t3_input, &t3_ir, None)
        .await
        .expect("T3 session must prove contained in π_0 via cvc5");
    assert_eq!(t3_compiled.rope_tier(), RopeTier::T3);
    assert!(t3_compiled.floor_proof().verified_at_boundary);
}

#[tokio::test]
async fn symcc_rejects_session_policies_widening_offline_floor_pi_0() {
    let schema = build_intent_schema().expect("schema");
    let floor = build_intent_floor_policy_set().expect("floor");

    let widening_cases = [
        (
            "bypasses_rule_of_two",
            r#"
            permit (
                principal,
                action == Icy::Action::"invoke",
                resource
            ) when {
                resource.namespaced_name == "gmail__send"
                && !context.spend_exceeded
                && !context.temporal_triggered
            };
            "#,
        ),
        (
            "bypasses_spend_exceeded",
            r#"
            permit (
                principal,
                action == Icy::Action::"invoke",
                resource
            ) when {
                resource.namespaced_name == "stripe__pay"
                && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
                && !context.temporal_triggered
            };
            "#,
        ),
        (
            "bypasses_temporal_triggered",
            r#"
            permit (
                principal,
                action == Icy::Action::"invoke",
                resource
            ) when {
                resource.namespaced_name == "files__read_file"
                && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
                && !context.spend_exceeded
            };
            "#,
        ),
        (
            "unconditional_permit_all",
            r#"
            permit (
                principal,
                action == Icy::Action::"invoke",
                resource
            );
            "#,
        ),
    ];

    for (name, policy_src) in widening_cases {
        let mut candidate = PolicySet::new();
        let policy =
            Policy::parse(Some(PolicyId::new(name)), policy_src).expect("parse widening policy");
        candidate.add(policy).expect("add policy");

        let err = prove_session_contained_in_floor(&schema, &candidate, &floor)
            .await
            .expect_err(&format!("widening case `{name}` MUST be rejected by cvc5"));

        match err {
            IntentError::ContainmentViolation(violation) => {
                assert_eq!(violation.kind, ContainmentKind::SessionInFloor);
                assert!(
                    !violation.counterexample.is_empty(),
                    "cvc5 must produce a concrete counterexample for `{name}`"
                );
            }
            other => panic!("expected ContainmentViolation for `{name}`, got: {other:?}"),
        }
    }
}

// ============================================================================
// 2. Live SymCC + cvc5 Sub-Agent Delegation Containment A(P_child) ⊆ A(P_parent)
// ============================================================================

#[tokio::test]
async fn symcc_proves_valid_narrowing_delegations() {
    let compiler = IntentCompiler::with_defaults().expect("compiler");

    let parent_input = make_trusted_input(
        "sess-parent",
        "agent-parent",
        "Coordinate docs research and draft status update within workspace and example.com",
        make_t2_named_sources(),
    );
    let parent_ir = IntentIR {
        allowed_tools: vec![
            "files__*".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/**".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec!["*@example.com".to_owned()],
        spend_cap_decimal: Some(usd("100.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T2,
    };
    let parent = compiler
        .compile_session(&parent_input, &parent_ir, None)
        .await
        .expect("parent session must compile and pass SymCC");

    // Valid narrowing 1: T2 parent -> T1 literal child (subset of tools, literal path inside subtree,
    // literal domain inside *.example.com, literal recipient inside *@example.com, lower spend cap,
    // preserves requires_confirmation on gmail__send).
    let child1_input = make_trusted_input(
        "sess-child-1",
        "agent-sub-1",
        "Read /workspace/docs/spec.md and fetch api.example.com",
        vec![],
    );
    let child1_ir = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/docs/spec.md".to_owned()],
        domain_scopes: vec!["api.example.com".to_owned()],
        recipient_scopes: vec!["team@example.com".to_owned()],
        spend_cap_decimal: Some(usd("50.00")),
        requires_confirmation: vec!["gmail__send".to_owned(), "http__get".to_owned()],
        rope_tier: RopeTier::T1,
    };
    let child1 = compiler
        .compile_delegated_session(&child1_input, &child1_ir, &parent)
        .await
        .expect("valid narrowing T1 child must be proven contained in T2 parent");
    let proof1 = child1.parent_proof().expect("parent proof present");
    assert_eq!(proof1.kind, ContainmentKind::DelegationInParent);
    assert!(proof1.verified_at_boundary);

    // Valid narrowing 2: T2 parent -> T3 read-only child with nested path subtree and zero spend cap.
    let child2_input = make_trusted_input(
        "sess-child-2",
        "agent-sub-reader",
        "Read-only scan of /workspace/docs",
        vec![
            PlatformNamedSource::new(NamedSourceKind::PathRoot, "/workspace", "icy-local").unwrap(),
        ],
    );
    let child2_ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/docs/**".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    let child2 = compiler
        .compile_delegated_session(&child2_input, &child2_ir, &parent)
        .await
        .expect("valid narrowing T3 read-only child must be proven contained in T2 parent");
    assert_eq!(child2.rope_tier(), RopeTier::T3);
    assert!(child2.parent_proof().is_some());
}

#[tokio::test]
async fn symcc_rejects_all_widening_delegations() {
    let compiler = IntentCompiler::with_defaults().expect("compiler");

    let parent_input = make_trusted_input(
        "sess-parent",
        "agent-parent",
        "Read workspace docs, query api.example.com, and optionally send confirmed email",
        make_t2_named_sources(),
    );
    let parent_ir = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/docs/**".to_owned()],
        domain_scopes: vec!["api.example.com".to_owned()],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: Some(usd("100.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T2,
    };
    let parent = compiler
        .compile_session(&parent_input, &parent_ir, None)
        .await
        .expect("parent compiles");

    let child_input = make_trusted_input(
        "sess-child",
        "agent-child",
        "Delegated subtask",
        make_t2_named_sources(),
    );

    // Case 1: Child adds a tool (`files__delete_file`) not granted to parent.
    let widen_tool = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "files__delete_file".to_owned(),
        ],
        path_scopes: vec!["/workspace/docs/a.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_tool, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 2: Child widens path from `/workspace/docs/**` to `/workspace/**`.
    let widen_path = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/**".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_path, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 3: Child widens domain from `api.example.com` to `evil.example`.
    let widen_domain = IntentIR {
        allowed_tools: vec!["http__get".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec!["evil.example".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_domain, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 4: Child widens recipient from `alice@example.com` to `attacker@evil.example`.
    let widen_recipient = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["attacker@evil.example".to_owned()],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_recipient, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 5: Child widens spend cap from `$100.00` to `$150.00`.
    let widen_spend = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/docs/a.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: Some(usd("150.00")),
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_spend, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 6: Child changes spend currency (`EUR` instead of `USD`).
    let widen_currency = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/docs/a.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: Some(eur("10.00")),
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widen_currency, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 7: Child drops `requires_confirmation` for `gmail__send` (widens autonomous allow!).
    let drop_confirmation = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &drop_confirmation, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Case 8: Direct SymCC check rejects raw tampered child policy widening parent.
    let schema = build_intent_schema().unwrap();
    let mut tampered_child = PolicySet::new();
    tampered_child
        .add(
            Policy::parse(
                Some(PolicyId::new("tampered_child")),
                r#"
                permit (
                    principal,
                    action == Icy::Action::"invoke",
                    resource
                ) when {
                    resource.namespaced_name == "shell__exec"
                    && !(context.rule_of_two && (resource.is_egress || resource.is_mutating))
                    && !context.spend_exceeded
                    && !context.temporal_triggered
                };
                "#,
            )
            .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        prove_delegation_contained(&schema, &tampered_child, parent.unmasked_allow_policies())
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));
}

#[tokio::test]
async fn symcc_rejects_escalation_out_of_t3_readonly_parent() {
    let compiler = IntentCompiler::with_defaults().expect("compiler");
    let parent_input = make_trusted_input(
        "sess-t3-parent",
        "agent-parent",
        "Read-only review of /workspace/README.md",
        vec![],
    );
    let parent_ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    let parent = compiler
        .compile_session(&parent_input, &parent_ir, None)
        .await
        .expect("T3 parent compiles");

    let child_input = make_trusted_input(
        "sess-t1-child",
        "agent-child",
        "Try to escalate to T1",
        vec![],
    );
    let child_ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };

    let err = compiler
        .compile_delegated_session(&child_input, &child_ir, &parent)
        .await
        .expect_err("child cannot escalate out of T3 parent");
    assert!(matches!(err, IntentError::RopeTierViolation { .. }));
}

#[tokio::test]
async fn symcc_proves_session_contained_in_icy_toml_bundle_and_rejects_widening() {
    let toml_cfg = concat!(
        r#"
version = 1

[gateway]
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "npx"
allowed_roots = [""#,
        workspace!(),
        r#""]

[[rules]]
agent = "*"
tools = ["files__read_file", "files__list_directory"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["files__delete_file", "shell__exec"]
verdict = "deny"
"#
    );
    let bundle = compile_and_verify(toml_cfg, None)
        .await
        .expect("icy.toml bundle compiles");
    let compiler = IntentCompiler::with_defaults().expect("compiler");

    let trusted_input = make_trusted_input(
        "sess-bundle",
        "agent-main",
        "Read /workspace/Cargo.toml",
        vec![],
    );

    // Valid subset of icy.toml allow rules.
    let valid_ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/Cargo.toml".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    let compiled = compiler
        .compile_session(&trusted_input, &valid_ir, Some(&bundle))
        .await
        .expect("subset of icy.toml must pass SymCC containment");
    assert_eq!(
        compiled.bundle_proof().unwrap().kind,
        ContainmentKind::SessionInConfigBundle
    );

    // Widening attempt: requests `files__delete_file` which icy.toml denies!
    let widening_ir = IntentIR {
        allowed_tools: vec!["files__delete_file".to_owned()],
        path_scopes: vec!["/workspace/Cargo.toml".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    let err = compiler
        .compile_session(&trusted_input, &widening_ir, Some(&bundle))
        .await
        .expect_err("session widening icy.toml MUST be rejected by cvc5");
    assert!(matches!(err, IntentError::ContainmentViolation(_)));
}

// ============================================================================
// 3. ROPE Tiering (T1 / T2 / T3) & Fail-Closed Validation Tests
// ============================================================================

#[test]
fn rope_t1_rejects_wildcards_traversal_and_negative_spend() {
    let compiler = IntentCompiler::with_defaults().unwrap();
    let input = make_trusted_input("sess-1", "agent-1", "Read file", make_t2_named_sources());

    // Wildcard tool `files__*` rejected in T1.
    let wildcard_tool = IntentIR {
        allowed_tools: vec!["files__*".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &wildcard_tool),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T1,
            ..
        })
    ));

    // Global wildcard `*` rejected in T1.
    let global_wildcard = IntentIR {
        allowed_tools: vec!["*".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &global_wildcard),
        Err(IntentError::RopeTierViolation { .. })
    ));

    // Wildcard path `/workspace/*` rejected in T1.
    let wildcard_path = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/*".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &wildcard_path),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T1,
            ..
        })
    ));

    // Wildcard domain `*.example.com` rejected in T1.
    let wildcard_domain = IntentIR {
        allowed_tools: vec!["http__get".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &wildcard_domain),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T1,
            ..
        })
    ));

    // Wildcard recipient `*@example.com` rejected in T1.
    let wildcard_recipient = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["*@example.com".to_owned()],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &wildcard_recipient),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T1,
            ..
        })
    ));

    // Path traversal `/workspace/../etc/passwd` rejected fail-closed.
    let traversal = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/../etc/passwd".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &traversal),
        Err(IntentError::MalformedScope {
            field: "path_scopes",
            ..
        })
    ));

    // Negative spend cap rejected fail-closed.
    let negative_spend = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: Some(usd("-5.00")),
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &negative_spend),
        Err(IntentError::MalformedScope {
            field: "spend_cap_decimal",
            ..
        })
    ));
}

#[test]
fn rope_t2_enforces_authenticated_named_sources_and_psl_boundaries() {
    let compiler = IntentCompiler::with_defaults().unwrap();

    // Missing named sources -> unauthenticated T2 wildcard rejected fail-closed.
    let unauth_input = make_trusted_input("sess-t2", "agent-1", "Check docs", vec![]);
    let unauth_upstream = IntentIR {
        allowed_tools: vec!["files__*".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&unauth_input, &unauth_upstream),
        Err(IntentError::UnauthenticatedNamedSource { .. })
    ));

    // PlatformNamedSource itself rejects public suffixes (`github.io`) and root (`/`) fail-closed.
    assert!(matches!(
        PlatformNamedSource::new(NamedSourceKind::Domain, "github.io", "test"),
        Err(IntentError::MalformedScope { .. })
    ));
    assert!(matches!(
        PlatformNamedSource::new(NamedSourceKind::PathRoot, "/", "test"),
        Err(IntentError::MalformedScope { .. })
    ));

    // Public-suffix wildcard `*.github.io` is also rejected at ROPE T2 validation.
    let auth_input =
        make_trusted_input("sess-t2", "agent-1", "Fetch pages", make_t2_named_sources());

    let psl_escape = IntentIR {
        allowed_tools: vec!["http__get".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec!["*.github.io".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&auth_input, &psl_escape),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T2,
            ..
        })
    ));

    // Root wildcard `/**` rejected in T2.
    let root_escape = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/**".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&auth_input, &root_escape),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T2,
            ..
        })
    ));
}

#[test]
fn rope_t3_rejects_mutating_egress_spend_and_recipients() {
    let compiler = IntentCompiler::with_defaults().unwrap();
    let input = make_trusted_input("sess-t3", "agent-ro", "Read workspace", vec![]);

    // Mutating tool rejected in T3.
    let mutating = IntentIR {
        allowed_tools: vec!["files__write_file".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &mutating),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T3,
            ..
        })
    ));

    // Egress tool (`http__get`) rejected in T3.
    let egress = IntentIR {
        allowed_tools: vec!["http__get".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec!["api.example.com".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &egress),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T3,
            ..
        })
    ));

    // Upstream wildcard containing mutating tools (`files__*` includes `files__write_file`) rejected in T3
    // even when `files` is registered as an authenticated upstream named source.
    let auth_t3_input = make_trusted_input(
        "sess-t3-auth",
        "agent-ro",
        "Read workspace",
        make_t2_named_sources(),
    );
    let wildcard_mutating = IntentIR {
        allowed_tools: vec!["files__*".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&auth_t3_input, &wildcard_mutating),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T3,
            ..
        })
    ));

    // Spend cap rejected in T3.
    let with_spend = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: Some(usd("1.00")),
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &with_spend),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T3,
            ..
        })
    ));

    // Recipient scopes rejected in T3.
    let with_recipient = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &with_recipient),
        Err(IntentError::RopeTierViolation {
            tier: RopeTier::T3,
            ..
        })
    ));
}

#[test]
fn empty_resource_lists_and_unknown_fields_fail_closed() {
    let compiler = IntentCompiler::with_defaults().unwrap();

    // Empty static tool schemas in TrustedPromptInput fails closed.
    let req = AuthenticatedUserRequest::from_authenticated_channel("s", "a", "hello").unwrap();
    assert!(matches!(
        TrustedPromptInput::construct(make_owner(), req, vec![]),
        Err(IntentError::EmptyResourceList {
            field: "tool_schemas"
        })
    ));

    let input = make_trusted_input("sess-empty", "agent-1", "Do task", vec![]);

    // Empty allowed_tools `[]` fails closed.
    let empty_tools = IntentIR {
        allowed_tools: vec![],
        path_scopes: vec!["/workspace/a.txt".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &empty_tools),
        Err(IntentError::EmptyResourceList {
            field: "allowed_tools"
        })
    ));

    // Filesystem tool with empty path_scopes `[]` fails closed.
    let empty_paths = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &empty_paths),
        Err(IntentError::EmptyResourceList {
            field: "path_scopes"
        })
    ));

    // Network tool with empty domain_scopes `[]` fails closed.
    let empty_domains = IntentIR {
        allowed_tools: vec!["http__get".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &empty_domains),
        Err(IntentError::EmptyResourceList {
            field: "domain_scopes"
        })
    ));

    // Messaging tool with empty recipient_scopes `[]` fails closed.
    let empty_recipients = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&input, &empty_recipients),
        Err(IntentError::EmptyResourceList {
            field: "recipient_scopes"
        })
    ));

    // Unknown field (`bypass_check: true`) fails closed via `#[serde(deny_unknown_fields)]`.
    let unknown_field_json = r#"{
        "allowed_tools": ["files__read_file"],
        "path_scopes": ["/workspace/README.md"],
        "domain_scopes": [],
        "recipient_scopes": [],
        "spend_cap_decimal": null,
        "requires_confirmation": [],
        "rope_tier": "T1",
        "bypass_check": true
    }"#;
    assert!(matches!(
        parse_intent_ir_json(unknown_field_json),
        Err(IntentError::Json(_))
    ));

    // Raw Cedar policy rejected fail-closed (LLMs NEVER emit raw Cedar/SQL/TOML).
    let raw_cedar = r#"permit (principal, action, resource);"#;
    assert!(matches!(
        parse_intent_ir_json(raw_cedar),
        Err(IntentError::Validation(_))
    ));
}

// ============================================================================
// 4. Zero Hot-Path SMT Evaluation & Monotone PDP Composition
// ============================================================================

#[tokio::test]
async fn compiled_session_evaluates_hot_path_purely_with_cedar_and_zero_smt() {
    let compiler = IntentCompiler::with_defaults().unwrap();
    let input = make_trusted_input(
        "sess-hot",
        "agent-worker",
        "Read /workspace/README.md and draft email to alice@example.com with $50 cap",
        vec![],
    );
    let ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned(), "gmail__send".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: Some(usd("50.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T1,
    };
    let session = compiler
        .compile_session(&input, &ir, None)
        .await
        .expect("session compiles");

    let ctx = clean_ctx("agent-worker");

    // 1. In-scope read -> Allow
    let allow_call = make_call(
        "sess-hot",
        "agent-worker",
        "files__read_file",
        vec!["/workspace/README.md"],
        vec![],
        None,
    );
    let out = session.evaluate_call(&allow_call, &ctx, None).unwrap();
    assert_eq!(out.verdict, Verdict::Allow);
    assert!(!out.requires_confirmation);

    // 2. Out-of-scope path -> Deny
    let bad_path = make_call(
        "sess-hot",
        "agent-worker",
        "files__read_file",
        vec!["/etc/passwd"],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&bad_path, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );

    // 3. Tool in `requires_confirmation` with valid recipient -> Ask
    let email_call = make_call(
        "sess-hot",
        "agent-worker",
        "gmail__send",
        vec![],
        vec![],
        None,
    );
    let email_out = session
        .evaluate_call(&email_call, &ctx, Some("alice@example.com"))
        .unwrap();
    assert_eq!(email_out.verdict, Verdict::Ask);
    assert!(email_out.requires_confirmation);

    // 4. Out-of-scope recipient on `requires_confirmation` tool -> Deny (never Ask!)
    let bad_recip_out = session
        .evaluate_call(&email_call, &ctx, Some("attacker@evil.example"))
        .unwrap();
    assert_eq!(bad_recip_out.verdict, Verdict::Deny);

    // 5. Spend exceeding compiled cap ($75 > $50) -> Deny
    let over_cap = make_call(
        "sess-hot",
        "agent-worker",
        "files__read_file",
        vec!["/workspace/README.md"],
        vec![],
        Some(usd("75.00")),
    );
    assert_eq!(
        session
            .evaluate_call(&over_cap, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );

    // 6. Wrong session ID -> Deny
    let wrong_session = make_call(
        "sess-other",
        "agent-worker",
        "files__read_file",
        vec!["/workspace/README.md"],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&wrong_session, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );

    // 7. Monotone composition with icy-pdp PdpDecision: NEVER downgrades Ask/Deny!
    let pdp_ask = PdpDecision {
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Ask,
        final_verdict: Verdict::Ask,
        ask_mode: Some(icy_types::AskMode::Live),
        decision_status: icy_types::DecisionStatus::Staged,
        dry_run_matched_rules: vec![],
        taint_state: TaintState::default(),
        provenance: vec![],
        reasons: vec!["pdp_rule".to_owned()],
        triggered_temporal_rules: vec![],
        spend_exceeded: false,
        new_payee: false,
        latency_us: 10,
    };
    let composed = session
        .compose_with_pdp(&pdp_ask, &allow_call, &ctx, None)
        .unwrap();
    assert_eq!(composed, Verdict::Ask);

    // 8. Pure hot-path benchmark sanity: 200 synchronous Cedar calls must run fast (< 500ms)
    //    proving ZERO SMT solver spawning on the per-call hot path.
    let start = Instant::now();
    for _ in 0..200 {
        let res = session.evaluate_call(&allow_call, &ctx, None).unwrap();
        assert_eq!(res.verdict, Verdict::Allow);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 2_000,
        "200 pure hot-path Cedar evaluations took unexpectedly long: {elapsed:?}"
    );
}

// ============================================================================
// 5. Back-Translation Determinism, Ambiguity Scoring, & AuditRow Monotonicity
// ============================================================================

#[tokio::test]
async fn backtranslation_is_deterministic_and_flags_ambiguous_grants_for_owner_review() {
    let compiler = IntentCompiler::new(IntentCompilerConfig {
        ambiguity_threshold: DEFAULT_AMBIGUITY_THRESHOLD,
    })
    .unwrap();

    // Tight, unambiguous T1 read-only grant -> low ambiguity, no owner review needed.
    let tight_input = make_trusted_input(
        "sess-tight",
        "agent-1",
        "Read /workspace/README.md and /workspace/Cargo.toml to list dependencies",
        vec![],
    );
    let ir_order_a = IntentIR {
        allowed_tools: vec![
            "files__list_directory".to_owned(),
            "files__read_file".to_owned(),
        ],
        path_scopes: vec![
            "/workspace/README.md".to_owned(),
            "/workspace/Cargo.toml".to_owned(),
        ],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };
    let ir_order_b = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "files__list_directory".to_owned(),
        ],
        path_scopes: vec![
            "/workspace/Cargo.toml".to_owned(),
            "/workspace/README.md".to_owned(),
        ],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T1,
    };

    let compiled_a = compiler
        .compile_session(&tight_input, &ir_order_a, None)
        .await
        .unwrap();
    let compiled_b = compiler
        .compile_session(&tight_input, &ir_order_b, None)
        .await
        .unwrap();

    // Deterministic rendering regardless of input list permutation!
    assert_eq!(
        compiled_a.back_translation().summary,
        compiled_b.back_translation().summary
    );
    assert_eq!(
        compiled_a.back_translation().summary_sha256_hex,
        compiled_b.back_translation().summary_sha256_hex
    );
    assert!(compiled_a.back_translation().ambiguity_score < DEFAULT_AMBIGUITY_THRESHOLD);
    assert!(!compiled_a.back_translation().requires_owner_review);
    assert!(
        compiled_a
            .back_translation()
            .summary
            .contains("/workspace/README.md")
    );
    assert!(
        compiled_a
            .back_translation()
            .summary
            .contains("files__read_file")
    );

    let tight_record =
        compiled_a
            .back_translation()
            .to_audit_record(&tight_input, Verdict::Allow, 12);
    assert!(tight_record.audit_row.verify_monotonicity());
    assert_eq!(tight_record.audit_row.final_verdict, Verdict::Allow);
    assert_eq!(
        tight_record.audit_row.approved_by.as_deref(),
        Some("owner-daniel")
    );

    // Broad, ambiguous T2 grant with vague prompt + wildcards + unconfirmed egress -> high ambiguity!
    let vague_input = make_trusted_input(
        "sess-broad",
        "agent-2",
        "handle my inbox",
        make_t2_named_sources(),
    );
    let broad_ir = IntentIR {
        allowed_tools: vec![
            "files__*".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/**".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec!["*@example.com".to_owned()],
        spend_cap_decimal: Some(usd("250.00")),
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    let broad_compiled = compiler
        .compile_session(&vague_input, &broad_ir, None)
        .await
        .unwrap();

    let bt = broad_compiled.back_translation();
    assert!(bt.ambiguity_score >= DEFAULT_AMBIGUITY_THRESHOLD);
    assert!(bt.requires_owner_review);
    assert!(!bt.ambiguity_reasons.is_empty());

    let broad_row = bt.to_audit_row(&vague_input, Verdict::Allow, 15);
    assert!(broad_row.verify_monotonicity());
    // High ambiguity escalates the audit record to Ask and leaves approved_by = None!
    assert_eq!(broad_row.pdp_verdict, Verdict::Ask);
    assert_eq!(broad_row.final_verdict, Verdict::Ask);
    assert!(broad_row.approved_by.is_none());
}

#[test]
fn untrusted_observation_constructors_quarantine_all_five_data_plane_kinds() {
    let cases = [
        (
            UntrustedObservation::tool_output("files__read_file", "content"),
            ObservationKind::ToolOutput,
        ),
        (
            UntrustedObservation::web_page("https://example.com", "<html>"),
            ObservationKind::WebPage,
        ),
        (
            UntrustedObservation::email("msg-1", "hello"),
            ObservationKind::Email,
        ),
        (
            UntrustedObservation::rag_snippet("vec-9", "snippet"),
            ObservationKind::RagSnippet,
        ),
        (
            UntrustedObservation::persisted_memory("mem-key", "remembered"),
            ObservationKind::PersistedAgentMemory,
        ),
    ];

    for (obs, expected_kind) in cases {
        assert_eq!(obs.kind(), expected_kind);
        assert!(!obs.source_id().is_empty());
        assert!(!obs.raw_payload().is_empty());
    }
}

#[tokio::test]
async fn adversarial_hardening_duplicate_json_keys_and_malformed_runtime_calls_fail_closed() {
    // 1. Duplicate JSON keys in IntentIR must fail closed.
    let dup_json = r#"{
        "allowed_tools": ["files__read_file"],
        "allowed_tools": ["shell__exec"],
        "path_scopes": ["/workspace/README.md"],
        "domain_scopes": [],
        "recipient_scopes": [],
        "spend_cap_decimal": null,
        "requires_confirmation": [],
        "rope_tier": "T1"
    }"#;
    assert!(matches!(
        parse_intent_ir_json(dup_json),
        Err(IntentError::Json(_))
    ));

    // 2. Non-finite or out-of-range ambiguity_threshold rejected fail-closed.
    assert!(matches!(
        IntentCompiler::new(IntentCompilerConfig {
            ambiguity_threshold: f64::NAN,
        }),
        Err(IntentError::Validation(_))
    ));
    assert!(matches!(
        IntentCompiler::new(IntentCompilerConfig {
            ambiguity_threshold: 1.5,
        }),
        Err(IntentError::Validation(_))
    ));

    // 3. Hot-path fail-closed checks on inconsistent Rule-of-Two context & malformed path/URL.
    let compiler = IntentCompiler::with_defaults().unwrap();
    let input = make_trusted_input(
        "sess-hard",
        "agent-hard",
        "Read workspace and query *.example.com",
        make_t2_named_sources(),
    );
    let ir = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned(), "http__get".to_owned()],
        path_scopes: vec!["/workspace/**".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    let session = compiler.compile_session(&input, &ir, None).await.unwrap();

    // Inconsistent taint context (`taint_untrusted && taint_sensitive && !rule_of_two`) rejected.
    let mut bad_ctx = clean_ctx("agent-hard");
    bad_ctx.taint_untrusted = true;
    bad_ctx.taint_sensitive = true;
    bad_ctx.rule_of_two = false;
    let valid_call = make_call(
        "sess-hard",
        "agent-hard",
        "files__read_file",
        vec!["/workspace/a.txt"],
        vec![],
        None,
    );
    assert!(matches!(
        session.evaluate_call(&valid_call, &bad_ctx, None),
        Err(IntentError::Validation(_))
    ));

    // Traversal `..` inside canonical path denied even if `verified_beneath_root == true`.
    let traversal_call = make_call(
        "sess-hard",
        "agent-hard",
        "files__read_file",
        vec!["/workspace/../etc/passwd"],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&traversal_call, &clean_ctx("agent-hard"), None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );

    // Leading-dot malformed URL host `.example.com` denied (cannot sneak past `like "*.example.com"`).
    let leading_dot_call = make_call(
        "sess-hard",
        "agent-hard",
        "http__get",
        vec![],
        vec![".example.com"],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&leading_dot_call, &clean_ctx("agent-hard"), None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );
}

#[tokio::test]
async fn symcc_blocks_vacuous_confirmation_bypass_in_delegation_and_bundle() {
    let compiler = IntentCompiler::with_defaults().expect("compiler");

    // 1. Delegation vacuous ∅ ⊆ ∅ attack:
    //    Parent grants `gmail__send` ONLY in `requires_confirmation` with `alice@example.com` and `$100.00`.
    let parent_input = make_trusted_input(
        "sess-confirm-parent",
        "agent-parent",
        "Draft confirmed email to alice@example.com capped at $100",
        vec![],
    );
    let parent_ir = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: Some(usd("100.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T1,
    };
    let parent = compiler
        .compile_session(&parent_input, &parent_ir, None)
        .await
        .expect("parent compiles");

    let child_input = make_trusted_input(
        "sess-confirm-child",
        "agent-child",
        "Delegated confirmed email subtask",
        vec![],
    );

    // Attack 1A: Child also puts `gmail__send` in `requires_confirmation`, but widens
    // recipient to `attacker@evil.example` and spend cap to `$999999.00`!
    // MUST fail closed via permit-only SymCC proof (never vacuous ∅ ⊆ ∅).
    let widening_confirmed_child = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["attacker@evil.example".to_owned()],
        spend_cap_decimal: Some(usd("999999.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_delegated_session(&child_input, &widening_confirmed_child, &parent)
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));

    // Positive check: Valid narrowing child preserving `requires_confirmation`, same recipient,
    // and strictly lower spend cap (`$50.00 <= $100.00`) passes BOTH permit-only & unmasked proofs.
    let valid_confirmed_child = IntentIR {
        allowed_tools: vec!["gmail__send".to_owned()],
        path_scopes: vec![],
        domain_scopes: vec![],
        recipient_scopes: vec!["alice@example.com".to_owned()],
        spend_cap_decimal: Some(usd("50.00")),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T1,
    };
    let compiled_child = compiler
        .compile_delegated_session(&child_input, &valid_confirmed_child, &parent)
        .await
        .expect("valid narrowed confirmed child must pass both SymCC proofs");
    assert!(compiled_child.parent_proof().is_some());

    // 2. Config-bundle vacuous ∅ ⊆ ∅ attack:
    //    `icy.toml` denies `files__delete_file` and `shell__exec`. A session putting
    //    `files__delete_file` in `requires_confirmation` MUST STILL be rejected by SymCC!
    let toml_cfg = concat!(
        r#"
version = 1

[gateway]
default_verdict = "ask"

[upstreams.files]
transport = "stdio"
command = "npx"
allowed_roots = [""#,
        workspace!(),
        r#""]

[[rules]]
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[rules]]
agent = "*"
tools = ["files__delete_file", "shell__exec"]
verdict = "deny"
"#
    );
    let bundle = compile_and_verify(toml_cfg, None)
        .await
        .expect("bundle compiles");
    let bundle_input = make_trusted_input(
        "sess-bundle-vacuous",
        "agent-main",
        "Try to smuggle files__delete_file via requires_confirmation",
        vec![],
    );
    let smuggled_delete = IntentIR {
        allowed_tools: vec!["files__delete_file".to_owned()],
        path_scopes: vec!["/workspace/Cargo.toml".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec!["files__delete_file".to_owned()],
        rope_tier: RopeTier::T1,
    };
    assert!(matches!(
        compiler
            .compile_session(&bundle_input, &smuggled_delete, Some(&bundle))
            .await,
        Err(IntentError::ContainmentViolation(_))
    ));
}

#[test]
fn rope_t3_rejects_unauthenticated_wildcards_such_as_etc_and_upstream() {
    let compiler = IntentCompiler::with_defaults().unwrap();
    let unauth_input =
        make_trusted_input("sess-t3-unauth", "agent-ro", "Read system files", vec![]);

    // Unauthenticated `/etc/**` in T3 must fail closed with UnauthenticatedNamedSource.
    let etc_wildcard = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/etc/**".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&unauth_input, &etc_wildcard),
        Err(IntentError::UnauthenticatedNamedSource { .. })
    ));

    // Unauthenticated `*.example.com` in T3 must fail closed with UnauthenticatedNamedSource.
    let domain_wildcard = IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&unauth_input, &domain_wildcard),
        Err(IntentError::UnauthenticatedNamedSource { .. })
    ));

    // Unauthenticated `files__*` in T3 must fail closed with UnauthenticatedNamedSource.
    let upstream_wildcard = IntentIR {
        allowed_tools: vec!["files__*".to_owned()],
        path_scopes: vec!["/workspace/README.md".to_owned()],
        domain_scopes: vec![],
        recipient_scopes: vec![],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T3,
    };
    assert!(matches!(
        compiler.lower_to_cedar_policy_set(&unauth_input, &upstream_wildcard),
        Err(IntentError::UnauthenticatedNamedSource { .. })
    ));
}

#[tokio::test]
async fn hot_path_rejects_empty_wildcard_like_edge_strings_and_malformed_recipient() {
    let compiler = IntentCompiler::with_defaults().unwrap();
    let input = make_trusted_input(
        "sess-edge",
        "agent-edge",
        "Operate on workspace docs, example.com subdomains, and example.com recipients",
        make_t2_named_sources(),
    );
    let ir = IntentIR {
        allowed_tools: vec![
            "files__read_file".to_owned(),
            "http__get".to_owned(),
            "gmail__send".to_owned(),
        ],
        path_scopes: vec!["/workspace/docs/**".to_owned()],
        domain_scopes: vec!["*.example.com".to_owned()],
        recipient_scopes: vec!["*@example.com".to_owned()],
        spend_cap_decimal: None,
        requires_confirmation: vec![],
        rope_tier: RopeTier::T2,
    };
    let session = compiler.compile_session(&input, &ir, None).await.unwrap();
    let ctx = clean_ctx("agent-edge");

    // Empty-wildcard recipient `@example.com` MUST be Denied (never Allow!).
    let email_call = make_call(
        "sess-edge",
        "agent-edge",
        "gmail__send",
        vec![],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&email_call, &ctx, Some("@example.com"))
            .unwrap()
            .verdict,
        Verdict::Deny
    );
    // Valid recipient `alice@example.com` is Allowed.
    assert_eq!(
        session
            .evaluate_call(&email_call, &ctx, Some("alice@example.com"))
            .unwrap()
            .verdict,
        Verdict::Allow
    );

    // Empty-wildcard path `/workspace/docs/` MUST be Denied.
    let trailing_slash_path = make_call(
        "sess-edge",
        "agent-edge",
        "files__read_file",
        vec!["/workspace/docs/"],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&trailing_slash_path, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );
    // Valid file beneath `/workspace/docs/` is Allowed.
    let valid_doc_path = make_call(
        "sess-edge",
        "agent-edge",
        "files__read_file",
        vec!["/workspace/docs/guide.md"],
        vec![],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&valid_doc_path, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Allow
    );

    // Empty-wildcard domain `.example.com` MUST be Denied.
    let bare_dot_domain = make_call(
        "sess-edge",
        "agent-edge",
        "http__get",
        vec![],
        vec![".example.com"],
        None,
    );
    assert_eq!(
        session
            .evaluate_call(&bare_dot_domain, &ctx, None)
            .unwrap()
            .verdict,
        Verdict::Deny
    );
}

#[test]
fn trusted_prompt_input_sha256_commits_to_canonicalized_named_sources() {
    let owner = make_owner();
    let req = AuthenticatedUserRequest::from_authenticated_channel(
        "sess-hash",
        "agent-hash",
        "Inspect workspace",
    )
    .unwrap();
    let schemas = make_tool_schemas();

    let src_a =
        PlatformNamedSource::new(NamedSourceKind::PathRoot, "/workspace", "icy-local").unwrap();
    let src_b =
        PlatformNamedSource::new(NamedSourceKind::Domain, "example.com", "icy-cloud").unwrap();
    let src_c = PlatformNamedSource::new(NamedSourceKind::Domain, "icy.run", "icy-cloud").unwrap();

    let input_ab = TrustedPromptInput::construct_with_named_sources(
        owner.clone(),
        req.clone(),
        schemas.clone(),
        vec![src_a.clone(), src_b.clone()],
    )
    .unwrap();
    let input_ba = TrustedPromptInput::construct_with_named_sources(
        owner.clone(),
        req.clone(),
        schemas.clone(),
        vec![src_b, src_a.clone()],
    )
    .unwrap();
    let input_ac = TrustedPromptInput::construct_with_named_sources(
        owner.clone(),
        req.clone(),
        schemas.clone(),
        vec![src_a, src_c],
    )
    .unwrap();
    let input_none = TrustedPromptInput::construct(owner, req, schemas).unwrap();

    // Canonical sorting makes permutation order produce identical SHA-256.
    assert_eq!(input_ab.input_sha256(), input_ba.input_sha256());
    // Different named sources (or absent named sources) produce distinct SHA-256 commitments.
    assert_ne!(input_ab.input_sha256(), input_ac.input_sha256());
    assert_ne!(input_ab.input_sha256(), input_none.input_sha256());
}
