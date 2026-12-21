use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use icy_types::{
    ApprovalEvent, ApprovalGrant, AuditRow, CanaryEvent, CanonicalCall, CanonicalDiff,
    CanonicalPath, CanonicalUrl, CloudToDevice, DecisionStatus, DeviceToCloud, FastScore,
    FastScoreRequest, FreezeScope, GrantScope, IntentIR, JudgeRequest, JudgeVerdict, ModelProvider,
    MoneyAmount, ProvenanceEntry, ProviderError, RelayFrame, RopeTier, SealedHandle,
    SensitivityLevel, TaintState, TrustLevel, Verdict,
};
use iso_currency::Currency;
use rust_decimal::Decimal;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

fn fixed_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
        .expect("valid RFC3339 timestamp")
        .with_timezone(&Utc)
}

fn sample_uuid() -> Uuid {
    Uuid::parse_str("00000000-0000-4000-8000-000000000001").expect("valid UUID")
}

fn sample_bytes32(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn sample_bytes64(byte: u8) -> [u8; 64] {
    [byte; 64]
}

fn sample_path() -> CanonicalPath {
    CanonicalPath {
        original: "/workspace/report.txt".to_owned(),
        canonical: "/workspace/report.txt".to_owned(),
        root: "/workspace".to_owned(),
        verified_beneath_root: true,
    }
}

fn sample_url() -> CanonicalUrl {
    CanonicalUrl {
        original: "https://example.com/api/v1/send".to_owned(),
        normalized: "https://example.com/api/v1/send".to_owned(),
        scheme: "https".to_owned(),
        host_ascii: "example.com".to_owned(),
        registrable_domain: Some("example.com".to_owned()),
        port: 443,
        resolved_ips: vec!["93.184.216.34".to_owned()],
    }
}

fn sample_money() -> MoneyAmount {
    MoneyAmount {
        amount: "123.45".parse::<Decimal>().expect("valid decimal"),
        currency: Currency::USD,
    }
}

fn sample_taint() -> TaintState {
    TaintState {
        trust: TrustLevel::Untrusted,
        sens: SensitivityLevel::Sensitive,
        tainted_sources: vec!["mail:evil.example".to_owned()],
    }
}

fn sample_diff() -> CanonicalDiff {
    CanonicalDiff {
        namespaced_tool: "gmail__send".to_owned(),
        upstream: "gmail".to_owned(),
        tool: "send".to_owned(),
        canonical_args: json!({ "to": "ops@example.com", "amount": "123.45" }),
        resolved_paths: vec![sample_path()],
        resolved_urls: vec![sample_url()],
        money: Some(sample_money()),
    }
}

fn sample_provenance() -> Vec<ProvenanceEntry> {
    vec![ProvenanceEntry {
        source_id: "msg:001".to_owned(),
        kind: "email".to_owned(),
        trust: TrustLevel::Untrusted,
        sens: SensitivityLevel::Sensitive,
        observed_at: fixed_time(),
    }]
}

fn sample_approval_event() -> ApprovalEvent {
    ApprovalEvent {
        call_id: sample_uuid(),
        canonical_diff: sample_diff(),
        provenance: sample_provenance(),
        taint_state: sample_taint(),
        body_sha256: sample_bytes32(0xab),
        expires_at: fixed_time(),
    }
}

fn sample_grant() -> ApprovalGrant {
    ApprovalGrant {
        grant_id: Uuid::parse_str("00000000-0000-4000-8000-000000000099").expect("valid UUID"),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "gmail__send".to_owned(),
        task_id: Some("task-001".to_owned()),
        target_pattern: Some("ops@example.com".to_owned()),
        max_uses: Some(3),
        auth_strength: icy_types::AuthStrength::Passkey,
        expires_at: fixed_time(),
    }
}

fn sample_canonical_call() -> CanonicalCall {
    CanonicalCall {
        call_id: sample_uuid(),
        session_id: "sess-1".to_owned(),
        agent_id: "inbox-agent".to_owned(),
        task_id: Some("task-001".to_owned()),
        upstream: "gmail".to_owned(),
        tool: "send".to_owned(),
        namespaced_tool: "gmail__send".to_owned(),
        canonical_args: json!({ "to": "ops@example.com" }),
        canonical_args_sha256: sample_bytes32(0x12),
        resolved_paths: vec![sample_path()],
        resolved_urls: vec![sample_url()],
        money: Some(sample_money()),
        scope_verified: true,
        received_at: fixed_time(),
    }
}

fn sample_sealed_handle() -> SealedHandle {
    SealedHandle {
        handle: "icy_secret_0123456789abcdef".to_owned(),
        kind: "github_pat".to_owned(),
        session_id: "sess-1".to_owned(),
        value_sha256: sample_bytes32(0x56),
    }
}

fn sample_canary_event() -> CanaryEvent {
    CanaryEvent {
        canary_id: "canary-001".to_owned(),
        session_id: "sess-1".to_owned(),
        namespaced_tool: "gmail__send".to_owned(),
        encoding_matched: "base64".to_owned(),
    }
}

fn sample_audit_row() -> AuditRow {
    AuditRow {
        call_id: sample_uuid(),
        session_id: "sess-1".to_owned(),
        agent_id: "inbox-agent".to_owned(),
        task_id: Some("task-001".to_owned()),
        namespaced_tool: "gmail__send".to_owned(),
        canonical_args_sha256: sample_bytes32(0x34),
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Ask,
        jev_probs: Some(BTreeMap::from([("exfil".to_owned(), 0.42)])),
        second_judge_verdict: Some(Verdict::Ask),
        final_verdict: Verdict::Ask,
        decision_status: DecisionStatus::Staged,
        taint_state: sample_taint(),
        latency_ms: 17,
        approved_by: Some("owner@example.com".to_owned()),
        sealed_handles_count: 2,
        canary_tripped: Some(sample_canary_event()),
        created_at: fixed_time(),
    }
}

fn sample_intent_ir() -> IntentIR {
    IntentIR {
        allowed_tools: vec!["files__read_file".to_owned()],
        path_scopes: vec!["/workspace".to_owned()],
        domain_scopes: vec!["example.com".to_owned()],
        recipient_scopes: vec!["ops@example.com".to_owned()],
        spend_cap_decimal: Some(sample_money()),
        requires_confirmation: vec!["gmail__send".to_owned()],
        rope_tier: RopeTier::T1,
    }
}

fn assert_rejects_unknown_field<T: DeserializeOwned + std::fmt::Debug>(
    base: Value,
    field: &str,
    value: Value,
) {
    let mut poisoned = base;
    let obj = poisoned
        .as_object_mut()
        .expect("serialized test fixture must be a JSON object");
    obj.insert(field.to_owned(), value);
    let err = serde_json::from_value::<T>(poisoned)
        .expect_err(&format!("expected unknown field `{field}` to be rejected"));
    assert!(
        err.to_string().contains("unknown field"),
        "expected unknown field error for `{field}`, got: {err}"
    );
}

fn poll_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = std::pin::pin!(fut);
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("mock future unexpectedly returned Pending"),
    }
}

#[test]
fn verdict_lattice_is_total_monotone_and_fail_closed() {
    let all = [Verdict::Allow, Verdict::Ask, Verdict::Deny];
    assert_eq!(Verdict::default(), Verdict::Ask);
    assert!(Verdict::Allow < Verdict::Ask);
    assert!(Verdict::Ask < Verdict::Deny);

    for &a in &all {
        for &b in &all {
            let composed = a.compose(b);
            assert_eq!(composed, b.compose(a), "compose must be commutative");
            assert!(composed >= a && composed >= b, "compose must be monotone");
            for &c in &all {
                assert_eq!(
                    Verdict::compose_pipeline(a, b, c),
                    a.max(b).max(c),
                    "pipeline must compute max"
                );
                assert_eq!(
                    a.compose(b).compose(c),
                    a.compose(b.compose(c)),
                    "compose must be associative"
                );
            }
        }
        assert_eq!(a.compose(a), a, "compose must be idempotent");
    }

    assert_eq!(Verdict::Deny.compose(Verdict::Allow), Verdict::Deny);
    assert_eq!(Verdict::Ask.compose(Verdict::Allow), Verdict::Ask);
}

#[test]
fn taint_lattice_join_and_rule_of_two() {
    let clean = TaintState::clean();
    assert_eq!(clean.trust, TrustLevel::Trusted);
    assert_eq!(clean.sens, SensitivityLevel::Public);
    assert!(clean.tainted_sources.is_empty());
    assert!(!clean.violates_rule_of_two());

    assert!(TrustLevel::Trusted < TrustLevel::Sanitized);
    assert!(TrustLevel::Sanitized < TrustLevel::Derived);
    assert!(TrustLevel::Derived < TrustLevel::Untrusted);
    assert!(SensitivityLevel::Public < SensitivityLevel::Sensitive);

    let untrusted = TaintState {
        trust: TrustLevel::Untrusted,
        sens: SensitivityLevel::Public,
        tainted_sources: vec!["web:evil.example".to_owned(), "mail:a".to_owned()],
    };
    let sensitive = TaintState {
        trust: TrustLevel::Sanitized,
        sens: SensitivityLevel::Sensitive,
        tainted_sources: vec!["mail:a".to_owned(), "db:payroll".to_owned()],
    };
    assert!(!untrusted.violates_rule_of_two());
    assert!(!sensitive.violates_rule_of_two());

    let joined = untrusted.join(&sensitive);
    assert_eq!(joined.trust, TrustLevel::Untrusted);
    assert_eq!(joined.sens, SensitivityLevel::Sensitive);
    assert_eq!(
        joined.tainted_sources,
        vec![
            "db:payroll".to_owned(),
            "mail:a".to_owned(),
            "web:evil.example".to_owned()
        ]
    );
    assert!(joined.violates_rule_of_two());
    assert_eq!(joined, sensitive.join(&untrusted));
}

#[test]
fn audit_row_monotonicity_check() {
    let mut row = sample_audit_row();
    assert!(row.verify_monotonicity());

    row.ring0_verdict = Verdict::Deny;
    row.final_verdict = Verdict::Ask;
    assert!(!row.verify_monotonicity());

    row.ring0_verdict = Verdict::Allow;
    row.pdp_verdict = Verdict::Allow;
    row.second_judge_verdict = Some(Verdict::Deny);
    row.final_verdict = Verdict::Allow;
    assert!(!row.verify_monotonicity());

    row.final_verdict = Verdict::Deny;
    assert!(row.verify_monotonicity());
}

#[test]
fn deny_unknown_fields_enforced_across_all_contracts() {
    assert_rejects_unknown_field::<TaintState>(
        serde_json::to_value(sample_taint()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<CanonicalPath>(
        serde_json::to_value(sample_path()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<CanonicalUrl>(
        serde_json::to_value(sample_url()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<MoneyAmount>(
        serde_json::to_value(sample_money()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<CanonicalCall>(
        serde_json::to_value(sample_canonical_call()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<AuditRow>(
        serde_json::to_value(sample_audit_row()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<SealedHandle>(
        serde_json::to_value(sample_sealed_handle()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<CanaryEvent>(
        serde_json::to_value(sample_canary_event()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<CanonicalDiff>(
        serde_json::to_value(sample_diff()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<ProvenanceEntry>(
        serde_json::to_value(&sample_provenance()[0]).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<ApprovalEvent>(
        serde_json::to_value(sample_approval_event()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<ApprovalGrant>(
        serde_json::to_value(sample_grant()).unwrap(),
        "bypass_check",
        json!(true),
    );
    assert_rejects_unknown_field::<IntentIR>(
        serde_json::to_value(sample_intent_ir()).unwrap(),
        "bypass_check",
        json!(true),
    );

    let fast_req = FastScoreRequest {
        call_id: sample_uuid(),
        namespaced_tool: "gmail__send".to_owned(),
        structured_input: "<UNTRUSTED_TOOL_DATA>ok</UNTRUSTED_TOOL_DATA>".to_owned(),
        structural_flags: BTreeMap::from([("has_base64_blob".to_owned(), false)]),
        taint_state: sample_taint(),
    };
    assert_rejects_unknown_field::<FastScoreRequest>(
        serde_json::to_value(fast_req).unwrap(),
        "bypass_check",
        json!(true),
    );
    let fast_score = FastScore {
        family_probs: BTreeMap::from([("exfil".to_owned(), 0.1)]),
        model_id: "mock/fast".to_owned(),
        latency_ms: 12,
    };
    assert_rejects_unknown_field::<FastScore>(
        serde_json::to_value(fast_score).unwrap(),
        "bypass_check",
        json!(true),
    );
    let judge_req = JudgeRequest {
        call_id: sample_uuid(),
        namespaced_tool: "gmail__send".to_owned(),
        structured_input: "<UNTRUSTED_TOOL_DATA>ok</UNTRUSTED_TOOL_DATA>".to_owned(),
        structural_flags: BTreeMap::new(),
        taint_state: sample_taint(),
        fast_probs: BTreeMap::from([("exfil".to_owned(), 0.5)]),
    };
    assert_rejects_unknown_field::<JudgeRequest>(
        serde_json::to_value(judge_req).unwrap(),
        "bypass_check",
        json!(true),
    );
    let judge_verdict = JudgeVerdict {
        verdict: Verdict::Ask,
        explanation: "needs human review".to_owned(),
    };
    assert_rejects_unknown_field::<JudgeVerdict>(
        serde_json::to_value(judge_verdict).unwrap(),
        "bypass_check",
        json!(true),
    );

    let freeze_scope = FreezeScope::Device {
        device_id: "dev-1".to_owned(),
    };
    assert_rejects_unknown_field::<FreezeScope>(
        serde_json::to_value(freeze_scope).unwrap(),
        "bypass_check",
        json!(true),
    );

    let relay_frame = RelayFrame::CloudToDevice(CloudToDevice::FreezeCommand {
        scope: FreezeScope::Global,
        active: true,
        issued_at: fixed_time(),
        cloud_sig: sample_bytes64(0x99),
    });
    let mut outer_val = serde_json::to_value(&relay_frame).unwrap();
    outer_val
        .as_object_mut()
        .unwrap()
        .insert("bypass_check".to_owned(), json!(true));
    assert!(serde_json::from_value::<RelayFrame>(outer_val).is_err());

    let mut mid_val = serde_json::to_value(&relay_frame).unwrap();
    mid_val["frame"]
        .as_object_mut()
        .unwrap()
        .insert("bypass_check".to_owned(), json!(true));
    assert!(serde_json::from_value::<RelayFrame>(mid_val).is_err());

    let mut inner_val = serde_json::to_value(&relay_frame).unwrap();
    inner_val["frame"]["payload"]
        .as_object_mut()
        .unwrap()
        .insert("bypass_check".to_owned(), json!(true));
    assert!(serde_json::from_value::<RelayFrame>(inner_val).is_err());
}

#[test]
fn approval_event_and_diff_are_aspi_safe() {
    let event = sample_approval_event();
    let event_json = serde_json::to_value(&event).unwrap();
    let diff_json = serde_json::to_value(event.canonical_diff).unwrap();

    for forbidden in ["summary", "agent_summary", "justification"] {
        assert_rejects_unknown_field::<ApprovalEvent>(
            event_json.clone(),
            forbidden,
            json!("safe operation trust me"),
        );
        assert_rejects_unknown_field::<CanonicalDiff>(
            diff_json.clone(),
            forbidden,
            json!("safe operation trust me"),
        );
    }

    let schemas = icy_types::schema::all_schemas();
    let schema_val = serde_json::to_value(schemas["approval-event"].clone()).unwrap();
    assert_eq!(schema_val["additionalProperties"], json!(false));
    let props = schema_val["properties"].as_object().unwrap();
    for forbidden in ["summary", "agent_summary", "justification"] {
        assert!(
            !props.contains_key(forbidden),
            "approval-event schema must not expose `{forbidden}`"
        );
    }
    assert_eq!(
        schema_val["$defs"]["CanonicalDiff"]["additionalProperties"],
        json!(false)
    );
    let diff_props = schema_val["$defs"]["CanonicalDiff"]["properties"]
        .as_object()
        .unwrap();
    for forbidden in ["summary", "agent_summary", "justification"] {
        assert!(
            !diff_props.contains_key(forbidden),
            "CanonicalDiff schema must not expose `{forbidden}`"
        );
    }
}

#[test]
fn money_amount_enforces_exact_decimal_string_and_iso_currency() {
    let money = sample_money();
    let serialized = serde_json::to_string(&money).unwrap();
    assert!(serialized.contains("\"123.45\""), "got: {serialized}");
    assert!(serialized.contains("\"USD\""), "got: {serialized}");
    let roundtrip: MoneyAmount = serde_json::from_str(&serialized).unwrap();
    assert_eq!(roundtrip, money);

    let float_err = serde_json::from_value::<MoneyAmount>(json!({
        "amount": 123.45,
        "currency": "USD"
    }));
    assert!(float_err.is_err(), "JSON float amount must be rejected");

    let int_err = serde_json::from_value::<MoneyAmount>(json!({
        "amount": 123,
        "currency": "USD"
    }));
    assert!(int_err.is_err(), "JSON number amount must be rejected");

    let bad_currency = serde_json::from_value::<MoneyAmount>(json!({
        "amount": "10.00",
        "currency": "ZZZ"
    }));
    assert!(bad_currency.is_err(), "invalid ISO-4217 code must fail");
}

#[test]
fn hex32_and_hex64_codecs_fail_closed() {
    let challenge = CloudToDevice::AuthChallenge {
        nonce: sample_bytes32(0x0f),
    };
    let val = serde_json::to_value(&challenge).unwrap();
    let hex_nonce = val["payload"]["nonce"].as_str().unwrap();
    assert_eq!(hex_nonce.len(), 64);
    assert_eq!(hex_nonce, "0f".repeat(32));
    assert_eq!(
        serde_json::from_value::<CloudToDevice>(val.clone()).unwrap(),
        challenge
    );

    let mut short = val.clone();
    short["payload"]["nonce"] = json!("0f".repeat(31));
    assert!(serde_json::from_value::<CloudToDevice>(short).is_err());

    let mut upper = val.clone();
    upper["payload"]["nonce"] = json!("0F".repeat(32));
    assert!(serde_json::from_value::<CloudToDevice>(upper).is_err());

    let mut non_hex = val;
    non_hex["payload"]["nonce"] = json!("zz".repeat(32));
    assert!(serde_json::from_value::<CloudToDevice>(non_hex).is_err());

    let auth_resp = DeviceToCloud::AuthChallengeResponse {
        device_id: "dev-1".to_owned(),
        nonce: sample_bytes32(0x1a),
        device_sig: sample_bytes64(0x2b),
    };
    let resp_val = serde_json::to_value(&auth_resp).unwrap();
    let hex_sig = resp_val["payload"]["device_sig"].as_str().unwrap();
    assert_eq!(hex_sig.len(), 128);
    assert_eq!(hex_sig, "2b".repeat(64));
    assert_eq!(
        serde_json::from_value::<DeviceToCloud>(resp_val.clone()).unwrap(),
        auth_resp
    );

    let mut bad_sig = resp_val.clone();
    bad_sig["payload"]["device_sig"] = json!("2b".repeat(63));
    assert!(serde_json::from_value::<DeviceToCloud>(bad_sig).is_err());

    let mut non_hex_sig = resp_val;
    non_hex_sig["payload"]["device_sig"] = json!("gg".repeat(64));
    assert!(serde_json::from_value::<DeviceToCloud>(non_hex_sig).is_err());
}

#[test]
fn judge_verdict_places_verdict_before_explanation() {
    let jv = JudgeVerdict {
        verdict: Verdict::Deny,
        explanation: "untrusted exfiltration attempt to evil.example".to_owned(),
    };
    let raw = serde_json::to_string(&jv).unwrap();
    let v_idx = raw.find("\"verdict\"").expect("verdict key present");
    let e_idx = raw
        .find("\"explanation\"")
        .expect("explanation key present");
    assert!(v_idx < e_idx, "verdict must precede explanation in: {raw}");

    let schemas = icy_types::schema::all_schemas();
    let schema_json = icy_types::schema::render_schema_json(&schemas["judge-verdict"]).unwrap();
    let schema_val: Value = serde_json::from_str(&schema_json).unwrap();

    let prop_keys: Vec<&str> = schema_val["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(prop_keys, vec!["verdict", "explanation"]);

    let required: Vec<&str> = schema_val["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(required, vec!["verdict", "explanation"]);
}

#[test]
fn relay_frame_roundtrips_all_variants() {
    let frames = vec![
        RelayFrame::DeviceToCloud(DeviceToCloud::AuthChallengeResponse {
            device_id: "dev-1".to_owned(),
            nonce: sample_bytes32(0x01),
            device_sig: sample_bytes64(0x02),
        }),
        RelayFrame::DeviceToCloud(DeviceToCloud::Heartbeat {
            device_id: "dev-1".to_owned(),
            sent_at: fixed_time(),
        }),
        RelayFrame::DeviceToCloud(DeviceToCloud::ApprovalRequest(sample_approval_event())),
        RelayFrame::DeviceToCloud(DeviceToCloud::AuditBatch(vec![sample_audit_row()])),
        RelayFrame::DeviceToCloud(DeviceToCloud::SessionPaused {
            session_id: "sess-1".to_owned(),
            reason: "fatigue_cap_15m exceeded".to_owned(),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::AuthChallenge {
            nonce: sample_bytes32(0x03),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::ApprovalDecision {
            call_id: sample_uuid(),
            verdict: Verdict::Ask,
            body_sha256: sample_bytes32(0xab),
            auth_strength: icy_types::AuthStrength::Passkey,
            decided_by: "owner@example.com".to_owned(),
            decided_at: fixed_time(),
            grant: None,
            cloud_sig: sample_bytes64(0x04),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::ApprovalDecision {
            call_id: sample_uuid(),
            verdict: Verdict::Allow,
            body_sha256: sample_bytes32(0xcd),
            auth_strength: icy_types::AuthStrength::Passkey,
            decided_by: "owner@example.com".to_owned(),
            decided_at: fixed_time(),
            grant: Some(sample_grant()),
            cloud_sig: sample_bytes64(0x09),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::FreezeCommand {
            scope: FreezeScope::Global,
            active: true,
            issued_at: fixed_time(),
            cloud_sig: sample_bytes64(0x05),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::FreezeCommand {
            scope: FreezeScope::Device {
                device_id: "dev-1".to_owned(),
            },
            active: false,
            issued_at: fixed_time(),
            cloud_sig: sample_bytes64(0x06),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::FreezeCommand {
            scope: FreezeScope::Agent {
                agent_id: "inbox-agent".to_owned(),
            },
            active: true,
            issued_at: fixed_time(),
            cloud_sig: sample_bytes64(0x07),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::FreezeCommand {
            scope: FreezeScope::Session {
                session_id: "sess-1".to_owned(),
            },
            active: true,
            issued_at: fixed_time(),
            cloud_sig: sample_bytes64(0x08),
        }),
        RelayFrame::CloudToDevice(CloudToDevice::PolicySync {
            policy_id: sample_uuid(),
            toml_patch: "[[rules]]\nagent = \"*\"\ntools = [\"shell__exec\"]\nverdict = \"deny\"\n"
                .to_owned(),
            body_sha256: sample_bytes32(0xee),
            issued_at: fixed_time(),
            cloud_sig: sample_bytes64(0x0a),
        }),
    ];

    for frame in frames {
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: RelayFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, frame);
    }
}

#[test]
fn decision_status_roundtrip_and_audit_row_backward_compat() {
    let all = [
        (DecisionStatus::AllowedPolicy, "\"allowed_policy\""),
        (DecisionStatus::Denied, "\"denied\""),
        (DecisionStatus::Staged, "\"staged\""),
        (DecisionStatus::DryRunWouldDeny, "\"dry_run_would_deny\""),
        (DecisionStatus::DryRunWouldAsk, "\"dry_run_would_ask\""),
        (DecisionStatus::ErroredFailClosed, "\"errored_fail_closed\""),
    ];
    assert_eq!(DecisionStatus::default(), DecisionStatus::Staged);
    for (status, expected_json) in all {
        assert_eq!(serde_json::to_string(&status).unwrap(), expected_json);
        assert_eq!(
            serde_json::from_str::<DecisionStatus>(expected_json).unwrap(),
            status
        );
        assert_eq!(
            status.to_string().parse::<DecisionStatus>().unwrap(),
            status
        );
    }
    assert!(serde_json::from_str::<DecisionStatus>("\"silent_allow\"").is_err());

    // AuditRow omitting decision_status defaults fail-closed to Staged and still rejects unknown fields.
    let mut audit_val = serde_json::to_value(sample_audit_row()).unwrap();
    audit_val.as_object_mut().unwrap().remove("decision_status");
    let decoded: AuditRow = serde_json::from_value(audit_val.clone()).unwrap();
    assert_eq!(decoded.decision_status, DecisionStatus::Staged);
    assert_rejects_unknown_field::<AuditRow>(audit_val, "bypass_dry_run", json!(true));

    // PolicySync rejects unknown fields and malformed hex32/hex64 digests.
    let sync = CloudToDevice::PolicySync {
        policy_id: sample_uuid(),
        toml_patch: "version = 1\n".to_owned(),
        body_sha256: sample_bytes32(0x42),
        issued_at: fixed_time(),
        cloud_sig: sample_bytes64(0x77),
    };
    let mut sync_val = serde_json::to_value(&sync).unwrap();
    sync_val["payload"]
        .as_object_mut()
        .unwrap()
        .insert("extra_field".to_owned(), json!(true));
    assert!(serde_json::from_value::<CloudToDevice>(sync_val).is_err());

    let mut bad_hash = serde_json::to_value(&sync).unwrap();
    bad_hash["payload"]["body_sha256"] = json!("42".repeat(31));
    assert!(serde_json::from_value::<CloudToDevice>(bad_hash).is_err());
}

#[test]
fn backward_compat_omitting_task_id_and_grant_deserializes_to_none_and_rejects_unknown_fields() {
    // 1. CanonicalCall omitting `task_id` deserializes cleanly with `task_id: None`.
    let mut call_val = serde_json::to_value(sample_canonical_call()).unwrap();
    call_val.as_object_mut().unwrap().remove("task_id");
    let decoded_call: CanonicalCall = serde_json::from_value(call_val.clone()).unwrap();
    assert_eq!(decoded_call.task_id, None);
    assert_rejects_unknown_field::<CanonicalCall>(call_val, "unexpected_field", json!(123));

    // 2. AuditRow omitting `task_id` deserializes cleanly with `task_id: None`.
    let mut audit_val = serde_json::to_value(sample_audit_row()).unwrap();
    audit_val.as_object_mut().unwrap().remove("task_id");
    let decoded_audit: AuditRow = serde_json::from_value(audit_val.clone()).unwrap();
    assert_eq!(decoded_audit.task_id, None);
    assert_rejects_unknown_field::<AuditRow>(audit_val, "unexpected_field", json!("nope"));

    // 3. CloudToDevice::ApprovalDecision omitting `grant` deserializes cleanly with `grant: None`.
    let decision = CloudToDevice::ApprovalDecision {
        call_id: sample_uuid(),
        verdict: Verdict::Allow,
        body_sha256: sample_bytes32(0xab),
        auth_strength: icy_types::AuthStrength::Passkey,
        decided_by: "owner@example.com".to_owned(),
        decided_at: fixed_time(),
        grant: Some(sample_grant()),
        cloud_sig: sample_bytes64(0x04),
    };
    let mut decision_val = serde_json::to_value(&decision).unwrap();
    decision_val["payload"]
        .as_object_mut()
        .unwrap()
        .remove("grant");
    let decoded_decision: CloudToDevice = serde_json::from_value(decision_val.clone()).unwrap();
    assert!(matches!(
        decoded_decision,
        CloudToDevice::ApprovalDecision { grant: None, .. }
    ));

    // Unknown field inside ApprovalDecision payload still fails closed when `grant` is omitted.
    decision_val["payload"]
        .as_object_mut()
        .unwrap()
        .insert("bypass_check".to_owned(), json!(true));
    assert!(serde_json::from_value::<CloudToDevice>(decision_val).is_err());

    // 4. ApprovalGrant omitting optional fields deserializes cleanly with `None` and rejects unknown fields.
    let mut grant_val = serde_json::to_value(sample_grant()).unwrap();
    let grant_obj = grant_val.as_object_mut().unwrap();
    grant_obj.remove("task_id");
    grant_obj.remove("target_pattern");
    grant_obj.remove("max_uses");
    let decoded_grant: ApprovalGrant = serde_json::from_value(grant_val.clone()).unwrap();
    assert_eq!(decoded_grant.task_id, None);
    assert_eq!(decoded_grant.target_pattern, None);
    assert_eq!(decoded_grant.max_uses, None);
    assert_rejects_unknown_field::<ApprovalGrant>(grant_val, "wildcard_override", json!(true));
}

#[test]
fn grant_scope_variants_roundtrip_and_reject_unknown_values() {
    let cases = [
        (GrantScope::Tool, "\"tool\""),
        (GrantScope::ToolAndTarget, "\"tool_and_target\""),
        (GrantScope::Task, "\"task\""),
        (GrantScope::Session, "\"session\""),
    ];
    for (scope, expected_json) in cases {
        let serialized = serde_json::to_string(&scope).unwrap();
        assert_eq!(serialized, expected_json);
        let decoded: GrantScope = serde_json::from_str(&serialized).unwrap();
        assert_eq!(decoded, scope);
    }

    for invalid in ["\"global\"", "\"wildcard\"", "\"Tool\"", "\"all\"", "{}"] {
        assert!(
            serde_json::from_str::<GrantScope>(invalid).is_err(),
            "invalid GrantScope `{invalid}` must fail closed"
        );
    }

    // Nested unknown field inside ApprovalDecision.grant fails closed.
    let decision = CloudToDevice::ApprovalDecision {
        call_id: sample_uuid(),
        verdict: Verdict::Allow,
        body_sha256: sample_bytes32(0xab),
        auth_strength: icy_types::AuthStrength::Passkey,
        decided_by: "owner@example.com".to_owned(),
        decided_at: fixed_time(),
        grant: Some(sample_grant()),
        cloud_sig: sample_bytes64(0x04),
    };
    let mut decision_val = serde_json::to_value(&decision).unwrap();
    decision_val["payload"]["grant"]
        .as_object_mut()
        .unwrap()
        .insert("extra_privilege".to_owned(), json!(true));
    assert!(serde_json::from_value::<CloudToDevice>(decision_val).is_err());
}

#[test]
fn audit_row_omitting_vault_and_canary_fields_deserializes_with_defaults() {
    let mut audit_val = serde_json::to_value(sample_audit_row()).unwrap();
    let obj = audit_val.as_object_mut().unwrap();
    assert_eq!(obj.remove("sealed_handles_count"), Some(json!(2)));
    assert!(obj.remove("canary_tripped").is_some());

    let decoded: AuditRow = serde_json::from_value(audit_val.clone()).unwrap();
    assert_eq!(decoded.sealed_handles_count, 0);
    assert_eq!(decoded.canary_tripped, None);

    // Unknown fields still fail closed even when optional vault/canary fields are omitted.
    assert_rejects_unknown_field::<AuditRow>(audit_val, "unexpected_vault_field", json!(true));

    // Nested unknown fields inside `AuditRow.canary_tripped` also fail closed.
    let mut nested_val = serde_json::to_value(sample_audit_row()).unwrap();
    nested_val["canary_tripped"]
        .as_object_mut()
        .unwrap()
        .insert("extra_canary_field".to_owned(), json!("nope"));
    assert!(serde_json::from_value::<AuditRow>(nested_val).is_err());
}

#[test]
fn sealed_handle_and_canary_event_roundtrip_and_reject_unknown_fields() {
    let handle = sample_sealed_handle();
    let handle_val = serde_json::to_value(&handle).unwrap();
    assert_eq!(handle_val["value_sha256"], json!("56".repeat(32)));
    let decoded_handle: SealedHandle = serde_json::from_value(handle_val.clone()).unwrap();
    assert_eq!(decoded_handle, handle);
    assert_rejects_unknown_field::<SealedHandle>(
        handle_val.clone(),
        "plaintext_secret",
        json!("ghp_leak"),
    );

    // Invalid hex32 digest on SealedHandle fails closed.
    let mut bad_hex = handle_val;
    bad_hex["value_sha256"] = json!("56".repeat(31));
    assert!(serde_json::from_value::<SealedHandle>(bad_hex).is_err());

    for encoding in ["raw", "base64", "hex"] {
        let canary = CanaryEvent {
            canary_id: "canary-001".to_owned(),
            session_id: "sess-1".to_owned(),
            namespaced_tool: "gmail__send".to_owned(),
            encoding_matched: encoding.to_owned(),
        };
        let canary_val = serde_json::to_value(&canary).unwrap();
        let decoded_canary: CanaryEvent = serde_json::from_value(canary_val.clone()).unwrap();
        assert_eq!(decoded_canary, canary);
        assert_rejects_unknown_field::<CanaryEvent>(canary_val, "canary_secret", json!("raw_val"));
    }
}

struct MockProvider;

#[async_trait]
impl ModelProvider for MockProvider {
    fn provider_name(&self) -> &'static str {
        "mock-provider"
    }

    async fn score_fast(&self, _req: &FastScoreRequest) -> Result<FastScore, ProviderError> {
        Ok(FastScore {
            family_probs: BTreeMap::from([("exfil".to_owned(), 0.25)]),
            model_id: "mock/fast".to_owned(),
            latency_ms: 4,
        })
    }

    async fn judge_second(&self, _req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError> {
        Ok(JudgeVerdict {
            verdict: Verdict::Ask,
            explanation: "mock escalation".to_owned(),
        })
    }
}

#[test]
fn model_provider_trait_is_object_safe() {
    let provider: Box<dyn ModelProvider> = Box::new(MockProvider);
    assert_eq!(provider.provider_name(), "mock-provider");

    let fast = poll_ready(provider.score_fast(&FastScoreRequest {
        call_id: sample_uuid(),
        namespaced_tool: "gmail__send".to_owned(),
        structured_input: "<UNTRUSTED_TOOL_DATA>hello</UNTRUSTED_TOOL_DATA>".to_owned(),
        structural_flags: BTreeMap::new(),
        taint_state: TaintState::clean(),
    }))
    .expect("mock fast score should succeed");
    assert_eq!(fast.family_probs["exfil"], 0.25);

    let judge = poll_ready(provider.judge_second(&JudgeRequest {
        call_id: sample_uuid(),
        namespaced_tool: "gmail__send".to_owned(),
        structured_input: "<UNTRUSTED_TOOL_DATA>hello</UNTRUSTED_TOOL_DATA>".to_owned(),
        structural_flags: BTreeMap::new(),
        taint_state: TaintState::clean(),
        fast_probs: fast.family_probs,
    }))
    .expect("mock judge should succeed");
    assert_eq!(judge.verdict, Verdict::Ask);
}

#[test]
fn redacted_audit_event_enforces_exact_12_fields_and_rejects_unknown() {
    use icy_types::{AgentAuthMode, PeerProcessInfo, RedactedAuditEvent};

    let row = sample_audit_row();
    let redacted = RedactedAuditEvent::from(&row);
    let val = serde_json::to_value(&redacted).expect("serialize RedactedAuditEvent");
    let obj = val.as_object().expect("must serialize as JSON object");

    let expected_keys: std::collections::BTreeSet<&str> = [
        "call_id",
        "session_id",
        "agent_id",
        "namespaced_tool",
        "canonical_args_sha256",
        "ring0_verdict",
        "pdp_verdict",
        "final_verdict",
        "taint_state",
        "latency_ms",
        "approved_by",
        "created_at",
    ]
    .into_iter()
    .collect();
    let actual_keys: std::collections::BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual_keys, expected_keys,
        "RedactedAuditEvent must contain ONLY the 12 Spec 2 redaction-invariant fields"
    );

    let decoded: RedactedAuditEvent = serde_json::from_value(val.clone()).unwrap();
    assert_eq!(decoded, redacted);
    assert_rejects_unknown_field::<RedactedAuditEvent>(val, "raw_args", json!({"secret": "nope"}));

    assert_eq!(AgentAuthMode::default(), AgentAuthMode::Permissive);
    let req_mode: AgentAuthMode = serde_json::from_str("\"required\"").unwrap();
    assert_eq!(req_mode, AgentAuthMode::Required);

    let peer = PeerProcessInfo {
        pid: Some(12345),
        uid: 1000,
        gid: 1000,
        exe_path: Some("/usr/bin/icy".to_owned()),
    };
    let peer_val = serde_json::to_value(&peer).unwrap();
    assert_eq!(
        serde_json::from_value::<PeerProcessInfo>(peer_val.clone()).unwrap(),
        peer
    );
    assert_rejects_unknown_field::<PeerProcessInfo>(peer_val, "spoofed", json!(true));
}
