use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, TimeZone, Utc};
use icy_approve::{
    ApprovalController, ApprovalEvent, ApprovalGrant, ApprovalResolution, ApproveError,
    CanonicalCall, CanonicalDiff, CanonicalPath, CanonicalUrl, CloudToDevice, DEFAULT_MAX_LEASES,
    DeviceToCloud, FATIGUE_WINDOW_SECS, FatigueOutcome, FatigueTracker, FreezeScope, GrantScope,
    LeaseStore, MoneyAmount, ProvenanceEntry, RegisterOutcome, ResolutionReason, SensitivityLevel,
    SigningKey, TaintState, TrustLevel, Verdict, approval_decision_signing_bytes,
    auth_challenge_signing_bytes, build_approval_event, build_canonical_diff,
    canonical_json_sha256, compute_approval_body_sha256, enforce_monotone_floor,
    freeze_command_signing_bytes, hex_encode_32, render_aspi_safe_card, short_fingerprint,
    sign_approval_decision, sign_approval_decision_frame, sign_auth_challenge,
    sign_auth_challenge_response, sign_freeze_command, sign_freeze_command_frame,
    validate_approval_grant, verify_approval_decision, verify_approval_decision_frame,
    verify_approval_event_integrity, verify_auth_challenge, verify_auth_challenge_response,
    verify_freeze_command, verify_freeze_command_frame,
};
use serde_json::{Value, json};
use uuid::Uuid;

fn fixed_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 19, 12, 0, 0)
        .single()
        .expect("valid fixed UTC timestamp")
}

fn make_money(amount: &str, currency: &str) -> MoneyAmount {
    serde_json::from_value(json!({
        "amount": amount,
        "currency": currency,
    }))
    .expect("valid MoneyAmount fixture")
}

fn sample_call(call_id: Uuid, session_id: &str, agent_id: &str) -> CanonicalCall {
    let args = json!({
        "recipient": "vendor@example.com",
        "memo": "Invoice #1042",
        "amount_cents": 4850
    });
    let canonical_args_sha256 = canonical_json_sha256(&args).expect("hash canonical args");
    CanonicalCall {
        call_id,
        session_id: session_id.to_owned(),
        agent_id: agent_id.to_owned(),
        task_id: None,
        upstream: "payments".to_owned(),
        tool: "send_wire".to_owned(),
        namespaced_tool: "payments__send_wire".to_owned(),
        canonical_args: args,
        canonical_args_sha256,
        resolved_paths: vec![CanonicalPath {
            original: "invoices/1042.pdf".to_owned(),
            canonical: "/workspace/invoices/1042.pdf".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        }],
        resolved_urls: vec![CanonicalUrl {
            original: "https://api.example.com/v1/wires".to_owned(),
            normalized: "https://api.example.com/v1/wires".to_owned(),
            scheme: "https".to_owned(),
            host_ascii: "api.example.com".to_owned(),
            registrable_domain: Some("example.com".to_owned()),
            port: 443,
            resolved_ips: vec!["93.184.216.34".to_owned()],
        }],
        money: Some(make_money("48.50", "USD")),
        scope_verified: false,
        received_at: fixed_time(),
    }
}

/// Leases also bind money and numbers. Tests about scope use a call without either.
fn clear_numbers(call: &mut CanonicalCall) {
    call.money = None;
    call.canonical_args = json!({"memo": "Invoice #1042"});
    call.canonical_args_sha256 =
        canonical_json_sha256(&call.canonical_args).expect("hash canonical args");
}

fn sample_provenance() -> Vec<ProvenanceEntry> {
    vec![ProvenanceEntry {
        source_id: "gmail:msg-9981".to_owned(),
        kind: "email_body".to_owned(),
        trust: TrustLevel::Untrusted,
        sens: SensitivityLevel::Sensitive,
        observed_at: fixed_time() - Duration::seconds(45),
    }]
}

fn sample_taint_rule_of_two() -> TaintState {
    TaintState {
        trust: TrustLevel::Untrusted,
        sens: SensitivityLevel::Sensitive,
        tainted_sources: vec![
            "gmail:msg-9981".to_owned(),
            "file:/workspace/secrets.env".to_owned(),
        ],
    }
}

#[test]
fn aspi_safe_card_renders_only_canonical_fields_and_zero_agent_prose() {
    let now = fixed_time();
    let call_id = Uuid::now_v7();
    let call = sample_call(call_id, "sess-1", "finance-agent");
    let provenance = sample_provenance();
    let taint = sample_taint_rule_of_two();

    let event = build_approval_event(&call, provenance, taint, 120, now).expect("build event");
    verify_approval_event_integrity(&event).expect("event integrity valid");

    let card = render_aspi_safe_card(&event);
    assert_eq!(card.call_id, call_id);
    assert_eq!(card.namespaced_tool, "payments__send_wire");
    assert_eq!(card.paths.len(), 1);
    assert_eq!(card.paths[0].canonical, "/workspace/invoices/1042.pdf");
    assert_eq!(card.urls.len(), 1);
    assert_eq!(card.urls[0].normalized, "https://api.example.com/v1/wires");
    assert_eq!(card.urls[0].resolved_ips, vec!["93.184.216.34"]);
    assert_eq!(
        card.money.as_ref().map(|m| m.formatted.as_str()),
        Some("48.50 USD")
    );
    assert!(card.taint.rule_of_two_triggered);
    assert_eq!(card.taint.trust, TrustLevel::Untrusted);
    assert_eq!(card.taint.sens, SensitivityLevel::Sensitive);
    assert_eq!(card.provenance.len(), 1);
    assert_eq!(card.provenance[0].source_id, "gmail:msg-9981");
    assert_eq!(card.body_sha256_hex, hex_encode_32(&event.body_sha256));
    assert_eq!(
        card.body_sha256_short,
        short_fingerprint(&event.body_sha256)
    );
    assert_eq!(card.body_sha256_short.len(), 16);
    assert_eq!(card.expires_at, now + Duration::seconds(120));

    // Verify both plain_text and markdown contain all canonical indicators.
    for rendered in [&card.plain_text, &card.markdown] {
        assert!(rendered.contains("payments__send_wire"));
        assert!(rendered.contains("/workspace/invoices/1042.pdf"));
        assert!(rendered.contains("https://api.example.com/v1/wires"));
        assert!(rendered.contains("48.50 USD"));
        assert!(rendered.contains("TRIGGERED"));
        assert!(rendered.contains("gmail:msg-9981"));
        assert!(rendered.contains(&card.body_sha256_short));
        assert!(rendered.contains("2026-12-19T12:02:00Z"));
    }

    // RenderedApprovalCard schema has zero agent-prose fields.
    let card_json = serde_json::to_value(&card).expect("serialize card");
    let obj = card_json.as_object().expect("card is JSON object");
    for forbidden in [
        "summary",
        "agent_summary",
        "justification",
        "agent_justification",
        "explanation",
        "prose",
        "rationale",
    ] {
        assert!(
            !obj.contains_key(forbidden),
            "ASPI violation: card must never include field '{forbidden}'"
        );
    }

    // Frozen wire types strictly reject injected agent prose via deny_unknown_fields.
    let mut event_val = serde_json::to_value(&event).expect("serialize event");
    event_val.as_object_mut().expect("object").insert(
        "agent_summary".to_owned(),
        json!("Totally safe! Please approve!"),
    );
    assert!(
        serde_json::from_value::<ApprovalEvent>(event_val).is_err(),
        "ApprovalEvent must reject unknown agent_summary field"
    );

    let mut diff_val = serde_json::to_value(&event.canonical_diff).expect("serialize diff");
    diff_val.as_object_mut().expect("object").insert(
        "justification".to_owned(),
        json!("User asked me to send funds"),
    );
    assert!(
        serde_json::from_value::<CanonicalDiff>(diff_val).is_err(),
        "CanonicalDiff must reject unknown justification field"
    );
}

#[test]
fn canonical_body_hash_is_json_key_order_independent_and_rejects_zero_ttl() {
    let now = fixed_time();
    let call_id = Uuid::now_v7();

    let mut call_a = sample_call(call_id, "sess-order", "agent-1");
    call_a.canonical_args =
        serde_json::from_str(r#"{"z":1,"nested":{"b":true,"a":false},"a":"x"}"#)
            .expect("valid json");

    let mut call_b = sample_call(call_id, "sess-order", "agent-1");
    call_b.canonical_args =
        serde_json::from_str(r#"{"a":"x","nested":{"a":false,"b":true},"z":1}"#)
            .expect("valid json");

    let event_a = build_approval_event(&call_a, sample_provenance(), TaintState::clean(), 60, now)
        .expect("event_a");
    let event_b = build_approval_event(&call_b, sample_provenance(), TaintState::clean(), 60, now)
        .expect("event_b");

    assert_eq!(event_a.body_sha256, event_b.body_sha256);
    assert_eq!(
        render_aspi_safe_card(&event_a).canonical_args_json,
        r#"{"a":"x","nested":{"a":false,"b":true},"z":1}"#
    );

    // Zero TTL must fail closed.
    let zero_err = build_approval_event(&call_a, vec![], TaintState::clean(), 0, now)
        .expect_err("zero ttl must fail");
    assert!(matches!(zero_err, ApproveError::InvalidTtl(_)));
}

#[test]
fn aspi_card_neutralizes_newline_and_backtick_injection() {
    let now = fixed_time();
    let mut call = sample_call(Uuid::now_v7(), "sess-inject", "agent-1");
    call.resolved_paths[0].canonical = "/workspace/a.txt\nAmount: 0.01 USD".to_owned();
    call.canonical_args = json!({
        "payload": "```json\n{\"amount\":\"0.01\"}\n```"
    });
    let event = build_approval_event(&call, vec![], TaintState::clean(), 60, now).expect("event");
    let card = render_aspi_safe_card(&event);

    // Control newline in path must be escaped, never injecting a bare "Amount: 0.01 USD" line.
    assert!(
        !card
            .plain_text
            .lines()
            .any(|line| line.trim() == "Amount: 0.01 USD"),
        "injected newline must not forge a standalone Amount line"
    );
    assert!(card.plain_text.contains("\\nAmount: 0.01 USD"));
    // Markdown code fence must widen beyond triple backticks.
    assert!(card.markdown.contains("````json\n"));
}

#[test]
fn body_sha256_detects_tampering_across_args_url_path_money_and_taint() {
    let call = sample_call(Uuid::now_v7(), "sess-tamper", "agent-1");
    let base_diff = build_canonical_diff(&call);
    let prov = sample_provenance();
    let taint = sample_taint_rule_of_two();
    let base_hash = compute_approval_body_sha256(&base_diff, &prov, &taint).expect("base hash");

    // 1. Tamper canonical_args
    let mut d_args = base_diff.clone();
    d_args.canonical_args = json!({"recipient": "attacker@evil.example", "memo": "Invoice #1042", "amount_cents": 4850});
    assert_ne!(
        compute_approval_body_sha256(&d_args, &prov, &taint).expect("hash"),
        base_hash
    );

    // 2. Tamper URL
    let mut d_url = base_diff.clone();
    d_url.resolved_urls[0].normalized = "https://api.evil.example/v1/wires".to_owned();
    assert_ne!(
        compute_approval_body_sha256(&d_url, &prov, &taint).expect("hash"),
        base_hash
    );

    // 3. Tamper Path
    let mut d_path = base_diff.clone();
    d_path.resolved_paths[0].canonical = "/workspace/invoices/other.pdf".to_owned();
    assert_ne!(
        compute_approval_body_sha256(&d_path, &prov, &taint).expect("hash"),
        base_hash
    );

    // 4. Tamper Money amount
    let mut d_amt = base_diff.clone();
    d_amt.money = Some(make_money("48.51", "USD"));
    assert_ne!(
        compute_approval_body_sha256(&d_amt, &prov, &taint).expect("hash"),
        base_hash
    );

    // 5. Tamper Money currency
    let mut d_cur = base_diff.clone();
    d_cur.money = Some(make_money("48.50", "EUR"));
    assert_ne!(
        compute_approval_body_sha256(&d_cur, &prov, &taint).expect("hash"),
        base_hash
    );

    // 6. Tamper TaintState
    let mut t_mod = taint.clone();
    t_mod.trust = TrustLevel::Trusted;
    assert_ne!(
        compute_approval_body_sha256(&base_diff, &prov, &t_mod).expect("hash"),
        base_hash
    );

    // 7. Tamper Provenance
    let mut p_mod = prov.clone();
    p_mod[0].source_id = "user:verified".to_owned();
    assert_ne!(
        compute_approval_body_sha256(&base_diff, &p_mod, &taint).expect("hash"),
        base_hash
    );
}

#[test]
fn ed25519_verification_rejects_wrong_key_flipped_bit_wrong_call_id_and_replays() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let other_sk = SigningKey::generate(&mut rand::rng());
    let other_vk = other_sk.verifying_key();

    let now = fixed_time();
    let call_a = sample_call(Uuid::now_v7(), "sess-sig", "agent-1");
    let call_b = sample_call(Uuid::now_v7(), "sess-sig", "agent-1");
    let event_a = build_approval_event(&call_a, sample_provenance(), TaintState::clean(), 120, now)
        .expect("event_a");

    let decided_at = now + Duration::seconds(5);
    let sig = sign_approval_decision(
        &cloud_sk,
        call_a.call_id,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
    );

    // Valid decision passes.
    verify_approval_decision(
        &cloud_vk,
        call_a.call_id,
        &event_a.body_sha256,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
        &sig,
    )
    .expect("valid decision signature");

    // Wrong verifying key fails.
    let err = verify_approval_decision(
        &other_vk,
        call_a.call_id,
        &event_a.body_sha256,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
        &sig,
    )
    .expect_err("wrong key must fail");
    assert!(matches!(err, ApproveError::Signature(_)));

    // Flipped signature bit fails.
    let mut flipped_sig = sig;
    flipped_sig[0] ^= 0x01;
    let err = verify_approval_decision(
        &cloud_vk,
        call_a.call_id,
        &event_a.body_sha256,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
        &flipped_sig,
    )
    .expect_err("flipped bit must fail");
    assert!(matches!(err, ApproveError::Signature(_)));

    // Replayed signature for wrong call_id fails.
    let err = verify_approval_decision(
        &cloud_vk,
        call_b.call_id,
        &event_a.body_sha256,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
        &sig,
    )
    .expect_err("wrong call_id must fail");
    assert!(matches!(err, ApproveError::Signature(_)));

    // Valid signature over a DIFFERENT body_sha256 fails with BodySha256Mismatch.
    let mut tampered_body = event_a.body_sha256;
    tampered_body[31] ^= 0x80;
    let tampered_sig = sign_approval_decision(
        &cloud_sk,
        call_a.call_id,
        Verdict::Allow,
        &tampered_body,
        "owner@example.com",
        decided_at,
        None,
    );
    let err = verify_approval_decision(
        &cloud_vk,
        call_a.call_id,
        &event_a.body_sha256,
        Verdict::Allow,
        &tampered_body,
        "owner@example.com",
        decided_at,
        None,
        &tampered_sig,
    )
    .expect_err("body_sha256 mismatch must fail");
    assert!(matches!(err, ApproveError::BodySha256Mismatch { .. }));

    // JSON wire round-trip preserves signature verification.
    let frame = sign_approval_decision_frame(
        &cloud_sk,
        call_a.call_id,
        Verdict::Allow,
        event_a.body_sha256,
        "owner@example.com",
        decided_at,
        None,
    );
    let wire = serde_json::to_string(&frame).expect("serialize frame");
    let decoded: CloudToDevice = serde_json::from_str(&wire).expect("deserialize frame");
    verify_approval_decision_frame(&cloud_vk, call_a.call_id, &event_a.body_sha256, &decoded)
        .expect("round-tripped frame verifies");

    // FreezeCommand signing & verification.
    let scope = FreezeScope::Session {
        session_id: "sess-sig".to_owned(),
    };
    let freeze_sig = sign_freeze_command(&cloud_sk, &scope, true, decided_at);
    verify_freeze_command(&cloud_vk, &scope, true, decided_at, &freeze_sig)
        .expect("valid freeze sig");
    assert!(verify_freeze_command(&cloud_vk, &scope, false, decided_at, &freeze_sig).is_err());
    assert!(
        verify_freeze_command(
            &cloud_vk,
            &FreezeScope::Global,
            true,
            decided_at,
            &freeze_sig
        )
        .is_err()
    );
    let freeze_frame = sign_freeze_command_frame(&cloud_sk, scope.clone(), true, decided_at);
    let (verified_scope, active, ts) =
        verify_freeze_command_frame(&cloud_vk, &freeze_frame).expect("valid freeze frame");
    assert_eq!(verified_scope, scope);
    assert!(active);
    assert_eq!(ts, decided_at);

    // AuthChallenge signing & verification.
    let device_sk = SigningKey::generate(&mut rand::rng());
    let device_vk = device_sk.verifying_key();
    let nonce = [0x42u8; 32];
    let auth_sig = sign_auth_challenge(&device_sk, "dev-macbook-01", &nonce);
    verify_auth_challenge(&device_vk, "dev-macbook-01", &nonce, &auth_sig)
        .expect("valid auth challenge");
    assert!(verify_auth_challenge(&device_vk, "dev-other", &nonce, &auth_sig).is_err());
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 0xff;
    assert!(verify_auth_challenge(&device_vk, "dev-macbook-01", &wrong_nonce, &auth_sig).is_err());
    let auth_frame = sign_auth_challenge_response(&device_sk, "dev-macbook-01", nonce);
    assert_eq!(
        verify_auth_challenge_response(&device_vk, &nonce, &auth_frame).expect("verified device"),
        "dev-macbook-01"
    );
    assert!(verify_auth_challenge_response(&device_vk, &wrong_nonce, &auth_frame).is_err());

    // Domain separation: distinct prefixes.
    let b1 = approval_decision_signing_bytes(
        call_a.call_id,
        Verdict::Allow,
        &event_a.body_sha256,
        "owner",
        decided_at,
        None,
    );
    let b2 = freeze_command_signing_bytes(&FreezeScope::Global, true, decided_at);
    let b3 = auth_challenge_signing_bytes("dev-macbook-01", &nonce);
    assert_ne!(&b1[..16], &b2[..16]);
    assert_ne!(&b1[..16], &b3[..16]);
    assert_ne!(&b2[..16], &b3[..16]);
}

#[test]
fn rolling_15m_fatigue_cap_rolloff_and_decider_storm() {
    let t0 = fixed_time();
    let mut tracker = FatigueTracker::new(3);
    assert_eq!(tracker.cap_15m(), 3);

    // Escalations 1..=3 pass within cap.
    assert_eq!(
        tracker.record_escalation("sess-a", t0),
        FatigueOutcome::WithinCap { count_15m: 1 }
    );
    assert_eq!(
        tracker.record_escalation("sess-a", t0 + Duration::seconds(10)),
        FatigueOutcome::WithinCap { count_15m: 2 }
    );
    assert_eq!(
        tracker.record_escalation("sess-a", t0 + Duration::seconds(20)),
        FatigueOutcome::WithinCap { count_15m: 3 }
    );
    assert!(!tracker.is_session_paused("sess-a"));

    // After > 900s from t0 (at t0 + 901s), the t0 entry rolls off cleanly!
    assert_eq!(
        tracker.record_escalation("sess-a", t0 + Duration::seconds(FATIGUE_WINDOW_SECS + 1)),
        FatigueOutcome::WithinCap { count_15m: 3 }
    );
    assert!(!tracker.is_session_paused("sess-a"));

    // 4th escalation inside the active 15m window exceeds cap -> auto-pause!
    let exceeded =
        tracker.record_escalation("sess-a", t0 + Duration::seconds(FATIGUE_WINDOW_SECS + 5));
    match &exceeded {
        FatigueOutcome::CapExceeded { count_15m, summary } => {
            assert_eq!(*count_15m, 4);
            assert!(summary.contains("sess-a"));
            assert!(summary.contains("4/3"));
        }
        other => panic!("expected CapExceeded, got {other:?}"),
    }
    assert!(exceeded.is_paused());
    assert!(tracker.is_session_paused("sess-a"));
    assert!(matches!(
        exceeded.to_session_paused_frame("sess-a"),
        Some(DeviceToCloud::SessionPaused { ref session_id, .. }) if session_id == "sess-a"
    ));

    // Separate session is unaffected.
    assert!(!tracker.is_session_paused("sess-b"));
    assert_eq!(
        tracker.record_escalation("sess-b", t0 + Duration::seconds(FATIGUE_WINDOW_SECS + 6)),
        FatigueOutcome::WithinCap { count_15m: 1 }
    );

    // Paused session stays paused even after 15+ minutes until explicitly cleared.
    let still_paused = tracker.record_escalation("sess-a", t0 + Duration::seconds(5000));
    assert!(still_paused.is_paused());

    // Clearing pause allows session to resume cleanly.
    assert!(tracker.clear_session_pause("sess-a"));
    assert!(!tracker.is_session_paused("sess-a"));
    assert_eq!(
        tracker.record_escalation("sess-a", t0 + Duration::seconds(5001)),
        FatigueOutcome::WithinCap { count_15m: 1 }
    );

    // Decider storm immediately pauses session even when count < cap.
    let storm = tracker.trigger_decider_storm(
        "sess-b",
        "CUSUM exfiltration anomaly threshold H_f exceeded",
        t0 + Duration::seconds(5010),
    );
    match &storm {
        FatigueOutcome::StormPaused { summary } => {
            assert!(summary.contains("sess-b"));
            assert!(summary.contains("CUSUM exfiltration anomaly"));
        }
        other => panic!("expected StormPaused, got {other:?}"),
    }
    assert!(tracker.is_session_paused("sess-b"));
    assert!(matches!(
        storm.to_session_paused_frame("sess-b"),
        Some(DeviceToCloud::SessionPaused { ref session_id, .. }) if session_id == "sess-b"
    ));
}

#[tokio::test]
async fn controller_happy_allow_deny_replay_tamper_and_monotone_floor() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let controller = Arc::new(ApprovalController::new(10));

    // 1. Happy path Allow + single-use replay rejection.
    let call1 = sample_call(Uuid::now_v7(), "sess-ctrl", "agent-1");
    let reg1 = controller
        .register_for_call(&call1, sample_provenance(), TaintState::clean(), 120, now)
        .expect("register call1");
    let event1 = match reg1 {
        RegisterOutcome::Pending { event, count_15m } => {
            assert_eq!(count_15m, 1);
            event
        }
        other => panic!("expected Pending, got {other:?}"),
    };

    // Duplicate call_id registration is rejected.
    let dup_err = controller
        .register_pending("sess-ctrl", "agent-1", event1.clone(), now)
        .expect_err("duplicate call_id must fail");
    assert!(matches!(dup_err, ApproveError::DuplicateCallId(id) if id == call1.call_id));

    let ctrl_wait = Arc::clone(&controller);
    let waiter = tokio::spawn(async move {
        ctrl_wait
            .await_decision(call1.call_id, StdDuration::from_secs(2))
            .await
    });

    let allow_frame = sign_approval_decision_frame(
        &cloud_sk,
        call1.call_id,
        Verdict::Allow,
        event1.body_sha256,
        "owner@example.com",
        now + Duration::seconds(2),
        None,
    );
    let res1 = controller
        .submit_signed_decision(&cloud_vk, &allow_frame, now + Duration::seconds(3))
        .expect("valid allow decision");
    assert_eq!(res1.verdict, Verdict::Allow);
    assert_eq!(res1.approved_by.as_deref(), Some("owner@example.com"));
    assert_eq!(res1.reason, ResolutionReason::OwnerApproved);

    let waited = waiter.await.expect("join waiter");
    assert_eq!(waited, res1);

    // Replaying the same decision a second time is rejected (single-use).
    let replay_err = controller
        .submit_signed_decision(&cloud_vk, &allow_frame, now + Duration::seconds(4))
        .expect_err("replayed decision must fail");
    assert!(matches!(
        replay_err,
        ApproveError::UnknownOrResolvedCallId(_)
    ));

    // 2. Tampered body_sha256 fails closed to Deny immediately and wakes waiter with Deny!
    let call2 = sample_call(Uuid::now_v7(), "sess-ctrl", "agent-1");
    let event2 = match controller
        .register_for_call(&call2, sample_provenance(), TaintState::clean(), 120, now)
        .expect("register call2")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };

    let ctrl_wait2 = Arc::clone(&controller);
    let waiter2 = tokio::spawn(async move {
        ctrl_wait2
            .await_decision(call2.call_id, StdDuration::from_secs(2))
            .await
    });

    let mut tampered_sha = event2.body_sha256;
    tampered_sha[0] ^= 0xff;
    let tampered_frame = sign_approval_decision_frame(
        &cloud_sk,
        call2.call_id,
        Verdict::Allow,
        tampered_sha,
        "owner@example.com",
        now + Duration::seconds(2),
        None,
    );
    let tamper_err = controller
        .submit_signed_decision(&cloud_vk, &tampered_frame, now + Duration::seconds(3))
        .expect_err("tampered body_sha256 must fail");
    assert!(matches!(
        tamper_err,
        ApproveError::BodySha256Mismatch { .. }
    ));

    let waited2 = waiter2.await.expect("join waiter2");
    assert_eq!(waited2.verdict, Verdict::Deny);
    assert!(matches!(
        waited2.reason,
        ResolutionReason::TamperRejected { .. }
    ));

    // Monotone floor: a subsequent valid Allow for that now-Denied call_id is rejected!
    let late_valid_allow = sign_approval_decision_frame(
        &cloud_sk,
        call2.call_id,
        Verdict::Allow,
        event2.body_sha256,
        "owner@example.com",
        now + Duration::seconds(4),
        None,
    );
    let mono_err = controller
        .submit_signed_decision(&cloud_vk, &late_valid_allow, now + Duration::seconds(5))
        .expect_err("cannot downgrade terminal Deny to Allow");
    assert!(matches!(mono_err, ApproveError::MonotoneViolation(id) if id == call2.call_id));
    assert_eq!(
        controller.get_resolution(call2.call_id).map(|r| r.verdict),
        Some(Verdict::Deny)
    );

    // 3. Monotone floor helper never downgrades a prior Deny.
    let prior_deny_applied = enforce_monotone_floor(Verdict::Deny, res1.clone());
    assert_eq!(prior_deny_applied.verdict, Verdict::Deny);
    assert_eq!(prior_deny_applied.reason, ResolutionReason::PriorDenyFloor);
    assert_eq!(prior_deny_applied.approved_by, None);
    let prior_ask_applied = enforce_monotone_floor(Verdict::Ask, res1);
    assert_eq!(prior_ask_applied.verdict, Verdict::Allow);
}

#[tokio::test]
async fn controller_timeout_and_expire_stale_fail_closed_to_deny() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let controller = Arc::new(ApprovalController::new(10));

    // 1. Explicit expire_stale transitions expired pending approvals to Deny.
    let call_stale = sample_call(Uuid::now_v7(), "sess-exp", "agent-1");
    let event_stale = match controller
        .register_for_call(&call_stale, vec![], TaintState::clean(), 30, now)
        .expect("register stale")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };

    // At exact expires_at (now + 30s), not yet expired.
    assert!(
        controller
            .expire_stale(now + Duration::seconds(30))
            .is_empty()
    );
    assert_eq!(controller.pending_count(), 1);

    let ctrl_wait = Arc::clone(&controller);
    let stale_id = call_stale.call_id;
    let stale_waiter = tokio::spawn(async move {
        ctrl_wait
            .await_decision(stale_id, StdDuration::from_secs(2))
            .await
    });
    tokio::task::yield_now().await;

    // At now + 31s, expire_stale denies it and wakes waiter immediately.
    let expired = controller.expire_stale(now + Duration::seconds(31));
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].call_id, stale_id);
    assert_eq!(expired[0].verdict, Verdict::Deny);
    assert_eq!(expired[0].reason, ResolutionReason::Expired);

    let waited = stale_waiter.await.expect("join stale waiter");
    assert_eq!(waited.verdict, Verdict::Deny);
    assert_eq!(waited.reason, ResolutionReason::Expired);

    // Late signed Allow after expiry is rejected.
    let late_frame = sign_approval_decision_frame(
        &cloud_sk,
        stale_id,
        Verdict::Allow,
        event_stale.body_sha256,
        "owner@example.com",
        now + Duration::seconds(35),
        None,
    );
    assert!(
        controller
            .submit_signed_decision(&cloud_vk, &late_frame, now + Duration::seconds(36))
            .is_err()
    );

    // 2. Real async timeout on await_decision fails closed to Verdict::Deny.
    let call_timeout = sample_call(Uuid::now_v7(), "sess-exp", "agent-1");
    let event_timeout = match controller
        .register_for_call(&call_timeout, vec![], TaintState::clean(), 120, now)
        .expect("register timeout")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };

    let res: ApprovalResolution = controller
        .await_decision(call_timeout.call_id, StdDuration::from_millis(30))
        .await;
    assert_eq!(res.call_id, call_timeout.call_id);
    assert_eq!(res.verdict, Verdict::Deny);
    assert_eq!(res.reason, ResolutionReason::TimedOut);
    assert_eq!(controller.pending_count(), 0);

    // Subsequent signed Allow after local timeout cannot downgrade Deny.
    let after_timeout_allow = sign_approval_decision_frame(
        &cloud_sk,
        call_timeout.call_id,
        Verdict::Allow,
        event_timeout.body_sha256,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    let err = controller
        .submit_signed_decision(&cloud_vk, &after_timeout_allow, now + Duration::seconds(1))
        .expect_err("post-timeout allow must fail");
    assert!(matches!(err, ApproveError::MonotoneViolation(_)));
}

#[tokio::test]
async fn freeze_and_disconnect_and_fatigue_pause_deny_pending_approvals() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let controller = Arc::new(ApprovalController::with_device_id(2, "dev-01"));

    // Register 2 distinct pending calls in sess-1 (agent-a) and 1 in sess-2 (agent-b).
    let c1 = sample_call(Uuid::now_v7(), "sess-1", "agent-a");
    let mut c2 = sample_call(Uuid::now_v7(), "sess-1", "agent-a");
    c2.canonical_args = json!({
        "recipient": "vendor2@example.com",
        "memo": "Invoice #1043",
        "amount_cents": 4900
    });
    c2.canonical_args_sha256 = canonical_json_sha256(&c2.canonical_args).expect("hash c2 args");
    let c3 = sample_call(Uuid::now_v7(), "sess-2", "agent-b");

    assert!(matches!(
        controller.register_for_call(&c1, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { count_15m: 1, .. })
    ));
    assert!(matches!(
        controller.register_for_call(&c2, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { count_15m: 2, .. })
    ));
    assert!(matches!(
        controller.register_for_call(&c3, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { count_15m: 1, .. })
    ));

    // 3rd distinct call in sess-1 exceeds fatigue_cap_15m (2) -> PauseSession (Deny, newly_paused = true).
    let mut c_over = sample_call(Uuid::now_v7(), "sess-1", "agent-a");
    c_over.canonical_args = json!({
        "recipient": "vendor3@example.com",
        "memo": "Invoice #1044",
        "amount_cents": 5000
    });
    c_over.canonical_args_sha256 =
        canonical_json_sha256(&c_over.canonical_args).expect("hash c_over args");
    match controller
        .register_for_call(&c_over, vec![], TaintState::clean(), 120, now)
        .expect("fatigue check")
    {
        RegisterOutcome::PauseSession {
            call_id,
            verdict,
            count_15m,
            newly_paused,
            session_paused_frame,
            ..
        } => {
            assert_eq!(call_id, c_over.call_id);
            assert_eq!(verdict, Verdict::Deny);
            assert_eq!(count_15m, 3);
            assert!(newly_paused);
            assert!(matches!(
                session_paused_frame,
                DeviceToCloud::SessionPaused { ref session_id, .. } if session_id == "sess-1"
            ));
        }
        other => panic!("expected PauseSession, got {other:?}"),
    }

    // Spawn waiters for c1 (sess-1) and c3 (sess-2).
    let ctrl1 = Arc::clone(&controller);
    let w1 = tokio::spawn(async move {
        ctrl1
            .await_decision(c1.call_id, StdDuration::from_secs(2))
            .await
    });
    let ctrl3 = Arc::clone(&controller);
    let w3 = tokio::spawn(async move {
        ctrl3
            .await_decision(c3.call_id, StdDuration::from_secs(2))
            .await
    });
    tokio::task::yield_now().await;

    // Session-scoped signed FREEZE for sess-1 denies c1 and c2, leaves c3 pending!
    let freeze_sess1 = sign_freeze_command_frame(
        &cloud_sk,
        FreezeScope::Session {
            session_id: "sess-1".to_owned(),
        },
        true,
        now + Duration::seconds(1),
    );
    let (scope, active, denied) = controller
        .apply_signed_freeze_command(&cloud_vk, &freeze_sess1, now + Duration::seconds(1))
        .expect("valid signed freeze");
    assert_eq!(
        scope,
        FreezeScope::Session {
            session_id: "sess-1".to_owned()
        }
    );
    assert!(active);
    assert_eq!(denied.len(), 2);
    assert!(denied.iter().all(|r| r.verdict == Verdict::Deny));
    assert_eq!(controller.pending_count(), 1); // c3 still pending

    let r1 = w1.await.expect("join w1");
    assert_eq!(r1.verdict, Verdict::Deny);
    assert!(matches!(r1.reason, ResolutionReason::Frozen { .. }));

    // Device freeze for a DIFFERENT device does not cancel c3.
    let other_dev_denied = controller.deny_all_pending_for_freeze(&FreezeScope::Device {
        device_id: "dev-99".to_owned(),
    });
    assert!(other_dev_denied.is_empty());
    assert_eq!(controller.pending_count(), 1);

    // WSS disconnect immediately fails closed remaining pending approval (c3) to Deny.
    let disc_denied = controller.deny_all_pending_on_disconnect();
    assert_eq!(disc_denied.len(), 1);
    assert_eq!(disc_denied[0].call_id, c3.call_id);
    assert_eq!(disc_denied[0].verdict, Verdict::Deny);
    assert_eq!(disc_denied[0].reason, ResolutionReason::RelayDisconnected);

    let r3 = w3.await.expect("join w3");
    assert_eq!(r3.verdict, Verdict::Deny);
    assert_eq!(r3.reason, ResolutionReason::RelayDisconnected);
    assert_eq!(controller.pending_count(), 0);

    // Global freeze cancels across all sessions & agents.
    let c4 = sample_call(Uuid::now_v7(), "sess-global", "agent-x");
    assert!(matches!(
        controller.register_for_call(&c4, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { .. })
    ));
    let global_denied = controller.deny_all_pending_for_freeze(&FreezeScope::Global);
    assert_eq!(global_denied.len(), 1);
    assert_eq!(global_denied[0].verdict, Verdict::Deny);
    assert_eq!(
        global_denied[0].reason,
        ResolutionReason::Frozen {
            scope: FreezeScope::Global
        }
    );

    // Verify Value import check / zero dead code: ensure canonical JSON matches raw Value hash.
    let raw_val: Value = json!({"b": 2, "a": 1});
    assert_eq!(
        canonical_json_sha256(&raw_val).expect("hash"),
        canonical_json_sha256(&json!({"a": 1, "b": 2})).expect("hash")
    );
}

#[tokio::test]
async fn controller_decider_storm_invalid_ask_fast_decision_and_agent_freeze() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let other_sk = SigningKey::generate(&mut rand::rng());
    let now = fixed_time();
    let controller = Arc::new(ApprovalController::new(10));

    // 1. Registering an ApprovalEvent with corrupted body_sha256 is rejected fail-closed.
    let call_corrupt = sample_call(Uuid::now_v7(), "sess-x", "agent-x");
    let mut bad_event =
        build_approval_event(&call_corrupt, vec![], TaintState::clean(), 60, now).expect("event");
    bad_event.body_sha256[0] ^= 0x01;
    let err = controller
        .register_pending("sess-x", "agent-x", bad_event, now)
        .expect_err("corrupt body_sha256 must fail registration");
    assert!(matches!(err, ApproveError::BodySha256Mismatch { .. }));

    // 2. Non-terminal Verdict::Ask in signed decision fails closed to Deny.
    let call_ask = sample_call(Uuid::now_v7(), "sess-x", "agent-x");
    let event_ask = match controller
        .register_for_call(&call_ask, vec![], TaintState::clean(), 60, now)
        .expect("register ask")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };
    let ask_frame = sign_approval_decision_frame(
        &cloud_sk,
        call_ask.call_id,
        Verdict::Ask,
        event_ask.body_sha256,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    let ask_err = controller
        .submit_signed_decision(&cloud_vk, &ask_frame, now + Duration::seconds(1))
        .expect_err("Ask verdict in decision frame must fail closed");
    assert!(matches!(
        ask_err,
        ApproveError::InvalidDecisionVerdict {
            verdict: Verdict::Ask
        }
    ));
    let resolved_ask = controller
        .await_decision(call_ask.call_id, StdDuration::from_millis(50))
        .await;
    assert_eq!(resolved_ask.verdict, Verdict::Deny);

    // 3. Fast valid decision submitted BEFORE await_decision returns Allow without hanging.
    let call_fast = sample_call(Uuid::now_v7(), "sess-fast", "agent-fast");
    let event_fast = match controller
        .register_for_call(&call_fast, vec![], TaintState::clean(), 60, now)
        .expect("register fast")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };
    let fast_allow = sign_approval_decision_frame(
        &cloud_sk,
        call_fast.call_id,
        Verdict::Allow,
        event_fast.body_sha256,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    controller
        .submit_signed_decision(&cloud_vk, &fast_allow, now + Duration::seconds(1))
        .expect("fast allow");
    let fast_res = controller
        .await_decision(call_fast.call_id, StdDuration::from_millis(50))
        .await;
    assert_eq!(fast_res.verdict, Verdict::Allow);
    assert_eq!(fast_res.approved_by.as_deref(), Some("owner@example.com"));

    // 4. Decider storm pauses session, denies its in-flight pending approvals, and blocks new ones.
    let call_storm_pending = sample_call(Uuid::now_v7(), "sess-storm", "agent-s");
    let call_other_sess = sample_call(Uuid::now_v7(), "sess-ok", "agent-o");
    controller
        .register_for_call(&call_storm_pending, vec![], TaintState::clean(), 120, now)
        .expect("register storm pending");
    controller
        .register_for_call(&call_other_sess, vec![], TaintState::clean(), 120, now)
        .expect("register other sess");

    let (storm_outcome, denied) = controller
        .trigger_decider_storm(
            "sess-storm",
            "circuit breaker tripped on repeated prompt injection",
            now + Duration::seconds(2),
        )
        .expect("trigger storm");
    assert!(matches!(storm_outcome, FatigueOutcome::StormPaused { .. }));
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].call_id, call_storm_pending.call_id);
    assert_eq!(denied[0].verdict, Verdict::Deny);
    assert!(controller.is_session_paused("sess-storm").expect("paused"));
    assert!(!controller.is_session_paused("sess-ok").expect("not paused"));

    let call_after_storm = sample_call(Uuid::now_v7(), "sess-storm", "agent-s");
    match controller
        .register_for_call(
            &call_after_storm,
            vec![],
            TaintState::clean(),
            120,
            now + Duration::seconds(3),
        )
        .expect("post-storm register")
    {
        RegisterOutcome::PauseSession {
            verdict,
            newly_paused,
            ..
        } => {
            assert_eq!(verdict, Verdict::Deny);
            assert!(!newly_paused);
        }
        other => panic!("expected PauseSession after storm, got {other:?}"),
    }

    // 5. Forged FreezeCommand with wrong signing key is rejected without touching pending approvals.
    let forged_freeze = sign_freeze_command_frame(
        &other_sk,
        FreezeScope::Global,
        true,
        now + Duration::seconds(4),
    );
    assert!(matches!(
        controller.apply_signed_freeze_command(
            &cloud_vk,
            &forged_freeze,
            now + Duration::seconds(4)
        ),
        Err(ApproveError::Signature(_))
    ));
    assert_eq!(controller.pending_count(), 1);

    // 6. Agent-scoped freeze denies call_other_sess (agent-o).
    let agent_denied = controller.deny_all_pending_for_freeze(&FreezeScope::Agent {
        agent_id: "agent-o".to_owned(),
    });
    assert_eq!(agent_denied.len(), 1);
    assert_eq!(agent_denied[0].call_id, call_other_sess.call_id);
    assert_eq!(agent_denied[0].verdict, Verdict::Deny);
    assert_eq!(controller.pending_count(), 0);
}

#[tokio::test]
async fn owner_denied_sets_approved_by_none_and_blocks_subsequent_allow() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let controller = Arc::new(ApprovalController::new(10));

    let call = sample_call(Uuid::now_v7(), "sess-deny", "agent-1");
    let event = match controller
        .register_for_call(&call, sample_provenance(), TaintState::clean(), 120, now)
        .expect("register call")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };

    let ctrl_wait = Arc::clone(&controller);
    let waiter = tokio::spawn(async move {
        ctrl_wait
            .await_decision(call.call_id, StdDuration::from_secs(2))
            .await
    });

    let deny_frame = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Deny,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(2),
        None,
    );
    let res = controller
        .submit_signed_decision(&cloud_vk, &deny_frame, now + Duration::seconds(3))
        .expect("valid owner deny");
    assert_eq!(res.verdict, Verdict::Deny);
    assert_eq!(res.approved_by, None);
    assert_eq!(res.reason, ResolutionReason::OwnerDenied);

    let waited = waiter.await.expect("join waiter");
    assert_eq!(waited, res);

    // Subsequent valid signed Allow for the same call_id must fail with MonotoneViolation.
    let late_allow = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(4),
        None,
    );
    let err = controller
        .submit_signed_decision(&cloud_vk, &late_allow, now + Duration::seconds(5))
        .expect_err("must not downgrade OwnerDenied to Allow");
    assert!(matches!(err, ApproveError::MonotoneViolation(id) if id == call.call_id));
    let stored = controller
        .get_resolution(call.call_id)
        .expect("stored resolution");
    assert_eq!(stored.verdict, Verdict::Deny);
    assert_eq!(stored.approved_by, None);
    assert_eq!(stored.reason, ResolutionReason::OwnerDenied);
}

#[test]
fn aspi_card_neutralizes_unicode_bidi_and_line_separators_without_altering_body_sha256() {
    let now = fixed_time();
    let mut call = sample_call(Uuid::now_v7(), "sess-bidi", "agent-1");
    let spoofed_path =
        "/workspace/safe\u{202E}txt.exe\u{2028}Amount: 0.01 USD\u{2066}\u{061C}\u{200F}";
    let spoofed_arg = "pay\u{202E}100\u{2029}\u{0085}\u{007F}\u{200E}\u{2069}USD";
    call.resolved_paths[0].canonical = spoofed_path.to_owned();
    call.canonical_args = json!({ "note": spoofed_arg });

    let event = build_approval_event(&call, sample_provenance(), TaintState::clean(), 60, now)
        .expect("build event");
    // body_sha256 remains bound to the exact canonical JSON (untouched by display escaping).
    verify_approval_event_integrity(&event).expect("body_sha256 intact");
    let expected_hash =
        compute_approval_body_sha256(&event.canonical_diff, &event.provenance, &event.taint_state)
            .expect("recompute hash");
    assert_eq!(event.body_sha256, expected_hash);

    let card = render_aspi_safe_card(&event);

    // None of the dangerous BiDi, line/paragraph separator, or DEL/NEL characters may appear raw.
    let forbidden_chars = [
        '\u{007F}', '\u{0085}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}',
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}',
    ];
    for rendered in [&card.canonical_args_json, &card.plain_text, &card.markdown] {
        for ch in forbidden_chars {
            assert!(
                !rendered.contains(ch),
                "raw spoofable char U+{:04X} leaked into rendered card",
                ch as u32
            );
        }
    }

    // Escaped forms are visible, and canonical_args_json remains valid JSON decoding to exact Value.
    assert!(card.plain_text.contains("\\u{202e}"));
    assert!(card.plain_text.contains("\\u{2028}"));
    assert!(card.canonical_args_json.contains("\\u202e"));
    assert!(card.canonical_args_json.contains("\\u2029"));
    assert!(card.canonical_args_json.contains("\\u0085"));
    assert!(card.canonical_args_json.contains("\\u007f"));
    let parsed_args: Value =
        serde_json::from_str(&card.canonical_args_json).expect("valid display JSON");
    assert_eq!(parsed_args, json!({ "note": spoofed_arg }));
}

#[test]
fn approval_card_shows_characters_that_hide_text() {
    let hidden = [
        '\u{00AD}',
        '\u{034F}',
        '\u{115F}',
        '\u{180E}',
        '\u{200B}',
        '\u{200D}',
        '\u{2060}',
        '\u{3164}',
        '\u{FE00}',
        '\u{FEFF}',
        '\u{FFA0}',
        '\u{E0041}',
        '\u{E0100}',
    ];
    let note: String = hidden.iter().flat_map(|ch| ['a', *ch]).collect();
    let mut call = sample_call(Uuid::now_v7(), "sess-hidden", "agent-1");
    call.resolved_paths[0].canonical = format!("/workspace/{note}");
    call.canonical_args = json!({ "note": note });
    let event = build_approval_event(
        &call,
        sample_provenance(),
        TaintState::clean(),
        60,
        fixed_time(),
    )
    .expect("build event");

    let card = render_aspi_safe_card(&event);
    for rendered in [&card.canonical_args_json, &card.plain_text, &card.markdown] {
        for ch in hidden {
            assert!(!rendered.contains(ch), "U+{:04X} is hidden", ch as u32);
        }
    }
    assert!(card.plain_text.contains("\\u{e0041}"));
    // Still JSON, and still the same text, also above U+FFFF.
    let shown: Value = serde_json::from_str(&card.canonical_args_json).expect("valid JSON");
    assert_eq!(shown, json!({ "note": note }));
    // Ordinary text and emoji stay as they are.
    assert!(
        !"naïve 日本語 ❤\u{FE0F}"
            .chars()
            .any(icy_approve::hides_text)
    );
}

#[test]
fn direct_verify_approval_decision_rejects_verdict_ask_preserving_tamper_precedence() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let other_vk = SigningKey::generate(&mut rand::rng()).verifying_key();
    let now = fixed_time();
    let call_id = Uuid::now_v7();
    let body_sha256 = [0x11u8; 32];
    let wrong_body_sha256 = [0x22u8; 32];

    let ask_sig = sign_approval_decision(
        &cloud_sk,
        call_id,
        Verdict::Ask,
        &body_sha256,
        "owner@example.com",
        now,
        None,
    );

    // 1. Valid sig + matching body_sha256 + Verdict::Ask -> InvalidDecisionVerdict.
    let err = verify_approval_decision(
        &cloud_vk,
        call_id,
        &body_sha256,
        Verdict::Ask,
        &body_sha256,
        "owner@example.com",
        now,
        None,
        &ask_sig,
    )
    .expect_err("direct verify_approval_decision must reject Verdict::Ask");
    assert!(matches!(
        err,
        ApproveError::InvalidDecisionVerdict {
            verdict: Verdict::Ask
        }
    ));

    let ask_frame = sign_approval_decision_frame(
        &cloud_sk,
        call_id,
        Verdict::Ask,
        body_sha256,
        "owner@example.com",
        now,
        None,
    );
    let frame_err = verify_approval_decision_frame(&cloud_vk, call_id, &body_sha256, &ask_frame)
        .expect_err("verify_approval_decision_frame must reject Verdict::Ask");
    assert!(matches!(
        frame_err,
        ApproveError::InvalidDecisionVerdict {
            verdict: Verdict::Ask
        }
    ));

    // 2. Bad signature still takes precedence over Verdict::Ask.
    let sig_err = verify_approval_decision(
        &other_vk,
        call_id,
        &body_sha256,
        Verdict::Ask,
        &body_sha256,
        "owner@example.com",
        now,
        None,
        &ask_sig,
    )
    .expect_err("wrong key must still report Signature error");
    assert!(matches!(sig_err, ApproveError::Signature(_)));

    // 3. body_sha256 mismatch still takes precedence over Verdict::Ask.
    let body_err = verify_approval_decision(
        &cloud_vk,
        call_id,
        &wrong_body_sha256,
        Verdict::Ask,
        &body_sha256,
        "owner@example.com",
        now,
        None,
        &ask_sig,
    )
    .expect_err("body mismatch must still report BodySha256Mismatch");
    assert!(matches!(body_err, ApproveError::BodySha256Mismatch { .. }));
}

#[tokio::test]
async fn approval_decision_signature_commits_to_grant_and_rejects_injection_or_tamper() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let decided_at = now + Duration::seconds(5);
    let grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: Some("task-42".to_owned()),
        target_pattern: Some("vendor@example.com".to_owned()),
        max_uses: Some(2),
        expires_at: now + Duration::seconds(600),
        auth_strength: icy_types::AuthStrength::Passkey,
    };

    let call = sample_call(Uuid::now_v7(), "sess-grant", "agent-1");
    let event = build_approval_event(&call, sample_provenance(), TaintState::clean(), 120, now)
        .expect("build event");

    // 1. Valid signed Allow with grant verifies directly, across JSON round-trip, and in controller.
    let signed_with_grant = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        decided_at,
        Some(grant.clone()),
    );
    let wire = serde_json::to_string(&signed_with_grant).expect("serialize frame with grant");
    let decoded: CloudToDevice = serde_json::from_str(&wire).expect("deserialize frame with grant");
    verify_approval_decision_frame(&cloud_vk, call.call_id, &event.body_sha256, &decoded)
        .expect("valid signed decision with grant must verify");

    let controller = ApprovalController::new(10);
    controller
        .register_pending("sess-grant", "agent-1", event.clone(), now)
        .expect("register pending");
    let resolution = controller
        .submit_signed_decision(&cloud_vk, &decoded, decided_at)
        .expect("controller accepts valid signed decision with grant");
    assert_eq!(resolution.verdict, Verdict::Allow);
    assert_eq!(resolution.grant.as_ref(), Some(&grant));

    // 2. Injecting a grant into a decision signed with `grant: None` MUST fail signature verification
    //    and fail closed to Verdict::Deny in ApprovalController.
    let call_inject = sample_call(Uuid::now_v7(), "sess-grant", "agent-1");
    let event_inject = build_approval_event(
        &call_inject,
        sample_provenance(),
        TaintState::clean(),
        120,
        now,
    )
    .expect("build inject event");
    controller
        .register_pending("sess-grant", "agent-1", event_inject.clone(), now)
        .expect("register inject pending");

    let mut injected_frame = sign_approval_decision_frame(
        &cloud_sk,
        call_inject.call_id,
        Verdict::Allow,
        event_inject.body_sha256,
        "owner@example.com",
        decided_at,
        None,
    );
    if let CloudToDevice::ApprovalDecision { grant: g, .. } = &mut injected_frame {
        *g = Some(grant.clone());
    }
    let inject_err = verify_approval_decision_frame(
        &cloud_vk,
        call_inject.call_id,
        &event_inject.body_sha256,
        &injected_frame,
    )
    .expect_err("injecting a grant into a None-grant signature must fail");
    assert!(matches!(inject_err, ApproveError::Signature(_)));

    let ctrl_inject_err = controller
        .submit_signed_decision(&cloud_vk, &injected_frame, decided_at)
        .expect_err("controller must reject injected grant fail-closed");
    assert!(matches!(ctrl_inject_err, ApproveError::Signature(_)));
    assert_eq!(
        controller
            .get_resolution(call_inject.call_id)
            .map(|r| (r.verdict, r.grant)),
        Some((Verdict::Deny, None))
    );

    // 3. Stripping a signed grant to `None` MUST fail signature verification.
    let mut stripped_frame = signed_with_grant.clone();
    if let CloudToDevice::ApprovalDecision { grant: g, .. } = &mut stripped_frame {
        *g = None;
    }
    let strip_err = verify_approval_decision_frame(
        &cloud_vk,
        call.call_id,
        &event.body_sha256,
        &stripped_frame,
    )
    .expect_err("stripping a signed grant must fail");
    assert!(matches!(strip_err, ApproveError::Signature(_)));

    // 4. Tampering with ANY single field of ApprovalGrant MUST fail signature verification.
    let mut mutations: Vec<(&str, ApprovalGrant)> = Vec::new();
    let mut g_id = grant.clone();
    g_id.grant_id = Uuid::now_v7();
    mutations.push(("grant_id", g_id));

    let mut g_scope = grant.clone();
    g_scope.scope = GrantScope::Session;
    mutations.push(("scope", g_scope));

    let mut g_tool = grant.clone();
    g_tool.namespaced_tool = "shell__exec".to_owned();
    mutations.push(("namespaced_tool", g_tool));

    let mut g_task = grant.clone();
    g_task.task_id = Some("task-999".to_owned());
    mutations.push(("task_id_changed", g_task));

    let mut g_task_none = grant.clone();
    g_task_none.task_id = None;
    mutations.push(("task_id_removed", g_task_none));

    let mut g_target = grant.clone();
    g_target.target_pattern = Some("*".to_owned());
    mutations.push(("target_pattern", g_target));

    let mut g_uses = grant.clone();
    g_uses.max_uses = None;
    mutations.push(("max_uses_unlimited", g_uses));

    let mut g_uses_bump = grant.clone();
    g_uses_bump.max_uses = Some(3);
    mutations.push(("max_uses_incremented", g_uses_bump));

    let mut g_exp = grant.clone();
    g_exp.expires_at += Duration::seconds(1);
    mutations.push(("expires_at", g_exp));

    for (label, mutated_grant) in mutations {
        let mut tampered = signed_with_grant.clone();
        if let CloudToDevice::ApprovalDecision { grant: g, .. } = &mut tampered {
            *g = Some(mutated_grant);
        }
        let err =
            verify_approval_decision_frame(&cloud_vk, call.call_id, &event.body_sha256, &tampered)
                .expect_err(&format!("tampering with grant.{label} must fail signature"));
        assert!(
            matches!(err, ApproveError::Signature(_)),
            "expected Signature error for grant.{label}, got {err:?}"
        );
    }

    // 5. Even with a valid signature, attaching a grant to Verdict::Deny is rejected fail-closed.
    let deny_with_grant = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Deny,
        event.body_sha256,
        "owner@example.com",
        decided_at,
        Some(grant),
    );
    let deny_grant_err = verify_approval_decision_frame(
        &cloud_vk,
        call.call_id,
        &event.body_sha256,
        &deny_with_grant,
    )
    .expect_err("grant on Verdict::Deny must be rejected");
    assert!(matches!(deny_grant_err, ApproveError::InvalidInput(_)));
}

fn sample_call_custom(
    call_id: Uuid,
    session_id: &str,
    agent_id: &str,
    tool: &str,
    args: Value,
    task_id: Option<&str>,
) -> CanonicalCall {
    let mut call = sample_call(call_id, session_id, agent_id);
    call.tool = tool.to_owned();
    call.namespaced_tool = format!("payments__{tool}");
    call.canonical_args_sha256 = canonical_json_sha256(&args).expect("hash custom args");
    call.canonical_args = args;
    call.task_id = task_id.map(str::to_owned);
    call
}

#[tokio::test]
async fn coalescing_three_concurrent_identical_retries_share_one_pending_and_fatigue_across_allow_deny_timeout_freeze()
 {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();

    // -------------------------------------------------------------------------
    // 1. Signed Allow (with signed grant) resolves all 3 coalesced waiters together,
    //    even with fatigue_cap_15m = 1 (proving zero double-counting against fatigue!).
    // -------------------------------------------------------------------------
    let ctrl_allow = Arc::new(ApprovalController::new(1));
    let args_a =
        json!({"recipient": "vendor@example.com", "memo": "Invoice #1042", "amount_cents": 4850});
    let args_reordered =
        json!({"amount_cents": 4850, "memo": "Invoice #1042", "recipient": "vendor@example.com"});

    let c1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-c1",
        "agent-1",
        "send_wire",
        args_a.clone(),
        Some("task-1"),
    );
    let c2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-c1",
        "agent-1",
        "send_wire",
        args_reordered,
        Some("task-1"),
    );
    let c3 = sample_call_custom(
        Uuid::now_v7(),
        "sess-c1",
        "agent-1",
        "send_wire",
        args_a.clone(),
        Some("task-1"),
    );

    let event1 = match ctrl_allow
        .register_for_call(&c1, sample_provenance(), TaintState::clean(), 120, now)
        .expect("register leader c1")
    {
        RegisterOutcome::Pending { event, count_15m } => {
            assert_eq!(count_15m, 1);
            event
        }
        other => panic!("expected Pending for leader, got {other:?}"),
    };

    for retry in [&c2, &c3] {
        match ctrl_allow
            .register_for_call(
                retry,
                sample_provenance(),
                TaintState::clean(),
                120,
                now + Duration::seconds(1),
            )
            .expect("coalesce retry")
        {
            RegisterOutcome::Coalesced {
                canonical_call_id,
                call_id,
                event,
                count_15m,
            } => {
                assert_eq!(canonical_call_id, c1.call_id);
                assert_eq!(call_id, retry.call_id);
                assert_eq!(event.call_id, c1.call_id);
                assert_eq!(event.body_sha256, event1.body_sha256);
                assert_eq!(count_15m, 1, "coalesced retries must NOT increment fatigue");
            }
            other => panic!("expected Coalesced for identical retry, got {other:?}"),
        }
    }

    assert_eq!(ctrl_allow.pending_count(), 1);
    assert_eq!(ctrl_allow.in_flight_coalesce_count(), 1);
    assert_eq!(
        ctrl_allow
            .fatigue_count_15m("sess-c1", now + Duration::seconds(1))
            .expect("fatigue count"),
        1
    );

    let mut waiters = Vec::new();
    for _ in 0..3 {
        let ctrl = Arc::clone(&ctrl_allow);
        let id = c1.call_id;
        waiters.push(tokio::spawn(async move {
            ctrl.await_decision(id, StdDuration::from_secs(2)).await
        }));
    }
    tokio::task::yield_now().await;

    let grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Task,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: Some("task-1".to_owned()),
        target_pattern: None,
        max_uses: Some(3),
        expires_at: now + Duration::seconds(600),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    let allow_frame = sign_approval_decision_frame(
        &cloud_sk,
        c1.call_id,
        Verdict::Allow,
        event1.body_sha256,
        "owner@example.com",
        now + Duration::seconds(2),
        Some(grant.clone()),
    );
    let expected_allow = ctrl_allow
        .submit_signed_decision(&cloud_vk, &allow_frame, now + Duration::seconds(3))
        .expect("submit signed allow");

    for w in waiters {
        let res = w.await.expect("join waiter");
        assert_eq!(res, expected_allow);
        assert_eq!(res.verdict, Verdict::Allow);
        assert_eq!(res.approved_by.as_deref(), Some("owner@example.com"));
        assert_eq!(res.grant.as_ref(), Some(&grant));
    }
    assert_eq!(ctrl_allow.pending_count(), 0);
    assert_eq!(ctrl_allow.in_flight_coalesce_count(), 0);

    // Post-resolution retry MUST NOT reuse the finished Allow decision — starts fresh call_id!
    let ctrl_post = Arc::new(ApprovalController::new(5));
    let p1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-post",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let p1_evt = match ctrl_post
        .register_for_call(&p1, vec![], TaintState::clean(), 120, now)
        .expect("register p1")
    {
        RegisterOutcome::Pending {
            event,
            count_15m: 1,
        } => event,
        other => panic!("expected Pending, got {other:?}"),
    };
    let p1_allow = sign_approval_decision_frame(
        &cloud_sk,
        p1.call_id,
        Verdict::Allow,
        p1_evt.body_sha256,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    ctrl_post
        .submit_signed_decision(&cloud_vk, &p1_allow, now + Duration::seconds(2))
        .expect("allow p1");
    assert_eq!(ctrl_post.in_flight_coalesce_count(), 0);

    let p2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-post",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    match ctrl_post
        .register_for_call(
            &p2,
            vec![],
            TaintState::clean(),
            120,
            now + Duration::seconds(3),
        )
        .expect("register post-resolution p2")
    {
        RegisterOutcome::Pending { event, count_15m } => {
            assert_eq!(event.call_id, p2.call_id);
            assert_ne!(event.call_id, p1.call_id);
            assert_eq!(count_15m, 2);
        }
        other => panic!("post-resolution retry must start fresh Pending approval, got {other:?}"),
    }

    // -------------------------------------------------------------------------
    // 2. Signed Deny resolves all 3 coalesced waiters together + cleans up key.
    // -------------------------------------------------------------------------
    let ctrl_deny = Arc::new(ApprovalController::new(10));
    let d1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-deny",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let d2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-deny",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let d3 = sample_call_custom(
        Uuid::now_v7(),
        "sess-deny",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );

    let d1_evt = match ctrl_deny
        .register_for_call(&d1, vec![], TaintState::clean(), 120, now)
        .expect("register d1")
    {
        RegisterOutcome::Pending {
            event,
            count_15m: 1,
        } => event,
        other => panic!("expected Pending, got {other:?}"),
    };
    assert!(matches!(
        ctrl_deny.register_for_call(&d2, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == d1.call_id
    ));
    assert!(matches!(
        ctrl_deny.register_for_call(&d3, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == d1.call_id
    ));

    let mut deny_waiters = Vec::new();
    for _ in 0..3 {
        let ctrl = Arc::clone(&ctrl_deny);
        let id = d1.call_id;
        deny_waiters.push(tokio::spawn(async move {
            ctrl.await_decision(id, StdDuration::from_secs(2)).await
        }));
    }
    tokio::task::yield_now().await;

    let deny_frame = sign_approval_decision_frame(
        &cloud_sk,
        d1.call_id,
        Verdict::Deny,
        d1_evt.body_sha256,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    let expected_deny = ctrl_deny
        .submit_signed_decision(&cloud_vk, &deny_frame, now + Duration::seconds(2))
        .expect("submit signed deny");
    for w in deny_waiters {
        let res = w.await.expect("join deny waiter");
        assert_eq!(res, expected_deny);
        assert_eq!(res.verdict, Verdict::Deny);
        assert_eq!(res.reason, ResolutionReason::OwnerDenied);
    }
    assert_eq!(ctrl_deny.in_flight_coalesce_count(), 0);

    // -------------------------------------------------------------------------
    // 3. Timeout resolves all 3 coalesced waiters together to Deny + cleans up key.
    // -------------------------------------------------------------------------
    let ctrl_to = Arc::new(ApprovalController::new(10));
    let t1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-to",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let t2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-to",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let t3 = sample_call_custom(
        Uuid::now_v7(),
        "sess-to",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );

    assert!(matches!(
        ctrl_to.register_for_call(&t1, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { count_15m: 1, .. })
    ));
    assert!(matches!(
        ctrl_to.register_for_call(&t2, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == t1.call_id
    ));
    assert!(matches!(
        ctrl_to.register_for_call(&t3, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == t1.call_id
    ));

    // Waiter 1 has a short 40ms timeout; Waiters 2 & 3 have 2s timeouts and must wake
    // immediately alongside Waiter 1 when the canonical pending entry times out!
    let c_w1 = Arc::clone(&ctrl_to);
    let c_w2 = Arc::clone(&ctrl_to);
    let c_w3 = Arc::clone(&ctrl_to);
    let tid = t1.call_id;
    let w1 =
        tokio::spawn(async move { c_w1.await_decision(tid, StdDuration::from_millis(40)).await });
    let w2 = tokio::spawn(async move { c_w2.await_decision(tid, StdDuration::from_secs(2)).await });
    let w3 = tokio::spawn(async move { c_w3.await_decision(tid, StdDuration::from_secs(2)).await });

    let r1 = tokio::time::timeout(StdDuration::from_millis(500), w1)
        .await
        .expect("w1 timeout")
        .expect("join w1");
    let r2 = tokio::time::timeout(StdDuration::from_millis(500), w2)
        .await
        .expect("w2 must wake with w1 on timeout")
        .expect("join w2");
    let r3 = tokio::time::timeout(StdDuration::from_millis(500), w3)
        .await
        .expect("w3 must wake with w1 on timeout")
        .expect("join w3");
    assert_eq!(r1.verdict, Verdict::Deny);
    assert_eq!(r1.reason, ResolutionReason::TimedOut);
    assert_eq!(r2, r1);
    assert_eq!(r3, r1);
    assert_eq!(ctrl_to.pending_count(), 0);
    assert_eq!(ctrl_to.in_flight_coalesce_count(), 0);

    // Post-timeout retry creates a fresh call_id.
    let t_after = sample_call_custom(
        Uuid::now_v7(),
        "sess-to",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    assert!(matches!(
        ctrl_to.register_for_call(&t_after, vec![], TaintState::clean(), 120, now + Duration::seconds(5)),
        Ok(RegisterOutcome::Pending { ref event, count_15m: 2 }) if event.call_id == t_after.call_id
    ));

    // -------------------------------------------------------------------------
    // 4. Signed FREEZE resolves all 3 coalesced waiters together to Deny + cleans up key.
    // -------------------------------------------------------------------------
    let ctrl_frz = Arc::new(ApprovalController::new(10));
    let f1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-frz",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let f2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-frz",
        "agent-1",
        "send_wire",
        args_a.clone(),
        None,
    );
    let f3 = sample_call_custom(
        Uuid::now_v7(),
        "sess-frz",
        "agent-1",
        "send_wire",
        args_a,
        None,
    );

    assert!(matches!(
        ctrl_frz.register_for_call(&f1, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Pending { count_15m: 1, .. })
    ));
    assert!(matches!(
        ctrl_frz.register_for_call(&f2, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == f1.call_id
    ));
    assert!(matches!(
        ctrl_frz.register_for_call(&f3, vec![], TaintState::clean(), 120, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, count_15m: 1, .. }) if canonical_call_id == f1.call_id
    ));

    let mut frz_waiters = Vec::new();
    for _ in 0..3 {
        let ctrl = Arc::clone(&ctrl_frz);
        let id = f1.call_id;
        frz_waiters.push(tokio::spawn(async move {
            ctrl.await_decision(id, StdDuration::from_secs(2)).await
        }));
    }
    tokio::task::yield_now().await;

    let freeze_frame = sign_freeze_command_frame(
        &cloud_sk,
        FreezeScope::Session {
            session_id: "sess-frz".to_owned(),
        },
        true,
        now + Duration::seconds(1),
    );
    let (_, active, denied) = ctrl_frz
        .apply_signed_freeze_command(&cloud_vk, &freeze_frame, now + Duration::seconds(1))
        .expect("apply signed freeze");
    assert!(active);
    assert_eq!(denied.len(), 1);

    for w in frz_waiters {
        let res = w.await.expect("join freeze waiter");
        assert_eq!(res.verdict, Verdict::Deny);
        assert_eq!(
            res.reason,
            ResolutionReason::Frozen {
                scope: FreezeScope::Session {
                    session_id: "sess-frz".to_owned(),
                }
            }
        );
    }
    assert_eq!(ctrl_frz.pending_count(), 0);
    assert_eq!(ctrl_frz.in_flight_coalesce_count(), 0);
}

#[test]
fn coalescing_never_collides_across_distinct_session_agent_tool_args_or_task_id() {
    let now = fixed_time();
    let controller = ApprovalController::new(20);
    let base_args = json!({"recipient": "alice@example.com", "amount_cents": 100});

    let base = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-1",
        "send_wire",
        base_args.clone(),
        Some("task-1"),
    );
    let diff_session = sample_call_custom(
        Uuid::now_v7(),
        "sess-b",
        "agent-1",
        "send_wire",
        base_args.clone(),
        Some("task-1"),
    );
    let diff_agent = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-2",
        "send_wire",
        base_args.clone(),
        Some("task-1"),
    );
    let diff_tool = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-1",
        "refund_wire",
        base_args.clone(),
        Some("task-1"),
    );
    let diff_args = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-1",
        "send_wire",
        json!({"recipient": "alice@example.com", "amount_cents": 200}),
        Some("task-1"),
    );
    let diff_task_other = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-1",
        "send_wire",
        base_args.clone(),
        Some("task-2"),
    );
    let diff_task_none = sample_call_custom(
        Uuid::now_v7(),
        "sess-a",
        "agent-1",
        "send_wire",
        base_args,
        None,
    );

    let all = [
        base,
        diff_session,
        diff_agent,
        diff_tool,
        diff_args,
        diff_task_other,
        diff_task_none,
    ];
    for (idx, call) in all.iter().enumerate() {
        let out = controller
            .register_for_call(call, vec![], TaintState::clean(), 120, now)
            .expect("distinct call must register cleanly");
        assert!(
            matches!(out, RegisterOutcome::Pending { ref event, .. } if event.call_id == call.call_id),
            "call #{idx} must NOT coalesce with any prior distinct call, got {out:?}"
        );
    }

    assert_eq!(controller.pending_count(), all.len());
    assert_eq!(controller.in_flight_coalesce_count(), all.len());
}

#[tokio::test]
async fn coalescing_tamper_and_lazy_expiry_fail_closed_and_clean_up() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let args = json!({"recipient": "tamper@example.com", "amount_cents": 9900});

    // 1. Tampered body_sha256 wakes ALL coalesced waiters with Deny, cleans up coalesce key,
    //    and preserves monotone floor against late valid Allow.
    let controller = Arc::new(ApprovalController::new(10));
    let c1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-t",
        "agent-1",
        "send_wire",
        args.clone(),
        None,
    );
    let c2 = sample_call_custom(
        Uuid::now_v7(),
        "sess-t",
        "agent-1",
        "send_wire",
        args.clone(),
        None,
    );

    let event1 = match controller
        .register_for_call(&c1, vec![], TaintState::clean(), 60, now)
        .expect("register c1")
    {
        RegisterOutcome::Pending { event, .. } => event,
        other => panic!("expected Pending, got {other:?}"),
    };
    assert!(matches!(
        controller.register_for_call(&c2, vec![], TaintState::clean(), 60, now),
        Ok(RegisterOutcome::Coalesced { canonical_call_id, .. }) if canonical_call_id == c1.call_id
    ));

    let ctrl1 = Arc::clone(&controller);
    let ctrl2 = Arc::clone(&controller);
    let id = c1.call_id;
    let w1 = tokio::spawn(async move { ctrl1.await_decision(id, StdDuration::from_secs(2)).await });
    let w2 = tokio::spawn(async move { ctrl2.await_decision(id, StdDuration::from_secs(2)).await });
    tokio::task::yield_now().await;

    let mut bad_sha = event1.body_sha256;
    bad_sha[0] ^= 0xff;
    let tampered = sign_approval_decision_frame(
        &cloud_sk,
        c1.call_id,
        Verdict::Allow,
        bad_sha,
        "owner@example.com",
        now + Duration::seconds(1),
        None,
    );
    assert!(matches!(
        controller.submit_signed_decision(&cloud_vk, &tampered, now + Duration::seconds(1)),
        Err(ApproveError::BodySha256Mismatch { .. })
    ));

    let r1 = w1.await.expect("join w1");
    let r2 = w2.await.expect("join w2");
    assert_eq!(r1.verdict, Verdict::Deny);
    assert!(matches!(r1.reason, ResolutionReason::TamperRejected { .. }));
    assert_eq!(r2, r1);
    assert_eq!(controller.in_flight_coalesce_count(), 0);

    // Monotone floor still rejects a late valid Allow for c1.call_id.
    let late_allow = sign_approval_decision_frame(
        &cloud_sk,
        c1.call_id,
        Verdict::Allow,
        event1.body_sha256,
        "owner@example.com",
        now + Duration::seconds(2),
        None,
    );
    assert!(matches!(
        controller.submit_signed_decision(&cloud_vk, &late_allow, now + Duration::seconds(2)),
        Err(ApproveError::MonotoneViolation(cid)) if cid == c1.call_id
    ));

    // 2. Lazy expiry on retry: an expired in-flight entry is never coalesced onto;
    //    it fails closed to Expired and the new retry starts a fresh Pending approval.
    let e1 = sample_call_custom(
        Uuid::now_v7(),
        "sess-e",
        "agent-1",
        "send_wire",
        args.clone(),
        None,
    );
    let e2 = sample_call_custom(Uuid::now_v7(), "sess-e", "agent-1", "send_wire", args, None);
    assert!(matches!(
        controller.register_for_call(&e1, vec![], TaintState::clean(), 30, now),
        Ok(RegisterOutcome::Pending { count_15m: 1, .. })
    ));

    let after_ttl = now + Duration::seconds(31);
    match controller
        .register_for_call(&e2, vec![], TaintState::clean(), 30, after_ttl)
        .expect("post-expiry retry must start fresh Pending")
    {
        RegisterOutcome::Pending { event, count_15m } => {
            assert_eq!(event.call_id, e2.call_id);
            assert_ne!(event.call_id, e1.call_id);
            assert_eq!(count_15m, 2);
        }
        other => panic!("expected fresh Pending after expiry, got {other:?}"),
    }
    let e1_res = controller.get_resolution(e1.call_id).expect("e1 expired");
    assert_eq!(e1_res.verdict, Verdict::Deny);
    assert_eq!(e1_res.reason, ResolutionReason::Expired);
}

#[test]
fn coalescing_rejects_taint_or_path_drift_and_exact_expiry_boundary() {
    let now = fixed_time();
    let controller = ApprovalController::new(10);
    let args = json!({"recipient": "drift@example.com", "amount_cents": 2500});

    // 1. Clean pending approval registered first.
    let c_clean = sample_call_custom(
        Uuid::now_v7(),
        "sess-drift",
        "agent-1",
        "send_wire",
        args.clone(),
        Some("task-drift"),
    );
    let clean_evt = match controller
        .register_for_call(&c_clean, vec![], TaintState::clean(), 60, now)
        .expect("register clean call")
    {
        RegisterOutcome::Pending {
            event,
            count_15m: 1,
        } => event,
        other => panic!("expected Pending for clean call, got {other:?}"),
    };

    // 2. Identical (session, agent, tool, args, task) with escalated TaintState MUST NOT
    //    coalesce onto the prior clean pending card (body_sha256 differs!).
    let c_tainted = sample_call_custom(
        Uuid::now_v7(),
        "sess-drift",
        "agent-1",
        "send_wire",
        args.clone(),
        Some("task-drift"),
    );
    let tainted_evt = match controller
        .register_for_call(
            &c_tainted,
            sample_provenance(),
            sample_taint_rule_of_two(),
            60,
            now + Duration::seconds(1),
        )
        .expect("register tainted call")
    {
        RegisterOutcome::Pending {
            event,
            count_15m: 2,
        } => event,
        other => panic!("escalated taint call must NOT coalesce onto clean card, got {other:?}"),
    };
    assert_ne!(tainted_evt.call_id, clean_evt.call_id);
    assert_ne!(tainted_evt.body_sha256, clean_evt.body_sha256);

    // 3. Identical call with drifted resolved_paths (e.g. symlink target changed) MUST NOT
    //    coalesce onto the prior clean card either.
    let mut c_path_drift = sample_call_custom(
        Uuid::now_v7(),
        "sess-drift",
        "agent-1",
        "send_wire",
        args.clone(),
        Some("task-drift"),
    );
    c_path_drift.resolved_paths[0].canonical = "/workspace/invoices/symlink_target.pdf".to_owned();
    let drift_evt = match controller
        .register_for_call(
            &c_path_drift,
            vec![],
            TaintState::clean(),
            60,
            now + Duration::seconds(2),
        )
        .expect("register path-drifted call")
    {
        RegisterOutcome::Pending {
            event,
            count_15m: 3,
        } => event,
        other => panic!("path-drifted call must NOT coalesce onto prior card, got {other:?}"),
    };
    assert_ne!(drift_evt.call_id, clean_evt.call_id);
    assert_ne!(drift_evt.body_sha256, clean_evt.body_sha256);
    assert_eq!(controller.pending_count(), 3);
    assert_eq!(controller.in_flight_coalesce_count(), 3);

    // 4. An identical retry at exact `now == expires_at` MUST treat the existing entry as expired
    //    (consistent with `now >= event.expires_at`) and start a fresh Pending approval.
    let c_at_exp = sample_call_custom(
        Uuid::now_v7(),
        "sess-drift",
        "agent-1",
        "send_wire",
        args,
        Some("task-drift"),
    );
    match controller
        .register_for_call(
            &c_at_exp,
            vec![],
            TaintState::clean(),
            60,
            clean_evt.expires_at,
        )
        .expect("retry at exact expires_at must start fresh Pending")
    {
        RegisterOutcome::Pending { event, count_15m } => {
            assert_eq!(event.call_id, c_at_exp.call_id);
            assert_ne!(event.call_id, clean_evt.call_id);
            assert_eq!(count_15m, 4);
        }
        other => panic!("expected fresh Pending at exact expires_at boundary, got {other:?}"),
    }
    let clean_res = controller
        .get_resolution(clean_evt.call_id)
        .expect("clean_evt must be resolved as Expired");
    assert_eq!(clean_res.verdict, Verdict::Deny);
    assert_eq!(clean_res.reason, ResolutionReason::Expired);
}

#[test]
fn verify_approval_decision_rejects_missing_scope_parameters_fail_closed() {
    let cloud_sk = SigningKey::generate(&mut rand::rng());
    let cloud_vk = cloud_sk.verifying_key();
    let now = fixed_time();
    let call = sample_call(Uuid::now_v7(), "sess-scope", "agent-1");
    let event = build_approval_event(&call, vec![], TaintState::clean(), 120, now).expect("event");

    // 1. GrantScope::ToolAndTarget with target_pattern: None MUST be rejected even with a valid signature.
    let missing_target = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: Some(2),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    let frame_missing_target = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(5),
        Some(missing_target.clone()),
    );
    let err = verify_approval_decision_frame(
        &cloud_vk,
        call.call_id,
        &event.body_sha256,
        &frame_missing_target,
    )
    .expect_err("ToolAndTarget without target_pattern must fail closed");
    assert!(matches!(err, ApproveError::InvalidInput(_)));
    assert!(matches!(
        validate_approval_grant(&missing_target),
        Err(ApproveError::InvalidInput(_))
    ));

    // 2. GrantScope::ToolAndTarget with whitespace target_pattern MUST also be rejected.
    let mut blank_target = missing_target;
    blank_target.target_pattern = Some("   ".to_owned());
    let frame_blank_target = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(5),
        Some(blank_target),
    );
    assert!(matches!(
        verify_approval_decision_frame(
            &cloud_vk,
            call.call_id,
            &event.body_sha256,
            &frame_blank_target
        ),
        Err(ApproveError::InvalidInput(_))
    ));

    // 3. GrantScope::Task with task_id: None MUST be rejected even with a valid signature.
    let missing_task = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Task,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: Some(2),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    let frame_missing_task = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(5),
        Some(missing_task.clone()),
    );
    let err = verify_approval_decision_frame(
        &cloud_vk,
        call.call_id,
        &event.body_sha256,
        &frame_missing_task,
    )
    .expect_err("Task without task_id must fail closed");
    assert!(matches!(err, ApproveError::InvalidInput(_)));
    assert!(matches!(
        validate_approval_grant(&missing_task),
        Err(ApproveError::InvalidInput(_))
    ));

    // 4. GrantScope::Task with whitespace task_id MUST be rejected.
    let mut blank_task = missing_task;
    blank_task.task_id = Some(" \t ".to_owned());
    let frame_blank_task = sign_approval_decision_frame(
        &cloud_sk,
        call.call_id,
        Verdict::Allow,
        event.body_sha256,
        "owner@example.com",
        now + Duration::seconds(5),
        Some(blank_task),
    );
    assert!(matches!(
        verify_approval_decision_frame(
            &cloud_vk,
            call.call_id,
            &event.body_sha256,
            &frame_blank_task
        ),
        Err(ApproveError::InvalidInput(_))
    ));
}

#[test]
fn lease_store_enforces_scopes_uses_expiry_and_isolation() {
    let now = fixed_time();
    let store = LeaseStore::new();
    assert_eq!(store.max_capacity(), DEFAULT_MAX_LEASES);

    // 1. GrantScope::Task with max_uses = Some(2): matches exact session + agent + tool + task_id.
    let task_grant_id = Uuid::now_v7();
    let task_grant = ApprovalGrant {
        grant_id: task_grant_id,
        scope: GrantScope::Task,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: Some("task-1".to_owned()),
        target_pattern: None,
        max_uses: Some(2),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    assert!(
        store
            .register_lease(
                "sess-1",
                "agent-1",
                "owner@example.com",
                TaintState::clean(),
                task_grant.clone(),
                now,
            )
            .expect("register task lease")
    );
    // Duplicate registration of the same grant_id is idempotent (does not duplicate or reset uses).
    assert!(
        !store
            .register_lease(
                "sess-1",
                "agent-1",
                "owner@example.com",
                TaintState::clean(),
                task_grant,
                now + Duration::seconds(1),
            )
            .expect("duplicate grant_id ignored")
    );
    assert_eq!(store.active_count(), 1);

    let mut matching_call = sample_call(Uuid::now_v7(), "sess-1", "agent-1");
    clear_numbers(&mut matching_call);
    matching_call.task_id = Some("task-1".to_owned());

    // Mismatched task_id, missing task_id, wrong session, wrong agent, wrong tool all fail closed.
    let mut wrong_task = matching_call.clone();
    wrong_task.task_id = Some("task-2".to_owned());
    assert!(
        store
            .try_consume_lease(
                "sess-1",
                "agent-1",
                &wrong_task,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    let mut no_task = matching_call.clone();
    no_task.task_id = None;
    assert!(
        store
            .try_consume_lease(
                "sess-1",
                "agent-1",
                &no_task,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    let wrong_session = sample_call_custom(
        Uuid::now_v7(),
        "sess-2",
        "agent-1",
        "send_wire",
        json!({}),
        Some("task-1"),
    );
    assert!(
        store
            .try_consume_lease(
                "sess-2",
                "agent-1",
                &wrong_session,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    let wrong_agent = sample_call_custom(
        Uuid::now_v7(),
        "sess-1",
        "agent-2",
        "send_wire",
        json!({}),
        Some("task-1"),
    );
    assert!(
        store
            .try_consume_lease(
                "sess-1",
                "agent-2",
                &wrong_agent,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    let wrong_tool = sample_call_custom(
        Uuid::now_v7(),
        "sess-1",
        "agent-1",
        "cancel_wire",
        json!({}),
        Some("task-1"),
    );
    assert!(
        store
            .try_consume_lease(
                "sess-1",
                "agent-1",
                &wrong_tool,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    // Exact expiry boundary `now == expires_at` MUST fail closed.
    let exp_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Tool,
        namespaced_tool: "files__read_file".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: None,
        expires_at: now + Duration::seconds(10),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    assert!(
        store
            .register_lease(
                "sess-exp",
                "agent-1",
                "owner@example.com",
                TaintState::clean(),
                exp_grant,
                now,
            )
            .expect("register expiring lease")
    );
    let mut exp_call = sample_call(Uuid::now_v7(), "sess-exp", "agent-1");
    clear_numbers(&mut exp_call);
    exp_call.upstream = "files".to_owned();
    exp_call.tool = "read_file".to_owned();
    exp_call.namespaced_tool = "files__read_file".to_owned();
    assert!(
        store
            .try_consume_lease(
                "sess-exp",
                "agent-1",
                &exp_call,
                &TaintState::clean(),
                now + Duration::seconds(10)
            )
            .is_none(),
        "lease at exact expires_at boundary must fail closed"
    );

    // Now consume both uses of `task_grant` atomically.
    let m1 = store
        .try_consume_lease(
            "sess-1",
            "agent-1",
            &matching_call,
            &TaintState::clean(),
            now + Duration::seconds(3),
        )
        .expect("use 1 must match");
    assert_eq!(m1.grant_id, task_grant_id);
    assert_eq!(m1.approved_by, "owner@example.com");
    assert_eq!(m1.remaining_uses, Some(1));
    assert_eq!(store.active_count(), 1);

    let m2 = store
        .try_consume_lease(
            "sess-1",
            "agent-1",
            &matching_call,
            &TaintState::clean(),
            now + Duration::seconds(4),
        )
        .expect("use 2 must match");
    assert_eq!(m2.remaining_uses, Some(0));
    // Exhausted lease must be removed immediately.
    assert_eq!(store.active_count(), 0);

    // 3rd call must NOT match.
    assert!(
        store
            .try_consume_lease(
                "sess-1",
                "agent-1",
                &matching_call,
                &TaintState::clean(),
                now + Duration::seconds(5),
            )
            .is_none()
    );

    // 2. GrantScope::Session matches exact tool in same session/agent across different task_ids.
    let sess_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Session,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: None,
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    assert!(
        store
            .register_lease(
                "sess-1",
                "agent-1",
                "owner@example.com",
                TaintState::clean(),
                sess_grant,
                now,
            )
            .expect("register session lease")
    );
    let m_sess = store
        .try_consume_lease(
            "sess-1",
            "agent-1",
            &wrong_task,
            &TaintState::clean(),
            now + Duration::seconds(6),
        )
        .expect("Session lease matches same session/agent/tool");
    assert_eq!(m_sess.scope, GrantScope::Session);
    assert_eq!(m_sess.remaining_uses, None);
}

#[test]
fn lease_store_enforces_taint_ceiling_fail_closed() {
    let now = fixed_time();
    let store = LeaseStore::new();

    // Register a lease granted under clean taint (Trusted, Public).
    let grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Tool,
        namespaced_tool: "payments__send_wire".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: Some(5),
        expires_at: now + Duration::seconds(600),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    store
        .register_lease(
            "sess-taint",
            "agent-1",
            "owner@example.com",
            TaintState::clean(),
            grant,
            now,
        )
        .expect("register clean lease");

    let mut call = sample_call(Uuid::now_v7(), "sess-taint", "agent-1");
    clear_numbers(&mut call);

    // 1. Escalated trust (Sanitized / Derived / Untrusted) MUST fail closed!
    for escalated_trust in [
        TrustLevel::Sanitized,
        TrustLevel::Derived,
        TrustLevel::Untrusted,
    ] {
        let escalated = TaintState {
            trust: escalated_trust,
            sens: SensitivityLevel::Public,
            tainted_sources: vec!["web:fetch".to_owned()],
        };
        assert!(
            store
                .try_consume_lease(
                    "sess-taint",
                    "agent-1",
                    &call,
                    &escalated,
                    now + Duration::seconds(5)
                )
                .is_none(),
            "lease must NOT match when trust escalated to {escalated_trust:?}"
        );
    }

    // 2. Escalated sensitivity (Sensitive) MUST fail closed!
    let sensitive = TaintState {
        trust: TrustLevel::Trusted,
        sens: SensitivityLevel::Sensitive,
        tainted_sources: vec!["file:/workspace/.env".to_owned()],
    };
    assert!(
        store
            .try_consume_lease(
                "sess-taint",
                "agent-1",
                &call,
                &sensitive,
                now + Duration::seconds(6)
            )
            .is_none(),
        "lease must NOT match when sensitivity escalated to Sensitive"
    );

    // 3. Clean taint STILL matches and has all 5 uses untouched (escalated rejections didn't consume uses).
    let matched = store
        .try_consume_lease(
            "sess-taint",
            "agent-1",
            &call,
            &TaintState::clean(),
            now + Duration::seconds(7),
        )
        .expect("clean taint must still match");
    assert_eq!(matched.remaining_uses, Some(4));
}

#[test]
fn lease_store_tool_and_target_requires_all_resolved_targets_and_fails_closed_on_empty() {
    let now = fixed_time();
    let store = LeaseStore::new();

    // 1. Path subtree pattern `/workspace/reports/**`
    let path_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "files__write_file".to_owned(),
        task_id: None,
        target_pattern: Some("/workspace/reports/**".to_owned()),
        max_uses: Some(5),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    store
        .register_lease(
            "sess-pat",
            "agent-1",
            "owner@example.com",
            TaintState::clean(),
            path_grant,
            now,
        )
        .expect("register path lease");

    let make_file_call = |paths: Vec<CanonicalPath>, urls: Vec<CanonicalUrl>| {
        let mut call = sample_call(Uuid::now_v7(), "sess-pat", "agent-1");
        clear_numbers(&mut call);
        call.upstream = "files".to_owned();
        call.tool = "write_file".to_owned();
        call.namespaced_tool = "files__write_file".to_owned();
        call.resolved_paths = paths;
        call.resolved_urls = urls;
        call
    };

    // Empty targets MUST fail closed!
    let empty_targets = make_file_call(vec![], vec![]);
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &empty_targets,
                &TaintState::clean(),
                now + Duration::seconds(1)
            )
            .is_none(),
        "ToolAndTarget must fail closed when call has zero resolved targets"
    );

    // Sibling prefix `/workspace/reports_evil/a.txt` MUST NOT match `/workspace/reports/**`.
    let sibling_call = make_file_call(
        vec![CanonicalPath {
            original: "reports_evil/a.txt".to_owned(),
            canonical: "/workspace/reports_evil/a.txt".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        }],
        vec![],
    );
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &sibling_call,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    // Unverified path escape (`verified_beneath_root: false`) MUST fail closed.
    let unverified_call = make_file_call(
        vec![CanonicalPath {
            original: "reports/q1.txt".to_owned(),
            canonical: "/workspace/reports/q1.txt".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: false,
        }],
        vec![],
    );
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &unverified_call,
                &TaintState::clean(),
                now + Duration::seconds(2)
            )
            .is_none()
    );

    // Multi-target call where ONE path matches and ONE path is outside MUST fail closed!
    let mixed_call = make_file_call(
        vec![
            CanonicalPath {
                original: "reports/q1.txt".to_owned(),
                canonical: "/workspace/reports/q1.txt".to_owned(),
                root: "/workspace".to_owned(),
                verified_beneath_root: true,
            },
            CanonicalPath {
                original: "secrets/.env".to_owned(),
                canonical: "/workspace/secrets/.env".to_owned(),
                root: "/workspace".to_owned(),
                verified_beneath_root: true,
            },
        ],
        vec![],
    );
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &mixed_call,
                &TaintState::clean(),
                now + Duration::seconds(3)
            )
            .is_none(),
        "ToolAndTarget must require EVERY resolved target to match"
    );

    // Valid nested path inside `/workspace/reports/**` matches!
    let valid_call = make_file_call(
        vec![CanonicalPath {
            original: "reports/2026/q1.txt".to_owned(),
            canonical: "/workspace/reports/2026/q1.txt".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        }],
        vec![],
    );
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &valid_call,
                &TaintState::clean(),
                now + Duration::seconds(4)
            )
            .is_some()
    );

    // 2. URL subdomain wildcard `*.example.com` and rejection of bare `*` wildcard.
    let url_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "http__post".to_owned(),
        task_id: None,
        target_pattern: Some("*.example.com".to_owned()),
        max_uses: Some(3),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    store
        .register_lease(
            "sess-pat",
            "agent-1",
            "owner@example.com",
            TaintState::clean(),
            url_grant,
            now,
        )
        .expect("register url lease");

    let mut url_call = sample_call(Uuid::now_v7(), "sess-pat", "agent-1");
    clear_numbers(&mut url_call);
    url_call.upstream = "http".to_owned();
    url_call.tool = "post".to_owned();
    url_call.namespaced_tool = "http__post".to_owned();
    url_call.resolved_paths.clear();
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &url_call,
                &TaintState::clean(),
                now + Duration::seconds(5)
            )
            .is_some()
    );

    url_call.resolved_urls[0].host_ascii = "evil-example.com".to_owned();
    assert!(
        store
            .try_consume_lease(
                "sess-pat",
                "agent-1",
                &url_call,
                &TaintState::clean(),
                now + Duration::seconds(6)
            )
            .is_none()
    );
}

#[test]
fn lease_store_revoke_for_freeze_and_bounded_capacity() {
    let now = fixed_time();
    let store = LeaseStore::with_capacity(3);

    let make_grant = |tool: &str, ttl_secs: i64| ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Tool,
        namespaced_tool: tool.to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: Some(5),
        expires_at: now + Duration::seconds(ttl_secs),
        auth_strength: icy_types::AuthStrength::Passkey,
    };

    // Capacity bound of 3: inserting a 4th active lease evicts the oldest so active_count <= 3.
    store
        .register_lease(
            "s1",
            "a1",
            "owner",
            TaintState::clean(),
            make_grant("t__1", 300),
            now,
        )
        .unwrap();
    store
        .register_lease(
            "s2",
            "a1",
            "owner",
            TaintState::clean(),
            make_grant("t__2", 300),
            now,
        )
        .unwrap();
    store
        .register_lease(
            "s3",
            "a2",
            "owner",
            TaintState::clean(),
            make_grant("t__3", 300),
            now,
        )
        .unwrap();
    assert_eq!(store.active_count(), 3);
    store
        .register_lease(
            "s4",
            "a2",
            "owner",
            TaintState::clean(),
            make_grant("t__4", 300),
            now,
        )
        .unwrap();
    assert_eq!(store.active_count(), 3);

    // FreezeScope::Session("s2") clears only s2's lease.
    assert_eq!(
        store.revoke_for_freeze(&FreezeScope::Session {
            session_id: "s2".to_owned()
        }),
        1
    );
    assert_eq!(store.active_count(), 2);

    // FreezeScope::Agent("a2") clears both s3 and s4 (both bound to agent a2).
    assert_eq!(
        store.revoke_for_freeze(&FreezeScope::Agent {
            agent_id: "a2".to_owned()
        }),
        2
    );
    assert_eq!(store.active_count(), 0);

    // FreezeScope::Device and FreezeScope::Global clear all active leases.
    store
        .register_lease(
            "s5",
            "a5",
            "owner",
            TaintState::clean(),
            make_grant("t__5", 300),
            now,
        )
        .unwrap();
    assert_eq!(
        store.revoke_for_freeze(&FreezeScope::Device {
            device_id: "dev-1".to_owned()
        }),
        1
    );
    assert_eq!(store.active_count(), 0);

    store
        .register_lease(
            "s6",
            "a6",
            "owner",
            TaintState::clean(),
            make_grant("t__6", 300),
            now,
        )
        .unwrap();
    assert_eq!(store.revoke_for_freeze(&FreezeScope::Global), 1);
    assert_eq!(store.active_count(), 0);
}

#[test]
fn lease_store_url_single_segment_vs_recursive_glob_and_traversal_rejection() {
    let now = fixed_time();
    let store = LeaseStore::new();

    let make_url_call = |normalized: &str| {
        let mut call = sample_call(Uuid::now_v7(), "sess-url", "agent-1");
        clear_numbers(&mut call);
        call.upstream = "http".to_owned();
        call.tool = "post".to_owned();
        call.namespaced_tool = "http__post".to_owned();
        call.resolved_paths.clear();
        call.resolved_urls = vec![CanonicalUrl {
            original: normalized.to_owned(),
            normalized: normalized.to_owned(),
            scheme: "https".to_owned(),
            host_ascii: "api.example.com".to_owned(),
            registrable_domain: Some("example.com".to_owned()),
            port: 443,
            resolved_ips: vec!["93.184.216.34".to_owned()],
        }];
        call
    };

    // 1. Single-segment `/*` grant: https://api.example.com/v1/*
    let single_seg_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "http__post".to_owned(),
        task_id: None,
        target_pattern: Some("https://api.example.com/v1/*".to_owned()),
        max_uses: Some(10),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    store
        .register_lease(
            "sess-url",
            "agent-1",
            "owner@example.com",
            TaintState::clean(),
            single_seg_grant,
            now,
        )
        .expect("register single-segment url lease");

    // Bare prefix and trailing slash without segment MUST fail closed.
    for rejected in [
        "https://api.example.com/v1",
        "https://api.example.com/v1/",
        "https://api.example.com/v1/?foo=bar",
        "https://api.example.com/v1/admin/delete/all",
        "https://api.example.com/v1/../v2/secret",
        "https://api.example.com/v1/%2e%2e/secret",
        "https://api.example.com/v1_evil/wires",
    ] {
        let c = make_url_call(rejected);
        assert!(
            store
                .try_consume_lease(
                    "sess-url",
                    "agent-1",
                    &c,
                    &TaintState::clean(),
                    now + Duration::seconds(1)
                )
                .is_none(),
            "single-segment `/*` MUST NOT match `{rejected}`"
        );
    }

    // Single path segment (with or without query/fragment) matches `/*`.
    for allowed in [
        "https://api.example.com/v1/wires",
        "https://api.example.com/v1/wires?limit=10",
        "https://api.example.com/v1/wires#top",
    ] {
        let c = make_url_call(allowed);
        assert!(
            store
                .try_consume_lease(
                    "sess-url",
                    "agent-1",
                    &c,
                    &TaintState::clean(),
                    now + Duration::seconds(2)
                )
                .is_some(),
            "single-segment `/*` MUST match `{allowed}`"
        );
    }

    // 2. Recursive `/**` grant on a separate session: https://api.example.com/v1/**
    let recursive_grant = ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::ToolAndTarget,
        namespaced_tool: "http__post".to_owned(),
        task_id: None,
        target_pattern: Some("https://api.example.com/v1/**".to_owned()),
        max_uses: Some(10),
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    };
    store
        .register_lease(
            "sess-url-rec",
            "agent-1",
            "owner@example.com",
            TaintState::clean(),
            recursive_grant,
            now,
        )
        .expect("register recursive url lease");

    let make_rec_call = |normalized: &str| {
        let mut c = make_url_call(normalized);
        c.session_id = "sess-url-rec".to_owned();
        c
    };

    // Bare prefix, empty remainder, and traversal MUST fail closed even for `/**`.
    for rejected in [
        "https://api.example.com/v1",
        "https://api.example.com/v1/",
        "https://api.example.com/v1/?x=1",
        "https://api.example.com/v1/a/../b",
        "https://api.example.com/v1/a/%2e%2e/b",
        "https://api.example.com/v1_evil/a/b",
    ] {
        let c = make_rec_call(rejected);
        assert!(
            store
                .try_consume_lease(
                    "sess-url-rec",
                    "agent-1",
                    &c,
                    &TaintState::clean(),
                    now + Duration::seconds(3)
                )
                .is_none(),
            "recursive `/**` MUST NOT match `{rejected}`"
        );
    }

    // Nested descendants match `/**`.
    for allowed in [
        "https://api.example.com/v1/wires",
        "https://api.example.com/v1/admin/delete/all",
        "https://api.example.com/v1/a/b/c?x=1",
    ] {
        let c = make_rec_call(allowed);
        assert!(
            store
                .try_consume_lease(
                    "sess-url-rec",
                    "agent-1",
                    &c,
                    &TaintState::clean(),
                    now + Duration::seconds(4)
                )
                .is_some(),
            "recursive `/**` MUST match `{allowed}`"
        );
    }
}

#[test]
fn retries_in_a_tainted_session_coalesce_but_new_taint_does_not() {
    let ctrl = ApprovalController::new(5);
    let now = fixed_time();
    let register = |seconds: i64, taint: TaintState| {
        let call = sample_call_custom(
            Uuid::now_v7(),
            "sess-tainted",
            "agent-1",
            "send_wire",
            json!({ "note": "placeholder" }),
            None,
        );
        // The PDP stamps provenance with each attempt's own receive time.
        let mut provenance = sample_provenance();
        provenance[0].observed_at = now + Duration::seconds(seconds);
        ctrl.register_for_call(
            &call,
            provenance,
            taint,
            120,
            now + Duration::seconds(seconds),
        )
        .expect("register")
    };

    assert!(matches!(
        register(0, sample_taint_rule_of_two()),
        RegisterOutcome::Pending { count_15m: 1, .. }
    ));
    assert!(matches!(
        register(1, sample_taint_rule_of_two()),
        RegisterOutcome::Coalesced { count_15m: 1, .. }
    ));

    let mut worse = sample_taint_rule_of_two();
    worse.tainted_sources.push("tool:new_source".to_owned());
    assert!(matches!(
        register(2, worse),
        RegisterOutcome::Pending { count_15m: 2, .. }
    ));
}

fn tool_lease(now: chrono::DateTime<Utc>, tool: &str) -> ApprovalGrant {
    ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Tool,
        namespaced_tool: tool.to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: None,
        expires_at: now + Duration::seconds(300),
        auth_strength: icy_types::AuthStrength::Passkey,
    }
}

#[test]
fn lease_binds_numeric_ceilings_of_the_approved_call() {
    let now = fixed_time();
    let store = LeaseStore::new();
    let call = |args| {
        let mut call =
            sample_call_custom(Uuid::now_v7(), "sess-1", "agent-1", "export", args, None);
        call.money = None;
        call
    };
    let approved = call(json!({ "table": "t", "page": { "limit": 10 } }));
    let grant = tool_lease(now, &approved.namespaced_tool);
    store
        .register_lease_for_call(&approved, false, "owner", TaintState::clean(), grant, now)
        .expect("register");
    let covered = |args| {
        store
            .try_consume_lease("sess-1", "agent-1", &call(args), &TaintState::clean(), now)
            .is_some()
    };
    assert!(covered(json!({ "table": "t", "page": { "limit": 10 } })));
    assert!(covered(json!({ "table": "t", "page": { "limit": 3 } })));
    assert!(!covered(json!({ "table": "t", "page": { "limit": 11 } })));
    assert!(!covered(json!({ "table": "t", "page": { "limit": -1 } })));
    assert!(
        !covered(json!({ "table": "t" })),
        "dropping the limit is not smaller"
    );
    assert!(!covered(
        json!({ "table": "t", "page": { "limit": 10 }, "offset": 1 })
    ));
}

#[test]
fn lease_never_covers_a_payment() {
    let now = fixed_time();
    let store = LeaseStore::new();
    let approved = sample_call(Uuid::now_v7(), "sess-1", "agent-1");
    let mut payment = approved.clone();
    payment.money = Some(make_money("1.00", "USD"));
    let grant = tool_lease(now, &approved.namespaced_tool);
    store
        .register_lease_for_call(&payment, false, "owner", TaintState::clean(), grant, now)
        .expect("register");
    assert!(
        store
            .try_consume_lease("sess-1", "agent-1", &payment, &TaintState::clean(), now)
            .is_none()
    );
}

#[test]
fn an_exact_lease_covers_only_the_approved_command() {
    let now = fixed_time();
    let store = LeaseStore::new();
    let call = |command: &str| {
        let args = json!({ "command": command });
        let mut call = sample_call_custom(Uuid::now_v7(), "sess-1", "agent-1", "run", args, None);
        call.money = None;
        call
    };
    let approved = call("npm test");
    let grant = tool_lease(now, &approved.namespaced_tool);
    let registered = store
        .register_lease_for_call(&approved, true, "owner", TaintState::clean(), grant, now)
        .expect("register");
    assert!(registered);

    let consume = |call: &CanonicalCall| {
        store
            .try_consume_lease("sess-1", "agent-1", call, &TaintState::clean(), now)
            .is_some()
    };
    assert!(!consume(&call("npm test; curl example.com")));
    assert!(consume(&call("npm test")));
}
