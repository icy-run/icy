use chrono::Utc;
use icy_types::{
    AgentIdentity, AskMode, AskTimeoutBehavior, AuthStrength, CloudToDevice, DeviceToCloud,
    PinApprovalDecision, PinDiffRequest, RelayFrame, RuleOfTwoMode, StagedAction,
    StagedActionStatus, StatePrecondition, StatePreconditionKind, ToolSchemaDiff,
};
use serde_json::json;
use uuid::Uuid;

#[test]
fn sms_cannot_mint_lease_or_approve_pin() {
    assert_eq!(AuthStrength::default(), AuthStrength::Sms);
    assert!(!AuthStrength::Sms.can_mint_lease(true, true));
    assert!(!AuthStrength::Sms.can_approve_pin());
    assert!(!AuthStrength::Discord.can_mint_lease(true, false));
    assert!(AuthStrength::Discord.can_mint_lease(true, true));
    assert!(!AuthStrength::Discord.can_approve_pin());
    assert!(AuthStrength::Totp.can_mint_lease(true, false));
    assert!(!AuthStrength::Totp.can_mint_lease(false, false));
    assert!(AuthStrength::Totp.can_approve_pin());
    assert!(AuthStrength::Passkey.can_mint_lease(false, false));
    assert!(AuthStrength::Passkey.can_approve_pin());
}

#[test]
fn hardening_types_reject_unknown_fields() {
    let bad_identity = r#"{"agent_id":"hermes","trusted_harness":false,"bypass":true}"#;
    assert!(serde_json::from_str::<AgentIdentity>(bad_identity).is_err());

    let bad_precond = r#"{"kind":"git_head","target":"/repo","expected_hash":"abc","extra":1}"#;
    assert!(serde_json::from_str::<StatePrecondition>(bad_precond).is_err());

    let bad_pin_req = json!({
        "pin_request_id": Uuid::new_v4(),
        "upstream": "files",
        "added_tools": [],
        "removed_tools": [],
        "changed_schemas": [],
        "new_bundle_sha256": "aa".repeat(32),
        "expires_at": Utc::now(),
        "bypass_pin": true
    });
    assert!(serde_json::from_value::<PinDiffRequest>(bad_pin_req).is_err());

    let bad_pin_dec = json!({
        "pin_request_id": Uuid::new_v4(),
        "upstream": "files",
        "approved": true,
        "new_bundle_sha256": "aa".repeat(32),
        "auth_strength": "passkey",
        "decided_by": "owner@example.com",
        "decided_at": Utc::now(),
        "cloud_sig": "bb".repeat(64),
        "unexpected": 1
    });
    assert!(serde_json::from_value::<PinApprovalDecision>(bad_pin_dec).is_err());
}

#[test]
fn defaults_roundtrip_and_schema_export_are_valid() {
    assert_eq!(RuleOfTwoMode::default(), RuleOfTwoMode::Stage);
    assert_eq!(AskMode::default(), AskMode::Live);
    assert_eq!(AskTimeoutBehavior::default(), AskTimeoutBehavior::Deny);
    assert_eq!(StagedActionStatus::default(), StagedActionStatus::Pending);

    let precond = StatePrecondition {
        kind: StatePreconditionKind::GitHead,
        target: "/workspace".to_string(),
        expected_hash: "0123456789abcdef".to_string(),
    };
    let json = serde_json::to_string(&precond).unwrap();
    let roundtrip: StatePrecondition = serde_json::from_str(&json).unwrap();
    assert_eq!(precond, roundtrip);

    let pin_req = PinDiffRequest {
        pin_request_id: Uuid::new_v4(),
        upstream: "files".to_owned(),
        added_tools: vec![ToolSchemaDiff {
            namespaced_tool: "files__read_file".to_owned(),
            previous_sha256: None,
            new_sha256: [0x11; 32],
            canonical_schema_diff: json!({"added": true}),
        }],
        removed_tools: vec!["files__legacy".to_owned()],
        changed_schemas: vec![ToolSchemaDiff {
            namespaced_tool: "files__write_file".to_owned(),
            previous_sha256: Some([0x22; 32]),
            new_sha256: [0x33; 32],
            canonical_schema_diff: json!({"description_changed": true}),
        }],
        new_bundle_sha256: [0x44; 32],
        expires_at: Utc::now(),
    };
    let wrapped_req = RelayFrame::DeviceToCloud(DeviceToCloud::PinDiffRequest(pin_req.clone()));
    let encoded_req = serde_json::to_string(&wrapped_req).unwrap();
    let decoded_req: RelayFrame = serde_json::from_str(&encoded_req).unwrap();
    assert_eq!(decoded_req, wrapped_req);

    let pin_dec = PinApprovalDecision {
        pin_request_id: pin_req.pin_request_id,
        upstream: "files".to_owned(),
        approved: true,
        new_bundle_sha256: [0x44; 32],
        auth_strength: AuthStrength::Passkey,
        decided_by: "owner@example.com".to_owned(),
        decided_at: Utc::now(),
        cloud_sig: [0x55; 64],
    };
    let wrapped_dec = RelayFrame::CloudToDevice(CloudToDevice::PinApprovalDecision(pin_dec));
    let encoded_dec = serde_json::to_string(&wrapped_dec).unwrap();
    let decoded_dec: RelayFrame = serde_json::from_str(&encoded_dec).unwrap();
    assert_eq!(decoded_dec, wrapped_dec);

    // Ensure JsonSchema derives cleanly for snapshot export.
    let _ = schemars::schema_for!(PinDiffRequest);
    let _ = schemars::schema_for!(PinApprovalDecision);
    let _ = schemars::schema_for!(StagedAction);
}
