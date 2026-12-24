//! Integration tests for Wave H1 policy hardening in `icy-approve`:
//! - AuthStrength cryptographic binding & LeaseAuthPolicy enforcement
//! - Stale-state drift guard (`FileSha256`, `GitHead`, `ThreadCount`)
//! - Remote MCP pin approval Ed25519 signing and fail-closed verification

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Duration, TimeZone, Utc};
use icy_approve::crypto::SigningKey;
use icy_approve::{
    ApprovalController, ApprovalGrant, ApprovalLease, ApproveError, AuthStrength, CanonicalCall,
    CloudToDevice, GrantScope, LeaseAuthPolicy, LeaseStore, PinApprovalOutcome, PinDiffRequest,
    RegisterOutcome, StagedAction, StagedActionStatus, StatePrecondition, StatePreconditionKind,
    StatePreconditionVerifier, TaintState, ThreadCountOracle, ToolSchemaDiff, Verdict,
    build_approval_event, canonical_pin_approval_signing_bytes, canonical_thread_count_hash,
    capture_file_sha256_precondition, capture_git_head_precondition, mark_rejected_by_stale_state,
    resolve_git_head_oid, sign_approval_decision_frame, sign_approval_decision_frame_with_auth,
    sign_approval_decision_with_auth, sign_pin_approval_decision, sign_pin_approval_decision_frame,
    validate_approval_grant_with_policy, verify_and_transition_staged_action,
    verify_approval_decision_frame, verify_approval_decision_frame_with_policy,
    verify_approval_decision_with_policy, verify_pin_approval, verify_pin_approval_frame,
    verify_staged_precondition,
};
use serde_json::json;
use uuid::Uuid;

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap()
}

fn deterministic_key(seed_byte: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed_byte; 32])
}

fn sample_call(
    call_id: Uuid,
    session_id: &str,
    agent_id: &str,
    now: DateTime<Utc>,
) -> CanonicalCall {
    CanonicalCall {
        call_id,
        session_id: session_id.to_owned(),
        agent_id: agent_id.to_owned(),
        task_id: Some("task-1".to_owned()),
        namespaced_tool: "gmail__send".to_owned(),
        upstream: "gmail".to_owned(),
        tool: "send".to_owned(),
        canonical_args: json!({"to": "alice@example.com", "subject": "status"}),
        canonical_args_sha256: [0x11; 32],
        resolved_paths: Vec::new(),
        resolved_urls: Vec::new(),
        money: None,
        scope_verified: true,
        received_at: now,
    }
}

fn sample_grant(auth_strength: AuthStrength, now: DateTime<Utc>) -> ApprovalGrant {
    ApprovalGrant {
        grant_id: Uuid::now_v7(),
        scope: GrantScope::Tool,
        namespaced_tool: "gmail__send".to_owned(),
        task_id: None,
        target_pattern: None,
        max_uses: Some(3),
        auth_strength,
        expires_at: now + Duration::seconds(600),
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("icy-approve-{prefix}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MapThreadCountOracle {
    entries: BTreeMap<String, Result<String, String>>,
}

impl ThreadCountOracle for MapThreadCountOracle {
    fn current_thread_count_hash(&self, target: &str) -> Result<String, String> {
        self.entries
            .get(target)
            .cloned()
            .unwrap_or_else(|| Err(format!("unknown thread '{target}'")))
    }
}

#[test]
fn auth_strength_cryptographic_binding_and_tamper_rejection() {
    let sk = deterministic_key(0x21);
    let vk = sk.verifying_key();
    let now = fixed_now();
    let call_id = Uuid::now_v7();
    let body_sha256 = [0xAB; 32];

    // 1. Single-shot decisions (grant = None) are valid for EVERY AuthStrength (including Sms & Discord).
    for auth in [
        AuthStrength::Sms,
        AuthStrength::Discord,
        AuthStrength::Totp,
        AuthStrength::Passkey,
    ] {
        let frame = sign_approval_decision_frame_with_auth(
            &sk,
            call_id,
            Verdict::Allow,
            body_sha256,
            auth,
            "owner@example.com",
            now,
            None,
        );
        verify_approval_decision_frame_with_policy(
            &vk,
            call_id,
            &body_sha256,
            &frame,
            LeaseAuthPolicy::strict(),
        )
        .unwrap_or_else(|err| panic!("single-shot {auth} approval must verify: {err}"));
    }

    // 2. Tampering with `frame.auth_strength` after signing (Sms -> Passkey) fails Ed25519 verify_strict.
    let mut sms_frame = sign_approval_decision_frame_with_auth(
        &sk,
        call_id,
        Verdict::Allow,
        body_sha256,
        AuthStrength::Sms,
        "owner@example.com",
        now,
        None,
    );
    if let CloudToDevice::ApprovalDecision { auth_strength, .. } = &mut sms_frame {
        *auth_strength = AuthStrength::Passkey;
    }
    let err = verify_approval_decision_frame(&vk, call_id, &body_sha256, &sms_frame)
        .expect_err("tampering frame auth_strength must fail Ed25519 verification");
    assert!(matches!(err, ApproveError::Signature(_)));

    // 3. Tampering with `grant.auth_strength` after signing (Totp -> Passkey) fails Ed25519 verify_strict.
    let totp_grant = sample_grant(AuthStrength::Totp, now);
    let mut grant_frame = sign_approval_decision_frame_with_auth(
        &sk,
        call_id,
        Verdict::Allow,
        body_sha256,
        AuthStrength::Totp,
        "owner@example.com",
        now,
        Some(totp_grant),
    );
    if let CloudToDevice::ApprovalDecision { grant, .. } = &mut grant_frame {
        grant.as_mut().expect("grant present").auth_strength = AuthStrength::Passkey;
    }
    let err = verify_approval_decision_frame(&vk, call_id, &body_sha256, &grant_frame)
        .expect_err("tampering grant.auth_strength must fail Ed25519 verification");
    assert!(matches!(err, ApproveError::Signature(_)));

    // 4. Validly signed frame where frame.auth_strength != grant.auth_strength is rejected fail-closed!
    let passkey_grant = sample_grant(AuthStrength::Passkey, now);
    let mismatched_frame = sign_approval_decision_frame_with_auth(
        &sk,
        call_id,
        Verdict::Allow,
        body_sha256,
        AuthStrength::Sms,
        "owner@example.com",
        now,
        Some(passkey_grant),
    );
    let err = verify_approval_decision_frame_with_policy(
        &vk,
        call_id,
        &body_sha256,
        &mismatched_frame,
        LeaseAuthPolicy::new(false, true),
    )
    .expect_err("mismatched frame vs grant auth_strength must fail closed");
    assert!(matches!(
        err,
        ApproveError::InsufficientAuthStrength {
            actual: AuthStrength::Sms,
            ..
        }
    ));

    // Also test reverse mismatch: frame=Passkey, grant=Totp.
    let totp_grant2 = sample_grant(AuthStrength::Totp, now);
    let reverse_sig = sign_approval_decision_with_auth(
        &sk,
        call_id,
        Verdict::Allow,
        &body_sha256,
        AuthStrength::Passkey,
        "owner@example.com",
        now,
        Some(&totp_grant2),
    );
    let err = verify_approval_decision_with_policy(
        &vk,
        call_id,
        &body_sha256,
        Verdict::Allow,
        &body_sha256,
        AuthStrength::Passkey,
        "owner@example.com",
        now,
        Some(&totp_grant2),
        &reverse_sig,
        LeaseAuthPolicy::new(true, true),
    )
    .expect_err("Passkey frame with Totp grant must fail closed on auth_strength mismatch");
    assert!(matches!(
        err,
        ApproveError::InsufficientAuthStrength {
            actual: AuthStrength::Totp,
            ..
        }
    ));

    // 5. Backward-compatible wrapper `sign_approval_decision_frame` defaults to Passkey and verifies.
    let compat_frame = sign_approval_decision_frame(
        &sk,
        call_id,
        Verdict::Allow,
        body_sha256,
        "owner@example.com",
        now,
        None,
    );
    match &compat_frame {
        CloudToDevice::ApprovalDecision { auth_strength, .. } => {
            assert_eq!(*auth_strength, AuthStrength::Passkey);
        }
        other => panic!("unexpected frame {other:?}"),
    }
    verify_approval_decision_frame(&vk, call_id, &body_sha256, &compat_frame)
        .expect("backward-compatible frame must verify");
}

#[test]
fn lease_auth_policy_matrix_enforced_in_validator_store_and_controller() {
    let sk = deterministic_key(0x33);
    let vk = sk.verifying_key();
    let now = fixed_now();

    let matrix: &[(LeaseAuthPolicy, &[(AuthStrength, bool)])] = &[
        (
            LeaseAuthPolicy::new(true, false),
            &[
                (AuthStrength::Passkey, true),
                (AuthStrength::Totp, false),
                (AuthStrength::Discord, false),
                (AuthStrength::Sms, false),
            ],
        ),
        (
            LeaseAuthPolicy::new(true, true),
            &[
                (AuthStrength::Passkey, true),
                (AuthStrength::Totp, true),
                (AuthStrength::Discord, false),
                (AuthStrength::Sms, false),
            ],
        ),
        (
            LeaseAuthPolicy::new(false, false),
            &[
                (AuthStrength::Passkey, true),
                (AuthStrength::Totp, true),
                (AuthStrength::Discord, true),
                // SMS MUST BE UNCONDITIONALLY REJECTED even with require_passkey_for_leases = false!
                (AuthStrength::Sms, false),
            ],
        ),
        (
            LeaseAuthPolicy::new(false, true),
            &[
                (AuthStrength::Passkey, true),
                (AuthStrength::Totp, true),
                (AuthStrength::Discord, true),
                // SMS MUST BE UNCONDITIONALLY REJECTED even with all relaxations enabled!
                (AuthStrength::Sms, false),
            ],
        ),
    ];

    for &(policy, cases) in matrix {
        for &(auth, expected_ok) in cases {
            assert_eq!(
                policy.allows(auth),
                expected_ok,
                "policy {policy:?} allows({auth}) mismatch"
            );

            // 1. validate_approval_grant_with_policy
            let grant = sample_grant(auth, now);
            let val_res = validate_approval_grant_with_policy(&grant, policy);
            if expected_ok {
                assert!(
                    val_res.is_ok(),
                    "expected validate_approval_grant_with_policy OK for {policy:?} + {auth}, got {val_res:?}"
                );
            } else {
                assert!(
                    matches!(
                        val_res,
                        Err(ApproveError::InsufficientAuthStrength { actual, .. }) if actual == auth
                    ),
                    "expected InsufficientAuthStrength({auth}) for {policy:?}, got {val_res:?}"
                );
            }

            // 2. LeaseStore::insert AND LeaseStore::register_lease
            let store = LeaseStore::with_policy(64, policy);
            assert_eq!(store.lease_auth_policy(), policy);
            let lease = ApprovalLease {
                session_id: "sess-auth".to_owned(),
                agent_id: "agent-1".to_owned(),
                approved_by: "owner@example.com".to_owned(),
                max_taint: TaintState::clean(),
                grant: sample_grant(auth, now),
                remaining_uses: Some(3),
                numeric_ceilings: Default::default(),
                exact_args_sha256: None,
            };
            let insert_res = store.insert(lease, now);
            let register_res = store.register_lease(
                "sess-auth",
                "agent-1",
                "owner@example.com",
                TaintState::clean(),
                sample_grant(auth, now),
                now,
            );
            if expected_ok {
                assert!(insert_res.expect("insert ok"));
                assert!(register_res.expect("register ok"));
                assert_eq!(store.active_count(), 2);
            } else {
                assert!(matches!(
                    insert_res,
                    Err(ApproveError::InsufficientAuthStrength { actual, .. }) if actual == auth
                ));
                assert!(matches!(
                    register_res,
                    Err(ApproveError::InsufficientAuthStrength { actual, .. }) if actual == auth
                ));
                assert_eq!(store.active_count(), 0);
            }

            // 3. ApprovalController::submit_signed_decision
            let controller = ApprovalController::new(10).with_lease_auth_policy(policy);
            assert_eq!(controller.lease_auth_policy(), policy);
            let call = sample_call(Uuid::now_v7(), "sess-ctrl", "agent-1", now);
            let outcome = controller
                .register_for_call(&call, Vec::new(), TaintState::clean(), 120, now)
                .expect("register pending");
            let event = match outcome {
                RegisterOutcome::Pending { event, .. } => event,
                other => panic!("expected Pending, got {other:?}"),
            };

            let grant_for_ctrl = sample_grant(auth, now);
            let decision_frame = sign_approval_decision_frame_with_auth(
                &sk,
                call.call_id,
                Verdict::Allow,
                event.body_sha256,
                auth,
                "owner@example.com",
                now + Duration::seconds(5),
                Some(grant_for_ctrl.clone()),
            );
            let submit_res =
                controller.submit_signed_decision(&vk, &decision_frame, now + Duration::seconds(6));
            if expected_ok {
                let resolved = submit_res.expect("controller should accept allowed lease auth");
                assert_eq!(resolved.verdict, Verdict::Allow);
                assert_eq!(resolved.auth_strength, Some(auth));
                assert_eq!(resolved.grant, Some(grant_for_ctrl));
            } else {
                assert!(matches!(
                    submit_res,
                    Err(ApproveError::InsufficientAuthStrength { actual, .. }) if actual == auth
                ));
                // Must fail closed to terminal Deny!
                let resolved = controller
                    .get_resolution(call.call_id)
                    .expect("rejected decision must record terminal Deny");
                assert_eq!(resolved.verdict, Verdict::Deny);
                assert!(resolved.grant.is_none());
            }
        }
    }
}

#[test]
fn stale_state_file_sha256_detects_drift_and_transitions_status() {
    let tmp = TempDirGuard::new("file-sha256");
    let file_path = tmp.path().join("draft.txt");
    fs::write(&file_path, b"hello synthetic world").expect("write file");

    let precond = capture_file_sha256_precondition(&file_path).expect("capture file sha256");
    assert_eq!(precond.kind, StatePreconditionKind::FileSha256);

    let now = fixed_now();
    let call = sample_call(Uuid::now_v7(), "sess-stage", "agent-1", now);
    let event = build_approval_event(&call, Vec::new(), TaintState::clean(), 120, now)
        .expect("build event");
    let mut staged = StagedAction {
        stage_id: Uuid::now_v7(),
        call_id: call.call_id,
        canonical_call: call,
        body_sha256: event.body_sha256,
        status: StagedActionStatus::Pending,
        staged_at: now,
        state_precondition: Some(precond),
    };

    let verifier = StatePreconditionVerifier::new();
    // Unchanged file passes verification.
    verify_staged_precondition(&staged, &verifier).expect("unchanged file must verify");
    verify_and_transition_staged_action(&mut staged, &verifier)
        .expect("unchanged staged action ready for release");
    assert_eq!(staged.status, StagedActionStatus::Pending);

    // Modify file -> drift detected and status transitions to RejectedByStaleState.
    fs::write(&file_path, b"mutated by concurrent edit").expect("mutate file");
    let err = verify_and_transition_staged_action(&mut staged, &verifier)
        .expect_err("modified file must trigger RejectedByStaleState");
    assert!(matches!(
        err,
        ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::FileSha256,
            actual_hash: Some(_),
            ..
        }
    ));
    assert_eq!(staged.status, StagedActionStatus::RejectedByStaleState);

    // Non-pending staged action cannot be released.
    let err_again = verify_and_transition_staged_action(&mut staged, &verifier)
        .expect_err("already-rejected staged action must fail closed");
    assert!(matches!(err_again, ApproveError::InvalidInput(_)));

    // Missing file fails closed with RejectedByStaleState.
    fs::remove_file(&file_path).expect("remove file");
    staged.status = StagedActionStatus::Pending;
    let missing_err =
        verify_staged_precondition(&staged, &verifier).expect_err("missing file must fail closed");
    assert!(matches!(
        missing_err,
        ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::FileSha256,
            actual_hash: None,
            ..
        }
    ));

    // Malformed expected hash fails closed.
    let bad_hash = StatePrecondition {
        kind: StatePreconditionKind::FileSha256,
        target: file_path.to_string_lossy().into_owned(),
        expected_hash: "not-a-sha256".to_owned(),
    };
    assert!(matches!(
        verifier.verify(&bad_hash),
        Err(ApproveError::RejectedByStaleState { .. })
    ));
}

#[test]
fn stale_state_git_head_detects_commit_drift_packed_refs_detached_and_worktree() {
    let tmp = TempDirGuard::new("git-head");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo dir");

    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Synthetic Tester")
            .env("GIT_AUTHOR_EMAIL", "dev@example.com")
            .env("GIT_COMMITTER_NAME", "Synthetic Tester")
            .env("GIT_COMMITTER_EMAIL", "dev@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), b"v1\n").expect("write readme");
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "initial commit"]);
    let head1 = run_git(&repo, &["rev-parse", "HEAD"]);

    assert_eq!(
        resolve_git_head_oid(&repo).expect("resolve git head"),
        head1
    );

    let precond = capture_git_head_precondition(&repo).expect("capture git head");
    assert_eq!(precond.expected_hash, head1);

    let now = fixed_now();
    let call = sample_call(Uuid::now_v7(), "sess-git", "agent-1", now);
    let mut staged = StagedAction {
        stage_id: Uuid::now_v7(),
        call_id: call.call_id,
        canonical_call: call,
        body_sha256: [0x22; 32],
        status: StagedActionStatus::Pending,
        staged_at: now,
        state_precondition: Some(precond),
    };

    let verifier = StatePreconditionVerifier::new();
    verify_staged_precondition(&staged, &verifier).expect("unchanged git HEAD verifies");

    // Advance HEAD with a second commit -> stale state detected!
    fs::write(repo.join("README.md"), b"v2\n").expect("update readme");
    run_git(&repo, &["add", "README.md"]);
    run_git(&repo, &["commit", "-m", "second commit"]);
    let head2 = run_git(&repo, &["rev-parse", "HEAD"]);
    assert_ne!(head1, head2);

    let err = verify_and_transition_staged_action(&mut staged, &verifier)
        .expect_err("moved git HEAD must reject staged action");
    assert!(matches!(
        err,
        ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::GitHead,
            actual_hash: Some(ref actual),
            ..
        } if actual == &head2
    ));
    assert_eq!(staged.status, StagedActionStatus::RejectedByStaleState);

    // Pack refs (removes loose refs/heads/main) and confirm pure-Rust resolver reads packed-refs!
    run_git(&repo, &["pack-refs", "--all", "--prune"]);
    assert_eq!(
        resolve_git_head_oid(&repo).expect("resolve packed-refs head"),
        head2
    );

    // Detached HEAD resolution.
    run_git(&repo, &["checkout", "--detach", &head1]);
    assert_eq!(
        resolve_git_head_oid(&repo).expect("resolve detached head"),
        head1
    );

    // Linked git worktree (.git gitdir file + commondir).
    let wt_dir = tmp.path().join("wt-linked");
    run_git(&repo, &["checkout", "main"]);
    run_git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_dir.to_str().unwrap(),
            &head2,
        ],
    );
    assert_eq!(
        resolve_git_head_oid(&wt_dir).expect("resolve worktree head"),
        head2
    );

    // Non-git directory fails closed.
    let non_git = tmp.path().join("not-a-repo");
    fs::create_dir_all(&non_git).expect("create non-git dir");
    let bad_repo_precond = StatePrecondition {
        kind: StatePreconditionKind::GitHead,
        target: non_git.to_string_lossy().into_owned(),
        expected_hash: head1,
    };
    assert!(matches!(
        verifier.verify(&bad_repo_precond),
        Err(ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::GitHead,
            actual_hash: None,
            ..
        })
    ));
}

#[test]
fn stale_state_thread_count_oracle_and_fail_closed_without_oracle() {
    let now = fixed_now();
    let thread_id = "gmail:thread-0042";
    let expected_hash = canonical_thread_count_hash(thread_id, 3);
    let drifted_hash = canonical_thread_count_hash(thread_id, 4);
    assert_ne!(expected_hash, drifted_hash);

    let call = sample_call(Uuid::now_v7(), "sess-thread", "agent-1", now);
    let mut staged = StagedAction {
        stage_id: Uuid::now_v7(),
        call_id: call.call_id,
        canonical_call: call,
        body_sha256: [0x44; 32],
        status: StagedActionStatus::Pending,
        staged_at: now,
        state_precondition: Some(StatePrecondition {
            kind: StatePreconditionKind::ThreadCount,
            target: thread_id.to_owned(),
            expected_hash: expected_hash.clone(),
        }),
    };

    // 1. Without an oracle, ThreadCount MUST fail closed.
    let no_oracle_verifier = StatePreconditionVerifier::new();
    let err = verify_staged_precondition(&staged, &no_oracle_verifier)
        .expect_err("ThreadCount without oracle must fail closed");
    assert!(matches!(
        err,
        ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::ThreadCount,
            actual_hash: None,
            ..
        }
    ));

    // 2. With matching oracle, verification succeeds.
    let matching_oracle = MapThreadCountOracle {
        entries: BTreeMap::from([(thread_id.to_owned(), Ok(expected_hash))]),
    };
    let matching_verifier = StatePreconditionVerifier::with_thread_count_oracle(&matching_oracle);
    verify_and_transition_staged_action(&mut staged, &matching_verifier)
        .expect("matching thread count must pass");
    assert_eq!(staged.status, StagedActionStatus::Pending);

    // 3. When thread count drifts, verification rejects and transitions to RejectedByStaleState.
    let drifted_oracle = MapThreadCountOracle {
        entries: BTreeMap::from([(thread_id.to_owned(), Ok(drifted_hash.clone()))]),
    };
    let drifted_verifier = StatePreconditionVerifier::with_thread_count_oracle(&drifted_oracle);
    let drift_err = verify_and_transition_staged_action(&mut staged, &drifted_verifier)
        .expect_err("drifted thread count must fail closed");
    assert!(matches!(
        drift_err,
        ApproveError::RejectedByStaleState {
            kind: StatePreconditionKind::ThreadCount,
            actual_hash: Some(ref actual),
            ..
        } if actual == &drifted_hash
    ));
    assert_eq!(staged.status, StagedActionStatus::RejectedByStaleState);

    // 4. Direct helper + None precondition pass-through.
    staged.status = StagedActionStatus::Pending;
    staged.state_precondition = None;
    verify_and_transition_staged_action(&mut staged, &no_oracle_verifier)
        .expect("staged action without precondition passes");
    assert_eq!(
        mark_rejected_by_stale_state(&mut staged),
        StagedActionStatus::RejectedByStaleState
    );
}

#[test]
fn remote_pin_approval_signing_and_fail_closed_verification() {
    let cloud_sk = deterministic_key(0x55);
    let cloud_vk = cloud_sk.verifying_key();
    let wrong_sk = deterministic_key(0x99);
    let now = fixed_now();

    let bundle_sha = [0xCD; 32];
    let pin_req = PinDiffRequest {
        pin_request_id: Uuid::now_v7(),
        upstream: "gmail".to_owned(),
        added_tools: vec![ToolSchemaDiff {
            namespaced_tool: "gmail__create_draft".to_owned(),
            previous_sha256: None,
            new_sha256: [0x01; 32],
            canonical_schema_diff: json!({"description": "Create draft message"}),
        }],
        removed_tools: Vec::new(),
        changed_schemas: Vec::new(),
        new_bundle_sha256: bundle_sha,
        expires_at: now + Duration::seconds(300),
    };

    // 1. Passkey approval and TOTP approval succeed.
    for auth in [AuthStrength::Passkey, AuthStrength::Totp] {
        let decision = sign_pin_approval_decision(
            &cloud_sk,
            pin_req.pin_request_id,
            &pin_req.upstream,
            true,
            bundle_sha,
            auth,
            "owner@example.com",
            now + Duration::seconds(10),
        );
        let outcome =
            verify_pin_approval(&pin_req, &decision, &cloud_vk, now + Duration::seconds(15))
                .unwrap_or_else(|e| panic!("expected {auth} pin approval to succeed: {e}"));
        assert!(outcome.is_approved());
        assert!(matches!(
            outcome,
            PinApprovalOutcome::Approved {
                auth_strength,
                new_bundle_sha256,
                ..
            } if auth_strength == auth && new_bundle_sha256 == bundle_sha
        ));

        // Explicit denial via Passkey/TOTP also verifies cleanly as Denied.
        let deny_frame = sign_pin_approval_decision_frame(
            &cloud_sk,
            pin_req.pin_request_id,
            &pin_req.upstream,
            false,
            bundle_sha,
            auth,
            "owner@example.com",
            now + Duration::seconds(10),
        );
        let deny_outcome = verify_pin_approval_frame(
            &pin_req,
            &deny_frame,
            &cloud_vk,
            now + Duration::seconds(15),
        )
        .expect("Passkey/TOTP pin denial must verify");
        assert!(!deny_outcome.is_approved());
        assert!(matches!(deny_outcome, PinApprovalOutcome::Denied { .. }));
    }

    // 2. Sms and Discord are UNCONDITIONALLY rejected fail-closed (for both approve and deny!).
    for weak_auth in [AuthStrength::Sms, AuthStrength::Discord] {
        for approved in [true, false] {
            let decision = sign_pin_approval_decision(
                &cloud_sk,
                pin_req.pin_request_id,
                &pin_req.upstream,
                approved,
                bundle_sha,
                weak_auth,
                "owner@example.com",
                now + Duration::seconds(10),
            );
            let err =
                verify_pin_approval(&pin_req, &decision, &cloud_vk, now + Duration::seconds(15))
                    .expect_err("Sms/Discord pin approval must fail closed");
            assert!(matches!(
                err,
                ApproveError::InsufficientAuthStrength { actual, .. } if actual == weak_auth
            ));
        }
    }

    // 3. Bad signature / wrong key / tampered auth_strength / tampered approved flag rejected.
    let wrong_key_decision = sign_pin_approval_decision(
        &wrong_sk,
        pin_req.pin_request_id,
        &pin_req.upstream,
        true,
        bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    assert!(matches!(
        verify_pin_approval(
            &pin_req,
            &wrong_key_decision,
            &cloud_vk,
            now + Duration::seconds(15)
        ),
        Err(ApproveError::Signature(_))
    ));

    let mut tampered = sign_pin_approval_decision(
        &cloud_sk,
        pin_req.pin_request_id,
        &pin_req.upstream,
        true,
        bundle_sha,
        AuthStrength::Sms,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    tampered.auth_strength = AuthStrength::Passkey;
    assert!(matches!(
        verify_pin_approval(&pin_req, &tampered, &cloud_vk, now + Duration::seconds(15)),
        Err(ApproveError::Signature(_))
    ));

    // Confirm canonical signing bytes differ whenever any covered field changes.
    let bytes_a = canonical_pin_approval_signing_bytes(
        pin_req.pin_request_id,
        "gmail",
        true,
        &bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        now,
    );
    let bytes_b = canonical_pin_approval_signing_bytes(
        pin_req.pin_request_id,
        "gmail",
        true,
        &bundle_sha,
        AuthStrength::Totp,
        "owner@example.com",
        now,
    );
    assert_ne!(bytes_a, bytes_b);

    // 4. Mismatched bundle SHA-256 rejected.
    let bad_bundle = sign_pin_approval_decision(
        &cloud_sk,
        pin_req.pin_request_id,
        &pin_req.upstream,
        true,
        [0xEF; 32],
        AuthStrength::Passkey,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    assert!(matches!(
        verify_pin_approval(
            &pin_req,
            &bad_bundle,
            &cloud_vk,
            now + Duration::seconds(15)
        ),
        Err(ApproveError::BodySha256Mismatch { .. })
    ));

    // 5. Mismatched pin_request_id or upstream rejected.
    let wrong_id = sign_pin_approval_decision(
        &cloud_sk,
        Uuid::now_v7(),
        &pin_req.upstream,
        true,
        bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    assert!(matches!(
        verify_pin_approval(&pin_req, &wrong_id, &cloud_vk, now + Duration::seconds(15)),
        Err(ApproveError::InvalidInput(_))
    ));

    let wrong_upstream = sign_pin_approval_decision(
        &cloud_sk,
        pin_req.pin_request_id,
        "evil_upstream",
        true,
        bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    assert!(matches!(
        verify_pin_approval(
            &pin_req,
            &wrong_upstream,
            &cloud_vk,
            now + Duration::seconds(15)
        ),
        Err(ApproveError::InvalidInput(_))
    ));

    // 6. Expired request (both now > expires_at and decided_at > expires_at) rejected.
    let valid_decision = sign_pin_approval_decision(
        &cloud_sk,
        pin_req.pin_request_id,
        &pin_req.upstream,
        true,
        bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        now + Duration::seconds(10),
    );
    assert!(matches!(
        verify_pin_approval(
            &pin_req,
            &valid_decision,
            &cloud_vk,
            pin_req.expires_at + Duration::seconds(1)
        ),
        Err(ApproveError::Expired { .. })
    ));

    let late_decided = sign_pin_approval_decision(
        &cloud_sk,
        pin_req.pin_request_id,
        &pin_req.upstream,
        true,
        bundle_sha,
        AuthStrength::Passkey,
        "owner@example.com",
        pin_req.expires_at + Duration::seconds(1),
    );
    assert!(matches!(
        verify_pin_approval(
            &pin_req,
            &late_decided,
            &cloud_vk,
            now + Duration::seconds(15)
        ),
        Err(ApproveError::Expired { .. })
    ));

    // 7. Wrong frame variant rejected by verify_pin_approval_frame.
    let wrong_frame = CloudToDevice::AuthChallenge { nonce: [0x00; 32] };
    assert!(matches!(
        verify_pin_approval_frame(&pin_req, &wrong_frame, &cloud_vk, now),
        Err(ApproveError::UnexpectedFrame {
            expected: "pin_approval_decision",
            ..
        })
    ));
}
