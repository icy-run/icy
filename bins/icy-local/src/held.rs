//! Held actions the owner answers later, and the one-use pass that a signed yes creates.
//!
//! A pass only answers the question "does the owner agree to this exact call?". Every other check
//! runs again when the agent repeats the call, and any of them can still stop it.

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::VerifyingKey;
use icy_approve::{
    StatePreconditionVerifier, build_canonical_diff, held_action_body_sha256,
    verify_and_transition_staged_action, verify_held_action_decision,
};
use icy_store_sqlite::{CallOutcome, HeldActionRecord, SqliteStore};
use icy_types::{
    CanonicalCall, HeldAction, HeldActionDecision, HeldActionResult, HeldActionStatus,
    ProvenanceEntry, StagedActionStatus, TaintState,
};
use icy_vault::{RedactionKey, redact_canonical_diff};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};
use crate::relay::RelayHandle;

/// How long the owner has to answer a held action.
pub const HELD_ACTION_TTL_HOURS: i64 = 24;
/// How long a yes works, counted from when the owner gave it.
pub const PASS_TTL_MINUTES: i64 = 15;
/// How far ahead of this device's clock an answer may be dated.
const MAX_CLOCK_SKEW_MINUTES: i64 = 2;

/// The owner hasn't said yes to this action, or it isn't held here.
pub const ERROR_CODE_PASS_NOT_APPROVED: &str = "ICY_PASS_NOT_APPROVED";
/// The owner's yes is too old.
pub const ERROR_CODE_PASS_EXPIRED: &str = "ICY_PASS_EXPIRED";
/// The owner's yes was already used.
pub const ERROR_CODE_PASS_USED: &str = "ICY_PASS_USED";
/// This isn't the call the owner said yes to.
pub const ERROR_CODE_PASS_MISMATCH: &str = "ICY_PASS_MISMATCH";
/// The file or repository changed after the action was held.
pub const ERROR_CODE_PASS_STALE: &str = "ICY_REJECTED_BY_STALE_STATE";

/// Why a repeated call can't go out on the owner's yes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PassRefusal {
    pub code: &'static str,
    pub reason: String,
}

fn refuse(code: &'static str, reason: impl Into<String>) -> PassRefusal {
    PassRefusal {
        code,
        reason: reason.into(),
    }
}

/// Reduces every hidden value to `{"redacted": true}` and lists where they are.
fn mask(value: &mut Value, path: &str, masked: &mut Vec<String>) {
    match value {
        Value::Object(map) if map.get("redacted") == Some(&Value::Bool(true)) => {
            *value = json!({ "redacted": true });
            masked.push(path.to_owned());
        }
        Value::Object(map) => {
            for (key, child) in map {
                mask(child, &format!("{path}[{}]", json!(key)), masked);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter_mut().enumerate() {
                mask(child, &format!("{path}[{index}]"), masked);
            }
        }
        _ => {}
    }
}

/// Builds what the owner is shown. The fingerprint covers all of it, including which fields are
/// hidden.
pub(crate) fn build_request(
    stage_id: Uuid,
    call: &CanonicalCall,
    provenance: Vec<ProvenanceEntry>,
    taint_state: TaintState,
    redact_fields: &[String],
    key: &RedactionKey,
    now: DateTime<Utc>,
) -> LocalResult<HeldAction> {
    let mut diff = redact_canonical_diff(&build_canonical_diff(call), redact_fields, key)?.diff;
    let mut masked_fields = Vec::new();
    mask(&mut diff.canonical_args, "$", &mut masked_fields);
    let mut request = HeldAction {
        stage_id,
        agent_id: call.agent_id.clone(),
        canonical_diff: diff,
        masked_fields,
        provenance,
        taint_state,
        body_sha256: [0; 32],
        expires_at: now + Duration::hours(HELD_ACTION_TTL_HOURS),
    };
    request.body_sha256 = held_action_body_sha256(&request)?;
    Ok(request)
}

/// Checks a signed answer and stores it. A yes creates one pass; a no closes the action.
pub(crate) async fn apply_decision(
    cloud_key: &VerifyingKey,
    store: &SqliteStore,
    decision: &HeldActionDecision,
    now: DateTime<Utc>,
) -> LocalResult<()> {
    let record = store
        .held_action(decision.stage_id)
        .await?
        .ok_or_else(|| LocalError::Denied("this action isn't held here".to_owned()))?;
    verify_held_action_decision(&record.request, decision, cloud_key)?;
    if decision.decided_at > now + Duration::minutes(MAX_CLOCK_SKEW_MINUTES) {
        return Err(LocalError::Denied(
            "the answer is dated in the future".to_owned(),
        ));
    }
    let pass_expires_at = decision
        .expires_at
        .min(decision.decided_at + Duration::minutes(PASS_TTL_MINUTES));
    if decision.approved && pass_expires_at <= now {
        return Err(LocalError::Denied("the yes arrived too late".to_owned()));
    }
    if store
        .answer_held_action(decision, pass_expires_at, now)
        .await?
    {
        Ok(())
    } else {
        Err(LocalError::Denied(
            "the action was already answered, closed or expired".to_owned(),
        ))
    }
}

/// Checks that the owner said yes to exactly this call, without using the yes. Returns who said it.
pub(crate) async fn check_pass(
    store: &SqliteStore,
    stage_id: Uuid,
    call: &CanonicalCall,
    now: DateTime<Utc>,
) -> Result<String, PassRefusal> {
    let unavailable = |err: icy_store_sqlite::StoreError| {
        refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            format!("not sent: the held action can't be read: {err}"),
        )
    };
    let not_held = || {
        refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            "not sent: no such held action",
        )
    };
    let record = store
        .held_action(stage_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_held)?;
    let mut held = store
        .get_staged_action(stage_id)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_held)?;

    let shown = &held.canonical_call;
    if shown.agent_id != call.agent_id
        || shown.namespaced_tool != call.namespaced_tool
        || shown.canonical_args_sha256 != call.canonical_args_sha256
        || shown.canonical_args != call.canonical_args
        || shown.resolved_paths != call.resolved_paths
        || shown.money != call.money
    {
        return Err(refuse(
            ERROR_CODE_PASS_MISMATCH,
            "not sent: this isn't the call that was held",
        ));
    }
    if record.used_call_id.is_some() {
        return Err(refuse(
            ERROR_CODE_PASS_USED,
            "not sent: the owner's yes was already used",
        ));
    }
    let (Some(true), StagedActionStatus::Pending) = (record.approved, held.status) else {
        return Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            "not sent: the owner hasn't approved this action",
        ));
    };
    if record.pass_expires_at.is_none_or(|at| at <= now) {
        return Err(refuse(
            ERROR_CODE_PASS_EXPIRED,
            "not sent: the owner's yes has expired",
        ));
    }
    if let Err(err) =
        verify_and_transition_staged_action(&mut held, &StatePreconditionVerifier::new())
    {
        if held.status == StagedActionStatus::RejectedByStaleState
            && let Err(err) = store
                .update_staged_action_status(stage_id, held.status, now)
                .await
        {
            tracing::error!(%stage_id, error = %err, "failed to close a held action");
        }
        return Err(refuse(ERROR_CODE_PASS_STALE, format!("not sent: {err}")));
    }
    Ok(record.decided_by.unwrap_or_else(|| "owner".to_owned()))
}

/// Uses up the owner's yes. The call may only be sent if this succeeds.
pub(crate) async fn use_pass(
    store: &SqliteStore,
    stage_id: Uuid,
    call: &CanonicalCall,
) -> Result<(), PassRefusal> {
    match store
        .use_held_action_pass(stage_id, call.call_id, Utc::now())
        .await
    {
        Ok(true) => Ok(()),
        // Another call used it, or it ran out, since `check_pass`. Say which.
        Ok(false) => Err(check_pass(store, stage_id, call, Utc::now())
            .await
            .err()
            .unwrap_or_else(|| {
                refuse(
                    ERROR_CODE_PASS_NOT_APPROVED,
                    "not sent: the owner's yes can't be used",
                )
            })),
        Err(err) => Err(refuse(
            ERROR_CODE_PASS_NOT_APPROVED,
            format!("not sent: the use of the owner's yes can't be recorded: {err}"),
        )),
    }
}

/// What has happened to a held action so far.
pub(crate) async fn status(
    store: &SqliteStore,
    stage_id: Uuid,
    now: DateTime<Utc>,
) -> LocalResult<Option<(HeldActionRecord, HeldActionStatus)>> {
    let (Some(record), Some(held)) = (
        store.held_action(stage_id).await?,
        store.get_staged_action(stage_id).await?,
    ) else {
        return Ok(None);
    };
    let status = if let Some(call_id) = record.used_call_id {
        match store
            .call_outcomes(&[call_id])
            .await?
            .get(&call_id)
            .map(|sent| sent.outcome)
        {
            Some(CallOutcome::Succeeded) => HeldActionStatus::Sent,
            Some(CallOutcome::Failed) => HeldActionStatus::ToolError,
            // Also when icy stopped between using the yes and hearing back.
            Some(CallOutcome::Unknown) | None => HeldActionStatus::Unknown,
        }
    } else {
        match (held.status, record.approved) {
            (StagedActionStatus::RejectedByUser, _) | (_, Some(false)) => {
                HeldActionStatus::Rejected
            }
            (StagedActionStatus::Expired, _) => HeldActionStatus::Expired,
            // Closed on this device without being sent.
            (StagedActionStatus::Released | StagedActionStatus::RejectedByStaleState, _) => {
                HeldActionStatus::NotSent
            }
            (StagedActionStatus::Pending, Some(true)) => {
                if record.pass_expires_at.is_some_and(|at| at > now) {
                    HeldActionStatus::Approved
                } else {
                    HeldActionStatus::Expired
                }
            }
            (StagedActionStatus::Pending, None) => {
                if record.request.expires_at > now {
                    HeldActionStatus::Waiting
                } else {
                    HeldActionStatus::Expired
                }
            }
        }
    };
    Ok(Some((record, status)))
}

/// Tells the paired service where a held action stands: the question itself while it waits, and
/// the status after that.
async fn report(store: &SqliteStore, relay: &RelayHandle, stage_id: Uuid) {
    let now = Utc::now();
    let current = match status(store, stage_id, now).await {
        Ok(current) => current,
        Err(err) => {
            tracing::warn!(%stage_id, error = %err, "failed to report a held action");
            return;
        }
    };
    match current {
        Some((record, HeldActionStatus::Waiting)) => relay.send_held_action(record.request),
        Some((_, status)) => relay.send_held_action_result(HeldActionResult {
            stage_id,
            status,
            reported_at: now,
        }),
        None => {}
    }
}

/// Reports each held action that comes in on `changed`, and every recent one each time the relay
/// connects, because messages sent while it was down are lost. Ends when the relay does.
pub(crate) async fn keep_reporting(
    store: SqliteStore,
    relay: RelayHandle,
    mut changed: mpsc::UnboundedReceiver<Uuid>,
) {
    let mut connected = relay.connection_changes();
    loop {
        if *connected.borrow_and_update() {
            // Twice the time to answer, so results of late answers are included.
            let since = Utc::now() - Duration::hours(2 * HELD_ACTION_TTL_HOURS);
            match store.held_actions_since(since).await {
                Ok(ids) => {
                    for stage_id in ids {
                        report(&store, &relay, stage_id).await;
                    }
                }
                Err(err) => tracing::warn!(error = %err, "failed to list held actions"),
            }
        }
        loop {
            tokio::select! {
                change = connected.changed() => match change {
                    Ok(()) => break,
                    Err(_) => return,
                },
                Some(stage_id) = changed.recv() => report(&store, &relay, stage_id).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use icy_approve::sign_held_action_decision;
    use icy_types::{AuthStrength, StagedAction};

    use super::*;

    async fn hold(store: &SqliteStore, now: DateTime<Utc>) -> (CanonicalCall, HeldAction) {
        let args = json!({ "to": "a@example.com", "code": "1234" });
        let call = CanonicalCall {
            call_id: Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "agent-1".to_owned(),
            task_id: None,
            upstream: "mail".to_owned(),
            tool: "send".to_owned(),
            namespaced_tool: "mail__send".to_owned(),
            canonical_args_sha256: icy_canon::canonical_json_sha256(&args).expect("hash"),
            canonical_args: args,
            resolved_paths: Vec::new(),
            resolved_urls: Vec::new(),
            money: None,
            scope_verified: true,
            received_at: now,
        };
        let stage_id = Uuid::now_v7();
        let held = build_request(
            stage_id,
            &call,
            Vec::new(),
            TaintState::clean(),
            &["mail__send.code".to_owned()],
            &RedactionKey::new([3; 32]),
            now,
        )
        .expect("request");
        store
            .insert_staged_action(&StagedAction {
                stage_id,
                call_id: call.call_id,
                canonical_call: call.clone(),
                body_sha256: [0; 32],
                status: StagedActionStatus::Pending,
                staged_at: now,
                state_precondition: None,
            })
            .await
            .expect("stage");
        store.insert_held_action(&held, now).await.expect("hold");
        (call, held)
    }

    fn yes(key: &SigningKey, held: &HeldAction, at: DateTime<Utc>) -> HeldActionDecision {
        sign_held_action_decision(
            key,
            HeldActionDecision {
                stage_id: held.stage_id,
                body_sha256: held.body_sha256,
                approved: true,
                auth_strength: AuthStrength::Passkey,
                decided_by: "owner".to_owned(),
                decided_at: at,
                expires_at: at + Duration::hours(5),
                cloud_sig: [0; 64],
            },
        )
    }

    #[tokio::test]
    async fn a_yes_ends_after_fifteen_minutes() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (call, held) = hold(&store, now).await;
        let decision = yes(&key, &held, now);
        apply_decision(&key.verifying_key(), &store, &decision, now)
            .await
            .expect("accepted");

        let stage_id = held.stage_id;
        let late = now + Duration::minutes(PASS_TTL_MINUTES);
        assert!(
            check_pass(&store, stage_id, &call, late - Duration::seconds(1))
                .await
                .is_ok()
        );
        let refusal = check_pass(&store, stage_id, &call, late)
            .await
            .expect_err("too late");
        assert_eq!(refusal.code, ERROR_CODE_PASS_EXPIRED);
        assert!(
            !store
                .use_held_action_pass(stage_id, call.call_id, late)
                .await
                .expect("use")
        );
        let (_, now_status) = status(&store, stage_id, late)
            .await
            .expect("status")
            .expect("held");
        assert_eq!(now_status, HeldActionStatus::Expired);
        // It can't be renewed by sending the answer again.
        assert!(
            apply_decision(&key.verifying_key(), &store, &decision, now)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn only_a_fresh_signed_answer_to_this_request_counts() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (_, held) = hold(&store, now).await;
        let (_, other) = hold(&store, now).await;
        let good = yes(&key, &held, now);

        let mut wrong_body = good.clone();
        wrong_body.body_sha256 = other.body_sha256;
        let mut longer = good.clone();
        longer.expires_at += Duration::hours(1);
        let mut renamed = good.clone();
        renamed.decided_by = "someone".to_owned();
        let bad = [
            (
                "another key",
                yes(&SigningKey::from_bytes(&[2; 32]), &held, now),
            ),
            (
                "another request",
                sign_held_action_decision(&key, wrong_body),
            ),
            ("changed expiry", longer),
            ("changed name", renamed),
            ("future", yes(&key, &held, now + Duration::minutes(10))),
            (
                "old",
                yes(&key, &held, now - Duration::minutes(PASS_TTL_MINUTES)),
            ),
        ];
        for (what, decision) in bad {
            assert!(
                apply_decision(&key.verifying_key(), &store, &decision, now)
                    .await
                    .is_err(),
                "{what}"
            );
        }
        let too_late = now + Duration::hours(HELD_ACTION_TTL_HOURS);
        let late_yes = yes(&key, &held, too_late);
        assert!(
            apply_decision(&key.verifying_key(), &store, &late_yes, too_late)
                .await
                .is_err()
        );
        apply_decision(&key.verifying_key(), &store, &good, now)
            .await
            .expect("the real answer still counts");
    }

    #[tokio::test]
    async fn hidden_values_leave_no_trace() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let (_, held) = hold(&store, Utc::now()).await;
        assert_eq!(
            held.canonical_diff.canonical_args,
            json!({ "to": "a@example.com", "code": { "redacted": true } })
        );
        assert_eq!(held.masked_fields, [r#"$["code"]"#]);
    }

    /// Someone who looks up the first call's id sees how the approved repeat is doing.
    #[tokio::test]
    async fn a_request_id_follows_the_approved_repeat() {
        let store = SqliteStore::open_in_memory().await.expect("store");
        let key = SigningKey::from_bytes(&[1; 32]);
        let now = Utc::now();
        let (first, held) = hold(&store, now).await;
        apply_decision(&key.verifying_key(), &store, &yes(&key, &held, now), now)
            .await
            .expect("accepted");
        let mut repeat = first.clone();
        repeat.call_id = Uuid::now_v7();
        use_pass(&store, held.stage_id, &repeat)
            .await
            .expect("used");

        let request = icy_store_sqlite::CallRequest {
            call_id: first.call_id,
            request_sha256: String::new(),
        };
        let calls = crate::requests::OpenCalls::default();
        let look_up = async || {
            let found = crate::requests::record(&store, &calls, "r1", &request)
                .await
                .expect("look up");
            assert_eq!(found.call_id, repeat.call_id);
            assert_eq!(found.stage_id, Some(held.stage_id));
            found.status
        };
        let open = calls.open(repeat.call_id);
        assert_eq!(look_up().await, None, "still going out");
        drop(open);
        assert_eq!(look_up().await, Some(HeldActionStatus::Unknown));
    }
}
