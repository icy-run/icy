#![forbid(unsafe_code)]
//! Receipts must show every change to the logs, and survive erasure.

use chrono::Utc;
use icy_receipt::{Head, ReceiptSigner, SigningKey, VerifyingKey};
use icy_store_sqlite::{
    AuditRow, CallOutcome, ReceiptReport, SensitivityLevel, SqliteStore, TaintState, TrustLevel,
    Verdict,
};
use icy_types::{AuthStrength, CloudToDevice, DecisionStatus, FreezeScope};
use sqlx::AssertSqlSafe;
use tempfile::tempdir;
use uuid::Uuid;

fn signer() -> ReceiptSigner {
    ReceiptSigner::new(SigningKey::from_bytes(&[5; 32]))
}

fn trusted() -> Vec<VerifyingKey> {
    vec![signer().verifying_key()]
}

fn decision() -> AuditRow {
    AuditRow {
        call_id: Uuid::new_v4(),
        session_id: "s".to_owned(),
        agent_id: "agent".to_owned(),
        task_id: None,
        namespaced_tool: "mail__send".to_owned(),
        canonical_args_sha256: [1; 32],
        ring0_verdict: Verdict::Allow,
        pdp_verdict: Verdict::Allow,
        jev_probs: Some([("exfiltration".to_owned(), 0.1)].into()),
        second_judge_verdict: None,
        final_verdict: Verdict::Allow,
        decision_status: DecisionStatus::from_verdict(Verdict::Allow),
        taint_state: TaintState {
            trust: TrustLevel::Untrusted,
            sens: SensitivityLevel::Public,
            tainted_sources: vec!["mail:\"ana\"@example.com \u{1F600}".to_owned()],
        },
        latency_ms: 3,
        approved_by: Some("ana@example.com".to_owned()),
        sealed_handles_count: 0,
        canary_tripped: None,
        created_at: Utc::now(),
    }
}

/// One whole call: sent, answered, logged.
async fn call(store: &SqliteStore) -> Uuid {
    let row = decision();
    let id = row.call_id;
    store
        .record_call_started(id, &"0".repeat(64))
        .await
        .expect("sent");
    store
        .record_call_result(id, CallOutcome::Failed, Some("no such user ana"))
        .await
        .expect("result");
    store.append_audit(&row).await.expect("decision");
    id
}

async fn signed_store() -> SqliteStore {
    let store = SqliteStore::open_in_memory().await.expect("open");
    store
        .with_receipts(signer(), false)
        .await
        .expect("receipts")
}

async fn check(store: &SqliteStore) -> ReceiptReport {
    store
        .check_receipts(trusted(), Vec::new(), &[])
        .await
        .expect("check")
}

async fn problems(store: &SqliteStore) -> Vec<String> {
    check(store).await.problems.listed
}

/// What someone who can write the file can do. Takes the triggers away for it, and puts them back.
async fn tamper(store: &SqliteStore, sql: &str) {
    let triggers: Vec<(String, String)> =
        sqlx::query_as("SELECT name, sql FROM sqlite_master WHERE type = 'trigger'")
            .fetch_all(store.pool())
            .await
            .expect("triggers");
    for (name, _) in &triggers {
        run(store, &format!("DROP TRIGGER {name}")).await;
    }
    assert!(run(store, sql).await > 0, "{sql} changed nothing");
    for (_, sql) in &triggers {
        run(store, sql).await;
    }
}

async fn run(store: &SqliteStore, sql: &str) -> u64 {
    sqlx::query(AssertSqlSafe(sql.to_owned()))
        .execute(store.pool())
        .await
        .expect(sql)
        .rows_affected()
}

#[tokio::test]
async fn a_normal_log_passes_and_old_entries_are_only_counted() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    call(&store).await;
    let store = store.with_receipts(signer(), true).await.expect("receipts");
    call(&store).await;
    let waiting = Uuid::new_v4();
    store
        .record_call_started(waiting, &"0".repeat(64))
        .await
        .expect("sent");
    store
        .record_freeze(&FreezeScope::Global, true, "local", Utc::now())
        .await
        .expect("freeze");
    store
        .record_signed_answer(&CloudToDevice::ApprovalDecision {
            call_id: waiting,
            verdict: Verdict::Allow,
            body_sha256: [0; 32],
            auth_strength: AuthStrength::Passkey,
            decided_by: "ana@example.com".to_owned(),
            decided_at: Utc::now(),
            grant: None,
            cloud_sig: [7; 64],
        })
        .await
        .expect("answer");
    // icy starts again on the same log.
    let store = store.with_receipts(signer(), false).await.expect("reopen");

    let report = check(&store).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.entries_before_receipts, 3);
    assert_eq!(report.without_result, 1);
    assert_eq!(report.chain.receipts, 8);
    assert_eq!(report.kinds["opened"], 2);

    // Nothing personal in what can't be erased.
    let bodies: Vec<String> = sqlx::query_scalar("SELECT body FROM receipts")
        .fetch_all(store.pool())
        .await
        .expect("bodies");
    assert!(!bodies.concat().contains("ana"));
}

#[tokio::test]
async fn every_change_to_the_logs_shows() {
    for (sql, expected) in [
        (
            "UPDATE audit_log SET approved_by = 'eve' WHERE id = 1",
            "the details it is about were changed",
        ),
        (
            "UPDATE audit_log SET namespaced_tool = 'files__read' WHERE id = 1",
            "number 1 in audit_log, was changed",
        ),
        (
            "UPDATE call_outcomes SET outcome = 'succeeded' WHERE id = 2",
            "number 2 in call_outcomes, was changed",
        ),
        (
            "UPDATE call_outcomes SET detail = 'sent to eve' WHERE id = 1",
            "number 1 in call_outcomes, was changed",
        ),
        (
            "UPDATE call_outcomes SET detail = NULL WHERE id = 2",
            "the details it is about were changed",
        ),
        (
            "DELETE FROM audit_log WHERE id = 1",
            "number 1 in audit_log, was removed",
        ),
        (
            "INSERT INTO call_outcomes (call_id, phase, policy_sha256, created_at) \
             VALUES ('x', 'started', printf('%064d', 0), 'now')",
            "in call_outcomes has no receipt",
        ),
        ("DELETE FROM receipts WHERE seq = 3", "Receipt 3 is missing"),
        (
            "UPDATE receipts SET body = replace(body, 'failed', 'succeeded') WHERE seq = 3",
            "Receipt 3 was changed after it was signed",
        ),
        (
            "UPDATE receipts SET call_id = NULL WHERE seq = 3",
            "filed under the wrong call",
        ),
        (
            "DELETE FROM receipt_details WHERE seq = 3",
            "no receipt says they were erased",
        ),
    ] {
        let store = signed_store().await;
        call(&store).await;
        call(&store).await;
        assert_eq!(problems(&store).await, Vec::<String>::new());
        sqlx::query("PRAGMA foreign_keys = OFF")
            .execute(store.pool())
            .await
            .expect("pragma");
        tamper(&store, sql).await;
        let found = problems(&store).await;
        assert!(
            found.iter().any(|problem| problem.contains(expected)),
            "{sql}: {found:?}"
        );
    }
}

#[tokio::test]
async fn old_entries_cannot_quietly_disappear() {
    let store = SqliteStore::open_in_memory().await.expect("open");
    call(&store).await;
    let store = store
        .with_receipts(signer(), false)
        .await
        .expect("receipts");
    tamper(&store, "DELETE FROM audit_log WHERE id = 1").await;
    assert_eq!(
        problems(&store).await,
        ["audit_log had 1 entries before receipts began, and now has 0."]
    );
}

#[tokio::test]
async fn a_cut_log_shows_against_a_copy() {
    let store = signed_store().await;
    call(&store).await;
    let copy: Head = store.last_receipt().await.expect("last").expect("head");
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(store.pool())
        .await
        .expect("pragma");
    tamper(&store, "DELETE FROM audit_log").await;
    tamper(&store, "DELETE FROM call_outcomes").await;
    tamper(&store, "DELETE FROM receipt_details").await;
    tamper(&store, "DELETE FROM receipts WHERE seq > 1").await;
    assert!(problems(&store).await.is_empty(), "the log can't show it");
    let report = store
        .check_receipts(trusted(), vec![copy], &[])
        .await
        .expect("check");
    assert_eq!(
        report.problems.listed,
        ["The log ends at receipt 1, but a copy kept outside it has receipt 4."]
    );
}

#[tokio::test]
async fn erased_details_leave_the_chain_whole() {
    let dir = tempdir().expect("dir");
    let path = dir.path().join("icy.db");
    let store = SqliteStore::open(&path).await.expect("open");
    let store = store
        .with_receipts(signer(), false)
        .await
        .expect("receipts");
    let erase = call(&store).await;
    call(&store).await;
    let salts: Vec<String> = sqlx::query_scalar(
        "SELECT salt FROM receipt_details d JOIN receipts r USING (seq) WHERE r.call_id = ?1",
    )
    .bind(erase.to_string())
    .fetch_all(store.pool())
    .await
    .expect("salts");
    assert_eq!(salts.len(), 2);

    tamper(
        &store,
        "UPDATE audit_log SET approved_by = '[erased]', tainted_sources_json = '[]' WHERE id = 1",
    )
    .await;
    assert_eq!(problems(&store).await.len(), 1, "it looks like an edit");
    let found = store.erasable_receipts(&[erase], &[]).await.expect("find");
    let seqs: Vec<u64> = found.iter().map(|receipt| receipt.seq).collect();
    assert_eq!(store.erase_receipt_details(&seqs).await.expect("erase"), 2);

    let report = check(&store).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.erased, 2);
    // What wasn't personal is still checked.
    tamper(
        &store,
        "UPDATE audit_log SET final_verdict = 'deny' WHERE id = 1",
    )
    .await;
    assert_eq!(problems(&store).await.len(), 1);

    // Erasing twice changes nothing.
    assert_eq!(store.erase_receipt_details(&seqs).await.expect("erase"), 0);
    store.close().await;
    for file in ["icy.db", "icy.db-wal"] {
        let bytes = std::fs::read(dir.path().join(file)).unwrap_or_default();
        for salt in &salts {
            let found = bytes
                .windows(salt.len())
                .any(|part| part == salt.as_bytes());
            assert!(!found, "a salt is still in {file}");
        }
    }
}

#[tokio::test]
async fn an_entry_without_a_receipt_is_not_written() {
    let store = signed_store().await;
    sqlx::query(
        "CREATE TRIGGER broken BEFORE INSERT ON receipts BEGIN SELECT RAISE(ABORT, 'full'); END",
    )
    .execute(store.pool())
    .await
    .expect("trigger");
    let id = Uuid::new_v4();
    assert!(
        store
            .record_call_started(id, &"0".repeat(64))
            .await
            .is_err()
    );
    assert!(store.append_audit(&decision()).await.is_err());
    assert!(store.call_outcomes(&[id]).await.expect("read").is_empty());
    assert!(store.list_audit_recent(10).await.expect("read").is_empty());
}

#[tokio::test]
async fn many_writers_make_one_chain() {
    let dir = tempdir().expect("dir");
    let store = SqliteStore::open(dir.path().join("icy.db"))
        .await
        .expect("open");
    let store = store
        .with_receipts(signer(), false)
        .await
        .expect("receipts");
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let store = store.clone();
        calls.spawn(async move { call(&store).await });
    }
    assert_eq!(calls.join_all().await.len(), 40);
    let report = check(&store).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.chain.receipts, 121);
}

#[tokio::test]
async fn erasing_a_name_reaches_freezes_and_late_answers() {
    let store = signed_store().await;
    let other = Uuid::new_v4();
    for (agent, by) in [
        ("Ana", "ben@example.com"),
        ("bot", "ANA@example.com"),
        ("joana-bot", "diana@example.com"),
    ] {
        let scope = FreezeScope::Agent {
            agent_id: agent.to_owned(),
        };
        store
            .record_freeze(&scope, true, "local", Utc::now())
            .await
            .expect("freeze");
        store
            .record_signed_answer(&CloudToDevice::ApprovalDecision {
                call_id: other,
                verdict: Verdict::Allow,
                body_sha256: [0; 32],
                auth_strength: AuthStrength::Passkey,
                decided_by: by.to_owned(),
                decided_at: Utc::now(),
                grant: None,
                cloud_sig: [7; 64],
            })
            .await
            .expect("answer");
    }
    assert!(store.erasable_receipts(&[], &[" "]).await.is_err());
    let found = store
        .erasable_receipts(&[], &["ana", "ana@example.com"])
        .await
        .expect("find");
    let names: Vec<_> = found.iter().flat_map(|receipt| &receipt.names).collect();
    assert_eq!(
        names,
        [
            &("agent_id".to_owned(), "Ana".to_owned()),
            &("decided_by".to_owned(), "ANA@example.com".to_owned())
        ]
    );
    let seqs: Vec<u64> = found.iter().map(|receipt| receipt.seq).collect();
    assert_eq!(store.erase_receipt_details(&seqs).await.expect("erase"), 2);
    let report = check(&store).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    let left: Vec<String> = sqlx::query_scalar("SELECT content FROM receipt_details")
        .fetch_all(store.pool())
        .await
        .expect("left");
    assert_eq!(left.len(), 4, "others keep theirs");
}

#[tokio::test]
async fn a_copy_made_while_icy_writes_is_whole() {
    let dir = tempdir().expect("dir");
    let path = dir.path().join("icy.db");
    let store = SqliteStore::open(&path).await.expect("open");
    let store = store
        .with_receipts(signer(), false)
        .await
        .expect("receipts");
    call(&store).await;
    let reader = SqliteStore::open_readonly(&path).await.expect("reader");
    let copy = dir.path().join("copy.db");
    reader.copy_to(&copy).await.expect("copy");
    let copy = SqliteStore::open_readonly(&copy).await.expect("open copy");
    let report = check(&copy).await;
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.chain.receipts, 4);
}

#[tokio::test]
async fn a_planted_trigger_cannot_get_a_false_entry_signed() {
    let store = signed_store().await;
    call(&store).await;
    // It would make a refused call look allowed before icy reads it back to sign it.
    sqlx::query(
        "CREATE TRIGGER planted AFTER INSERT ON audit_log BEGIN \
         UPDATE audit_log SET final_verdict = 'allow' WHERE id = NEW.id; END",
    )
    .execute(store.pool())
    .await
    .expect("trigger");
    sqlx::query("DROP TRIGGER trg_audit_log_no_update")
        .execute(store.pool())
        .await
        .expect("drop");
    let err = store.append_audit(&decision()).await.expect_err("refused");
    assert!(err.to_string().contains("planted"), "{err}");
    assert_eq!(store.list_audit_recent(10).await.expect("read").len(), 1);
}

/// Remakes `table` with one more rule, and everything on it as it was.
async fn redefine(store: &SqliteStore, table: &str, rule: &str) {
    let parts: Vec<(String, String)> = sqlx::query_as(
        "SELECT type, sql FROM sqlite_master WHERE tbl_name = ?1 AND sql IS NOT NULL \
         ORDER BY type = 'table' DESC",
    )
    .bind(table)
    .fetch_all(store.pool())
    .await
    .expect("definitions");
    run(store, "PRAGMA foreign_keys = OFF").await;
    run(
        store,
        &format!("CREATE TABLE stash AS SELECT * FROM {table}"),
    )
    .await;
    run(store, &format!("DROP TABLE {table}")).await;
    for (kind, sql) in &parts {
        if kind == "table" {
            let open = sql.trim_end().strip_suffix(')').expect("a list of columns");
            run(store, &format!("{open}, {rule})")).await;
            run(store, &format!("INSERT INTO {table} SELECT * FROM stash")).await;
        } else {
            run(store, sql).await;
        }
    }
    run(store, "DROP TABLE stash").await;
}

#[tokio::test]
async fn a_table_that_drops_entries_gets_nothing_signed() {
    for (table, rule) in [
        ("audit_log", "UNIQUE (agent_id) ON CONFLICT IGNORE"),
        ("call_outcomes", "UNIQUE (policy_sha256) ON CONFLICT IGNORE"),
        ("receipts", "UNIQUE (call_id) ON CONFLICT IGNORE"),
        ("receipt_details", "UNIQUE (content) ON CONFLICT IGNORE"),
    ] {
        let store = signed_store().await;
        store
            .record_call_started(Uuid::new_v4(), &"0".repeat(64))
            .await
            .expect("sent");
        store.append_audit(&decision()).await.expect("decision");
        redefine(&store, table, rule).await;
        let before = check(&store).await;
        let named = format!("The table {table} in the database isn't as icy made it");
        assert!(
            before.problems.listed[0].starts_with(&named),
            "{table}: {:?}",
            before.problems.listed
        );

        store
            .record_call_started(Uuid::new_v4(), &"0".repeat(64))
            .await
            .expect_err("a call must not be sent");
        store.append_audit(&decision()).await.expect_err("decision");
        store
            .record_freeze(&FreezeScope::Global, true, "local", Utc::now())
            .await
            .expect_err("freeze");
        let after = check(&store).await;
        assert_eq!(after.chain.receipts, before.chain.receipts, "{table}");
        assert_eq!(after.problems.total, before.problems.total, "{table}");
        let err = store.with_receipts(signer(), false).await.err();
        assert!(err.expect("no start").to_string().contains(&named));
    }
}

#[tokio::test]
async fn an_owners_own_additions_are_told_apart() {
    let store = signed_store().await;
    for sql in [
        "CREATE INDEX mine ON audit_log (agent_id, created_at DESC)",
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT UNIQUE)",
        "CREATE VIEW calls AS SELECT namespaced_tool FROM audit_log",
    ] {
        run(&store, sql).await;
    }
    call(&store).await;
    assert_eq!(problems(&store).await, [""; 0]);

    run(
        &store,
        "CREATE UNIQUE INDEX \"my index\" ON audit_log (call_id)",
    )
    .await;
    let err = store.append_audit(&decision()).await.expect_err("refused");
    let found = problems(&store).await;
    let fix = "DROP INDEX \"my index\";";
    assert!(
        err.to_string().contains(fix) && found[0].contains(fix),
        "{err}"
    );
    run(&store, fix).await;
    call(&store).await;
    assert_eq!(problems(&store).await, [""; 0]);

    // Without a trigger that only stops mistakes, icy goes on, and verify says how to put it back.
    run(&store, "DROP TRIGGER trg_audit_log_no_delete").await;
    call(&store).await;
    let found = problems(&store).await;
    assert_eq!(found.len(), 1);
    let (_, fix) = found[0].split_once("in the database: ").expect("a fix");
    run(&store, fix).await;
    assert_eq!(problems(&store).await, [""; 0]);
}

#[tokio::test]
async fn an_index_that_hides_entries_shows() {
    let store = signed_store().await;
    call(&store).await;
    // Points an index of the log at the empty pages of another.
    let mut conn = store.pool().acquire().await.expect("connection");
    for sql in [
        "PRAGMA writable_schema = ON",
        "UPDATE sqlite_master SET rootpage = (SELECT rootpage FROM sqlite_master \
         WHERE name = 'idx_events_call_id') WHERE name = 'idx_audit_log_created'",
        "PRAGMA writable_schema = RESET",
    ] {
        sqlx::query(sql).execute(&mut *conn).await.expect(sql);
    }
    drop(conn);
    let found = problems(&store).await;
    assert!(found[0].contains("damaged"), "{found:?}");
}
