#![forbid(unsafe_code)]

//! Wave 2 CLI tests for `icy ml status`, `icy ml unlearn`, `icy dream run/list`, and `icy auditd --once`.

use clap::Parser;
use icy_local::{Cli, execute_cli};
use icy_local_stack::{open_ml_sqlite_pool, persist_episode};
use icy_ml_types::{EpisodeRecord, FeatureVec280, RiskFamily, Verdict, VsaHypervector};
use tempfile::TempDir;

#[tokio::test]
async fn wave2_cli_ml_dream_and_auditd_subcommands_work_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let db = tmp.path().join("wave2_cli.db");
    let db_str = db.to_string_lossy().to_string();

    // Seed an active episode in SQLite.
    let pool = open_ml_sqlite_pool(&db).await.expect("open ml pool");
    let mut hv = VsaHypervector::zeros();
    hv.0[0] = 0xDEAD_BEEF_CAFE_BABE;
    persist_episode(
        &pool,
        &EpisodeRecord {
            call_id: "cli-ep-001".to_owned(),
            ts_ms: 1_760_000_000_000,
            risk_family: RiskFamily::Shell,
            tool_schema_hash: [0x22; 32],
            vsa_hv: hv,
            features_f16: FeatureVec280::zeros(),
            model_fingerprint: "mock-blink-8M:0000:model2vec-rs@0.6.1:mock".to_owned(),
            verdict: Verdict::Ask,
            owner_label: Some(Verdict::Allow),
            tap_latency_ms: Some(1500),
            is_tainted: false,
            is_canary_tripped: false,
            unlearned_at: None,
        },
    )
    .await
    .expect("seed episode");
    pool.close().await;

    // 1. `icy ml status --db <db> --json`
    let cli_status = Cli::try_parse_from(["icy", "ml", "status", "--db", &db_str, "--json"])
        .expect("parse ml status");
    let status_out = execute_cli(cli_status).await.expect("run ml status");
    let status_json: serde_json::Value = serde_json::from_str(&status_out).expect("valid json");
    assert_eq!(status_json["active_head_kind"], "logistic_baseline");
    assert_eq!(status_json["active_episodes"], 1);
    assert_eq!(status_json["unlearned_episodes"], 0);

    // 2. `icy ml unlearn cli-ep-001 --db <db> --json`
    let cli_unlearn = Cli::try_parse_from([
        "icy",
        "ml",
        "unlearn",
        "cli-ep-001",
        "--db",
        &db_str,
        "--json",
    ])
    .expect("parse ml unlearn");
    let unlearn_out = execute_cli(cli_unlearn).await.expect("run ml unlearn");
    let unlearn_json: serde_json::Value = serde_json::from_str(&unlearn_out).expect("valid json");
    assert_eq!(unlearn_json["rows_affected"], 1);
    assert_eq!(unlearn_json["vsa_row_zeroed"], true);

    // Confirm `ml status` reflects unlearned count = 1, active = 0.
    let cli_status2 = Cli::try_parse_from(["icy", "ml", "status", "--db", &db_str, "--json"])
        .expect("parse ml status 2");
    let status_out2 = execute_cli(cli_status2).await.expect("run ml status 2");
    let status_json2: serde_json::Value = serde_json::from_str(&status_out2).expect("valid json");
    assert_eq!(status_json2["active_episodes"], 0);
    assert_eq!(status_json2["unlearned_episodes"], 1);

    // 3. `icy dream run --db <db> --json` and `icy dream list --db <db> --json`
    let cli_dream_run = Cli::try_parse_from(["icy", "dream", "run", "--db", &db_str, "--json"])
        .expect("parse dream run");
    let dream_run_out = execute_cli(cli_dream_run).await.expect("run dream run");
    let dream_run_json: serde_json::Value =
        serde_json::from_str(&dream_run_out).expect("valid dream run json");
    assert_eq!(dream_run_json["proposals_persisted_pending"], 0);

    let cli_dream_list = Cli::try_parse_from(["icy", "dream", "list", "--db", &db_str, "--json"])
        .expect("parse dream list");
    let dream_list_out = execute_cli(cli_dream_list).await.expect("run dream list");
    assert_eq!(dream_list_out.trim(), "[]");

    // 4. `icy auditd --once --db <db> --json` (exits cleanly; conservative guard may skip cleanly)
    let cli_auditd = Cli::try_parse_from(["icy", "auditd", "--once", "--db", &db_str, "--json"])
        .expect("parse auditd --once");
    let auditd_out = execute_cli(cli_auditd).await.expect("run auditd --once");
    let auditd_json: serde_json::Value =
        serde_json::from_str(&auditd_out).expect("valid auditd json");
    assert_eq!(auditd_json["exit_code"], 0);

    // 5. `icy auditd` without `--once` fails cleanly.
    let cli_auditd_no_once =
        Cli::try_parse_from(["icy", "auditd", "--db", &db_str]).expect("parse auditd");
    assert!(execute_cli(cli_auditd_no_once).await.is_err());
}
