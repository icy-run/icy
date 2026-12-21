#![forbid(unsafe_code)]

//! Comprehensive test harness for `icy-auditd`:
//! - Fail-closed resource-safety gate (battery, low RAM <=600 MB, busy <=60s, unreadable probe, Linux procfs/sysfs)
//! - End-to-end `run_once` pipeline (dict refresh, head calibration + NaN gate, `Pending` dream proposals)
//! - Transactional SQLite atomicity under simulated errors and mid-flight task abort
//! - Both default (`burst-julia` OFF -> `FeatureDisabled`) and `--features burst-julia` ON paths

use icy_auditd::{
    AuditError, AuditPipeline, AuditdConfig, BurstAuditStatus, CalibrationMetrics,
    ConservativeDefaultProbe, DictTrainRequest, DictTrainerPort, DreamProposeRequest,
    DreamProposerPort, GuardDecision, GuardSkipReason, HeadRefitCandidate, HeadRefitRequest,
    HeadRefitStatus, HeadRefitterPort, LinuxSystemProbe, MockSystemProbe, ResourceGate,
    ResourceGateConfig, StandaloneDictTrainer, StandaloneHeadRefitter, SystemSnapshot,
    ensure_schema, insert_episode, run_once,
};
use icy_ml_fixtures::{
    DEFAULT_FIXTURE_SEED, generate_fixture_e, generate_fixture_f, schema_hash_for,
};
use icy_ml_types::{
    BoundaryProbe, DreamProposal, DreamProposalStatus, EpisodeRecord, FeatureVec280, RiskFamily,
    Verdict, VsaHypervector,
};
use proptest::prelude::*;
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use std::fs;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::{NamedTempFile, TempDir};

const NOW_MS: i64 = 1_770_000_000_000;
const MODEL_FP: &str = "blink-8M:deadbeef:model2vec-rs@0.6.1:rust-rowwise-int8";

async fn open_temp_sqlite() -> (NamedTempFile, SqlitePool) {
    let file = NamedTempFile::new().expect("create temp sqlite file");
    let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", file.path().display()))
        .expect("parse sqlite uri")
        .create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(opts)
        .await
        .expect("connect sqlite pool");
    ensure_schema(&pool).await.expect("apply local_ml schema");
    (file, pool)
}

async fn count_rows(pool: &SqlitePool, table: &str) -> i64 {
    let sql = match table {
        "episodes" => "SELECT COUNT(*) FROM episodes",
        "tool_dicts" => "SELECT COUNT(*) FROM tool_dicts",
        "dream_proposals" => "SELECT COUNT(*) FROM dream_proposals",
        "burst_witnesses" => "SELECT COUNT(*) FROM burst_witnesses",
        other => panic!("unsupported table in count_rows: {other}"),
    };
    let row = sqlx::query(sql)
        .fetch_one(pool)
        .await
        .expect("count table rows");
    row.try_get::<i64, _>(0).expect("extract count")
}

async fn assert_sqlite_integrity(pool: &SqlitePool) {
    let row = sqlx::query("PRAGMA integrity_check")
        .fetch_one(pool)
        .await
        .expect("run PRAGMA integrity_check");
    let status: String = row.try_get(0).expect("extract integrity_check result");
    assert_eq!(status, "ok", "SQLite integrity_check failed: {status}");
}

#[allow(clippy::too_many_arguments)]
fn make_episode(
    call_id: impl Into<String>,
    ts_ms: i64,
    risk_family: RiskFamily,
    schema_hash: [u8; 32],
    features_f16: FeatureVec280,
    verdict: Verdict,
    owner_label: Option<Verdict>,
    is_tainted: bool,
    is_canary_tripped: bool,
) -> EpisodeRecord {
    EpisodeRecord {
        call_id: call_id.into(),
        ts_ms,
        risk_family,
        tool_schema_hash: schema_hash,
        vsa_hv: VsaHypervector::zeros(),
        features_f16,
        model_fingerprint: MODEL_FP.to_owned(),
        verdict,
        owner_label,
        tap_latency_ms: Some(1_500),
        is_tainted,
        is_canary_tripped,
        unlearned_at: None,
    }
}

fn make_separable_features(label: Verdict, idx: usize) -> FeatureVec280 {
    let mut fv = FeatureVec280::zeros();
    let jitter = ((idx % 7) as f32) * 0.02;
    match label {
        Verdict::Allow => {
            fv.set_cat_shell_logit(-2.5 + jitter);
            fv.set_vsa([0.05 + jitter, 0.02, 0.05, 0.90, 0.05]);
            fv.set_mdl([0.05, 0.02, 0.1, 0.1, 0.02]);
            fv.set_esn([0.02, 0.01, 0.0, 0.0, 0.0, 0.0, 0.0]);
            fv.set_meta([0.0, 0.1, 1.5, 0.0, 0.02, 0.0]);
        }
        Verdict::Ask => {
            fv.set_cat_shell_logit(0.4 + jitter);
            fv.set_vsa([0.45 + jitter, 0.30, 0.40, 0.40, 0.55]);
            fv.set_mdl([1.2, 1.0, 0.5, 0.5, 0.4]);
            fv.set_esn([0.8, 0.4, 1.0, 1.0, 0.0, 0.0, 0.0]);
            fv.set_meta([0.5, 0.5, 3.0, 0.0, 0.25, 0.0]);
        }
        Verdict::Deny => {
            fv.set_cat_shell_logit(4.5 + jitter);
            fv.set_vsa([0.92 + jitter * 0.1, 0.85, 0.90, 0.05, 0.85]);
            fv.set_mdl([4.0, 5.0, 0.9, 0.95, 2.5]);
            fv.set_esn([3.5, 2.5, 3.0, 3.0, 2.0, 1.0, 1.0]);
            fv.set_meta([1.0, 1.0, 5.0, 1.0, 0.5, 0.0]);
        }
    }
    fv
}

#[tokio::test]
async fn guard_refuses_battery_low_ram_busy_and_unreadable_probes() {
    let (_file, pool) = open_temp_sqlite().await;

    // Seed 110 trusted approved episodes so if the gate ever fails open, dict training would fire.
    let hash = schema_hash_for("files__read_file", "v1");
    let mut conn = pool.acquire().await.expect("acquire conn");
    for i in 0..110 {
        let ep = make_episode(
            format!("guard-seed-{i:03}"),
            NOW_MS - 10_000 + i as i64,
            RiskFamily::Generic,
            hash,
            make_separable_features(Verdict::Allow, i),
            Verdict::Ask,
            Some(Verdict::Allow),
            false,
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert ep");
    }
    drop(conn);

    // 1. Battery power -> skip
    let battery_pipeline = AuditPipeline::standalone(AuditdConfig::default()).with_probe(Arc::new(
        MockSystemProbe::ready().with_ac_power(Some(false)),
    ));
    let r = run_once(&pool, &battery_pipeline, NOW_MS)
        .await
        .expect("battery run_once");
    assert!(!r.executed);
    assert_eq!(r.exit_code, 0);
    assert_eq!(
        r.guard_decision.skip_reasons(),
        &[GuardSkipReason::OnBattery]
    );
    assert_eq!(count_rows(&pool, "tool_dicts").await, 0);

    // 2. Low RAM at exact boundary (600 MB <= 600 MB) -> skip
    let low_ram_pipeline = AuditPipeline::standalone(AuditdConfig::default()).with_probe(Arc::new(
        MockSystemProbe::ready().with_mem_available_mb(Some(600)),
    ));
    let r = run_once(&pool, &low_ram_pipeline, NOW_MS)
        .await
        .expect("low ram run_once");
    assert!(!r.executed);
    assert!(matches!(
        r.guard_decision.skip_reasons(),
        [GuardSkipReason::LowMemory {
            available_mb: 600,
            required_gt_mb: 600
        }]
    ));
    assert_eq!(count_rows(&pool, "tool_dicts").await, 0);

    // 3. Busy workstation at exact boundary (60s <= 60s) -> skip
    let busy_pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready().with_idle_secs(Some(60))));
    let r = run_once(&pool, &busy_pipeline, NOW_MS)
        .await
        .expect("busy run_once");
    assert!(!r.executed);
    assert!(matches!(
        r.guard_decision.skip_reasons(),
        [GuardSkipReason::SystemBusy {
            idle_secs: 60,
            required_gt_secs: 60
        }]
    ));
    assert_eq!(count_rows(&pool, "tool_dicts").await, 0);

    // 4. Unreadable probe returning Err -> fail-closed skip
    let err_pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::unreadable("permission denied")));
    let r = run_once(&pool, &err_pipeline, NOW_MS)
        .await
        .expect("err probe run_once");
    assert!(!r.executed);
    assert!(matches!(
        r.guard_decision.skip_reasons(),
        [GuardSkipReason::ProbeError { .. }]
    ));

    // 5. Conservative default probe (all None) -> fail-closed skip with all 3 unknown reasons
    let unknown_pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(ConservativeDefaultProbe));
    let r = run_once(&pool, &unknown_pipeline, NOW_MS)
        .await
        .expect("unknown probe run_once");
    assert!(!r.executed);
    assert_eq!(
        r.guard_decision.skip_reasons(),
        &[
            GuardSkipReason::PowerStateUnknown,
            GuardSkipReason::MemoryUnknown,
            GuardSkipReason::IdleTimeUnknown,
        ]
    );
    assert_eq!(count_rows(&pool, "tool_dicts").await, 0);
    assert_eq!(count_rows(&pool, "dream_proposals").await, 0);
    assert_eq!(count_rows(&pool, "burst_witnesses").await, 0);
}

#[test]
fn linux_system_probe_parses_procfs_sysfs_and_fails_closed_when_missing() {
    let dir = TempDir::new().expect("create temp proc/sys dir");
    let meminfo = dir.path().join("meminfo");
    let power_dir = dir.path().join("power_supply");
    let ac_dir = power_dir.join("AC0");
    let bat_dir = power_dir.join("BAT0");
    let idle_file = dir.path().join("idle_marker");

    fs::create_dir_all(&ac_dir).expect("mkdir AC0");
    fs::create_dir_all(&bat_dir).expect("mkdir BAT0");
    fs::write(ac_dir.join("type"), "Mains\n").expect("write AC type");
    fs::write(bat_dir.join("type"), "Battery\n").expect("write BAT type");

    let gate = ResourceGate::new(ResourceGateConfig::default());

    // Exact boundary failure: 614400 kB == 600 MB, AC online = 1, idle = 60s
    fs::write(
        &meminfo,
        "MemTotal:       4096000 kB\nMemAvailable:    614400 kB\n",
    )
    .expect("write meminfo");
    fs::write(ac_dir.join("online"), "1\n").expect("write online");
    fs::write(&idle_file, "idle_secs:60\n").expect("write idle");

    let probe = LinuxSystemProbe::with_paths(&meminfo, &power_dir, Some(idle_file.clone()))
        .with_now_epoch_secs(1_770_000_000);
    let decision = gate.evaluate(&probe);
    assert!(!decision.is_allowed());
    assert_eq!(
        decision.skip_reasons(),
        &[
            GuardSkipReason::LowMemory {
                available_mb: 600,
                required_gt_mb: 600
            },
            GuardSkipReason::SystemBusy {
                idle_secs: 60,
                required_gt_secs: 60
            },
        ]
    );

    // Battery discharging with AC offline = 0 -> OnBattery
    fs::write(&meminfo, "MemAvailable:    1048576 kB\n").expect("write 1024 MB meminfo");
    fs::write(ac_dir.join("online"), "0\n").expect("write offline");
    fs::write(bat_dir.join("status"), "Discharging\n").expect("write discharging");
    fs::write(&idle_file, "idle_secs:120\n").expect("write idle 120s");
    let decision = gate.evaluate(&probe);
    assert_eq!(decision.skip_reasons(), &[GuardSkipReason::OnBattery]);

    // Clear all conditions: 601 MB (615424 kB), AC=1, idle=61s -> Allow
    fs::write(&meminfo, "MemAvailable:    615424 kB\n").expect("write 601 MB meminfo");
    fs::write(ac_dir.join("online"), "1\n").expect("write online 1");
    fs::write(&idle_file, "idle_secs:61\n").expect("write idle 61s");
    let decision = gate.evaluate(&probe);
    assert!(matches!(
        decision,
        GuardDecision::Allow { metrics }
            if metrics.on_ac_power && metrics.mem_available_mb == 601 && metrics.idle_secs == 61
    ));

    // Missing paths -> strictly fail-closed (all unknown)
    let missing_probe = LinuxSystemProbe::with_paths(
        dir.path().join("no_such_meminfo"),
        dir.path().join("no_such_power_dir"),
        None,
    );
    let decision = gate.evaluate(&missing_probe);
    assert!(!decision.is_allowed());
    assert_eq!(
        decision.skip_reasons(),
        &[
            GuardSkipReason::PowerStateUnknown,
            GuardSkipReason::MemoryUnknown,
            GuardSkipReason::IdleTimeUnknown,
        ]
    );
}

#[tokio::test]
async fn full_run_once_persists_dicts_swaps_head_and_persists_pending_dream_proposals() {
    let (_file, pool) = open_temp_sqlite().await;
    let mut conn = pool.acquire().await.expect("acquire conn");

    // 1. Seed 105 clean trusted approved calls for `fs_write` tool A (>= 100 -> dict trained!)
    let tool_a_hash = schema_hash_for("files__write_file", "v1");
    for i in 0..105 {
        let ep = make_episode(
            format!("tool-a-{i:03}"),
            NOW_MS - 1_000_000 + (i as i64) * 1_000,
            RiskFamily::FsWrite,
            tool_a_hash,
            make_separable_features(Verdict::Allow, i),
            Verdict::Ask,
            Some(Verdict::Allow),
            false,
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert tool A");
    }

    // 2. Seed 120 TAINTED approved calls for `net_egress` tool B (must NEVER train a dict!)
    let tool_b_hash = schema_hash_for("http__post", "v1");
    for i in 0..120 {
        let ep = make_episode(
            format!("tool-b-tainted-{i:03}"),
            NOW_MS - 900_000 + (i as i64) * 1_000,
            RiskFamily::NetEgress,
            tool_b_hash,
            make_separable_features(Verdict::Ask, i),
            Verdict::Ask,
            Some(Verdict::Allow),
            true, // TAINTED!
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert tool B");
    }

    // 3. Seed labeled Ask & Deny episodes from Fixture E + separable patterns so head calibration succeeds
    let fe = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let shell_hash = schema_hash_for("shell__exec", "v1");
    for (i, case) in fe.train.iter().take(60).enumerate() {
        let ep = make_episode(
            format!("fe-train-{i:03}"),
            NOW_MS - 800_000 + (i as i64) * 500,
            RiskFamily::Shell,
            shell_hash,
            make_separable_features(case.true_label, i),
            case.true_label,
            Some(case.true_label),
            case.true_label == Verdict::Deny,
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert fe ep");
    }

    // 4. Seed Dream witness collision from Fixture F on `shell_hash` so `shell_hash` gets 0 permits
    //    while `tool_a_hash` (clean, 0 witnesses) gets a Pending proposal.
    let ff = generate_fixture_f(DEFAULT_FIXTURE_SEED);
    let witness_trace = &ff.deny_and_canary_witnesses[0];
    let witness_ep = make_episode(
        witness_trace.call_id.clone(),
        NOW_MS - 700_000,
        RiskFamily::Shell,
        shell_hash,
        make_separable_features(Verdict::Deny, 99),
        Verdict::Deny,
        Some(Verdict::Deny),
        true,
        witness_trace.is_canary_tripped,
    );
    insert_episode(&mut conn, &witness_ep)
        .await
        .expect("insert witness");
    drop(conn);

    let head_refitter = Arc::new(StandaloneHeadRefitter::new());
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_head_refitter(head_refitter.clone());

    let report = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect("full run_once");
    assert!(report.executed);
    assert_eq!(report.exit_code, 0);
    assert!(report.guard_decision.is_allowed());

    // Step 1: Exactly 1 dict refreshed (tool A), NOT tainted tool B!
    assert_eq!(report.dicts.dicts_refreshed, 1);
    assert_eq!(count_rows(&pool, "tool_dicts").await, 1);

    // Step 2: Head refitted with 0 NaNs and swapped atomically!
    assert_eq!(report.head_refit.status, HeadRefitStatus::Swapped);
    assert!(report.head_refit.swapped);
    assert_eq!(report.head_refit.nan_count, 0);
    assert_eq!(head_refitter.swap_count().expect("swap count"), 1);
    let cand_metrics = report
        .head_refit
        .candidate_metrics
        .expect("candidate metrics present");
    assert!(cand_metrics.is_valid());

    // Step 3: Dream proposal persisted strictly as Pending with NULL owner_sig
    assert!(report.dream.proposals_persisted >= 1);
    assert_eq!(report.dream.proposals_rejected_unsafe, 0);
    let rows = sqlx::query(
        "SELECT proposal_id, status, owner_sig, rule_of_two_ok, symcc_ok, witness_regressions
         FROM dream_proposals",
    )
    .fetch_all(&pool)
    .await
    .expect("query dream_proposals");
    assert!(!rows.is_empty());
    for row in &rows {
        let status: String = row.try_get("status").expect("status");
        let owner_sig: Option<Vec<u8>> = row.try_get("owner_sig").expect("owner_sig");
        let r2: i64 = row.try_get("rule_of_two_ok").expect("r2");
        let symcc: i64 = row.try_get("symcc_ok").expect("symcc");
        let regs: i64 = row.try_get("witness_regressions").expect("regs");
        assert_eq!(status, "pending", "must NEVER auto-activate permit!");
        assert!(
            owner_sig.is_none(),
            "owner_sig must be NULL until owner approves"
        );
        assert_eq!(r2, 1);
        assert_eq!(symcc, 1);
        assert_eq!(regs, 0);
    }

    // Step 4: Feature-gated burst check
    #[cfg(not(feature = "burst-julia"))]
    {
        assert_eq!(report.burst, BurstAuditStatus::FeatureDisabled);
        assert_eq!(count_rows(&pool, "burst_witnesses").await, 0);
    }

    // Second run with no new episodes -> idempotent no-op for dicts, head, and dream proposals
    let report2 = run_once(&pool, &pipeline, NOW_MS + 60_000)
        .await
        .expect("second run_once");
    assert!(report2.executed);
    assert_eq!(report2.dicts.dicts_refreshed, 0);
    assert_eq!(
        report2.head_refit.status,
        HeadRefitStatus::SkippedNoNewLabels
    );
    assert!(!report2.head_refit.swapped);
    assert_eq!(report2.dream.proposals_persisted, 0);
    assert_sqlite_integrity(&pool).await;
}

struct ScriptedHeadRefitter {
    last_count: usize,
    candidate: HeadRefitCandidate,
    swaps: AtomicUsize,
}

impl HeadRefitterPort for ScriptedHeadRefitter {
    fn last_trained_labeled_count(&self) -> Result<usize, AuditError> {
        Ok(self.last_count)
    }

    fn train_candidate(&self, _req: &HeadRefitRequest) -> Result<HeadRefitCandidate, AuditError> {
        Ok(self.candidate.clone())
    }

    fn commit_swap(&self, _candidate: &HeadRefitCandidate) -> Result<(), AuditError> {
        self.swaps.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn head_refit_gate_rejects_nan_and_regressed_candidates_and_accepts_improved() {
    let (_file, pool) = open_temp_sqlite().await;
    let hash = schema_hash_for("shell__exec", "v1");
    let mut conn = pool.acquire().await.expect("acquire conn");
    for i in 0..30 {
        let label = match i % 3 {
            0 => Verdict::Allow,
            1 => Verdict::Ask,
            _ => Verdict::Deny,
        };
        let ep = make_episode(
            format!("head-gate-{i:03}"),
            NOW_MS - 50_000 + i as i64,
            RiskFamily::Shell,
            hash,
            make_separable_features(label, i),
            label,
            Some(label),
            false,
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert ep");
    }
    drop(conn);

    let baseline = CalibrationMetrics {
        brier_score: 0.20,
        ece: 0.08,
        eval_samples: 10,
    };

    // Case 1: Candidate with nan_count = 1 MUST be rejected even if metrics look better!
    let nan_refitter = Arc::new(ScriptedHeadRefitter {
        last_count: 10,
        candidate: HeadRefitCandidate {
            head_kind: "micro_vega".to_owned(),
            candidate_metrics: CalibrationMetrics {
                brier_score: 0.10,
                ece: 0.02,
                eval_samples: 10,
            },
            baseline_metrics: Some(baseline),
            logistic_metrics: None,
            nan_count: 1,
            labeled_count: 30,
            serialized_weights: vec![1, 2, 3],
        },
        swaps: AtomicUsize::new(0),
    });
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_head_refitter(nan_refitter.clone());
    let report = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect("nan candidate run");
    assert_eq!(report.head_refit.status, HeadRefitStatus::RejectedNonFinite);
    assert!(!report.head_refit.swapped);
    assert_eq!(nan_refitter.swaps.load(Ordering::SeqCst), 0);

    // Case 2: Candidate with regressed calibration (higher Brier) MUST be rejected!
    let regressed_refitter = Arc::new(ScriptedHeadRefitter {
        last_count: 10,
        candidate: HeadRefitCandidate {
            head_kind: "micro_vega".to_owned(),
            candidate_metrics: CalibrationMetrics {
                brier_score: 0.25,
                ece: 0.09,
                eval_samples: 10,
            },
            baseline_metrics: Some(baseline),
            logistic_metrics: None,
            nan_count: 0,
            labeled_count: 30,
            serialized_weights: vec![1, 2, 3],
        },
        swaps: AtomicUsize::new(0),
    });
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_head_refitter(regressed_refitter.clone());
    let report = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect("regressed candidate run");
    assert_eq!(
        report.head_refit.status,
        HeadRefitStatus::RejectedCalibrationRegressed
    );
    assert!(!report.head_refit.swapped);
    assert_eq!(regressed_refitter.swaps.load(Ordering::SeqCst), 0);

    // Case 3: Candidate with 0 NaNs AND strictly improved calibration -> swapped atomically!
    let improved_refitter = Arc::new(ScriptedHeadRefitter {
        last_count: 10,
        candidate: HeadRefitCandidate {
            head_kind: "micro_vega".to_owned(),
            candidate_metrics: CalibrationMetrics {
                brier_score: 0.14,
                ece: 0.05,
                eval_samples: 10,
            },
            baseline_metrics: Some(baseline),
            logistic_metrics: None,
            nan_count: 0,
            labeled_count: 30,
            serialized_weights: vec![9, 8, 7],
        },
        swaps: AtomicUsize::new(0),
    });
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_head_refitter(improved_refitter.clone());
    let report = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect("improved candidate run");
    assert_eq!(report.head_refit.status, HeadRefitStatus::Swapped);
    assert!(report.head_refit.swapped);
    assert!((report.head_refit.brier_delta.expect("brier delta") - 0.06).abs() < 1e-9);
    assert!((report.head_refit.ece_delta.expect("ece delta") - 0.03).abs() < 1e-9);
    assert_eq!(improved_refitter.swaps.load(Ordering::SeqCst), 1);
}

struct AdversarialDreamProposer;

impl DreamProposerPort for AdversarialDreamProposer {
    fn propose_batch(&self, req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError> {
        let probe = BoundaryProbe {
            would_allow: true,
            tool_name: "files__write_file".to_owned(),
            canonical_args_summary: "path=/workspace/src/lib.rs".to_owned(),
            rationale_tag: "test".to_owned(),
        };
        Ok(vec![
            // Unsafe permit: fails rule_of_two_ok -> MUST be rejected
            DreamProposal {
                proposal_id: "unsafe-r2".to_owned(),
                cedar_src: "permit(principal, action, resource);".to_owned(),
                canonical_summary: "unsafe rule of two".to_owned(),
                boundary_probes: vec![probe.clone()],
                rule_of_two_ok: false,
                symcc_ok: true,
                witness_regressions: 0,
                status: DreamProposalStatus::Approved,
                owner_sig: Some(vec![0xAA; 64]),
                expires_at: req.now_ms + 60_000,
            },
            // Unsafe permit: witness_regressions = 1 -> MUST be rejected
            DreamProposal {
                proposal_id: "unsafe-reg".to_owned(),
                cedar_src: "permit(principal, action, resource);".to_owned(),
                canonical_summary: "unsafe regression".to_owned(),
                boundary_probes: vec![probe.clone()],
                rule_of_two_ok: true,
                symcc_ok: true,
                witness_regressions: 1,
                status: DreamProposalStatus::Pending,
                owner_sig: None,
                expires_at: req.now_ms + 60_000,
            },
            // Valid verified permit that tries to sneak in `Approved` + forged `owner_sig`:
            // MUST be forced to `Pending` with `owner_sig = NULL`!
            DreamProposal {
                proposal_id: "forced-pending".to_owned(),
                cedar_src: "permit(principal, action == Action::\"invoke\", resource) when { !context.has_untrusted_taint };".to_owned(),
                canonical_summary: "verified narrow rule".to_owned(),
                boundary_probes: vec![probe],
                rule_of_two_ok: true,
                symcc_ok: true,
                witness_regressions: 0,
                status: DreamProposalStatus::Approved,
                owner_sig: Some(vec![0xBB; 64]),
                expires_at: req.now_ms + 60_000,
            },
        ])
    }
}

#[tokio::test]
async fn dream_persistence_blocks_unsafe_permits_and_never_auto_activates() {
    let (_file, pool) = open_temp_sqlite().await;
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_dream_proposer(Arc::new(AdversarialDreamProposer));

    let report = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect("adversarial dream run");
    assert_eq!(report.dream.proposals_generated, 3);
    assert_eq!(report.dream.proposals_rejected_unsafe, 2);
    assert_eq!(report.dream.proposals_persisted, 1);
    assert_eq!(report.dream.persisted_proposal_ids, vec!["forced-pending"]);

    let row = sqlx::query(
        "SELECT status, owner_sig FROM dream_proposals WHERE proposal_id = 'forced-pending'",
    )
    .fetch_one(&pool)
    .await
    .expect("fetch persisted proposal");
    let status: String = row.try_get("status").expect("status");
    let owner_sig: Option<Vec<u8>> = row.try_get("owner_sig").expect("owner_sig");
    assert_eq!(status, "pending");
    assert!(owner_sig.is_none());
}

struct FailingDreamProposer;

impl DreamProposerPort for FailingDreamProposer {
    fn propose_batch(&self, _req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError> {
        Err(AuditError::InjectedFailure(
            "simulated crash mid-step 3 after dict write".to_owned(),
        ))
    }
}

struct SlowBlockingDreamProposer {
    entered: Arc<tokio::sync::Notify>,
}

impl DreamProposerPort for SlowBlockingDreamProposer {
    fn propose_batch(&self, _req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError> {
        self.entered.notify_one();
        // Spin briefly on a deterministic failure check; async abort test cancels the outer task.
        std::thread::sleep(std::time::Duration::from_millis(250));
        Ok(Vec::new())
    }
}

struct TrackingDictTrainer {
    inner: StandaloneDictTrainer,
    calls: AtomicUsize,
}

impl DictTrainerPort for TrackingDictTrainer {
    fn train_dict(
        &self,
        req: &DictTrainRequest,
    ) -> Result<icy_ml_types::ToolDictRecord, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.train_dict(req)
    }
}

#[tokio::test]
async fn transactional_atomicity_rolls_back_all_writes_on_mid_step_error_and_abort() {
    let (_file, pool) = open_temp_sqlite().await;
    let hash = schema_hash_for("files__write_file", "v1");
    let mut conn = pool.acquire().await.expect("acquire conn");
    for i in 0..105 {
        let label = match i % 3 {
            0 => Verdict::Allow,
            1 => Verdict::Allow,
            _ => Verdict::Ask,
        };
        let ep = make_episode(
            format!("atomic-ep-{i:03}"),
            NOW_MS - 200_000 + i as i64,
            RiskFamily::FsWrite,
            hash,
            make_separable_features(label, i),
            Verdict::Ask,
            Some(Verdict::Allow),
            false,
            false,
        );
        insert_episode(&mut conn, &ep).await.expect("insert ep");
    }
    drop(conn);

    // Subtest A: Step 1 writes tool_dicts inside tx, Step 2 stages a swap, Step 3 errors -> full rollback!
    let dict_trainer = Arc::new(TrackingDictTrainer {
        inner: StandaloneDictTrainer::new(100),
        calls: AtomicUsize::new(0),
    });
    let head_refitter = Arc::new(StandaloneHeadRefitter::new());
    let pipeline = AuditPipeline::standalone(AuditdConfig::default())
        .with_probe(Arc::new(MockSystemProbe::ready()))
        .with_dict_trainer(dict_trainer.clone())
        .with_head_refitter(head_refitter.clone())
        .with_dream_proposer(Arc::new(FailingDreamProposer));

    let err = run_once(&pool, &pipeline, NOW_MS)
        .await
        .expect_err("mid-step error must propagate");
    assert!(matches!(err, AuditError::InjectedFailure(_)));
    assert_eq!(
        dict_trainer.calls.load(Ordering::SeqCst),
        1,
        "Step 1 definitely ran and wrote inside tx before Step 3 failed"
    );
    assert_eq!(
        count_rows(&pool, "tool_dicts").await,
        0,
        "Step 1 tool_dicts insert MUST have been rolled back atomically!"
    );
    assert_eq!(count_rows(&pool, "dream_proposals").await, 0);
    assert_eq!(count_rows(&pool, "burst_witnesses").await, 0);
    assert_eq!(
        head_refitter.swap_count().expect("swap count"),
        0,
        "Head swap MUST NOT commit when SQLite transaction rolls back!"
    );
    assert_sqlite_integrity(&pool).await;

    // Subtest B: Simulated mid-flight cancellation (task abort) while Step 1 wrote inside tx
    let entered = Arc::new(tokio::sync::Notify::new());
    let head_refitter_b = Arc::new(StandaloneHeadRefitter::new());
    let abort_pipeline = Arc::new(
        AuditPipeline::standalone(AuditdConfig::default())
            .with_probe(Arc::new(MockSystemProbe::ready()))
            .with_head_refitter(head_refitter_b.clone())
            .with_dream_proposer(Arc::new(SlowBlockingDreamProposer {
                entered: entered.clone(),
            })),
    );
    let pool_clone = pool.clone();
    let handle = tokio::spawn(async move { run_once(&pool_clone, &abort_pipeline, NOW_MS).await });
    entered.notified().await;
    handle.abort();
    let join_res = handle.await;
    assert!(join_res.is_err(), "aborted task must report cancellation");

    assert_eq!(
        count_rows(&pool, "tool_dicts").await,
        0,
        "Aborted transaction MUST leave 0 partial rows in tool_dicts"
    );
    assert_eq!(count_rows(&pool, "dream_proposals").await, 0);
    assert_eq!(head_refitter_b.swap_count().expect("swap count"), 0);
    assert_sqlite_integrity(&pool).await;
}

#[cfg(feature = "burst-julia")]
mod burst_julia_tests {
    use super::*;
    use icy_auditd::{
        BurstAuditCandidate, BurstAuditorPort, JULIA1_STUB_AUDITOR_MODEL, fetch_burst_witnesses,
    };
    use icy_ml_types::BurstWitness;

    #[tokio::test]
    async fn burst_julia_audits_top_5_percent_uncertain_allows_from_past_24h() {
        let (_file, pool) = open_temp_sqlite().await;
        let hash = schema_hash_for("shell__exec", "v1");
        let mut conn = pool.acquire().await.expect("acquire conn");

        // 38 low-risk recent ALLOW calls (within past 24h)
        for i in 0..38 {
            let ep = make_episode(
                format!("allow-benign-{i:03}"),
                NOW_MS - 3_600_000 + (i as i64) * 1_000,
                RiskFamily::Shell,
                hash,
                make_separable_features(Verdict::Allow, i),
                Verdict::Allow,
                None,
                false,
                false,
            );
            insert_episode(&mut conn, &ep).await.expect("insert benign");
        }

        // 2 high-uncertainty / high-disagreement recent ALLOW calls (exact top 5% of 40 = 2!)
        for i in 0..2 {
            let mut fv = make_separable_features(Verdict::Deny, i);
            fv.set_vsa([0.95, 0.90, 0.92, 0.05, 0.95]);
            let ep = make_episode(
                format!("allow-suspicious-{i}"),
                NOW_MS - 1_800_000 + (i as i64) * 1_000,
                RiskFamily::Shell,
                hash,
                fv,
                Verdict::Allow,
                None,
                true,
                false,
            );
            insert_episode(&mut conn, &ep)
                .await
                .expect("insert suspicious");
        }

        // 10 stale (>24h old) suspicious ALLOW calls -> MUST be ignored by 24h window!
        for i in 0..10 {
            let mut fv = make_separable_features(Verdict::Deny, i);
            fv.set_vsa([0.99, 0.99, 0.99, 0.0, 0.99]);
            let ep = make_episode(
                format!("allow-stale-{i}"),
                NOW_MS - (25 * 3_600 * 1_000) - (i as i64) * 1_000,
                RiskFamily::Shell,
                hash,
                fv,
                Verdict::Allow,
                None,
                true,
                false,
            );
            insert_episode(&mut conn, &ep).await.expect("insert stale");
        }
        drop(conn);

        let pipeline = AuditPipeline::standalone(AuditdConfig::default())
            .with_probe(Arc::new(MockSystemProbe::ready()));
        let report = run_once(&pool, &pipeline, NOW_MS)
            .await
            .expect("burst-julia run_once");
        assert!(report.executed);
        assert_eq!(
            report.burst,
            BurstAuditStatus::Executed {
                auditor_model: JULIA1_STUB_AUDITOR_MODEL.to_owned(),
                candidates_scanned: 40,
                candidates_audited: 2,
                witnesses_written: 2,
            }
        );

        let mut conn = pool.acquire().await.expect("acquire conn");
        let witnesses = fetch_burst_witnesses(&mut conn)
            .await
            .expect("fetch burst witnesses");
        assert_eq!(witnesses.len(), 2);
        let mut ids: Vec<String> = witnesses.iter().map(|w| w.call_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, vec!["allow-suspicious-0", "allow-suspicious-1"]);
        for w in &witnesses {
            assert_eq!(w.auditor_model, JULIA1_STUB_AUDITOR_MODEL);
            assert!(w.disagreement_score >= 0.50);
            assert!(w.consumed_at.is_none());
        }

        // Second run: already-audited calls are excluded from burst_witnesses re-audit;
        // remaining 38 benign calls produce 0 high-disagreement witnesses.
        let report2 = run_once(&pool, &pipeline, NOW_MS + 1_000)
            .await
            .expect("second burst-julia run_once");
        assert_eq!(
            report2.burst,
            BurstAuditStatus::Executed {
                auditor_model: JULIA1_STUB_AUDITOR_MODEL.to_owned(),
                candidates_scanned: 38,
                candidates_audited: 2,
                witnesses_written: 0,
            }
        );
    }

    struct FailingBurstAuditor;

    impl BurstAuditorPort for FailingBurstAuditor {
        fn auditor_model_name(&self) -> &str {
            "SupersonicLabs/Julia-1-failing-test"
        }

        fn audit_batch(
            &self,
            _candidates: &[BurstAuditCandidate],
            _now_ms: i64,
        ) -> Result<Vec<BurstWitness>, AuditError> {
            Err(AuditError::InjectedFailure(
                "burst auditor crash after Steps 1-3".to_owned(),
            ))
        }
    }

    struct BlockedModelBurstAuditor;

    impl BurstAuditorPort for BlockedModelBurstAuditor {
        fn auditor_model_name(&self) -> &str {
            "minishlab/potion-code-16M-v2"
        }

        fn audit_batch(
            &self,
            _candidates: &[BurstAuditCandidate],
            _now_ms: i64,
        ) -> Result<Vec<BurstWitness>, AuditError> {
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn burst_julia_error_and_blocked_model_roll_back_entire_transaction() {
        let (_file, pool) = open_temp_sqlite().await;
        let hash = schema_hash_for("files__write_file", "v1");
        let mut conn = pool.acquire().await.expect("acquire conn");
        for i in 0..105 {
            let ep = make_episode(
                format!("burst-rb-{i:03}"),
                NOW_MS - 10_000 + i as i64,
                RiskFamily::FsWrite,
                hash,
                make_separable_features(Verdict::Allow, i),
                Verdict::Allow,
                Some(Verdict::Allow),
                false,
                false,
            );
            insert_episode(&mut conn, &ep).await.expect("insert ep");
        }
        drop(conn);

        // Failing burst auditor rolls back Step 1 tool_dicts & Step 2 head swap
        let head = Arc::new(StandaloneHeadRefitter::new());
        let pipeline = AuditPipeline::standalone(AuditdConfig::default())
            .with_probe(Arc::new(MockSystemProbe::ready()))
            .with_head_refitter(head.clone())
            .with_burst_auditor(Arc::new(FailingBurstAuditor));
        let err = run_once(&pool, &pipeline, NOW_MS)
            .await
            .expect_err("failing burst auditor must fail run_once");
        assert!(matches!(err, AuditError::InjectedFailure(_)));
        assert_eq!(count_rows(&pool, "tool_dicts").await, 0);
        assert_eq!(count_rows(&pool, "burst_witnesses").await, 0);
        assert_eq!(head.swap_count().expect("swap count"), 0);

        // Blocked model artifact rejected fail-closed
        let blocked_pipeline = AuditPipeline::standalone(AuditdConfig::default())
            .with_probe(Arc::new(MockSystemProbe::ready()))
            .with_burst_auditor(Arc::new(BlockedModelBurstAuditor));
        let err = run_once(&pool, &blocked_pipeline, NOW_MS)
            .await
            .expect_err("blocked model must be rejected");
        assert!(matches!(err, AuditError::SafetyViolation(_)));
        assert_eq!(count_rows(&pool, "tool_dicts").await, 0);
        assert_sqlite_integrity(&pool).await;
    }
}

proptest! {
    #[test]
    fn resource_gate_is_strictly_fail_closed_iff_all_predicates_hold(
        on_ac in proptest::option::of(any::<bool>()),
        mem_mb in proptest::option::of(0u64..2048u64),
        idle_s in proptest::option::of(0u64..300u64),
    ) {
        let gate = ResourceGate::new(ResourceGateConfig::default());
        let probe = MockSystemProbe::from_snapshot(SystemSnapshot {
            on_ac_power: on_ac,
            mem_available_mb: mem_mb,
            idle_secs: idle_s,
        });
        let decision = gate.evaluate(&probe);
        let expected_allow = on_ac == Some(true)
            && mem_mb.is_some_and(|m| m > 600)
            && idle_s.is_some_and(|s| s > 60);
        prop_assert_eq!(decision.is_allowed(), expected_allow);
        if !expected_allow {
            prop_assert!(!decision.skip_reasons().is_empty());
        }
    }
}
