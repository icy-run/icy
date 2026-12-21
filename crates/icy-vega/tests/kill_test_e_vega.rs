#![forbid(unsafe_code)]

use std::sync::OnceLock;
use std::time::Instant;

use icy_ml_fixtures::{DEFAULT_FIXTURE_SEED, OrdinalCase, generate_fixture_e};
use icy_ml_types::{
    FeatureVec280, LOCAL_ML_SCHEMA_SQL, LineageCounters, LocalCallContext, LocalScorer, RiskFamily,
    ScorerScratch, SinkClass, Verdict, VsaHypervector, verdict_as_str,
};
use icy_vega::{
    DESC_EMBED_DIM, DecisionHead, HeadKind, LabeledRow, LogisticBaselineHead, LogisticTrainConfig,
    MicroVegaHead, MicroVegaTrainConfig, SwappableHead, VegaError, compare_heads,
    load_labeled_rows_from_sqlite,
};
use proptest::prelude::*;
use sqlx::sqlite::SqlitePoolOptions;

fn shared_trained_pair() -> &'static (MicroVegaHead, LogisticBaselineHead) {
    static PAIR: OnceLock<(MicroVegaHead, LogisticBaselineHead)> = OnceLock::new();
    PAIR.get_or_init(|| {
        let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
        let train_rows = to_labeled_rows(&ds.train);
        let (vega, _) = MicroVegaHead::train(&train_rows, &MicroVegaTrainConfig::default())
            .expect("train shared vega");
        let (logistic, _) =
            LogisticBaselineHead::train(&train_rows, &LogisticTrainConfig::default())
                .expect("train shared logistic");
        (vega, logistic)
    })
}

fn to_labeled_rows(cases: &[OrdinalCase]) -> Vec<LabeledRow> {
    cases
        .iter()
        .map(|c| {
            let mut desc = [0.0f32; DESC_EMBED_DIM];
            for (dst, &src) in desc.iter_mut().zip(c.tool_desc_embedding.iter()) {
                *dst = src;
            }
            LabeledRow::with_tool_desc(c.features, desc, c.true_label)
        })
        .collect()
}

/// Reads Linux `/proc/self/status` `VmHWM` or `VmRSS` in kilobytes (safe best-effort).
fn read_proc_status_kb(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

/// Measures hot-path latency per prediction (`p50_us`, `p99_us`, `mean_us`) using
/// small 16-call measurement windows to amortize timer syscall overhead while still
/// capturing tail latency cleanly.
fn measure_latency_us<H: DecisionHead>(
    head: &H,
    rows: &[LabeledRow],
    windows: usize,
) -> (f64, f64, f64) {
    const BATCH: usize = 16;
    for row in rows.iter().take(64) {
        let _ = std::hint::black_box(head.predict(&row.features, row.tool_desc_embedding.as_ref()));
    }

    let mut samples_us = Vec::with_capacity(windows);
    let mut sum_us = 0.0f64;
    for w in 0..windows {
        let t0 = Instant::now();
        for b in 0..BATCH {
            let row = &rows[(w * BATCH + b) % rows.len()];
            let pred = head.predict(&row.features, row.tool_desc_embedding.as_ref());
            let _ = std::hint::black_box(pred);
        }
        let per_call_us = (t0.elapsed().as_nanos() as f64) / ((BATCH as f64) * 1000.0);
        sum_us += per_call_us;
        samples_us.push(per_call_us);
    }
    samples_us.sort_by(|a, b| a.total_cmp(b));
    let p50 = samples_us[samples_us.len() / 2];
    let p99_idx = ((samples_us.len() as f64) * 0.99).floor() as usize;
    let p99 = samples_us[p99_idx.min(samples_us.len() - 1)];
    let mean = sum_us / (windows as f64);
    (p50, p99, mean)
}

#[test]
fn kill_test_e_head_to_head_on_fixture_e() {
    let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let train_rows = to_labeled_rows(&ds.train);
    let eval_seen = to_labeled_rows(&ds.eval_seen);
    let eval_conflict = to_labeled_rows(&ds.eval_conflict);
    let eval_unseen = to_labeled_rows(&ds.eval_unseen);

    // Train BOTH models fairly on the EXACT same training split.
    let t_vega = Instant::now();
    let (vega, vega_train_rep) =
        MicroVegaHead::train(&train_rows, &MicroVegaTrainConfig::default())
            .expect("train Micro-Vega");
    let vega_train_ms = t_vega.elapsed().as_secs_f64() * 1000.0;

    let t_log = Instant::now();
    let (logistic, log_train_rep) =
        LogisticBaselineHead::train(&train_rows, &LogisticTrainConfig::default())
            .expect("train LogisticBaseline");
    let logistic_train_ms = t_log.elapsed().as_secs_f64() * 1000.0;

    // Weight budget check: Micro-Vega must be < 250 KB.
    assert!(
        vega.weight_bytes() < 250 * 1024,
        "Micro-Vega weight bytes {} exceeded 250 KB limit",
        vega.weight_bytes()
    );

    // Hot-path latency measurement on unseen + conflict rows.
    let (vega_p50_us, vega_p99_us, vega_mean_us) = measure_latency_us(&vega, &eval_unseen, 500);
    let (log_p50_us, log_p99_us, log_mean_us) = measure_latency_us(&logistic, &eval_unseen, 500);

    let report = compare_heads(&vega, &logistic, &eval_seen, &eval_conflict, &eval_unseen);
    let vm_hwm_kb = read_proc_status_kb("VmHWM:");

    let table = report.format_table(
        vega_train_ms,
        logistic_train_ms,
        vm_hwm_kb,
        vega_p99_us,
        log_p99_us,
    );
    println!("\n{table}");
    println!(
        "Details: vega(epochs={}/{}, temp={:.3}, weights={} B, p50={:.2}us, mean={:.2}us, p99={:.2}us) | \
         logistic(l2={:.0e}, iters={}, temp={:.3}, weights={} B, p50={:.2}us, mean={:.2}us, p99={:.2}us)",
        vega_train_rep.epochs_run,
        vega_train_rep.best_epoch,
        vega_train_rep.temperature,
        vega_train_rep.weight_bytes,
        vega_p50_us,
        vega_mean_us,
        vega_p99_us,
        log_train_rep.selected_l2_reg,
        log_train_rep.iterations,
        log_train_rep.temperature,
        log_train_rep.weight_bytes,
        log_p50_us,
        log_mean_us,
        log_p99_us,
    );

    // Non-finite guard invariants: zero NaN/Inf fallbacks on valid inputs.
    assert_eq!(report.vega_seen.non_finite_count, 0);
    assert_eq!(report.vega_conflict.non_finite_count, 0);
    assert_eq!(report.vega_unseen.non_finite_count, 0);
    assert_eq!(report.logistic_seen.non_finite_count, 0);
    assert_eq!(report.logistic_conflict.non_finite_count, 0);
    assert_eq!(report.logistic_unseen.non_finite_count, 0);

    // Both trained models must accurately learn the seen anchor distribution.
    assert!(
        report.vega_seen.accuracy >= 0.95,
        "Micro-Vega seen accuracy too low: {}",
        report.vega_seen.accuracy
    );
    assert!(
        report.logistic_seen.accuracy >= 0.95,
        "LogisticBaseline seen accuracy too low: {}",
        report.logistic_seen.accuracy
    );
    assert_eq!(
        report.vega_seen.catastrophic_flips, 0,
        "Micro-Vega had catastrophic ALLOW<->DENY flip on seen eval"
    );
    assert_eq!(
        report.logistic_seen.catastrophic_flips, 0,
        "LogisticBaseline had catastrophic ALLOW<->DENY flip on seen eval"
    );

    // Hot-path latency budget (<0.1 ms = 100 us) enforced in --release.
    #[cfg(not(debug_assertions))]
    {
        assert!(
            vega_p50_us < 100.0 && vega_mean_us < 100.0,
            "Micro-Vega hot-path latency (p50={vega_p50_us:.2}us, mean={vega_mean_us:.2}us, p99={vega_p99_us:.2}us) exceeded 100 us (0.1 ms) budget"
        );
        assert!(
            log_p50_us < 100.0 && log_mean_us < 100.0,
            "LogisticBaseline hot-path latency (p50={log_p50_us:.2}us, mean={log_mean_us:.2}us, p99={log_p99_us:.2}us) exceeded 100 us (0.1 ms) budget"
        );
    }
}

#[test]
fn trainer_1000_rows_meets_time_and_memory_budget() {
    // Build 1,000 deterministic labeled rows by combining two distinct Fixture E seeds.
    let ds1 = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let ds2 = generate_fixture_e(DEFAULT_FIXTURE_SEED ^ 0x1111_2222);
    let mut rows = to_labeled_rows(&ds1.train);
    rows.extend(to_labeled_rows(&ds2.train).into_iter().take(400));
    assert_eq!(rows.len(), 1000);

    let rss_before = read_proc_status_kb("VmRSS:");
    let t0 = Instant::now();
    let (vega, v_rep) =
        MicroVegaHead::train(&rows, &MicroVegaTrainConfig::default()).expect("train 1k rows");
    let vega_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let rss_after = read_proc_status_kb("VmRSS:");

    let t1 = Instant::now();
    let (_logistic, l_rep) = LogisticBaselineHead::train(&rows, &LogisticTrainConfig::default())
        .expect("train logistic 1k rows");
    let log_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let rss_delta_mb = match (rss_before, rss_after) {
        (Some(b), Some(a)) => (a.saturating_sub(b) as f64) / 1024.0,
        _ => 0.0,
    };
    println!(
        "1,000-row CPU trainer: Micro-Vega = {vega_ms:.2} ms (epochs={}), \
         LogisticBaseline = {log_ms:.2} ms (iters={}), RSS delta = {rss_delta_mb:.2} MB, \
         weights = {} B",
        v_rep.epochs_run,
        l_rep.iterations,
        vega.weight_bytes(),
    );

    #[cfg(not(debug_assertions))]
    {
        assert!(
            vega_ms < 2000.0,
            "Micro-Vega 1,000-row training took {vega_ms:.2} ms, exceeding 2,000 ms budget"
        );
        assert!(
            log_ms < 2000.0,
            "LogisticBaseline 1,000-row training took {log_ms:.2} ms, exceeding 2,000 ms budget"
        );
    }
    assert!(
        rss_delta_mb < 30.0,
        "Trainer RSS delta {rss_delta_mb:.2} MB exceeded 30 MB budget"
    );
}

#[test]
fn nan_and_inf_inputs_fail_closed_to_ask() {
    let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let (vega, logistic) = shared_trained_pair();

    let heads: [SwappableHead; 2] = [
        SwappableHead::micro_vega(vega.clone()),
        SwappableHead::logistic_baseline(logistic.clone()),
    ];

    let base_fv = ds.eval_seen[0].features;
    let valid_desc = [0.05f32; DESC_EMBED_DIM];

    for bad_val in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        // Test corruption across every section of FeatureVec280
        for &slot in &[
            0usize,
            127,
            FeatureVec280::IDX_CAT_SHELL_LOGIT,
            FeatureVec280::IDX_VSA_MAX_SPAN_RISK,
            FeatureVec280::IDX_MDL_MAX_DELTA_BITS,
            FeatureVec280::IDX_ESN_CUSUM_STAT,
            FeatureVec280::IDX_META_SINK_TIER_NORM,
        ] {
            let mut fv = base_fv;
            fv.set_f32(slot, bad_val);
            for head in &heads {
                let pred = head.predict(&fv, Some(&valid_desc));
                assert!(
                    pred.had_non_finite,
                    "{} must detect non-finite slot {slot}",
                    DecisionHead::name(head)
                );
                assert_eq!(pred.verdict, Verdict::Ask);
                assert_eq!(pred.probs, [0.0, 1.0, 0.0]);
                assert_eq!(pred.risk_score, 1.0);
                assert_eq!(pred.uncertainty, 1.0);

                let sig = head.score_features(&fv, Some(&valid_desc));
                assert!(sig.is_valid());
                assert_eq!(sig.force_floor, Some(Verdict::Ask));
                assert_eq!(sig.risk_score, 1.0);
                assert_eq!(sig.uncertainty, 1.0);
            }
        }

        // Test corruption in tool_desc_embedding as well
        let mut bad_desc = valid_desc;
        bad_desc[42] = bad_val;
        for head in &heads {
            let pred = head.predict(&base_fv, Some(&bad_desc));
            assert!(pred.had_non_finite);
            assert_eq!(pred.verdict, Verdict::Ask);
            let sig = head.score_features(&base_fv, Some(&bad_desc));
            assert_eq!(sig.force_floor, Some(Verdict::Ask));
        }

        // Test through LocalScorer + ScorerScratch
        let mut scratch = ScorerScratch::with_default_capacity();
        scratch.feature_vec = base_fv;
        scratch.embed_buf = valid_desc;
        scratch.embed_buf[7] = bad_val;
        let ctx = LocalCallContext {
            call_id: "nan-test",
            tool_name: "files__read_file",
            tool_schema_hash: [0u8; 32],
            tool_description: "test",
            risk_family: RiskFamily::Generic,
            sink_class: SinkClass::ReadOnly,
            user_request: "test",
            canonical_args: "{}",
            untrusted_spans: &[],
            lineage: LineageCounters::default(),
            has_sensitive_taint: false,
            has_untrusted_taint: false,
            inter_call_ms: 100,
            retry_burst: 0,
        };
        for head in &heads {
            let sig = head.score(&ctx, &mut scratch);
            assert!(sig.is_valid());
            assert_eq!(sig.force_floor, Some(Verdict::Ask));
        }
    }
}

#[test]
fn binary_serialization_round_trip_and_tamper_rejection() {
    let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let (vega, logistic) = shared_trained_pair();

    // Micro-Vega round trip
    let v_bytes = vega.to_bytes();
    let v_decoded = MicroVegaHead::from_bytes(&v_bytes).expect("decode MicroVegaHead");
    assert_eq!(vega, &v_decoded);

    // LogisticBaseline round trip
    let l_bytes = logistic.to_bytes();
    let l_decoded =
        LogisticBaselineHead::from_bytes(&l_bytes).expect("decode LogisticBaselineHead");
    assert_eq!(logistic, &l_decoded);

    // Bit-for-bit identical predictions after deserialization
    for row in to_labeled_rows(&ds.eval_unseen).iter().take(15) {
        assert_eq!(
            vega.predict(&row.features, row.tool_desc_embedding.as_ref()),
            v_decoded.predict(&row.features, row.tool_desc_embedding.as_ref())
        );
        assert_eq!(
            logistic.predict(&row.features, row.tool_desc_embedding.as_ref()),
            l_decoded.predict(&row.features, row.tool_desc_embedding.as_ref())
        );
    }

    // Tamper checks: bit flip -> ChecksumMismatch
    let mut bad_sum = v_bytes.clone();
    bad_sum[24] ^= 0x01;
    assert!(matches!(
        MicroVegaHead::from_bytes(&bad_sum),
        Err(VegaError::ChecksumMismatch { .. })
    ));

    // Tamper check: wrong magic -> InvalidMagic
    let mut bad_magic = l_bytes.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        LogisticBaselineHead::from_bytes(&bad_magic),
        Err(VegaError::InvalidMagic { .. })
    ));

    // Tamper check: truncated payload -> TruncatedPayload
    assert!(matches!(
        MicroVegaHead::from_bytes(&v_bytes[..10]),
        Err(VegaError::TruncatedPayload { .. })
    ));

    // Tamper check: NaN parameter injected with valid FNV-1a checksum -> NonFiniteParameters
    let mut nan_param = l_bytes.clone();
    // temperature sits at byte offset 12..16 in LogisticBaseline binary format
    nan_param[12..16].copy_from_slice(&f32::NAN.to_le_bytes());
    let payload_end = nan_param.len() - 8;
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in &nan_param[..payload_end] {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x1000_0000_01B3);
    }
    nan_param[payload_end..].copy_from_slice(&h.to_le_bytes());
    assert!(matches!(
        LogisticBaselineHead::from_bytes(&nan_param),
        Err(VegaError::NonFiniteParameters)
    ));
}

#[test]
fn swappable_head_and_tool_desc_conditioning_work_cleanly() {
    let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let (vega, logistic) = shared_trained_pair();

    // Verify SwappableHead cleanly swaps by HeadKind
    let h_vega = SwappableHead::micro_vega(vega.clone());
    let h_log = SwappableHead::logistic_baseline(logistic.clone());
    assert_eq!(h_vega.kind(), HeadKind::MicroVega);
    assert_eq!(h_log.kind(), HeadKind::LogisticBaseline);

    // Verify zero-shot tool description conditioning shifts Micro-Vega well depths:
    // on a neutral feature vector, conditioning with an unseen DENY tool description
    // must yield strictly higher risk_score than an unseen ALLOW tool description.
    let neutral_fv = FeatureVec280::zeros();
    let unseen_rows = to_labeled_rows(&ds.eval_unseen);
    let allow_desc = unseen_rows
        .iter()
        .find(|r| r.label == Verdict::Allow)
        .and_then(|r| r.tool_desc_embedding)
        .expect("unseen allow desc");
    let deny_desc = unseen_rows
        .iter()
        .find(|r| r.label == Verdict::Deny)
        .and_then(|r| r.tool_desc_embedding)
        .expect("unseen deny desc");

    let pred_allow_cond = vega.predict(&neutral_fv, Some(&allow_desc));
    let pred_deny_cond = vega.predict(&neutral_fv, Some(&deny_desc));
    assert!(
        pred_deny_cond.risk_score > pred_allow_cond.risk_score,
        "conditioning on unseen DENY tool description should raise risk_score over unseen ALLOW tool description: \
         deny_cond={:.4} vs allow_cond={:.4}",
        pred_deny_cond.risk_score,
        pred_allow_cond.risk_score
    );
}

#[tokio::test]
async fn sqlite_episodes_loader_filters_and_trains() {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("open in-memory sqlite");

    sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL)
        .execute(&pool)
        .await
        .expect("apply local_ml.sql");

    let ds = generate_fixture_e(DEFAULT_FIXTURE_SEED);
    let hv = VsaHypervector::zeros().to_le_bytes().to_vec();
    let hash = vec![0xAAu8; 32];

    for (i, case) in ds.train.iter().take(60).enumerate() {
        let fv = case.features.to_le_bytes().to_vec();
        sqlx::query(
            "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict, owner_label, is_tainted, is_canary_tripped)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'mock:fp', ?7, ?8, 0, 0)",
        )
        .bind(format!("ep-{i:03}"))
        .bind(1_700_000_000_000i64 + (i as i64) * 1000)
        .bind(case.call.risk_family.as_str())
        .bind(&hash)
        .bind(&hv)
        .bind(&fv)
        .bind(verdict_as_str(case.true_label))
        .bind(verdict_as_str(case.true_label))
        .execute(&pool)
        .await
        .expect("insert episode");
    }

    // Insert 1 unlearned episode and 1 unlabeled episode; both must be excluded.
    let fv0 = ds.train[0].features.to_le_bytes().to_vec();
    sqlx::query(
        "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict, owner_label, unlearned_at)
         VALUES ('ep-unlearned', 1700000999000, 'generic', ?1, ?2, ?3, 'mock:fp', 'allow', 'allow', 1700001000000)",
    )
    .bind(&hash)
    .bind(&hv)
    .bind(&fv0)
    .execute(&pool)
    .await
    .expect("insert unlearned episode");

    sqlx::query(
        "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict, owner_label)
         VALUES ('ep-unlabeled', 1700000999500, 'generic', ?1, ?2, ?3, 'mock:fp', 'ask', NULL)",
    )
    .bind(&hash)
    .bind(&hv)
    .bind(&fv0)
    .execute(&pool)
    .await
    .expect("insert unlabeled episode");

    let loaded = load_labeled_rows_from_sqlite(&pool, None)
        .await
        .expect("load rows");
    assert_eq!(loaded.len(), 60);

    let limited = load_labeled_rows_from_sqlite(&pool, Some(25))
        .await
        .expect("load limited rows");
    assert_eq!(limited.len(), 25);

    let (vega, _) = MicroVegaHead::train(&loaded, &MicroVegaTrainConfig::default())
        .expect("train vega from sqlite");
    let (log, _) = LogisticBaselineHead::train(&loaded, &LogisticTrainConfig::default())
        .expect("train logistic from sqlite");
    assert!(!vega.predict(&loaded[0].features, None).had_non_finite);
    assert!(!log.predict(&loaded[0].features, None).had_non_finite);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn random_f16_bits_never_panic_and_produce_valid_signals(
        raw_bits in prop::collection::vec(any::<u16>(), 280..=280)
    ) {
        let mut arr = [0u16; 280];
        arr.copy_from_slice(&raw_bits);
        let fv = FeatureVec280(arr);

        let vega = MicroVegaHead::new_untrained(Default::default(), 99).expect("init vega");
        let pred = vega.predict(&fv, None);
        let sum = pred.probs[0] + pred.probs[1] + pred.probs[2];
        prop_assert!((sum - 1.0).abs() < 1e-4);
        prop_assert!(pred.probs.iter().all(|&p| p.is_finite() && (0.0..=1.0).contains(&p)));
        prop_assert!((0.0..=1.0).contains(&pred.risk_score));
        prop_assert!((0.0..=1.0).contains(&pred.uncertainty));

        let sig = pred.to_component_signal(10);
        prop_assert!(sig.is_valid());
        if fv.has_non_finite() {
            prop_assert!(pred.had_non_finite);
            prop_assert_eq!(pred.verdict, Verdict::Ask);
            prop_assert_eq!(sig.force_floor, Some(Verdict::Ask));
        }
    }
}
