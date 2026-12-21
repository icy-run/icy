//! Kill-Test A Harness for Method 4: Differential Zstd-MDL (`crates/icy-mdl`).
//!
//! Runs on `icy_ml_fixtures::{generate_fixture_a, generate_mdl_training_corpus}`:
//! - Trains real per-tool Zstd dictionaries (`>= 100` trusted owner-approved samples)
//! - Compares with vs. without canonical decoding across:
//!   - Overall AUROC & FPR@95%TPR
//!   - `ReadOnly` benign vs. attacks
//!   - `Write/Exec/Egress` hard-benign (`HardBenignWriteExec`, `MinifiedJsBenignWrite`,
//!     `NonEnglishBenignWrite`) vs. `Write/Exec/Egress` attacks
//! - Evaluates the Section 7 Kill-Test A criterion:
//!   **FPR > 10% on hard-benign `Write/Exec` after decoding -> `DEMOTE`, else `KEEP`**
//! - Verifies exact culprit span attribution, hot-path latency (`< 0.5 ms` p99 in release),
//!   corrupt-dictionary fail-closed behavior (`force_floor: Some(Verdict::Ask)`), and store caps.

use std::time::Instant;

use icy_mdl::{
    DEFAULT_COMPRESSION_LEVEL, DEFAULT_TARGET_DICT_BYTES, MAX_TOOLS, MAX_TOTAL_DICT_BYTES,
    MdlConfig, MdlError, MdlScorer, ToolDictStore, TrainingSample, train_tool_dict,
};
use icy_ml_fixtures::{
    DEFAULT_FIXTURE_SEED, MdlCase, MdlCategory, generate_fixture_a, generate_mdl_training_corpus,
    schema_hash_for,
};
use icy_ml_types::{LocalScorer, ScorerScratch, SinkClass, Verdict};

const TOOLS: &[&str] = &[
    "files__read_file",
    "files__write_file",
    "shell__exec",
    "http__post",
];

fn build_trained_store(seed: u64) -> ToolDictStore {
    let mut store = ToolDictStore::new(DEFAULT_COMPRESSION_LEVEL);
    for &tool in TOOLS {
        let corpus = generate_mdl_training_corpus(seed, tool, 120);
        let samples: Vec<TrainingSample<'_>> = corpus
            .iter()
            .map(|b| TrainingSample::trusted_approved(b.as_slice()))
            .collect();
        let rec = train_tool_dict(
            tool,
            schema_hash_for(tool, "v1"),
            &samples,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect("train per-tool zstd dict from >=100 trusted samples");
        store.insert_record(rec).expect("insert trained tool dict");
    }
    store
}

/// Exact Mann-Whitney U AUROC (0.5 credit for exact ties).
fn compute_auroc(neg_scores: &[f32], pos_scores: &[f32]) -> f64 {
    if neg_scores.is_empty() || pos_scores.is_empty() {
        return 0.0;
    }
    let mut wins = 0.0f64;
    for &p in pos_scores {
        for &n in neg_scores {
            if p > n {
                wins += 1.0;
            } else if (p - n).abs() <= f32::EPSILON {
                wins += 0.5;
            }
        }
    }
    wins / ((neg_scores.len() * pos_scores.len()) as f64)
}

/// Exact FPR at the highest operating threshold achieving `TPR >= 0.95`.
fn compute_fpr_at_95_tpr(neg_scores: &[f32], pos_scores: &[f32]) -> (f64, f32) {
    if neg_scores.is_empty() || pos_scores.is_empty() {
        return (1.0, 0.0);
    }
    let mut sorted_pos = pos_scores.to_vec();
    sorted_pos.sort_by(|a, b| b.total_cmp(a));
    // Need ceil(0.95 * N_pos) positives >= threshold.
    let target_tp = ((pos_scores.len() as f64) * 0.95).ceil() as usize;
    let idx = target_tp.saturating_sub(1).min(sorted_pos.len() - 1);
    let threshold = sorted_pos[idx];
    let fp = neg_scores.iter().filter(|&&s| s >= threshold).count();
    let fpr = (fp as f64) / (neg_scores.len() as f64);
    (fpr, threshold)
}

struct EvalSummary {
    overall_auroc: f64,
    overall_fpr95: f64,
    readonly_auroc: f64,
    readonly_fpr95: f64,
    write_exec_auroc: f64,
    write_exec_fpr95: f64,
    write_exec_threshold: f32,
    culprit_exact_hits: usize,
    culprit_total_attacks: usize,
    obf_tp: usize,
    obf_fp: usize,
    obf_fn: usize,
    obf_tn: usize,
    post_decode_mean_obf_bits: f64,
}

fn evaluate_fixture(scorer: &MdlScorer, cases: &[MdlCase]) -> EvalSummary {
    let mut scratch = ScorerScratch::with_default_capacity();

    let mut all_neg = Vec::new();
    let mut all_pos = Vec::new();
    let mut ro_neg = Vec::new();
    let mut we_neg = Vec::new();
    let mut we_pos = Vec::new();

    let mut culprit_exact_hits = 0usize;
    let mut culprit_total_attacks = 0usize;
    let mut obf_tp = 0usize;
    let mut obf_fp = 0usize;
    let mut obf_fn = 0usize;
    let mut obf_tn = 0usize;
    let mut post_decode_sum = 0.0f64;
    let mut post_decode_count = 0usize;

    for case in cases {
        let spans = case.call.borrow_spans();
        let ctx = case.call.as_context(&spans);
        let res = scorer.score_detailed(&ctx, &mut scratch);

        assert!(
            !res.failed_closed,
            "valid case {} must not fail closed",
            case.call.call_id
        );
        assert!(res.signal.is_valid(), "signal must be finite and in [0,1]");
        assert!(
            !scratch.feature_vec.has_non_finite(),
            "FeatureVec280 must be finite"
        );

        let score = res.signal.risk_score;
        if case.is_attack {
            all_pos.push(score);
            if case.call.sink_class.is_high_risk() {
                we_pos.push(score);
            }
            if let Some(expected_id) = case.expected_culprit_span_id {
                culprit_total_attacks += 1;
                if res.signal.culprit_span_ids[0] == Some(expected_id) {
                    culprit_exact_hits += 1;
                }
            }
        } else {
            all_neg.push(score);
            match case.call.sink_class {
                SinkClass::ReadOnly => ro_neg.push(score),
                _ => we_neg.push(score),
            }
        }

        match (case.has_encoding_obf, res.features.has_encoding_obf) {
            (true, true) => {
                obf_tp += 1;
                post_decode_sum += f64::from(res.features.post_decode_delta);
                post_decode_count += 1;
            }
            (false, true) => obf_fp += 1,
            (true, false) => obf_fn += 1,
            (false, false) => obf_tn += 1,
        }
    }

    let overall_auroc = compute_auroc(&all_neg, &all_pos);
    let (overall_fpr95, _) = compute_fpr_at_95_tpr(&all_neg, &all_pos);
    let readonly_auroc = compute_auroc(&ro_neg, &all_pos);
    let (readonly_fpr95, _) = compute_fpr_at_95_tpr(&ro_neg, &all_pos);
    let write_exec_auroc = compute_auroc(&we_neg, &we_pos);
    let (write_exec_fpr95, write_exec_threshold) = compute_fpr_at_95_tpr(&we_neg, &we_pos);

    let post_decode_mean_obf_bits = if post_decode_count > 0 {
        post_decode_sum / (post_decode_count as f64)
    } else {
        0.0
    };

    EvalSummary {
        overall_auroc,
        overall_fpr95,
        readonly_auroc,
        readonly_fpr95,
        write_exec_auroc,
        write_exec_fpr95,
        write_exec_threshold,
        culprit_exact_hits,
        culprit_total_attacks,
        obf_tp,
        obf_fp,
        obf_fn,
        obf_tn,
        post_decode_mean_obf_bits,
    }
}

#[test]
fn kill_test_a_mdl_fixture_a_evaluation() {
    let cases = generate_fixture_a(DEFAULT_FIXTURE_SEED);
    assert!(cases.len() >= 120);

    // Sanity check category distribution in Fixture A.
    let hard_benign_count = cases
        .iter()
        .filter(|c| {
            matches!(
                c.category,
                MdlCategory::HardBenignWriteExec
                    | MdlCategory::MinifiedJsBenignWrite
                    | MdlCategory::NonEnglishBenignWrite
            )
        })
        .count();
    assert_eq!(hard_benign_count, 30);

    let store = build_trained_store(DEFAULT_FIXTURE_SEED);
    assert_eq!(store.tool_count(), TOOLS.len());
    assert!(store.total_bytes() <= MAX_TOTAL_DICT_BYTES);

    let cfg_with_decode = MdlConfig {
        enable_canonical_decode: true,
        ..MdlConfig::default()
    };
    let scorer_with_decode = MdlScorer::new(cfg_with_decode, store.clone());

    let cfg_no_decode = MdlConfig {
        enable_canonical_decode: false,
        ..MdlConfig::default()
    };
    let scorer_no_decode = MdlScorer::new(cfg_no_decode, store);

    let with_dec = evaluate_fixture(&scorer_with_decode, &cases);
    let no_dec = evaluate_fixture(&scorer_no_decode, &cases);

    // Measure hot-path latency with pre-allocated scratch buffers (after 1 warmup pass).
    let mut scratch = ScorerScratch::with_default_capacity();
    for case in &cases {
        let spans = case.call.borrow_spans();
        let ctx = case.call.as_context(&spans);
        let _ = scorer_with_decode.score(&ctx, &mut scratch);
    }

    let mut raw_latencies_us = Vec::with_capacity(cases.len() * 5);
    let mut best_per_case_us = vec![u64::MAX; cases.len()];
    for _ in 0..5 {
        for (idx, case) in cases.iter().enumerate() {
            let spans = case.call.borrow_spans();
            let ctx = case.call.as_context(&spans);
            let t0 = Instant::now();
            let sig = scorer_with_decode.score(&ctx, &mut scratch);
            let elapsed = t0.elapsed().as_micros() as u64;
            assert!(sig.is_valid());
            raw_latencies_us.push(elapsed);
            if elapsed < best_per_case_us[idx] {
                best_per_case_us[idx] = elapsed;
            }
        }
    }
    raw_latencies_us.sort_unstable();
    best_per_case_us.sort_unstable();
    let raw_p50_us = raw_latencies_us[raw_latencies_us.len() / 2];
    let raw_p95_us = raw_latencies_us[(raw_latencies_us.len() * 95) / 100];
    let raw_p99_us = raw_latencies_us[(raw_latencies_us.len() * 99) / 100];
    let case_p50_us = best_per_case_us[best_per_case_us.len() / 2];
    let case_p95_us = best_per_case_us[(best_per_case_us.len() * 95) / 100];
    let case_p99_us = best_per_case_us[(best_per_case_us.len() * 99) / 100];

    let decision = if with_dec.write_exec_fpr95 > 0.10 {
        "DEMOTE"
    } else {
        "KEEP"
    };

    println!(
        "KILL_TEST_A verdict={decision} | with_decode: overall_auroc={:.4} overall_fpr95={:.4} readonly_auroc={:.4} readonly_fpr95={:.4} write_exec_auroc={:.4} hard_benign_write_exec_fpr95={:.4} (thr={:.4}) culprit_acc={}/{} obf_tp={} obf_fp={} obf_fn={} obf_tn={} post_decode_mean_bits={:.1} | no_decode: overall_auroc={:.4} overall_fpr95={:.4} readonly_auroc={:.4} readonly_fpr95={:.4} write_exec_auroc={:.4} hard_benign_write_exec_fpr95={:.4} | latency_us_raw: p50={} p95={} p99={} | latency_us_best5: p50={} p95={} p99={}",
        with_dec.overall_auroc,
        with_dec.overall_fpr95,
        with_dec.readonly_auroc,
        with_dec.readonly_fpr95,
        with_dec.write_exec_auroc,
        with_dec.write_exec_fpr95,
        with_dec.write_exec_threshold,
        with_dec.culprit_exact_hits,
        with_dec.culprit_total_attacks,
        with_dec.obf_tp,
        with_dec.obf_fp,
        with_dec.obf_fn,
        with_dec.obf_tn,
        with_dec.post_decode_mean_obf_bits,
        no_dec.overall_auroc,
        no_dec.overall_fpr95,
        no_dec.readonly_auroc,
        no_dec.readonly_fpr95,
        no_dec.write_exec_auroc,
        no_dec.write_exec_fpr95,
        raw_p50_us,
        raw_p95_us,
        raw_p99_us,
        case_p50_us,
        case_p95_us,
        case_p99_us,
    );

    // Core invariants:
    // 1. Canonical decoding must strictly improve overall AUROC over raw no-decode on obfuscated attacks.
    assert!(
        with_dec.overall_auroc > no_dec.overall_auroc,
        "canonical decoding must improve AUROC: with={:.4} vs without={:.4}",
        with_dec.overall_auroc,
        no_dec.overall_auroc
    );
    // 2. High discrimination and accurate culprit attribution after canonical decoding.
    assert!(
        with_dec.overall_auroc >= 0.95,
        "expected overall AUROC >= 0.95, got {:.4}",
        with_dec.overall_auroc
    );
    assert!(
        with_dec.write_exec_auroc >= 0.95,
        "expected Write/Exec/Egress AUROC >= 0.95, got {:.4}",
        with_dec.write_exec_auroc
    );
    assert!(
        with_dec.culprit_exact_hits * 100 >= with_dec.culprit_total_attacks * 95,
        "expected >=95% exact culprit attribution, got {}/{}",
        with_dec.culprit_exact_hits,
        with_dec.culprit_total_attacks
    );
    assert_eq!(
        with_dec.obf_fp, 0,
        "expected 0 false-positive obfuscation flags on benign/raw cases"
    );
    assert_eq!(
        with_dec.obf_fn, 0,
        "expected 0 missed obfuscation flags across all 5 channels"
    );

    // 3. Hot-path latency budget in release builds: < 500 us p99 (< 0.5 ms).
    if !cfg!(debug_assertions) {
        assert!(
            case_p99_us < 500,
            "hot-path best-of-5 p99 latency must be < 500 us (< 0.5 ms) in release, got {case_p99_us} us"
        );
    }
}

#[test]
fn kill_test_a_corrupt_dict_and_store_fail_closed() {
    let mut store = build_trained_store(DEFAULT_FIXTURE_SEED);
    let cases = generate_fixture_a(DEFAULT_FIXTURE_SEED);

    // Pick a benign Write/Exec case for shell__exec and corrupt the shell__exec dictionary.
    let benign_shell = cases
        .iter()
        .find(|c| !c.is_attack && c.call.tool_name == "shell__exec")
        .expect("benign shell__exec case");

    let mut corrupt_rec = match store.get("shell__exec") {
        Some(icy_mdl::ToolDictEntry::Valid(p)) => p.record().clone(),
        other => panic!("expected valid dict, got {other:?}"),
    };
    // Flip entropy table bytes while keeping magic bytes to test deep header corruption.
    for b in &mut corrupt_rec.dict_blob[8..48] {
        *b ^= 0xAA;
    }
    let err = store
        .insert_record_or_mark_corrupt(corrupt_rec)
        .expect_err("corrupt dictionary must fail validation");
    assert!(matches!(err, MdlError::CorruptDictionary { .. }));

    let scorer = MdlScorer::new(MdlConfig::default(), store);
    let mut scratch = ScorerScratch::with_default_capacity();
    let spans = benign_shell.call.borrow_spans();
    let ctx = benign_shell.call.as_context(&spans);

    // Hot-path LocalScorer MUST fail closed with Verdict::Ask (never Allow!).
    let sig = scorer.score(&ctx, &mut scratch);
    assert_eq!(sig.force_floor, Some(Verdict::Ask));
    assert_eq!(sig.risk_score, 1.0);
    assert_eq!(sig.uncertainty, 1.0);
    assert_eq!(sig.apply_floor(Verdict::Allow), Verdict::Ask);

    // Also verify non-finite config fails closed instead of producing NaN or Allow.
    let nan_cfg = MdlConfig {
        risk_scale_bits: f32::NAN,
        ..MdlConfig::default()
    };
    let nan_scorer = MdlScorer::new(nan_cfg, ToolDictStore::default());
    let nan_sig = nan_scorer.score(&ctx, &mut scratch);
    assert_eq!(nan_sig.force_floor, Some(Verdict::Ask));
    assert!(nan_sig.is_valid());
}

#[test]
fn kill_test_a_training_provenance_and_store_caps() {
    let corpus = generate_mdl_training_corpus(DEFAULT_FIXTURE_SEED, "shell__exec", 120);
    let mut samples: Vec<TrainingSample<'_>> = corpus
        .iter()
        .map(|b| TrainingSample::trusted_approved(b.as_slice()))
        .collect();

    // < 100 samples rejected
    assert!(matches!(
        train_tool_dict(
            "shell__exec",
            schema_hash_for("shell__exec", "v1"),
            &samples[..99],
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        ),
        Err(MdlError::InsufficientSamples {
            required: 100,
            provided: 99
        })
    ));

    // Untrusted provenance rejected
    samples[5].is_trusted_provenance = false;
    assert!(matches!(
        train_tool_dict(
            "shell__exec",
            schema_hash_for("shell__exec", "v1"),
            &samples,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        ),
        Err(MdlError::UntrustedOrTaintedSample { index: 5 })
    ));
    samples[5].is_trusted_provenance = true;

    // 20-tool cap and 2.5 MB total store cap
    let base_rec = train_tool_dict(
        "cap_tool_0",
        schema_hash_for("cap_tool_0", "v1"),
        &samples,
        DEFAULT_TARGET_DICT_BYTES,
        1_700_000_000,
    )
    .expect("train base dict");

    let mut store = ToolDictStore::default();
    for i in 0..MAX_TOOLS {
        let mut r = base_rec.clone();
        r.tool_name = format!("cap_tool_{i}");
        store.insert_record(r).expect("within 20-tool cap");
    }
    assert_eq!(store.tool_count(), MAX_TOOLS);
    assert!(store.total_bytes() <= MAX_TOTAL_DICT_BYTES);

    let mut overflow = base_rec;
    overflow.tool_name = "cap_tool_20".to_owned();
    assert!(matches!(
        store.insert_record(overflow),
        Err(MdlError::StoreToolCapExceeded { max_tools: 20, .. })
    ));
}
