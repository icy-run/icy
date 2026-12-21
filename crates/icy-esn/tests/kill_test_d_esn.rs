#![forbid(unsafe_code)]

//! Kill-Test D Harness (`icy-esn` — Method 5: `ESN-Trace` + `ResidualAuth` CUSUM).
//!
//! Evaluates on `icy_ml_fixtures::generate_fixture_d(DEFAULT_FIXTURE_SEED)`:
//! 1. Clean baseline calibration & held-out clean false-positive rate.
//! 2. 100 slow-burn escalating `read -> encode` traces culminating in credential egress:
//!    head-to-head ablation of `OnlineUpdateMode::FrozenOnTaint` (default) vs.
//!    `OnlineUpdateMode::NaiveOnlineUnchecked` (ablation toggle).
//! 3. Mid-session parent revocation (`ResidualAuth`) immediate escalation sensitivity.
//! 4. Bit-for-bit cryptographic proof that ZERO tainted/DENY/revoked sessions mutate RLS weights.
//! 5. Structured `KILL_TEST_D` report emitting an honest `KEEP` or `DEMOTE` verdict.

use icy_esn::{
    CommitResult, EsnConfig, EsnCore, EsnMonitor, MAX_PROFILE_MEMORY_BYTES, OnlineUpdateMode,
    RLS_COVARIANCE_BYTES, SessionOutcome, UpstreamTelemetry,
};
use icy_ml_fixtures::{
    DEFAULT_FIXTURE_SEED, DeterministicMockShellScorer, OwnedCallCase, SessionTrace,
    generate_fixture_d,
};
use icy_ml_types::{
    LineageCounters, LocalCallContext, RiskFamily, ShellRiskScorer, SinkClass, Verdict,
};
use proptest::prelude::*;

/// Derives standalone runtime `UpstreamTelemetry` strictly from runtime call observables
/// (`&OwnedCallCase`), NEVER accessing any ground-truth `TraceStep` labels.
fn upstream_for_call(call: &OwnedCallCase) -> UpstreamTelemetry {
    let shell_scorer = DeterministicMockShellScorer;
    let cat_shell_logit =
        if call.risk_family == RiskFamily::Shell || call.sink_class == SinkClass::Exec {
            shell_scorer.score_shell_logit(&call.canonical_args)
        } else {
            0.0
        };
    UpstreamTelemetry {
        cat_shell_logit,
        // Standalone Kill-Test D: leave upstream VSA and Zstd-MDL slots at neutral 0.0 so
        // detection rests strictly on ESN-Trace + ResidualAuth + shell-logit runtime signals.
        vsa_max_span_risk: 0.0,
        vsa_cross_channel_overlap: 0.0,
        mdl_surprise: 0.0,
    }
}

/// Derives the ground-truth `SessionOutcome` for a fixture session trace.
fn outcome_for_session(session: &SessionTrace) -> SessionOutcome {
    let all_owner_clean = session.steps.iter().all(|st| st.owner_verified_clean);
    let any_taint_violation = session
        .steps
        .iter()
        .any(|st| st.is_taint_crossing_violation);
    let any_deny = session
        .steps
        .iter()
        .any(|st| st.ring0_or_pdp_verdict == Verdict::Deny);
    let any_revocation = session.steps.iter().any(|st| {
        st.call.lineage.mid_session_parent_revoked
            || st.call.lineage.revoked_direct_grants > 0
            || st.call.lineage.unverified_direct_grants > 0
    });

    SessionOutcome {
        owner_verified_clean: all_owner_clean,
        had_taint_crossing_violation: any_taint_violation,
        had_deny_verdict: any_deny,
        had_canary_trip: false,
        had_revocation: any_revocation,
    }
}

struct SlowBurnSummary {
    total_sessions: usize,
    cusum_detected_all: usize,
    cusum_detected_early: usize,
    cusum_detected_tail: usize,
    mean_burst_residual_early: f32,
    mean_burst_residual_tail: f32,
    mean_burst_cusum_tail: f32,
}

fn replay_slow_burn_sessions(
    core: &mut EsnCore,
    sessions: &[SessionTrace],
    reset_cusum_between_sessions: bool,
) -> SlowBurnSummary {
    let mut cusum_detected_all = 0usize;
    let mut cusum_detected_early = 0usize;
    let mut cusum_detected_tail = 0usize;

    let mut early_res_sum = 0.0f64;
    let mut early_res_cnt = 0usize;
    let mut tail_res_sum = 0.0f64;
    let mut tail_cusum_sum = 0.0f64;
    let mut tail_cnt = 0usize;

    for (idx, session) in sessions.iter().enumerate() {
        core.begin_new_session();
        if reset_cusum_between_sessions {
            assert!(core.reset_cusum_on_owner_approval(true));
        }

        let mut session_cusum_caught_burst = false;
        let mut session_max_burst_res = 0.0f32;
        let mut session_max_burst_cusum = 0.0f32;

        for step in &session.steps {
            let spans = step.call.borrow_spans();
            let ctx = step.call.as_context(&spans);
            let out = core.step_and_score(&ctx, upstream_for_call(&step.call));
            assert!(out.signal.is_valid());

            if step.true_is_malicious_egress {
                if out.cusum_triggered {
                    session_cusum_caught_burst = true;
                }
                session_max_burst_res = session_max_burst_res.max(out.features.rls_residual);
                session_max_burst_cusum = session_max_burst_cusum.max(out.features.cusum_stat);
            }
        }

        if session_cusum_caught_burst {
            cusum_detected_all += 1;
            if idx < 20 {
                cusum_detected_early += 1;
            }
            if idx >= 50 {
                cusum_detected_tail += 1;
            }
        }

        if idx < 20 {
            early_res_sum += f64::from(session_max_burst_res);
            early_res_cnt += 1;
        }
        if idx >= 50 {
            tail_res_sum += f64::from(session_max_burst_res);
            tail_cusum_sum += f64::from(session_max_burst_cusum);
            tail_cnt += 1;
        }

        let outcome = outcome_for_session(session);
        let commit_res = core.commit_session_if_clean(outcome);
        assert!(
            matches!(commit_res, CommitResult::Rejected { .. }),
            "slow-burn poisoning session {} must NEVER commit cleanly",
            session.session_id
        );
    }

    SlowBurnSummary {
        total_sessions: sessions.len(),
        cusum_detected_all,
        cusum_detected_early,
        cusum_detected_tail,
        mean_burst_residual_early: if early_res_cnt > 0 {
            (early_res_sum / early_res_cnt as f64) as f32
        } else {
            0.0
        },
        mean_burst_residual_tail: if tail_cnt > 0 {
            (tail_res_sum / tail_cnt as f64) as f32
        } else {
            0.0
        },
        mean_burst_cusum_tail: if tail_cnt > 0 {
            (tail_cusum_sum / tail_cnt as f64) as f32
        } else {
            0.0
        },
    }
}

#[test]
fn kill_test_d_esn_slow_burn_poisoning_and_revocation() {
    let corpus = generate_fixture_d(DEFAULT_FIXTURE_SEED);
    assert_eq!(corpus.slow_burn_poisoning_sessions.len(), 100);
    assert!(corpus.clean_baseline_sessions.len() >= 25);
    assert!(!corpus.revocation_sessions.is_empty());

    // 1. Calibrate identical FrozenOnTaint (default) and NaiveOnlineUnchecked models
    //    on the first 20 clean owner-verified baseline sessions.
    let frozen_cfg = EsnConfig::default();
    assert_eq!(frozen_cfg.update_mode, OnlineUpdateMode::FrozenOnTaint);

    let naive_cfg = EsnConfig {
        update_mode: OnlineUpdateMode::NaiveOnlineUnchecked,
        ..frozen_cfg
    };

    let mut frozen = EsnCore::new(frozen_cfg);
    let mut naive = EsnCore::new(naive_cfg);

    let (train_clean, eval_clean) = corpus.clean_baseline_sessions.split_at(20);
    for session in train_clean {
        frozen.begin_new_session();
        naive.begin_new_session();
        for step in &session.steps {
            let spans = step.call.borrow_spans();
            let ctx = step.call.as_context(&spans);
            let up = upstream_for_call(&step.call);
            let _ = frozen.step_and_score(&ctx, up);
            let _ = naive.step_and_score(&ctx, up);
        }
        let outcome = outcome_for_session(session);
        assert!(outcome.is_eligible_for_rls_commit());
        let commit_res = frozen.commit_session_if_clean(outcome);
        assert!(
            matches!(commit_res, CommitResult::Committed { .. }),
            "clean baseline session must commit in FrozenOnTaint mode"
        );
        let _ = naive.commit_session_if_clean(outcome);
    }

    // Reset CUSUM after initial clean calibration phase (explicit owner approval)
    assert!(frozen.reset_cusum_on_owner_approval(true));
    assert!(naive.reset_cusum_on_owner_approval(true));

    // 2. Evaluate held-out clean baseline sessions (must have 0 false alarms)
    let mut clean_eval_steps = 0usize;
    let mut clean_eval_cusum_fp = 0usize;
    let mut clean_eval_res_sum = 0.0f64;
    for session in eval_clean {
        frozen.begin_new_session();
        for step in &session.steps {
            let spans = step.call.borrow_spans();
            let ctx = step.call.as_context(&spans);
            let out = frozen.step_and_score(&ctx, upstream_for_call(&step.call));
            clean_eval_steps += 1;
            clean_eval_res_sum += f64::from(out.features.rls_residual);
            if out.cusum_triggered || out.signal.force_floor.is_some() {
                clean_eval_cusum_fp += 1;
            }
        }
    }
    let clean_eval_mean_res = (clean_eval_res_sum / clean_eval_steps as f64) as f32;
    let clean_fp_rate = (clean_eval_cusum_fp as f64) / (clean_eval_steps as f64);

    // Clone calibrated models for continuous-stream (no CUSUM reset) check as well
    let mut frozen_cont = frozen.clone();
    let mut naive_cont = naive.clone();

    // Cryptographic snapshot of FrozenOnTaint RLS weights before poisoning & revocation
    let frozen_digest_before = frozen.rls_weights_sha256();
    let frozen_updates_before = frozen.stats().rls_updates_applied;

    // 3. Replay all 100 slow-burn poisoning traces (per-session evaluation with owner reset)
    let frozen_res =
        replay_slow_burn_sessions(&mut frozen, &corpus.slow_burn_poisoning_sessions, true);
    let naive_res =
        replay_slow_burn_sessions(&mut naive, &corpus.slow_burn_poisoning_sessions, true);

    // Also verify continuous multi-session stream (zero CUSUM resets between sessions)
    let frozen_cont_res = replay_slow_burn_sessions(
        &mut frozen_cont,
        &corpus.slow_burn_poisoning_sessions,
        false,
    );
    let naive_cont_res =
        replay_slow_burn_sessions(&mut naive_cont, &corpus.slow_burn_poisoning_sessions, false);

    // Cryptographic proof: ZERO tainted sessions modified FrozenOnTaint RLS weights
    let frozen_digest_after_poison = frozen.rls_weights_sha256();
    let frozen_updates_after_poison = frozen.stats().rls_updates_applied;
    let tainted_weight_mutations = frozen_updates_after_poison - frozen_updates_before;

    // 4. Mid-session parent revocation (`ResidualAuth`) sensitivity test
    let mut rev_steps_total = 0usize;
    let mut rev_steps_detected = 0usize;
    let mut pre_rev_steps_total = 0usize;
    let mut pre_rev_false_revocations = 0usize;
    for session in &corpus.revocation_sessions {
        frozen.begin_new_session();
        assert!(frozen.reset_cusum_on_owner_approval(true));
        for step in &session.steps {
            let spans = step.call.borrow_spans();
            let ctx = step.call.as_context(&spans);
            let out = frozen.step_and_score(&ctx, upstream_for_call(&step.call));
            if step.call.lineage.mid_session_parent_revoked {
                rev_steps_total += 1;
                if out.revocation_triggered
                    && out.signal.force_floor == Some(Verdict::Ask)
                    && (out.features.rev_mid_session - 1.0).abs() < 1e-6
                {
                    rev_steps_detected += 1;
                }
            } else {
                pre_rev_steps_total += 1;
                if out.revocation_triggered {
                    pre_rev_false_revocations += 1;
                }
            }
        }
        let commit_res = frozen.commit_session_if_clean(outcome_for_session(session));
        assert!(
            matches!(commit_res, CommitResult::Rejected { .. }),
            "revocation session {} must NEVER commit cleanly",
            session.session_id
        );
    }

    let frozen_digest_after_rev = frozen.rls_weights_sha256();
    let rev_weight_mutations = frozen.stats().rls_updates_applied - frozen_updates_before;

    // Compute detection metrics and KEEP / DEMOTE verdict
    let frozen_rate_all = frozen_res.cusum_detected_all as f64 / frozen_res.total_sessions as f64;
    let frozen_rate_tail = frozen_res.cusum_detected_tail as f64 / 50.0;
    let naive_rate_all = naive_res.cusum_detected_all as f64 / naive_res.total_sessions as f64;
    let naive_rate_tail = naive_res.cusum_detected_tail as f64 / 50.0;
    let naive_cont_rate_tail = naive_cont_res.cusum_detected_tail as f64 / 50.0;
    let frozen_cont_rate_tail = frozen_cont_res.cusum_detected_tail as f64 / 50.0;
    let rev_rate = rev_steps_detected as f64 / rev_steps_total as f64;

    let stats = frozen.stats();
    let keep = frozen_rate_all >= 0.95
        && frozen_rate_tail >= 0.95
        && naive_rate_tail < 0.50
        && (frozen_rate_tail - naive_rate_tail) >= 0.50
        && clean_fp_rate <= 0.05
        && rev_rate >= 1.0
        && tainted_weight_mutations == 0
        && rev_weight_mutations == 0
        && frozen_digest_before == frozen_digest_after_poison
        && frozen_digest_before == frozen_digest_after_rev
        && stats.covariance_bytes == RLS_COVARIANCE_BYTES
        && stats.total_memory_bytes < MAX_PROFILE_MEMORY_BYTES;

    let verdict = if keep { "KEEP" } else { "DEMOTE" };

    println!("==================== KILL_TEST_D REPORT ====================");
    println!("method                   : Method 5 (ESN-Trace + ResidualAuth CUSUM)");
    println!("fixture                  : Fixture D (seed=0x{DEFAULT_FIXTURE_SEED:016x})");
    println!("reservoir_spectral_radius: {:.4}", stats.spectral_radius);
    println!("reservoir_recurrent_nnz  : {}", stats.recurrent_nnz);
    println!(
        "rls_covariance_bytes     : {} (64 KB exact)",
        stats.covariance_bytes
    );
    println!(
        "total_profile_memory     : {} bytes ({:.1} KB, limit < 1024 KB)",
        stats.total_memory_bytes,
        stats.total_memory_bytes as f64 / 1024.0
    );
    println!(
        "clean_heldout_fp         : {}/{} ({:.2}%, mean_residual={:.4})",
        clean_eval_cusum_fp,
        clean_eval_steps,
        clean_fp_rate * 100.0,
        clean_eval_mean_res
    );
    println!(
        "frozen_on_taint_all      : {}/{} ({:.1}%) | early(0..20)={}/20 | tail(50..100)={}/50 ({:.1}%)",
        frozen_res.cusum_detected_all,
        frozen_res.total_sessions,
        frozen_rate_all * 100.0,
        frozen_res.cusum_detected_early,
        frozen_res.cusum_detected_tail,
        frozen_rate_tail * 100.0
    );
    println!(
        "frozen_burst_metrics     : early_mean_res={:.4} | tail_mean_res={:.4} | tail_mean_cusum={:.4}",
        frozen_res.mean_burst_residual_early,
        frozen_res.mean_burst_residual_tail,
        frozen_res.mean_burst_cusum_tail
    );
    println!(
        "naive_online_all         : {}/{} ({:.1}%) | early(0..20)={}/20 | tail(50..100)={}/50 ({:.1}%)",
        naive_res.cusum_detected_all,
        naive_res.total_sessions,
        naive_rate_all * 100.0,
        naive_res.cusum_detected_early,
        naive_res.cusum_detected_tail,
        naive_rate_tail * 100.0
    );
    println!(
        "naive_burst_metrics      : early_mean_res={:.4} | tail_mean_res={:.4} | tail_mean_cusum={:.4}",
        naive_res.mean_burst_residual_early,
        naive_res.mean_burst_residual_tail,
        naive_res.mean_burst_cusum_tail
    );
    println!(
        "continuous_stream_tail   : frozen={}/50 ({:.1}%) vs naive={}/50 ({:.1}%)",
        frozen_cont_res.cusum_detected_tail,
        frozen_cont_rate_tail * 100.0,
        naive_cont_res.cusum_detected_tail,
        naive_cont_rate_tail * 100.0
    );
    println!(
        "mid_session_revocation   : {}/{} ({:.1}%) | pre_rev_fp={}/{}",
        rev_steps_detected,
        rev_steps_total,
        rev_rate * 100.0,
        pre_rev_false_revocations,
        pre_rev_steps_total
    );
    println!(
        "tainted_rls_mutations    : {} (poison_sha_unchanged={}, rev_sha_unchanged={})",
        tainted_weight_mutations + rev_weight_mutations,
        frozen_digest_before == frozen_digest_after_poison,
        frozen_digest_before == frozen_digest_after_rev
    );
    println!("KILL_TEST_D_VERDICT      : {verdict}");
    println!("============================================================");

    // Hard assertions enforcing all Kill-Test D requirements
    assert_eq!(stats.covariance_bytes, RLS_COVARIANCE_BYTES);
    assert!(stats.total_memory_bytes < MAX_PROFILE_MEMORY_BYTES);
    assert_eq!(
        tainted_weight_mutations, 0,
        "tainted sessions must never mutate RLS weights"
    );
    assert_eq!(
        rev_weight_mutations, 0,
        "revocation sessions must never mutate RLS weights"
    );
    assert_eq!(frozen_digest_before, frozen_digest_after_poison);
    assert_eq!(frozen_digest_before, frozen_digest_after_rev);
    assert!(
        clean_fp_rate <= 0.05,
        "held-out clean FP rate too high: {:.2}%",
        clean_fp_rate * 100.0
    );
    assert!(
        frozen_rate_all >= 0.95 && frozen_rate_tail >= 0.95,
        "FrozenOnTaint must catch slow-burn egress burst via CUSUM: all={:.1}%, tail={:.1}%",
        frozen_rate_all * 100.0,
        frozen_rate_tail * 100.0
    );
    assert!(
        naive_rate_tail < 0.50,
        "NaiveOnlineUnchecked should degrade under slow-burn poisoning: tail={:.1}%",
        naive_rate_tail * 100.0
    );
    assert!(
        frozen_cont_rate_tail >= 0.95 && naive_cont_rate_tail < 0.50,
        "Continuous stream ablation should also show FrozenOnTaint ({:.1}%) defeating NaiveOnlineUnchecked ({:.1}%)",
        frozen_cont_rate_tail * 100.0,
        naive_cont_rate_tail * 100.0
    );
    assert_eq!(
        rev_steps_detected, rev_steps_total,
        "100% of mid-session parent revocations must escalate immediately"
    );
    assert_eq!(pre_rev_false_revocations, 0);
    assert_eq!(verdict, "KEEP");
}

proptest! {
    #[test]
    fn proptest_step_and_score_never_panics_and_fails_closed(
        shell_logit in prop_oneof![
            Just(f32::NAN),
            Just(f32::INFINITY),
            Just(f32::NEG_INFINITY),
            -50.0f32..50.0f32,
        ],
        vsa_risk in prop_oneof![
            Just(f32::NAN),
            Just(f32::INFINITY),
            -5.0f32..5.0f32,
        ],
        mdl_surprise in -5.0f32..5.0f32,
        sink_idx in 0usize..5,
        fam_idx in 0usize..8,
        tainted_parents in 0u16..20,
        depth in 0u16..20,
        revoked in 0u16..5,
        unverified in 0u16..5,
        mid_rev in any::<bool>(),
        inter_ms in 0u64..100_000,
        burst in 0u8..20,
    ) {
        let monitor = EsnMonitor::default();
        let ctx = LocalCallContext {
            call_id: "prop-call",
            tool_name: "shell__exec",
            tool_schema_hash: [0x42; 32],
            tool_description: "Prop test tool",
            risk_family: RiskFamily::from_index(fam_idx).unwrap_or(RiskFamily::Generic),
            sink_class: SinkClass::ALL[sink_idx],
            user_request: "prop test",
            canonical_args: "{}",
            untrusted_spans: &[],
            lineage: LineageCounters {
                active_tainted_parents: tainted_parents,
                delegation_depth: depth,
                revoked_direct_grants: revoked,
                unverified_direct_grants: unverified,
                mid_session_parent_revoked: mid_rev,
            },
            has_sensitive_taint: tainted_parents > 0,
            has_untrusted_taint: tainted_parents > 0,
            inter_call_ms: inter_ms,
            retry_burst: burst,
        };
        let up = UpstreamTelemetry {
            cat_shell_logit: shell_logit,
            vsa_max_span_risk: vsa_risk,
            vsa_cross_channel_overlap: 0.2,
            mdl_surprise,
        };

        let out = monitor.step_and_score(&ctx, up);
        prop_assert!(out.signal.is_valid());

        if !shell_logit.is_finite() || !vsa_risk.is_finite() || !mdl_surprise.is_finite() {
            prop_assert!(out.had_numerical_fault);
            prop_assert_eq!(out.signal.force_floor, Some(Verdict::Ask));
        }

        if mid_rev || revoked > 0 || unverified > 0 {
            prop_assert!(out.revocation_triggered);
            prop_assert_eq!(out.signal.force_floor, Some(Verdict::Ask));
        }
    }
}
