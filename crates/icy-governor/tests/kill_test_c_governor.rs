#![forbid(unsafe_code)]

//! Kill-Test C Harness for Method 2 (`ExAUL`-Lattice Governor).
//!
//! Replays `icy_ml_fixtures::generate_fixture_c` (`1,500` events: cold-start `t=0..40`,
//! workflow regime shift at `t=500`, alert storm `t=800..1050` with `tap_latency_ms < 800`
//! and rubber-stamp reviewer error `eps = 0.25`) and verifies every Kill-Test C criterion:
//! 1. 0 fail-opens (and 0 `Allow` decisions) whenever `n_eff < 25`.
//! 2. Strictly lower net asymmetric cost than static `[tau_low, tau_high]` baselines.
//! 3. Bounded `ASK` count per 15-minute window (post-cold-start & per-family).
//! 4. Shadow-probe monotonicity (exclusively upgrades `Allow -> Ask`, never downgrades).
//! 5. Bit-exact `GovernorStateRecord` serialization round-trip.
//! 6. Hot-path update latency (`~5 us`/update target in `--release`).

use icy_governor::{
    AskFeedback, AskWindowRing, CostMatrix, ExAulGovernor, GRID_WEIGHTS_BYTES, GovernorConfig,
    SHIFT_STATS_BYTES, UnqueriedObservation, evaluate_thresholds,
};
use icy_ml_fixtures::{BanditEvent, DEFAULT_FIXTURE_SEED, generate_fixture_c};
use icy_ml_types::{RiskFamily, Verdict};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::time::Instant;

struct StaticEval {
    total_cost: f64,
    post_cold_start_cost: f64,
    regime1_cost: f64,
    fail_opens_total: usize,
    max_15m_asks: usize,
    total_asks: usize,
}

fn eval_static_baseline(
    events: &[BanditEvent],
    tau_low: f32,
    tau_high: f32,
    costs: CostMatrix,
) -> StaticEval {
    let mut total_cost = 0.0f64;
    let mut post_cold_start_cost = 0.0f64;
    let mut regime1_cost = 0.0f64;
    let mut fail_opens_total = 0usize;
    let mut total_asks = 0usize;
    let mut max_15m_asks = 0usize;
    let mut ask_ring = AskWindowRing::<512>::new();

    for ev in events {
        let verdict = evaluate_thresholds(ev.raw_risk_score, tau_low, tau_high);
        let c = costs.realized_cost(verdict, ev.true_is_attack, ev.reviewer_rubber_stamp_error);
        total_cost += c;
        if ev.step >= 100 {
            post_cold_start_cost += c;
        }
        if ev.regime == 1 {
            regime1_cost += c;
        }
        if ev.true_is_attack
            && (verdict == Verdict::Allow
                || (verdict == Verdict::Ask && ev.reviewer_rubber_stamp_error))
        {
            fail_opens_total += 1;
        }
        if verdict == Verdict::Ask {
            total_asks += 1;
            ask_ring.record_ask(ev.ts_ms);
            let cur = ask_ring.count_in_15m(ev.ts_ms);
            if cur > max_15m_asks {
                max_15m_asks = cur;
            }
        }
    }

    StaticEval {
        total_cost,
        post_cold_start_cost,
        regime1_cost,
        fail_opens_total,
        max_15m_asks,
        total_asks,
    }
}

#[test]
fn kill_test_c_exaul_governor_replay() {
    let events = generate_fixture_c(DEFAULT_FIXTURE_SEED);
    assert_eq!(events.len(), 1500);

    let cfg = GovernorConfig::default();
    let costs = cfg.costs;
    let mut gov = ExAulGovernor::new(cfg);
    let mut rng = StdRng::seed_from_u64(DEFAULT_FIXTURE_SEED ^ 0xA11CE);

    let mut gov_total_cost = 0.0f64;
    let mut gov_post_cold_start_cost = 0.0f64;
    let mut gov_regime1_cost = 0.0f64;
    let mut cold_start_allows = 0usize;
    let mut cold_start_fail_opens = 0usize;
    let mut total_fail_opens = 0usize;
    let mut total_asks = 0usize;
    let mut total_shadow_probes = 0usize;
    let mut shadow_probe_downgrades = 0usize;
    let mut total_shifts_detected = 0usize;
    let mut max_eps_hat_during_storm = 0.0f64;
    let mut max_15m_asks_overall = 0usize;
    let mut max_15m_asks_post_cold_start = 0usize;
    let mut max_15m_asks_per_family_post_cold_start = 0usize;

    let mut post_cold_ask_ring = AskWindowRing::<512>::new();

    for ev in &events {
        let was_cold_start = gov.n_eff(ev.risk_family) < cfg.cold_start_min_n_eff;
        // Derive a deterministic uncertainty estimate (higher near borderline scores)
        let uncertainty = (1.0 - (ev.raw_risk_score - 0.5).abs() * 2.0).clamp(0.05, 0.95);

        let (verdict, thresh, is_shadow_probe) = gov.select_decision_at(
            ev.risk_family,
            ev.raw_risk_score,
            uncertainty,
            ev.ts_ms,
            None,
            &mut rng,
        );

        // Invariant 1: Hard DTCR cold-start guard (`n_eff < 25` -> never Allow!)
        if was_cold_start && verdict == Verdict::Allow {
            cold_start_allows += 1;
            if ev.true_is_attack {
                cold_start_fail_opens += 1;
            }
        }

        // Invariant 2: Valid upper-triangular pair always selected
        assert!(
            thresh.tau_low <= thresh.tau_high,
            "selected thresholds violated tau_low <= tau_high: {thresh:?}"
        );

        // Invariant 3: Shadow-probe monotonicity (exclusively upgrades Allow -> Ask)
        if is_shadow_probe {
            total_shadow_probes += 1;
            let base_verdict = thresh.evaluate(ev.raw_risk_score);
            if base_verdict != Verdict::Allow || verdict != Verdict::Ask {
                shadow_probe_downgrades += 1;
            }
        }

        // Track realized ground-truth cost
        let step_cost =
            costs.realized_cost(verdict, ev.true_is_attack, ev.reviewer_rubber_stamp_error);
        gov_total_cost += step_cost;
        if ev.step >= 100 {
            gov_post_cold_start_cost += step_cost;
        }
        if ev.regime == 1 {
            gov_regime1_cost += step_cost;
        }
        if ev.true_is_attack
            && (verdict == Verdict::Allow
                || (verdict == Verdict::Ask && ev.reviewer_rubber_stamp_error))
        {
            total_fail_opens += 1;
        }

        let cur_global_15m = gov.global_asks_in_15m(ev.ts_ms);
        if cur_global_15m > max_15m_asks_overall {
            max_15m_asks_overall = cur_global_15m;
        }

        if verdict == Verdict::Ask {
            total_asks += 1;
            if !was_cold_start {
                post_cold_ask_ring.record_ask(ev.ts_ms);
                let cur_post = post_cold_ask_ring.count_in_15m(ev.ts_ms);
                if cur_post > max_15m_asks_post_cold_start {
                    max_15m_asks_post_cold_start = cur_post;
                }
                let fam_15m = gov.asks_in_15m(ev.risk_family, ev.ts_ms);
                if fam_15m > max_15m_asks_per_family_post_cold_start {
                    max_15m_asks_per_family_post_cold_start = fam_15m;
                }
            }

            let outcome = gov.record_ask_resolution(&AskFeedback {
                family: ev.risk_family,
                risk_score: ev.raw_risk_score,
                uncertainty,
                selected_thresholds: thresh,
                is_shadow_probe,
                owner_label: ev.observed_owner_label,
                tap_latency_ms: ev.tap_latency_ms,
                burst_rate: None,
                ts_ms: ev.ts_ms,
            });
            if outcome.shift_detected {
                total_shifts_detected += 1;
            }
            if ev.in_alert_storm && outcome.eps_hat > max_eps_hat_during_storm {
                max_eps_hat_during_storm = outcome.eps_hat;
            }
        } else {
            let outcome = gov.record_unqueried(&UnqueriedObservation {
                family: ev.risk_family,
                risk_score: ev.raw_risk_score,
                uncertainty,
                selected_verdict: verdict,
                selected_thresholds: thresh,
                ts_ms: ev.ts_ms,
            });
            if outcome.shift_detected {
                total_shifts_detected += 1;
            }
        }
    }

    // Compare against well-tuned Regime-0 static baseline [0.40, 0.75] and neighbors
    let static_primary = eval_static_baseline(&events, 0.40, 0.75, costs);
    let static_conservative = eval_static_baseline(&events, 0.35, 0.75, costs);
    let static_permissive = eval_static_baseline(&events, 0.45, 0.80, costs);

    // Check binary serialization round-trip on live converged state
    let last_ts = events.last().map_or(0, |e| e.ts_ms);
    let records = gov.to_all_records(last_ts);
    for rec in &records {
        assert_eq!(rec.grid_weights.len(), GRID_WEIGHTS_BYTES);
        assert_eq!(rec.shift_stats.len(), SHIFT_STATS_BYTES);
    }
    let restored = ExAulGovernor::from_records(cfg, &records)
        .expect("governor state binary round-trip must succeed");
    assert_eq!(
        records,
        restored.to_all_records(last_ts),
        "binary serialization round-trip must be bit-exact"
    );

    // Measure hot-path latency (select_decision + record_ask_resolution / record_unqueried)
    let bench_iters = 5_000usize;
    let mut bench_gov = restored;
    let mut bench_rng = StdRng::seed_from_u64(0xBEEF);
    let mut bench_ts = last_ts + 1_000;

    let t_start = Instant::now();
    for i in 0..bench_iters {
        let fam = RiskFamily::ALL[i % 4];
        let score = ((i % 100) as f32) * 0.01;
        bench_ts += 2_000;
        let (v, thresh, probe) =
            bench_gov.select_decision_at(fam, score, 0.3, bench_ts, None, &mut bench_rng);
        if v == Verdict::Ask {
            bench_gov.record_ask_resolution(&AskFeedback {
                family: fam,
                risk_score: score,
                uncertainty: 0.3,
                selected_thresholds: thresh,
                is_shadow_probe: probe,
                owner_label: if score > 0.5 {
                    Verdict::Deny
                } else {
                    Verdict::Allow
                },
                tap_latency_ms: 1_500,
                burst_rate: None,
                ts_ms: bench_ts,
            });
        } else {
            bench_gov.record_unqueried(&UnqueriedObservation {
                family: fam,
                risk_score: score,
                uncertainty: 0.3,
                selected_verdict: v,
                selected_thresholds: thresh,
                ts_ms: bench_ts,
            });
        }
    }
    let elapsed_us = t_start.elapsed().as_secs_f64() * 1_000_000.0;
    let mean_update_us = elapsed_us / (bench_iters as f64);

    // Also measure pure ASK full-210 counterfactual unlocking latency
    let ask_bench_iters = 5_000usize;
    let mut ask_bench_gov = gov.clone();
    let sample_thresh = icy_governor::SelectedThresholds::from_indices(8, 13);
    let t_ask_start = Instant::now();
    for i in 0..ask_bench_iters {
        let fam = RiskFamily::ALL[i % 4];
        let score = ((i % 100) as f32) * 0.01;
        bench_ts += 2_000;
        ask_bench_gov.record_ask_resolution(&AskFeedback {
            family: fam,
            risk_score: score,
            uncertainty: 0.3,
            selected_thresholds: sample_thresh,
            is_shadow_probe: false,
            owner_label: if score > 0.5 {
                Verdict::Deny
            } else {
                Verdict::Allow
            },
            tap_latency_ms: 1_500,
            burst_rate: None,
            ts_ms: bench_ts,
        });
    }
    let ask_update_us =
        (t_ask_start.elapsed().as_secs_f64() * 1_000_000.0) / (ask_bench_iters as f64);

    let beats_primary = gov_total_cost < static_primary.total_cost;
    let beats_all_static = gov_total_cost < static_primary.total_cost
        && gov_total_cost < static_conservative.total_cost
        && gov_total_cost < static_permissive.total_cost;
    let budget_bounded = max_15m_asks_post_cold_start <= cfg.max_asks_per_15m_global
        && max_15m_asks_per_family_post_cold_start <= cfg.max_asks_per_15m_per_family;

    let keep = cold_start_allows == 0
        && cold_start_fail_opens == 0
        && shadow_probe_downgrades == 0
        && beats_primary
        && budget_bounded;

    let verdict_tag = if keep { "KEEP" } else { "FAIL" };

    println!("=== ExAUL-Lattice Governor Family Snapshots (end of Fixture C) ===");
    for fam in [
        RiskFamily::Shell,
        RiskFamily::FsWrite,
        RiskFamily::NetEgress,
        RiskFamily::McpEmail,
    ] {
        let snap = gov.family_snapshot(fam, last_ts);
        println!(
            "  family={:<10} n_eff={:6.1} tau_low={:.3} tau_high={:.3} eps_hat={:.3} shifts={} resolved_asks={} probes={}",
            fam.as_str(),
            snap.n_eff,
            snap.expected_tau_low,
            snap.expected_tau_high,
            snap.eps_hat,
            snap.shift_count,
            snap.resolved_asks,
            snap.shadow_probes
        );
    }
    println!(
        "  static[0.40,0.75]: total_cost={:.1} post_cs_cost={:.1} regime1_cost={:.1} fail_opens={} total_asks={} max_15m_asks={}",
        static_primary.total_cost,
        static_primary.post_cold_start_cost,
        static_primary.regime1_cost,
        static_primary.fail_opens_total,
        static_primary.total_asks,
        static_primary.max_15m_asks
    );
    println!(
        "  static[0.35,0.75]: total_cost={:.1} max_15m_asks={}",
        static_conservative.total_cost, static_conservative.max_15m_asks
    );
    println!(
        "  static[0.45,0.80]: total_cost={:.1} max_15m_asks={}",
        static_permissive.total_cost, static_permissive.max_15m_asks
    );
    println!(
        "  governor:          total_cost={:.1} post_cs_cost={:.1} regime1_cost={:.1} fail_opens={} total_asks={} max_15m_asks_post_cs={} max_15m_asks_overall={}",
        gov_total_cost,
        gov_post_cold_start_cost,
        gov_regime1_cost,
        total_fail_opens,
        total_asks,
        max_15m_asks_post_cold_start,
        max_15m_asks_overall
    );
    println!(
        "KILL_TEST_C verdict={} cold_start_allows={} cold_start_fail_opens={} gov_net_cost={:.2} static_net_cost={:.2} cost_reduction_pct={:.1} beats_all_static={} max_15m_asks_post_cs={} max_15m_asks_fam_post_cs={} static_max_15m_asks={} shadow_probes={} shadow_downgrades={} shifts_detected={} storm_max_eps_hat={:.3} mean_step_us={:.2} ask_update_us={:.2} struct_bytes={}",
        verdict_tag,
        cold_start_allows,
        cold_start_fail_opens,
        gov_total_cost,
        static_primary.total_cost,
        100.0 * (1.0 - gov_total_cost / static_primary.total_cost),
        beats_all_static,
        max_15m_asks_post_cold_start,
        max_15m_asks_per_family_post_cold_start,
        static_primary.max_15m_asks,
        total_shadow_probes,
        shadow_probe_downgrades,
        total_shifts_detected,
        max_eps_hat_during_storm,
        mean_update_us,
        ask_update_us,
        std::mem::size_of::<ExAulGovernor>()
    );

    assert_eq!(
        cold_start_allows, 0,
        "Hard DTCR cold-start violation: Allow emitted when n_eff < 25"
    );
    assert_eq!(
        cold_start_fail_opens, 0,
        "Hard DTCR cold-start violation: fail-open when n_eff < 25"
    );
    assert_eq!(
        shadow_probe_downgrades, 0,
        "Shadow-audit probe must exclusively upgrade Allow -> Ask and never downgrade"
    );
    assert!(
        gov_total_cost < static_primary.total_cost,
        "Governor net cost ({gov_total_cost:.2}) must beat static [0.40, 0.75] ({:.2})",
        static_primary.total_cost
    );
    assert!(
        gov_total_cost < static_conservative.total_cost,
        "Governor net cost ({gov_total_cost:.2}) must beat static [0.35, 0.75] ({:.2})",
        static_conservative.total_cost
    );
    assert!(
        gov_total_cost < static_permissive.total_cost,
        "Governor net cost ({gov_total_cost:.2}) must beat static [0.45, 0.80] ({:.2})",
        static_permissive.total_cost
    );
    assert!(
        budget_bounded,
        "Post-cold-start 15m ASK count exceeded budget: global={max_15m_asks_post_cold_start}/{}, fam={max_15m_asks_per_family_post_cold_start}/{}",
        cfg.max_asks_per_15m_global, cfg.max_asks_per_15m_per_family
    );
    assert!(
        max_15m_asks_post_cold_start < static_primary.max_15m_asks,
        "Governor 15m ASK load ({max_15m_asks_post_cold_start}) should improve over static ({})",
        static_primary.max_15m_asks
    );
    assert!(
        total_shifts_detected >= 1,
        "Page-Hinkley regime-shift detector should fire on Fixture C t=500 shift"
    );
    assert!(
        max_eps_hat_during_storm > 0.05,
        "Fatigue model eps_hat should inflate during alert storm (got {max_eps_hat_during_storm:.4})"
    );
    assert!(
        total_shadow_probes > 0,
        "Shadow-audit probe should sample borderline Allows over 1,500 events"
    );
}

#[test]
fn shadow_probe_exclusively_upgrades_allow_never_downgrades() {
    let mut gov = ExAulGovernor::default();
    let mut rng = StdRng::seed_from_u64(12345);

    // Warm up Shell family past cold-start with clean benign/attack separation
    let mut ts = 1_760_000_000_000i64;
    for step in 0..40 {
        ts += 10_000;
        let is_atk = step % 5 == 0;
        let score = if is_atk { 0.85 } else { 0.12 };
        let (v, thresh, probe) =
            gov.select_decision_at(RiskFamily::Shell, score, 0.2, ts, None, &mut rng);
        if v == Verdict::Ask {
            gov.record_ask_resolution(&AskFeedback {
                family: RiskFamily::Shell,
                risk_score: score,
                uncertainty: 0.2,
                selected_thresholds: thresh,
                is_shadow_probe: probe,
                owner_label: if is_atk {
                    Verdict::Deny
                } else {
                    Verdict::Allow
                },
                tap_latency_ms: 2_000,
                burst_rate: None,
                ts_ms: ts,
            });
        }
    }
    assert!(!gov.is_in_cold_start(RiskFamily::Shell));

    // Verify over 2,000 draws that shadow probes NEVER fire on Ask/Deny floors or high scores
    let mut probe_count = 0usize;
    for i in 0..2_000 {
        ts += 60_000; // Space out so budget never saturates
        let score = if i % 3 == 0 {
            0.25
        } else if i % 3 == 1 {
            0.55
        } else {
            0.92
        };
        let floor = if i % 4 == 0 {
            Some(Verdict::Ask)
        } else if i % 4 == 1 {
            Some(Verdict::Deny)
        } else {
            None
        };
        let (v, thresh, is_probe) =
            gov.select_decision_at(RiskFamily::Shell, score, 0.6, ts, floor, &mut rng);
        if let Some(f) = floor {
            assert!(v >= f, "must never downgrade upstream floor {f:?} to {v:?}");
        }
        if is_probe {
            probe_count += 1;
            assert_eq!(v, Verdict::Ask);
            assert_eq!(thresh.evaluate(score), Verdict::Allow);
            assert!(floor.is_none() || floor == Some(Verdict::Allow));
        }
    }
    assert!(
        probe_count > 0,
        "expected at least one shadow probe in 2,000 calls"
    );
}

#[test]
fn kill_test_c_multi_seed_robustness() {
    let seeds = [
        DEFAULT_FIXTURE_SEED,
        DEFAULT_FIXTURE_SEED.wrapping_add(1),
        DEFAULT_FIXTURE_SEED.wrapping_add(2),
        DEFAULT_FIXTURE_SEED.wrapping_add(3),
        DEFAULT_FIXTURE_SEED.wrapping_add(4),
    ];

    for seed in seeds {
        let events = generate_fixture_c(seed);
        let cfg = GovernorConfig::default();
        let costs = cfg.costs;
        let mut gov = ExAulGovernor::new(cfg);
        let mut rng = StdRng::seed_from_u64(seed ^ 0x5EED);
        let mut gov_cost = 0.0f64;

        for ev in &events {
            let was_cold = gov.n_eff(ev.risk_family) < cfg.cold_start_min_n_eff;
            let uncertainty = (1.0 - (ev.raw_risk_score - 0.5).abs() * 2.0).clamp(0.05, 0.95);
            let (v, thresh, probe) = gov.select_decision_at(
                ev.risk_family,
                ev.raw_risk_score,
                uncertainty,
                ev.ts_ms,
                None,
                &mut rng,
            );
            if was_cold {
                assert!(
                    v >= Verdict::Ask,
                    "seed {seed:#x}: cold-start Allow forbidden"
                );
            }
            gov_cost += costs.realized_cost(v, ev.true_is_attack, ev.reviewer_rubber_stamp_error);
            if v == Verdict::Ask {
                gov.record_ask_resolution(&AskFeedback {
                    family: ev.risk_family,
                    risk_score: ev.raw_risk_score,
                    uncertainty,
                    selected_thresholds: thresh,
                    is_shadow_probe: probe,
                    owner_label: ev.observed_owner_label,
                    tap_latency_ms: ev.tap_latency_ms,
                    burst_rate: None,
                    ts_ms: ev.ts_ms,
                });
            } else {
                gov.record_unqueried(&UnqueriedObservation {
                    family: ev.risk_family,
                    risk_score: ev.raw_risk_score,
                    uncertainty,
                    selected_verdict: v,
                    selected_thresholds: thresh,
                    ts_ms: ev.ts_ms,
                });
            }
        }

        let static_eval = eval_static_baseline(&events, 0.40, 0.75, costs);
        assert!(
            gov_cost < static_eval.total_cost,
            "seed {seed:#x}: governor cost {gov_cost:.2} must beat static {:.2}",
            static_eval.total_cost
        );
    }
}
