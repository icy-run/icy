#![forbid(unsafe_code)]

//! Method 2: `ExAUL`-Lattice Bandit Threshold Governor (`crates/icy-governor`).
//!
//! Learns per-`RiskFamily` discrete `20 x 20` upper-triangular thresholds
//! `H = {(tau_low, tau_high) | tau_low <= tau_high}` under `icy`'s monotone verdict lattice
//! (`Allow < Ask < Deny`) and asymmetric cost matrix `(C_FN, C_FP, C_deny_FP)`:
//!
//! - **Hard `DTCR` Cold-Start Guard:** For `n_eff < 25`, never returns `Verdict::Allow`
//!   (always forces at least `Verdict::Ask`).
//! - **Monotone Partial-Feedback Threshold Unlocking + Exp3-IX:** Every `ASK` resolution
//!   computes exact fatigue-adjusted counterfactual losses across all `210` valid pairs;
//!   unqueried steps apply conservative Exp3-IX / Fixed-Share updates without fabricating labels.
//! - **Reviewer Fatigue Model:** Tracks live rubber-stamp rate `eps_hat`, inflating exponentially
//!   when `tap_latency_ms < 800` or burst rate spikes.
//! - **Randomized Shadow-Audit Probe:** `gamma_t in [0.005, 0.02]` exclusively upgrades
//!   borderline `ALLOW -> ASK` (never downgrades `ASK` or `DENY`).
//! - **Regime-Shift Detection & Persistence:** Lightweight per-family Page-Hinkley detector
//!   with exact binary round-trip matching [`icy_ml_types::GovernorStateRecord`].

pub mod budget;
pub mod cost;
pub mod governor;
pub mod grid;
pub mod shift;

pub use budget::{AskWindowRing, BUDGET_WINDOW_MS, BURST_WINDOW_MS};
pub use cost::{
    CostMatrix, EPS_HAT_MAX, EPS_HAT_MIN, FAST_TAP_LATENCY_MS, counterfactual_loss,
    instantaneous_rubber_stamp_hazard, observation_reliability, update_eps_hat,
};
pub use governor::{
    AskFeedback, DEFAULT_COLD_START_MIN_N_EFF, ExAulGovernor, FamilySnapshot, GRID_WEIGHTS_BYTES,
    GovernorConfig, SHADOW_PROBE_MAX_GAMMA, SHADOW_PROBE_MIN_GAMMA, UnqueriedObservation,
    UpdateOutcome,
};
pub use grid::{
    GRID_DIM, GRID_SIZE, SelectedThresholds, THRESHOLD_LEVELS, VALID_PAIR_COUNT, VALID_PAIRS,
    evaluate_thresholds, grid_index, is_valid_pair, prior_log_weight,
};
pub use shift::{
    OneSidedPageHinkley, RegimeShiftDetector, SHIFT_STATS_BYTES, SHIFT_STATS_MAGIC,
    ShiftDetectorConfig, TwoSidedPageHinkley,
};

use thiserror::Error;

/// Errors returned by governor persistence and state validation helpers.
#[derive(Debug, Error)]
pub enum GovernorError {
    #[error("invalid {field} byte length: expected {expected}, got {actual}")]
    InvalidBlobLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("corrupt governor state: {0}")]
    CorruptState(String),

    #[error("sqlite persistence error: {0}")]
    Sqlx(#[from] sqlx::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use icy_ml_types::{LOCAL_ML_SCHEMA_SQL, RiskFamily, Verdict};
    use proptest::prelude::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn memory_footprint_is_strictly_under_200kb() {
        let size = std::mem::size_of::<ExAulGovernor>();
        assert!(
            size < 200 * 1024,
            "ExAulGovernor size {size} B must stay strictly under 200 KB"
        );
        // Exact grid weights payload across all 8 risk families: 8 * 400 * 8 = 25.6 KB.
        assert_eq!(RiskFamily::COUNT * GRID_WEIGHTS_BYTES, 25_600);
    }

    #[test]
    fn cold_start_guard_and_nan_never_fail_open() {
        let mut gov = ExAulGovernor::default();
        let mut rng = StdRng::seed_from_u64(42);

        for family in RiskFamily::ALL {
            assert!(gov.is_in_cold_start(family));
            for score in [
                0.0f32,
                0.01,
                0.1,
                0.5,
                0.99,
                1.0,
                f32::NAN,
                f32::INFINITY,
                f32::NEG_INFINITY,
            ] {
                let (verdict, thresh, is_probe) = gov.select_decision(family, score, 0.1, &mut rng);
                assert!(
                    verdict >= Verdict::Ask,
                    "cold-start or non-finite score {score} must never return Allow (got {verdict:?})"
                );
                assert!(thresh.tau_low <= thresh.tau_high);
                if !score.is_finite() {
                    assert!(!is_probe);
                }
            }
        }
    }

    #[test]
    fn serialization_and_sqlite_round_trip_is_bit_exact() {
        let mut gov = ExAulGovernor::default();
        let mut rng = StdRng::seed_from_u64(99);

        // Mutate state across several families
        for step in 0..40 {
            let fam = RiskFamily::ALL[step % RiskFamily::COUNT];
            let score = if step % 5 == 0 { 0.82 } else { 0.15 };
            let ts = 1_760_000_000_000 + (step as i64) * 2_000;
            let (verdict, thresh, is_probe) =
                gov.select_decision_at(fam, score, 0.25, ts, None, &mut rng);
            if verdict == Verdict::Ask {
                gov.record_ask_resolution(&AskFeedback {
                    family: fam,
                    risk_score: score,
                    uncertainty: 0.25,
                    selected_thresholds: thresh,
                    is_shadow_probe: is_probe,
                    owner_label: if step % 5 == 0 {
                        Verdict::Deny
                    } else {
                        Verdict::Allow
                    },
                    tap_latency_ms: if step % 3 == 0 { 450 } else { 2_200 },
                    burst_rate: None,
                    ts_ms: ts,
                });
            }
        }

        let updated_at = 1_760_000_999_000;
        let records = gov.to_all_records(updated_at);
        for rec in &records {
            assert_eq!(rec.grid_weights.len(), GRID_WEIGHTS_BYTES);
            assert_eq!(rec.shift_stats.len(), SHIFT_STATS_BYTES);
        }

        let restored = ExAulGovernor::from_records(GovernorConfig::default(), &records)
            .expect("restore from records");
        let records_after = restored.to_all_records(updated_at);
        assert_eq!(records, records_after);

        // Corrupt record must be rejected fail-closed
        let mut corrupt = records[0].clone();
        corrupt.grid_weights.pop();
        assert!(ExAulGovernor::from_records(GovernorConfig::default(), &[corrupt]).is_err());

        let mut bad_neff = records[0].clone();
        bad_neff.n_eff = f64::NAN;
        assert!(ExAulGovernor::from_records(GovernorConfig::default(), &[bad_neff]).is_err());
    }

    #[tokio::test]
    async fn sqlite_governor_state_table_round_trip() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("open memory sqlite");
        sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL)
            .execute(&pool)
            .await
            .expect("apply local_ml.sql");

        let mut gov = ExAulGovernor::default();
        let mut rng = StdRng::seed_from_u64(777);
        for step in 0..35 {
            let ts = 1_760_000_000_000 + step * 3_000;
            let (v, thresh, probe) =
                gov.select_decision_at(RiskFamily::Shell, 0.22, 0.1, ts, None, &mut rng);
            if v == Verdict::Ask {
                gov.record_ask_resolution(&AskFeedback {
                    family: RiskFamily::Shell,
                    risk_score: 0.22,
                    uncertainty: 0.1,
                    selected_thresholds: thresh,
                    is_shadow_probe: probe,
                    owner_label: Verdict::Allow,
                    tap_latency_ms: 1_800,
                    burst_rate: None,
                    ts_ms: ts,
                });
            }
        }

        gov.save_to_sqlite(&pool, 1_760_000_200_000)
            .await
            .expect("save governor_state");
        let loaded = ExAulGovernor::load_from_sqlite(GovernorConfig::default(), &pool)
            .await
            .expect("load governor_state");

        assert_eq!(
            gov.to_all_records(1_760_000_200_000),
            loaded.to_all_records(1_760_000_200_000)
        );
    }

    proptest! {
        #[test]
        fn prop_monotone_floor_and_cold_start_never_violated(
            fam_idx in 0usize..8,
            score in prop::num::f32::ANY,
            unc in prop::num::f32::ANY,
            floor_idx in 0usize..4,
            seed in any::<u64>(),
        ) {
            let family = RiskFamily::ALL[fam_idx];
            let floor = match floor_idx {
                0 => None,
                1 => Some(Verdict::Allow),
                2 => Some(Verdict::Ask),
                _ => Some(Verdict::Deny),
            };
            let mut gov = ExAulGovernor::default();
            let mut rng = StdRng::seed_from_u64(seed);
            let (verdict, thresh, is_probe) =
                gov.select_decision_at(family, score, unc, 1_760_000_000_000, floor, &mut rng);

            prop_assert!(thresh.tau_low <= thresh.tau_high);
            prop_assert!(verdict >= Verdict::Ask, "cold-start must never return Allow");
            if let Some(f) = floor {
                prop_assert!(verdict >= f, "must respect monotone upstream floor");
            }
            if is_probe {
                prop_assert_eq!(verdict, Verdict::Ask);
            }
        }
    }
}
