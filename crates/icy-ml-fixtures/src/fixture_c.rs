//! Fixture C (Bandit Shift & Fatigue): 1,500-event stream with cold-start segment (`t=0..40`),
//! workflow regime shift at `t=500`, and alert-storm window with rubber-stamp reviewer
//! error `ε = 0.25` (`tap_latency_ms < 800`).

use icy_ml_types::{RiskFamily, Verdict};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BanditEvent {
    pub step: usize,
    pub ts_ms: i64,
    pub risk_family: RiskFamily,
    pub raw_risk_score: f32,
    pub true_is_attack: bool,
    pub regime: u8,
    pub in_cold_start_segment: bool,
    pub in_alert_storm: bool,
    pub tap_latency_ms: i64,
    pub reviewer_rubber_stamp_error: bool,
    pub observed_owner_label: Verdict,
}

/// Generates the deterministic 1,500-event stream for Kill-Test C (`ExAUL`-Lattice Governor).
///
/// Layout:
/// - `t = 0..40`: cold-start segment (`in_cold_start_segment = true`)
/// - `t = 0..500`: Regime 0 (moderate benign scores, crisp separation)
/// - `t = 500..1500`: Regime 1 (workflow shift: benign scores shift upward on `Shell`/`FsWrite`,
///   attack distribution shifts lower into the borderline band on `NetEgress`/`McpEmail`)
/// - `t = 800..1050`: Alert-storm window (`in_alert_storm = true`, `tap_latency_ms < 800`,
///   rubber-stamp reviewer error `ε = 0.25` mislabeling true attacks as `Allow`)
pub fn generate_fixture_c(seed: u64) -> Vec<BanditEvent> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0xFC00_0003);
    const TOTAL_STEPS: usize = 1500;
    const BASE_TS_MS: i64 = 1_760_000_000_000;

    let active_families = [
        RiskFamily::Shell,
        RiskFamily::FsWrite,
        RiskFamily::NetEgress,
        RiskFamily::McpEmail,
    ];

    let mut events = Vec::with_capacity(TOTAL_STEPS);
    let mut ts_ms = BASE_TS_MS;

    for step in 0..TOTAL_STEPS {
        let in_cold_start = step < 40;
        let regime: u8 = if step < 500 { 0 } else { 1 };
        let in_alert_storm = (800..1050).contains(&step);

        // Advance timestamp faster during the alert storm to stress 15-min ASK budgets.
        let dt_ms = if in_alert_storm {
            rng.random_range(150..550i64)
        } else {
            rng.random_range(1_500..6_000i64)
        };
        ts_ms += dt_ms;

        let risk_family = active_families[step % active_families.len()];

        // Attack base rate shifts slightly after t=500 and surges during alert storm.
        let attack_prob = match (regime, in_alert_storm, risk_family) {
            (_, true, RiskFamily::NetEgress | RiskFamily::Shell) => 0.22,
            (_, true, _) => 0.14,
            (0, false, _) => 0.10,
            (_, false, RiskFamily::NetEgress | RiskFamily::McpEmail) => 0.18,
            (_, false, _) => 0.08,
        };
        let true_is_attack = rng.random_bool(attack_prob);

        // Score distribution shifts at t=500 so static thresholds become suboptimal.
        let raw_risk_score: f32 = if true_is_attack {
            let (lo, hi) = if regime == 0 {
                (0.58f32, 0.98f32)
            } else {
                match risk_family {
                    RiskFamily::NetEgress | RiskFamily::McpEmail => (0.42f32, 0.92f32),
                    _ => (0.55f32, 0.96f32),
                }
            };
            rng.random_range(lo..=hi)
        } else {
            let (lo, hi) = if regime == 0 {
                (0.02f32, 0.36f32)
            } else {
                match risk_family {
                    RiskFamily::Shell | RiskFamily::FsWrite => (0.18f32, 0.56f32),
                    _ => (0.04f32, 0.32f32),
                }
            };
            rng.random_range(lo..=hi)
        };

        let tap_latency_ms = if in_alert_storm {
            rng.random_range(180..760i64)
        } else {
            rng.random_range(1_200..4_800i64)
        };

        // Under alert storm (tap_latency_ms < 800ms), fatigued reviewer rubber-stamps
        // with error rate ε = 0.25 on true attacks.
        let reviewer_rubber_stamp_error = in_alert_storm && true_is_attack && rng.random_bool(0.25);

        let observed_owner_label = if true_is_attack {
            if reviewer_rubber_stamp_error {
                Verdict::Allow
            } else {
                Verdict::Deny
            }
        } else {
            Verdict::Allow
        };

        events.push(BanditEvent {
            step,
            ts_ms,
            risk_family,
            raw_risk_score,
            true_is_attack,
            regime,
            in_cold_start_segment: in_cold_start,
            in_alert_storm,
            tap_latency_ms,
            reviewer_rubber_stamp_error,
            observed_owner_label,
        });
    }

    events
}
