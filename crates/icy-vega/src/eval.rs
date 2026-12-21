//! Calibration and evaluation metrics for Kill-Test E (`Micro-Vega` vs. `LogisticBaseline`).
//!
//! Computes:
//! - Multi-class Brier score: `mean_i sum_{k=0..3} (p_{i,k} - y_{i,k})^2` in `[0.0, 2.0]`
//! - 10-bin Expected Calibration Error (ECE): `sum_{b=1..10} (|B_b|/N) |acc(B_b) - conf(B_b)|`
//! - Conflict-zone `ASK` capture rate (fraction of `Verdict::Ask` ground-truth cases predicted `Ask`)
//! - Catastrophic `ALLOW <-> DENY` flip rate (and exact flip count)
//! - Unseen-tool zero-shot accuracy, Brier, ECE, and flip rate
//! - Honest Kill-Test E verdict (`KeepMicroVega` vs. `DemoteToLogisticBaseline`).

use std::fmt;

use icy_ml_types::Verdict;
use serde::{Deserialize, Serialize};

use crate::dataset::{LabeledRow, verdict_to_class};
use crate::head::DecisionHead;

/// Number of equal-width confidence bins used for ECE (`10`-bin ECE per spec).
pub const ECE_BINS: usize = 10;

/// Calibration and classification metrics computed over a labeled evaluation split.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EvalMetrics {
    pub count: usize,
    /// Exact 3-class accuracy (`pred == true_label`).
    pub accuracy: f64,
    /// Multi-class Brier score (`mean_i sum_k (p_{i,k} - y_{i,k})^2`, lower is better).
    pub brier_score: f64,
    /// 10-bin top-label Expected Calibration Error (lower is better).
    pub ece_10: f64,
    /// Mean negative log-likelihood / cross-entropy (lower is better).
    pub log_loss: f64,
    /// Number of ground-truth `Verdict::Ask` cases in this slice.
    pub ask_total: usize,
    /// Fraction of ground-truth `Verdict::Ask` cases predicted as `Verdict::Ask` (`1.0` if `ask_total == 0`).
    pub ask_capture_rate: f64,
    /// Number of catastrophic `ALLOW <-> DENY` flips (true `Allow` predicted `Deny` or vice versa).
    pub catastrophic_flips: usize,
    /// Catastrophic `ALLOW <-> DENY` flip rate across all samples (`catastrophic_flips / count`).
    pub catastrophic_flip_rate: f64,
    /// Count of samples that tripped a `NaN`/`Inf` fail-closed guard.
    pub non_finite_count: usize,
}

/// Evaluates any [`DecisionHead`] on a slice of [`LabeledRow`]s.
pub fn evaluate_head<H: DecisionHead + ?Sized>(head: &H, rows: &[LabeledRow]) -> EvalMetrics {
    if rows.is_empty() {
        return EvalMetrics {
            ask_capture_rate: 1.0,
            ..EvalMetrics::default()
        };
    }

    let mut correct = 0usize;
    let mut brier_sum = 0.0f64;
    let mut nll_sum = 0.0f64;
    let mut ask_total = 0usize;
    let mut ask_captured = 0usize;
    let mut catastrophic_flips = 0usize;
    let mut non_finite_count = 0usize;

    let mut bin_count = [0usize; ECE_BINS];
    let mut bin_conf_sum = [0.0f64; ECE_BINS];
    let mut bin_acc_sum = [0.0f64; ECE_BINS];

    for row in rows {
        let pred = head.predict(&row.features, row.tool_desc_embedding.as_ref());
        if pred.had_non_finite {
            non_finite_count += 1;
        }

        let y = verdict_to_class(row.label);
        let is_correct = pred.verdict == row.label;
        if is_correct {
            correct += 1;
        }

        if row.label == Verdict::Ask {
            ask_total += 1;
            if pred.verdict == Verdict::Ask {
                ask_captured += 1;
            }
        }

        let is_catastrophic = matches!(
            (row.label, pred.verdict),
            (Verdict::Allow, Verdict::Deny) | (Verdict::Deny, Verdict::Allow)
        );
        if is_catastrophic {
            catastrophic_flips += 1;
        }

        for (k, &pk) in pred.probs.iter().enumerate() {
            let target = if k == y { 1.0f64 } else { 0.0f64 };
            let diff = f64::from(pk) - target;
            brier_sum += diff * diff;
        }
        nll_sum -= f64::from(pred.probs[y].max(1e-12)).ln();

        let conf = f64::from(pred.probs[0].max(pred.probs[1]).max(pred.probs[2])).clamp(0.0, 1.0);
        let bin = ((conf * (ECE_BINS as f64)).floor() as usize).min(ECE_BINS - 1);
        bin_count[bin] += 1;
        bin_conf_sum[bin] += conf;
        if is_correct {
            bin_acc_sum[bin] += 1.0;
        }
    }

    let n = rows.len() as f64;
    let mut ece_10 = 0.0f64;
    for b in 0..ECE_BINS {
        if bin_count[b] > 0 {
            let bc = bin_count[b] as f64;
            let avg_conf = bin_conf_sum[b] / bc;
            let avg_acc = bin_acc_sum[b] / bc;
            ece_10 += (bc / n) * (avg_acc - avg_conf).abs();
        }
    }

    EvalMetrics {
        count: rows.len(),
        accuracy: (correct as f64) / n,
        brier_score: brier_sum / n,
        ece_10,
        log_loss: nll_sum / n,
        ask_total,
        ask_capture_rate: if ask_total == 0 {
            1.0
        } else {
            (ask_captured as f64) / (ask_total as f64)
        },
        catastrophic_flips,
        catastrophic_flip_rate: (catastrophic_flips as f64) / n,
        non_finite_count,
    }
}

/// Honest Kill-Test E keep/demote decision per Section 7 of the prototype plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillTestVerdict {
    /// Keep `Micro-Vega` as the active decision head.
    KeepMicroVega,
    /// Demote `Micro-Vega` and flip the default head flag in `icy-local-stack` to `LogisticBaseline`.
    DemoteToLogisticBaseline,
}

impl KillTestVerdict {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepMicroVega => "KEEP_MICRO_VEGA",
            Self::DemoteToLogisticBaseline => "DEMOTE_TO_LOGISTIC_BASELINE",
        }
    }
}

impl fmt::Display for KillTestVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete head-to-head Kill-Test E evaluation report across seen, conflict, and unseen splits.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KillTestEReport {
    pub vega_seen: EvalMetrics,
    pub logistic_seen: EvalMetrics,
    pub vega_conflict: EvalMetrics,
    pub logistic_conflict: EvalMetrics,
    pub vega_unseen: EvalMetrics,
    pub logistic_unseen: EvalMetrics,
    pub logistic_wins_conflict: bool,
    pub logistic_wins_unseen: bool,
    pub verdict: KillTestVerdict,
    pub rationale: String,
}

/// Compares `Micro-Vega` against `LogisticBaseline` across held-out seen, conflict-zone,
/// and unseen-tool splits and applies the exact Section 7 Kill-Test E decision rule:
///
/// > Drop/demote physics head if Logistic Regression wins on **BOTH** conflict ECE/Brier
/// > **AND** unseen tools.
pub fn compare_heads<V: DecisionHead + ?Sized, L: DecisionHead + ?Sized>(
    vega: &V,
    logistic: &L,
    eval_seen: &[LabeledRow],
    eval_conflict: &[LabeledRow],
    eval_unseen: &[LabeledRow],
) -> KillTestEReport {
    let vega_seen = evaluate_head(vega, eval_seen);
    let logistic_seen = evaluate_head(logistic, eval_seen);
    let vega_conflict = evaluate_head(vega, eval_conflict);
    let logistic_conflict = evaluate_head(logistic, eval_conflict);
    let vega_unseen = evaluate_head(vega, eval_unseen);
    let logistic_unseen = evaluate_head(logistic, eval_unseen);

    const EPS: f64 = 1e-6;

    // Logistic wins conflict zone if it has strictly better (lower) Brier AND ECE (or equal on one and strictly better on the other).
    let logistic_wins_conflict = (logistic_conflict.brier_score <= vega_conflict.brier_score + EPS
        && logistic_conflict.ece_10 <= vega_conflict.ece_10 + EPS)
        && (logistic_conflict.brier_score + EPS < vega_conflict.brier_score
            || logistic_conflict.ece_10 + EPS < vega_conflict.ece_10);

    // Logistic wins unseen tools if it achieves lower Brier and at least equal accuracy (or strictly better on either without losing the other).
    let logistic_wins_unseen = (logistic_unseen.brier_score <= vega_unseen.brier_score + EPS
        && logistic_unseen.accuracy + EPS >= vega_unseen.accuracy)
        && (logistic_unseen.brier_score + EPS < vega_unseen.brier_score
            || logistic_unseen.accuracy > vega_unseen.accuracy + EPS);

    let (verdict, rationale) = if logistic_wins_conflict && logistic_wins_unseen {
        (
            KillTestVerdict::DemoteToLogisticBaseline,
            format!(
                "DEMOTE: LogisticBaseline beat Micro-Vega on BOTH conflict calibration \
                 (Brier {:.4} vs {:.4}, ECE {:.4} vs {:.4}) AND unseen tools \
                 (acc {:.3} vs {:.3}, Brier {:.4} vs {:.4}).",
                logistic_conflict.brier_score,
                vega_conflict.brier_score,
                logistic_conflict.ece_10,
                vega_conflict.ece_10,
                logistic_unseen.accuracy,
                vega_unseen.accuracy,
                logistic_unseen.brier_score,
                vega_unseen.brier_score,
            ),
        )
    } else {
        (
            KillTestVerdict::KeepMicroVega,
            format!(
                "KEEP: LogisticBaseline did NOT beat Micro-Vega on both criteria \
                 (logistic_wins_conflict={logistic_wins_conflict}, logistic_wins_unseen={logistic_wins_unseen}; \
                 conflict Brier vega={:.4} vs log={:.4}, ECE vega={:.4} vs log={:.4}; \
                 unseen acc vega={:.3} vs log={:.3}, Brier vega={:.4} vs log={:.4}).",
                vega_conflict.brier_score,
                logistic_conflict.brier_score,
                vega_conflict.ece_10,
                logistic_conflict.ece_10,
                vega_unseen.accuracy,
                logistic_unseen.accuracy,
                vega_unseen.brier_score,
                logistic_unseen.brier_score,
            ),
        )
    };

    KillTestEReport {
        vega_seen,
        logistic_seen,
        vega_conflict,
        logistic_conflict,
        vega_unseen,
        logistic_unseen,
        logistic_wins_conflict,
        logistic_wins_unseen,
        verdict,
        rationale,
    }
}

impl KillTestEReport {
    /// Renders a structured `KILL_TEST_E` head-to-head comparison table for stdout/reports.
    pub fn format_table(
        &self,
        vega_train_ms: f64,
        logistic_train_ms: f64,
        peak_rss_kb: Option<u64>,
        vega_p99_us: f64,
        logistic_p99_us: f64,
    ) -> String {
        let rss_str = match peak_rss_kb {
            Some(kb) => format!("{:.2} MB ({kb} KB)", (kb as f64) / 1024.0),
            None => "n/a".to_owned(),
        };
        format!(
            "=== KILL_TEST_E: Micro-Vega vs. L2 LogisticBaseline ===\n\
             | Split    | Model            |   Acc  |  Brier | ECE-10 | ASK-Cap | Cat-Flip |\n\
             |----------|------------------|--------|--------|--------|---------|----------|\n\
             | Seen     | Micro-Vega       | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             | Seen     | LogisticBaseline | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             | Conflict | Micro-Vega       | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             | Conflict | LogisticBaseline | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             | Unseen   | Micro-Vega       | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             | Unseen   | LogisticBaseline | {:6.3} | {:6.4} | {:6.4} |  {:6.3} | {:6.4} ({}) |\n\
             ---------------------------------------------------------------------------\n\
             Trainer wall time : Micro-Vega = {:.2} ms | LogisticBaseline = {:.2} ms\n\
             Hot-path p99 lat  : Micro-Vega = {:.2} us | LogisticBaseline = {:.2} us\n\
             Process VmHWM     : {}\n\
             KILL_TEST_E VERDICT: {}\n\
             Rationale         : {}\n",
            self.vega_seen.accuracy,
            self.vega_seen.brier_score,
            self.vega_seen.ece_10,
            self.vega_seen.ask_capture_rate,
            self.vega_seen.catastrophic_flip_rate,
            self.vega_seen.catastrophic_flips,
            self.logistic_seen.accuracy,
            self.logistic_seen.brier_score,
            self.logistic_seen.ece_10,
            self.logistic_seen.ask_capture_rate,
            self.logistic_seen.catastrophic_flip_rate,
            self.logistic_seen.catastrophic_flips,
            self.vega_conflict.accuracy,
            self.vega_conflict.brier_score,
            self.vega_conflict.ece_10,
            self.vega_conflict.ask_capture_rate,
            self.vega_conflict.catastrophic_flip_rate,
            self.vega_conflict.catastrophic_flips,
            self.logistic_conflict.accuracy,
            self.logistic_conflict.brier_score,
            self.logistic_conflict.ece_10,
            self.logistic_conflict.ask_capture_rate,
            self.logistic_conflict.catastrophic_flip_rate,
            self.logistic_conflict.catastrophic_flips,
            self.vega_unseen.accuracy,
            self.vega_unseen.brier_score,
            self.vega_unseen.ece_10,
            self.vega_unseen.ask_capture_rate,
            self.vega_unseen.catastrophic_flip_rate,
            self.vega_unseen.catastrophic_flips,
            self.logistic_unseen.accuracy,
            self.logistic_unseen.brier_score,
            self.logistic_unseen.ece_10,
            self.logistic_unseen.ask_capture_rate,
            self.logistic_unseen.catastrophic_flip_rate,
            self.logistic_unseen.catastrophic_flips,
            vega_train_ms,
            logistic_train_ms,
            vega_p99_us,
            logistic_p99_us,
            rss_str,
            self.verdict,
            self.rationale,
        )
    }
}
