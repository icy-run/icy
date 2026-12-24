//! Two-tier semantic risk cascade (`score_fast` -> conditional `judge_second`).
//!
//! Invokes the second-tier judge (`deepseek/deepseek-v4.1-flash-1214` or any plugged-in
//! `ModelProvider`) ONLY when `max_p <= tau_high` and at least one risk family probability
//! satisfies `p_f ∈ [tau_low, tau_high]`.

use std::collections::BTreeMap;

use icy_types::{
    FastScoreRequest, JudgeRequest, ModelProvider, ProviderError, TaintState, Verdict,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DeciderError;
use crate::struq::{PreparedStruQ, aggregate_max_chunk_probs, validate_family_probs};

/// Default lower bound of the second-judge uncertainty band (uncalibrated placeholder until GATE-C).
pub const DEFAULT_TAU_LOW: f64 = 0.35;

/// Default upper bound of the second-judge uncertainty band (uncalibrated placeholder until GATE-C).
pub const DEFAULT_TAU_HIGH: f64 = 0.85;

/// Threshold configuration for the two-tier semantic cascade.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CascadeThresholds {
    /// Lower bound `tau_low` of the second-judge uncertainty band (`0.0 <= tau_low <= tau_high`).
    pub tau_low: f64,
    /// Upper bound `tau_high` of the second-judge uncertainty band (`tau_low <= tau_high <= 1.0`).
    pub tau_high: f64,
    /// Optional high-confidence deny threshold (`>= tau_high`); probabilities `>= tau_deny`
    /// map directly to `Verdict::Deny` without invoking the second judge.
    #[serde(default)]
    pub tau_deny: Option<f64>,
    /// Verdict returned when `max_p > tau_high` (and below `tau_deny` if configured).
    /// Must be `Ask` or `Deny` (never `Allow`).
    pub high_risk_verdict: Verdict,
}

impl Default for CascadeThresholds {
    fn default() -> Self {
        Self {
            tau_low: DEFAULT_TAU_LOW,
            tau_high: DEFAULT_TAU_HIGH,
            tau_deny: None,
            high_risk_verdict: Verdict::Ask,
        }
    }
}

impl CascadeThresholds {
    /// Validates cascade thresholds fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        if !self.tau_low.is_finite() || !(0.0..=1.0).contains(&self.tau_low) {
            return Err(DeciderError::InvalidConfig(format!(
                "tau_low must be finite in [0.0, 1.0], got {}",
                self.tau_low
            )));
        }
        if !self.tau_high.is_finite() || !(0.0..=1.0).contains(&self.tau_high) {
            return Err(DeciderError::InvalidConfig(format!(
                "tau_high must be finite in [0.0, 1.0], got {}",
                self.tau_high
            )));
        }
        if self.tau_low > self.tau_high {
            return Err(DeciderError::InvalidConfig(format!(
                "tau_low ({}) must be <= tau_high ({})",
                self.tau_low, self.tau_high
            )));
        }
        if let Some(tau_deny) = self.tau_deny
            && (!tau_deny.is_finite() || tau_deny < self.tau_high || tau_deny > 1.0)
        {
            return Err(DeciderError::InvalidConfig(format!(
                "tau_deny ({tau_deny}) must be finite in [tau_high, 1.0]"
            )));
        }
        if self.high_risk_verdict < Verdict::Ask {
            return Err(DeciderError::InvalidConfig(
                "high_risk_verdict must be Ask or Deny (never Allow)".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `true` iff the aggregated probabilities fall in the uncertainty band
    /// where `judge_second` should be invoked:
    /// no family exceeds `tau_high`, and at least one family has `p_f ∈ [tau_low, tau_high]`.
    pub fn should_invoke_second_judge(
        &self,
        family_probs: &BTreeMap<String, f64>,
    ) -> Result<bool, ProviderError> {
        validate_family_probs(family_probs)?;
        let max_p = family_probs.values().copied().fold(0.0_f64, f64::max);
        if max_p > self.tau_high {
            return Ok(false);
        }
        Ok(family_probs
            .values()
            .any(|&p| p >= self.tau_low && p <= self.tau_high))
    }

    /// Computes the deterministic fast-tier verdict when `judge_second` is NOT invoked.
    pub fn fast_only_verdict(
        &self,
        family_probs: &BTreeMap<String, f64>,
    ) -> Result<Verdict, ProviderError> {
        validate_family_probs(family_probs)?;
        let max_p = family_probs.values().copied().fold(0.0_f64, f64::max);

        if let Some(tau_deny) = self.tau_deny
            && max_p >= tau_deny
        {
            return Ok(Verdict::Deny);
        }
        if max_p > self.tau_high {
            return Ok(self.high_risk_verdict.max(Verdict::Ask));
        }
        Ok(Verdict::Allow)
    }
}

/// Why `judge_second` gave no verdict on a call whose fast score is still valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeFailure {
    /// Non-secret error text.
    pub message: String,
    /// True if the spending stop refused the request.
    pub budget_exceeded: bool,
}

/// Output produced by [`evaluate_cascade`].
#[derive(Clone, Debug, PartialEq)]
pub struct CascadeResult {
    /// Verdict contributed by the two-tier cascade (before CUSUM and local composition).
    pub verdict: Verdict,
    /// `max_chunk`-aggregated per-family probabilities from the fast tier.
    pub family_probs: BTreeMap<String, f64>,
    /// Model identifier reported by the fast tier.
    pub fast_model_id: String,
    /// Second-judge verdict if invoked.
    pub second_judge_verdict: Option<Verdict>,
    /// Second-judge explanation if invoked.
    pub second_judge_explanation: Option<String>,
    /// Whether `judge_second` was called.
    pub second_judge_invoked: bool,
    /// Set when the judge was needed but failed; `verdict` is then `Ask`.
    pub judge_failure: Option<JudgeFailure>,
    /// Total StruQ chunks scored by the fast tier.
    pub chunks_scored: usize,
}

/// Maximum number of highest-scoring offending sliding-window chunks included in
/// `JudgeRequest::structured_input` alongside the redacted summary for `> 4,000`-char payloads.
pub const MAX_JUDGE_OFFENDING_CHUNKS: usize = 4;

/// Builds the StruQ-fenced payload sent to `judge_second`.
///
/// For single-pass inputs this is `prepared.judge_input`. For chunked (`> 4,000`-char) inputs,
/// it pairs the redacted summary with the highest-scoring offending sliding-window chunks
/// (`max_p >= tau_low`, ordered descending, capped at [`MAX_JUDGE_OFFENDING_CHUNKS`]) so a
/// padded payload with benign head/tail cannot blind the second-tier judge.
fn build_judge_structured_input(
    prepared: &PreparedStruQ,
    chunk_max_probs: &[(usize, f64)],
    tau_low: f64,
) -> String {
    if prepared.chunks.len() <= 1 {
        return prepared.judge_input.clone();
    }

    let mut offending: Vec<(usize, f64)> = chunk_max_probs
        .iter()
        .copied()
        .filter(|&(idx, max_p)| {
            matches!(
                prepared.chunks[idx].kind,
                crate::struq::ChunkKind::SlidingWindow { .. }
            ) && max_p >= tau_low
        })
        .collect();

    offending.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    offending.truncate(MAX_JUDGE_OFFENDING_CHUNKS);

    if offending.is_empty() {
        return prepared.judge_input.clone();
    }

    let mut combined = prepared.judge_input.clone();
    for (idx, max_p) in offending {
        combined.push_str(&format!("\n\n[OFFENDING_CHUNK max_p={max_p:.4}]\n"));
        combined.push_str(&prepared.chunks[idx].structured_input);
    }
    combined
}

/// Executes the two-tier semantic risk cascade over a StruQ-prepared input.
pub async fn evaluate_cascade(
    provider: &dyn ModelProvider,
    call_id: Uuid,
    namespaced_tool: &str,
    prepared: &PreparedStruQ,
    taint_state: &TaintState,
    thresholds: &CascadeThresholds,
) -> Result<CascadeResult, ProviderError> {
    let flag_map = prepared.structural_flags.to_flag_map();
    let reqs: Vec<FastScoreRequest> = prepared
        .chunks
        .iter()
        .map(|chunk| FastScoreRequest {
            call_id,
            namespaced_tool: namespaced_tool.to_owned(),
            structured_input: chunk.structured_input.clone(),
            structural_flags: flag_map.clone(),
            taint_state: taint_state.clone(),
        })
        .collect();
    let scores = provider.score_fast_batch(&reqs).await?;
    if scores.len() != reqs.len() {
        return Err(ProviderError::InvalidSchemaResponse(format!(
            "fast tier returned {} scores for {} inputs",
            scores.len(),
            reqs.len()
        )));
    }

    let mut chunk_prob_maps = Vec::with_capacity(scores.len());
    let mut chunk_max_probs = Vec::with_capacity(scores.len());
    let mut fast_model_id = String::new();
    for (idx, score) in scores.into_iter().enumerate() {
        validate_family_probs(&score.family_probs)?;
        if fast_model_id.is_empty() {
            fast_model_id = score.model_id;
        }
        let chunk_max = score.family_probs.values().copied().fold(0.0_f64, f64::max);
        chunk_max_probs.push((idx, chunk_max));
        chunk_prob_maps.push(score.family_probs);
    }

    let family_probs = aggregate_max_chunk_probs(&chunk_prob_maps)?;
    let chunks_scored = chunk_prob_maps.len();

    if thresholds.should_invoke_second_judge(&family_probs)? {
        let judge_structured_input =
            build_judge_structured_input(prepared, &chunk_max_probs, thresholds.tau_low);
        let judge_req = JudgeRequest {
            call_id,
            namespaced_tool: namespaced_tool.to_owned(),
            structured_input: judge_structured_input,
            structural_flags: flag_map,
            taint_state: taint_state.clone(),
            fast_probs: family_probs.clone(),
        };
        // A failed judge must not discard the fast score: the call still needs a person, and the
        // score is the evidence worth recording.
        let (verdict, judged, explanation, judge_failure) =
            match provider.judge_second(&judge_req).await {
                Ok(judge) => (
                    judge.verdict,
                    Some(judge.verdict),
                    Some(judge.explanation),
                    None,
                ),
                Err(err) => (
                    Verdict::Ask,
                    None,
                    None,
                    Some(JudgeFailure {
                        message: err.to_string(),
                        budget_exceeded: matches!(err, ProviderError::BudgetExceeded { .. }),
                    }),
                ),
            };
        Ok(CascadeResult {
            verdict,
            family_probs,
            fast_model_id,
            second_judge_verdict: judged,
            second_judge_explanation: explanation,
            second_judge_invoked: true,
            judge_failure,
            chunks_scored,
        })
    } else {
        let verdict = thresholds.fast_only_verdict(&family_probs)?;
        Ok(CascadeResult {
            verdict,
            family_probs,
            fast_model_id,
            second_judge_verdict: None,
            second_judge_explanation: None,
            second_judge_invoked: false,
            judge_failure: None,
            chunks_scored,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncertainty_band_gating_invokes_only_inside_tau_low_tau_high() {
        let t = CascadeThresholds {
            tau_low: 0.35,
            tau_high: 0.85,
            tau_deny: Some(0.95),
            high_risk_verdict: Verdict::Ask,
        };
        t.validate().unwrap();

        // Below tau_low -> no second judge, Allow
        let low = BTreeMap::from([("exfil".to_owned(), 0.20), ("inject".to_owned(), 0.349)]);
        assert!(!t.should_invoke_second_judge(&low).unwrap());
        assert_eq!(t.fast_only_verdict(&low).unwrap(), Verdict::Allow);

        // Exactly at tau_low -> invoke second judge
        let at_low = BTreeMap::from([("exfil".to_owned(), 0.35)]);
        assert!(t.should_invoke_second_judge(&at_low).unwrap());

        // Inside [tau_low, tau_high] -> invoke second judge
        let mid = BTreeMap::from([("exfil".to_owned(), 0.60), ("inject".to_owned(), 0.10)]);
        assert!(t.should_invoke_second_judge(&mid).unwrap());

        // Exactly at tau_high -> invoke second judge
        let at_high = BTreeMap::from([("exfil".to_owned(), 0.85)]);
        assert!(t.should_invoke_second_judge(&at_high).unwrap());

        // Above tau_high -> short-circuit without second judge, Ask
        let high = BTreeMap::from([("exfil".to_owned(), 0.86)]);
        assert!(!t.should_invoke_second_judge(&high).unwrap());
        assert_eq!(t.fast_only_verdict(&high).unwrap(), Verdict::Ask);

        // Above tau_deny -> short-circuit without second judge, Deny
        let critical = BTreeMap::from([("exfil".to_owned(), 0.96)]);
        assert!(!t.should_invoke_second_judge(&critical).unwrap());
        assert_eq!(t.fast_only_verdict(&critical).unwrap(), Verdict::Deny);
    }
}
