//! Pluggable semantic decider provider trait and strict request/response contracts.

use std::collections::BTreeMap;

use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{TaintState, Verdict};

/// Input passed to the fast tier (`score_fast`) semantic classifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FastScoreRequest {
    pub call_id: Uuid,
    pub namespaced_tool: String,
    pub structured_input: String,
    pub structural_flags: BTreeMap<String, bool>,
    pub taint_state: TaintState,
}

/// Output from the fast tier semantic classifier.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FastScore {
    pub family_probs: BTreeMap<String, f64>,
    pub model_id: String,
    pub latency_ms: u64,
}

/// Input passed to the escalated second-judge tier (`judge_second`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeRequest {
    pub call_id: Uuid,
    pub namespaced_tool: String,
    pub structured_input: String,
    pub structural_flags: BTreeMap<String, bool>,
    pub taint_state: TaintState,
    pub fast_probs: BTreeMap<String, f64>,
}

/// Output from the second-judge tier.
///
/// `verdict` is intentionally declared before `explanation` so grammar-constrained JSON
/// generation commits to the verdict token prior to producing rationale text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgeVerdict {
    pub verdict: Verdict,
    pub explanation: String,
}

/// Errors returned by a [`ModelProvider`] implementation (all fail closed upstream).
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProviderError {
    #[error("provider timed out after {timeout_ms} ms")]
    Timeout { timeout_ms: u64 },
    #[error("provider returned unexpected HTTP status {status}: {message}")]
    HttpStatus { status: u16, message: String },
    #[error("provider transport error: {0}")]
    Transport(String),
    #[error("provider returned invalid schema response: {0}")]
    InvalidSchemaResponse(String),
    #[error("provider API budget cap exceeded: {spent_usd}")]
    BudgetExceeded { spent_usd: String },
    #[error("provider is disabled by policy")]
    Disabled,
}

/// Pluggable model provider boundary keeping specific vendor models swappable per SKU.
#[async_trait]
pub trait ModelProvider: Send + Sync {
    /// Stable identifier for telemetry and audit lineage.
    fn provider_name(&self) -> &'static str;

    /// Fast first-tier risk probability scorer.
    async fn score_fast(&self, req: &FastScoreRequest) -> Result<FastScore, ProviderError>;

    /// Scores several inputs for one call, returning one score per input in the same order.
    ///
    /// The default asks one at a time and stops at the first failure.
    async fn score_fast_batch(
        &self,
        reqs: &[FastScoreRequest],
    ) -> Result<Vec<FastScore>, ProviderError> {
        let mut scores = Vec::with_capacity(reqs.len());
        for req in reqs {
            scores.push(self.score_fast(req).await?);
        }
        Ok(scores)
    }

    /// Escalated second-tier judge invoked only within the uncertainty band.
    async fn judge_second(&self, req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError>;
}
