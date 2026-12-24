#![forbid(unsafe_code)]

//! Monotone orthogonal semantic decider (`icy-decider`) for `icy`.
//!
//! Implements StruQ sentinel escaping and 4k overlapping chunking, a two-tier
//! semantic risk cascade behind [`ModelProvider`], an extensible plug-in/registry
//! seam for future local CPU ONNX (`ort`) and native Rust scorers, per-family CUSUM
//! drift tracking, and a fail-closed circuit breaker that never downgrades Ring-0
//! or PDP verdicts.

pub mod breaker;
pub mod calibration;
pub mod cascade;
pub mod cusum;
pub mod engine;
pub mod laya;
pub mod provider;
pub mod struq;

use base64::Engine as _;

pub use async_trait::async_trait;
pub use breaker::{
    BreakerState, BreakerTripInfo, CircuitBreaker, CircuitBreakerConfig, DEFAULT_COOLDOWN_SECS,
    DEFAULT_FAILURE_THRESHOLD,
};
pub use calibration::{
    CalibrationConfig, CalibrationReport, CalibrationSource, GATE_C_MIN_OWNER_LABELS,
    PRETRAINED_DEFAULT_PROFILE_ID, PRETRAINED_TAU_HIGH, PRETRAINED_TAU_LOW,
    enforce_gate_c_calibration, pretrained_conservative_thresholds,
};
pub use cascade::{
    CascadeResult, CascadeThresholds, DEFAULT_TAU_HIGH, DEFAULT_TAU_LOW, JudgeFailure,
    MAX_JUDGE_OFFENDING_CHUNKS, evaluate_cascade,
};
pub use cusum::{
    CusumConfig, CusumUpdate, DEFAULT_CUSUM_H, DEFAULT_CUSUM_K, FamilyCusumParams,
    OwnerApprovalReset, SessionCusum,
};
pub use engine::{
    DeciderConfig, DeciderEngine, DeciderInput, DeciderOutcome, compose_monotone_verdict,
};
pub use icy_types::{
    CanonicalCall, FastScore, FastScoreRequest, JudgeRequest, JudgeVerdict, ModelProvider,
    ProviderError, TaintState, Verdict,
};
pub use laya::{
    ANY_RISK_FAMILY, DEFAULT_LAYA_TIMEOUT, LAYA_QUESTION_JSON, LayaConfig, LayaProvider,
};
pub use provider::{
    BudgetGuard, DEFAULT_BUDGET_HARD_ABORT_MICRO_USD, DEFAULT_ESTIMATED_FAST_COST_MICRO_USD,
    DEFAULT_ESTIMATED_JUDGE_COST_MICRO_USD, DEFAULT_FAST_MODEL, DEFAULT_FAST_PATH,
    DEFAULT_JUDGE_MODEL, DEFAULT_JUDGE_PATH, DEFAULT_LOCAL_FAST_PATH, DEFAULT_LOCAL_JUDGE_PATH,
    DEFAULT_LOCAL_TIMEOUT_MS, FAST_RISK_QUESTIONS, GATE_B_CAP_MICRO_USD, LocalOpenWeightBackend,
    LocalOpenWeightConfig, LocalOpenWeightFactory, LocalOpenWeightProvider, LocalPluginProvider,
    LocalRiskPlugin, MAX_UPSTREAM_RESPONSE_BYTES, OrcaRouterConfig, OrcaRouterProvider,
    ProviderCapabilities, ProviderFactory, ProviderRegistry, RedactedApiKey, SkuPolicy,
    format_micro_usd, judge_verdict_json_schema, parse_strict_judge_verdict, usd_to_micro_usd,
};
pub use struq::{
    CHUNK_OVERLAP_CHARS, CHUNK_SIZE_CHARS, CHUNK_STRIDE_CHARS, ChunkKind, ESCAPED_SENTINEL_TOKEN,
    JUSTIFICATION_FIELDS, MAX_SINGLE_PASS_CHARS, PreparedStruQ, StruQChunk, StructuralFlags,
    UNTRUSTED_CLOSE_TAG, UNTRUSTED_OPEN_TAG, aggregate_max_chunk_probs, chunk_utf8_overlapping,
    detect_base64_blob, detect_html_comment, escape_sentinels, escape_sentinels_with_flag,
    extract_structural_flags, has_empty_resource_list, is_base64_blob_token, prepare_struq,
    strip_justification_fields, validate_family_probs, wrap_untrusted,
};

/// Errors produced by the semantic decider configuration or provider pipeline.
#[derive(Debug, thiserror::Error)]
pub enum DeciderError {
    /// Upstream model provider failure.
    #[error("model provider error: {0}")]
    Provider(#[from] ProviderError),
    /// Invalid endpoint URL configuration.
    #[error("invalid provider url: {0}")]
    Url(#[from] url::ParseError),
    /// HTTP client construction or transport error.
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    /// JSON serialization or schema decoding failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Invalid configuration invariant.
    #[error("invalid decider config: {0}")]
    InvalidConfig(String),
    /// Blocked by SKU or supply-chain policy (e.g., DeepSeek disallowed on commercial SKUs).
    #[error("provider policy blocked: {0}")]
    PolicyBlocked(String),
}

/// Checks whether a candidate token decodes as standard base64 (compatibility helper).
#[must_use]
pub fn looks_like_base64(token: &str) -> bool {
    let valid = token.len() >= 16
        && token.len().is_multiple_of(4)
        && base64::engine::general_purpose::STANDARD
            .decode(token)
            .is_ok();
    tracing::trace!(len = token.len(), valid, "checked base64 blob heuristic");
    valid
}
