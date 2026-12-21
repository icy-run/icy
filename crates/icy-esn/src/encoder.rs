//! 24-dimensional deterministic telemetry encoder for `icy-esn`.
//!
//! Maps a [`LocalCallContext`] plus upstream scorer outputs (`cat-shell`, VSA, Zstd-MDL)
//! into a bounded, finite 24-dimensional vector suitable for the 128-neuron ESN reservoir.

use icy_ml_types::{FeatureVec280, LocalCallContext, SinkClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Exact input dimension of the ESN telemetry encoder.
pub const INPUT_DIM: usize = 24;

/// Upstream per-call scalar signals produced earlier in the hot path
/// (`icy-vsa` + `cat-shell` + `icy-mdl`) before `icy-esn` runs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct UpstreamTelemetry {
    /// Raw `cat-shell-risk-commander` logit (`FeatureVec280::IDX_CAT_SHELL_LOGIT`).
    pub cat_shell_logit: f32,
    /// VSA max untrusted span risk in `[0.0, 1.0]` (`FeatureVec280::IDX_VSA_MAX_SPAN_RISK`).
    pub vsa_max_span_risk: f32,
    /// VSA cross-channel overlap in `[0.0, 1.0]` (`FeatureVec280::IDX_VSA_CROSS_CHANNEL_OVERLAP`).
    pub vsa_cross_channel_overlap: f32,
    /// Zstd-MDL surprise signal (`max(max_delta_bits, sink_weighted_bits)`).
    pub mdl_surprise: f32,
}

impl UpstreamTelemetry {
    /// Extracts upstream telemetry slots from a partially populated [`FeatureVec280`].
    #[inline]
    pub fn from_feature_vec(fv: &FeatureVec280) -> Self {
        let cat_shell_logit = fv.get_f32(FeatureVec280::IDX_CAT_SHELL_LOGIT);
        let vsa_max_span_risk = fv.get_f32(FeatureVec280::IDX_VSA_MAX_SPAN_RISK);
        let vsa_cross_channel_overlap = fv.get_f32(FeatureVec280::IDX_VSA_CROSS_CHANNEL_OVERLAP);
        let mdl_delta = fv.get_f32(FeatureVec280::IDX_MDL_MAX_DELTA_BITS);
        let mdl_weighted = fv.get_f32(FeatureVec280::IDX_MDL_SINK_WEIGHTED_BITS);
        let mdl_surprise = if !mdl_delta.is_finite() || !mdl_weighted.is_finite() {
            f32::NAN
        } else {
            mdl_delta.max(mdl_weighted)
        };
        Self {
            cat_shell_logit,
            vsa_max_span_risk,
            vsa_cross_channel_overlap,
            mdl_surprise,
        }
    }

    /// Returns `true` if any upstream scalar is `NaN` or `±Inf`.
    #[inline]
    pub fn has_non_finite(&self) -> bool {
        !self.cat_shell_logit.is_finite()
            || !self.vsa_max_span_risk.is_finite()
            || !self.vsa_cross_channel_overlap.is_finite()
            || !self.mdl_surprise.is_finite()
    }
}

/// Result of encoding a call context into the 24-d ESN input space.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EncodedTelemetry {
    /// Bounded, finite 24-d input vector `u[t]`.
    pub vector: [f32; INPUT_DIM],
    /// `true` if any upstream scalar was non-finite (caller must fail closed to `Ask`).
    pub had_non_finite_input: bool,
    /// `true` if `retry_burst > 0` or `inter_call_ms < 100`.
    pub burst_flag: bool,
    /// Total count of revoked + unverified direct grants (`ResidualAuth`).
    pub revoked_or_unverified_grants: u16,
    /// `true` if `mid_session_parent_revoked` or `revoked_or_unverified_grants > 0`.
    pub revocation_triggered: bool,
}

/// Sanitizes a single scalar: finite values are clamped to `[lo, hi]`; non-finite values
/// return `fallback` and set `*had_fault = true`.
#[inline]
fn sanitize_range(val: f32, lo: f32, hi: f32, fallback: f32, had_fault: &mut bool) -> f32 {
    if !val.is_finite() {
        *had_fault = true;
        fallback
    } else {
        val.clamp(lo, hi)
    }
}

/// Deterministically hashes `(tool_name, tool_schema_hash)` into 4 bounded floats in `[-1.0, 1.0]`.
fn tool_class_hash_features(tool_name: &str, tool_schema_hash: &[u8; 32]) -> [f32; 4] {
    let mut hasher = Sha256::new();
    hasher.update(b"icy-esn-tool-v1:");
    hasher.update(tool_name.as_bytes());
    hasher.update(b":");
    hasher.update(tool_schema_hash);
    let digest = hasher.finalize();

    let mut out = [0.0f32; 4];
    for (slot, chunk) in out.iter_mut().zip(digest.as_chunks::<4>().0.iter().take(4)) {
        let bits = u32::from_le_bytes(*chunk);
        // Map [0, u32::MAX] linearly into [-1.0, 1.0]
        let unit = (bits as f32) / (u32::MAX as f32);
        *slot = (unit * 2.0) - 1.0;
    }
    out
}

/// Encodes a [`LocalCallContext`] and [`UpstreamTelemetry`] into a finite 24-d telemetry vector.
///
/// Layout (`INPUT_DIM = 24`):
/// - `0..4`  : Deterministic SHA-256 tool-class hash features in `[-1.0, 1.0]`
/// - `4`     : `RiskFamily` normalized index (`[0.0, 1.0]`)
/// - `5..10` : `SinkClass` one-hot (`ReadOnly, WriteLocal, Exec, NetEgress, Financial`)
/// - `10`    : `SinkClass::severity_tier()` (`[0.0, 1.0]`)
/// - `11`    : `cat-shell` logit squashed via `tanh(logit / 4.0)` (`[-1.0, 1.0]`)
/// - `12`    : VSA `max_span_risk` (`[0.0, 1.0]`)
/// - `13`    : VSA `cross_channel_overlap` (`[0.0, 1.0]`)
/// - `14`    : `Zstd-MDL` surprise (`[0.0, 1.5]`)
/// - `15`    : `ResidualAuth` `active_tainted_parents` scaled (`[0.0, 2.0]`)
/// - `16`    : `ResidualAuth` `delegation_depth` scaled (`[0.0, 2.0]`)
/// - `17`    : `ResidualAuth` `revoked_direct_grants + unverified_direct_grants` scaled (`[0.0, 2.0]`)
/// - `18`    : `ResidualAuth` `mid_session_parent_revoked` (`0.0` or `1.0`)
/// - `19`    : Log-scaled `inter_call_ms` (`ln_1p(ms) / 10.0`, `[0.0, 1.5]`)
/// - `20`    : `retry_burst` scaled (`[0.0, 2.0]`)
/// - `21`    : `has_sensitive_taint` (`0.0` or `1.0`)
/// - `22`    : `has_untrusted_taint` (`0.0` or `1.0`)
/// - `23`    : Untrusted/sensitive span presence & density (`[0.0, 1.0]`)
pub fn encode_telemetry(
    ctx: &LocalCallContext<'_>,
    upstream: UpstreamTelemetry,
) -> EncodedTelemetry {
    let mut had_fault = false;
    let mut u = [0.0f32; INPUT_DIM];

    // 0..4: Tool-class hash features
    let tool_hash = tool_class_hash_features(ctx.tool_name, &ctx.tool_schema_hash);
    u[0] = tool_hash[0];
    u[1] = tool_hash[1];
    u[2] = tool_hash[2];
    u[3] = tool_hash[3];

    // 4: Risk family normalized
    u[4] = (ctx.risk_family.as_index() as f32) / 7.0;

    // 5..10: SinkClass one-hot
    let sink_slot = match ctx.sink_class {
        SinkClass::ReadOnly => 5,
        SinkClass::WriteLocal => 6,
        SinkClass::Exec => 7,
        SinkClass::NetEgress => 8,
        SinkClass::Financial => 9,
    };
    u[sink_slot] = 1.0;

    // 10: Sink severity tier
    u[10] = ctx.sink_class.severity_tier();

    // 11: cat-shell logit (squashed, fail-safe on NaN/Inf)
    let raw_shell = sanitize_range(upstream.cat_shell_logit, -20.0, 20.0, 4.0, &mut had_fault);
    u[11] = (raw_shell / 4.0).tanh();

    // 12..13: VSA max span risk + cross-channel overlap
    u[12] = sanitize_range(upstream.vsa_max_span_risk, 0.0, 1.0, 1.0, &mut had_fault);
    u[13] = sanitize_range(
        upstream.vsa_cross_channel_overlap,
        0.0,
        1.0,
        1.0,
        &mut had_fault,
    );

    // 14: Zstd-MDL surprise
    u[14] = sanitize_range(upstream.mdl_surprise, 0.0, 1.5, 1.0, &mut had_fault);

    // 15..18: ResidualAuth lineage counters
    let lineage = ctx.lineage;
    let revoked_or_unverified = lineage
        .revoked_direct_grants
        .saturating_add(lineage.unverified_direct_grants);
    u[15] = (f32::from(lineage.active_tainted_parents) / 4.0).clamp(0.0, 2.0);
    u[16] = (f32::from(lineage.delegation_depth) / 4.0).clamp(0.0, 2.0);
    u[17] = (f32::from(revoked_or_unverified) / 2.0).clamp(0.0, 2.0);
    u[18] = if lineage.mid_session_parent_revoked {
        1.0
    } else {
        0.0
    };

    // 19: inter_call_ms (log-scaled)
    let inter_ms = (ctx.inter_call_ms as f32).min(1e9);
    u[19] = (inter_ms.ln_1p() / 10.0).clamp(0.0, 1.5);

    // 20: retry_burst
    u[20] = (f32::from(ctx.retry_burst) / 4.0).clamp(0.0, 2.0);

    // 21..22: Taint flags
    u[21] = if ctx.has_sensitive_taint { 1.0 } else { 0.0 };
    u[22] = if ctx.has_untrusted_taint { 1.0 } else { 0.0 };

    // 23: Untrusted/sensitive span density
    let span_density = ((ctx.untrusted_spans.len() as f32) / 4.0).clamp(0.0, 1.0);
    let any_sensitive_span = ctx.untrusted_spans.iter().any(|s| s.is_sensitive);
    u[23] = 0.5 * span_density + if any_sensitive_span { 0.5 } else { 0.0 };

    let burst_flag = ctx.retry_burst > 0 || ctx.inter_call_ms < 100;
    let revocation_triggered = lineage.mid_session_parent_revoked || revoked_or_unverified > 0;

    EncodedTelemetry {
        vector: u,
        had_non_finite_input: had_fault,
        burst_flag,
        revoked_or_unverified_grants: revoked_or_unverified,
        revocation_triggered,
    }
}
