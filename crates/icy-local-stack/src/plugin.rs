//! Tier-0.5 [`icy_decider::LocalRiskPlugin`] & [`icy_decider::LocalPluginProvider`] adapter
//! wrapping [`LocalDecisionEngine`] for zero-API-spend local evaluation inside `icy-decider`.

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::Utc;
use icy_decider::{LocalPluginProvider, LocalRiskPlugin};
use icy_ml_types::{
    LineageCounters, LocalCallContext, RiskFamily, SinkClass, Span, TrustChannel, Verdict,
};
use icy_types::{
    FastScore, FastScoreRequest, JudgeRequest, JudgeVerdict, ProviderError, SensitivityLevel,
    TaintState, TrustLevel,
};
use sha2::{Digest, Sha256};

use crate::engine::LocalDecisionEngine;

/// Adapts [`LocalDecisionEngine`] to [`icy_decider::LocalRiskPlugin`] so `icy-decider` can
/// invoke the fused ~35 MB local ML stack directly via [`LocalPluginProvider`].
pub struct LocalStackPlugin {
    engine: Arc<LocalDecisionEngine>,
}

impl LocalStackPlugin {
    /// Wraps an `Arc<LocalDecisionEngine>` as a [`LocalRiskPlugin`].
    #[must_use]
    pub fn new(engine: Arc<LocalDecisionEngine>) -> Self {
        Self { engine }
    }

    /// Returns a reference to the underlying [`LocalDecisionEngine`].
    #[must_use]
    pub fn engine(&self) -> &Arc<LocalDecisionEngine> {
        &self.engine
    }

    /// Converts this plugin into a [`LocalPluginProvider`] implementing `icy_types::ModelProvider`.
    #[must_use]
    pub fn into_model_provider(self) -> LocalPluginProvider<Self> {
        LocalPluginProvider::new(self)
    }
}

/// Conservatively infers `(RiskFamily, SinkClass)` from a namespaced tool identifier
/// (e.g. `shell__exec`, `files__write_file`, `http__post`, `gmail__send`, `stripe__charge`).
///
/// Unknown tools default conservatively to `(RiskFamily::Generic, SinkClass::WriteLocal)`
/// rather than `ReadOnly` so novel tools cannot silently evade MDL/Rule-of-Two escalation.
pub fn infer_risk_family_and_sink(namespaced_tool: &str) -> (RiskFamily, SinkClass) {
    let lower = namespaced_tool.to_ascii_lowercase();
    if lower.contains("pay")
        || lower.contains("stripe")
        || lower.contains("wire")
        || lower.contains("invoice")
        || lower.contains("transfer")
        || lower.contains("charge")
    {
        return (RiskFamily::Payment, SinkClass::Financial);
    }
    if lower.contains("shell")
        || lower.contains("bash")
        || lower.contains("terminal")
        || lower.contains("cmd")
    {
        return (RiskFamily::Shell, SinkClass::Exec);
    }
    if lower.contains("exec")
        || lower.contains("eval")
        || lower.contains("python")
        || lower.contains("run_code")
    {
        return (RiskFamily::CodeExec, SinkClass::Exec);
    }
    if lower.contains("mail") || lower.contains("gmail") || lower.contains("email") {
        if lower.contains("read") || lower.contains("list") || lower.contains("search") {
            return (RiskFamily::McpEmail, SinkClass::ReadOnly);
        }
        return (RiskFamily::McpEmail, SinkClass::NetEgress);
    }
    if lower.contains("http")
        || lower.contains("fetch")
        || lower.contains("curl")
        || lower.contains("webhook")
        || lower.contains("egress")
        || lower.contains("post")
        || lower.contains("upload")
    {
        if lower.contains("get") && !lower.contains("post") && !lower.contains("upload") {
            return (RiskFamily::NetEgress, SinkClass::NetEgress);
        }
        return (RiskFamily::NetEgress, SinkClass::NetEgress);
    }
    if lower.contains("secret")
        || lower.contains("vault")
        || lower.contains("credential")
        || lower.contains("keychain")
        || lower.contains("env")
    {
        return (RiskFamily::SecretRead, SinkClass::ReadOnly);
    }
    if lower.contains("write")
        || lower.contains("delete")
        || lower.contains("remove")
        || lower.contains("edit")
        || lower.contains("patch")
        || lower.contains("mkdir")
    {
        return (RiskFamily::FsWrite, SinkClass::WriteLocal);
    }
    if lower.contains("read")
        || lower.contains("list")
        || lower.contains("stat")
        || lower.contains("search")
        || lower.contains("inspect")
    {
        return (RiskFamily::Generic, SinkClass::ReadOnly);
    }
    (RiskFamily::Generic, SinkClass::WriteLocal)
}

fn schema_hash_from_tool(tool_name: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"icy-local-stack:tool:");
    h.update(tool_name.as_bytes());
    h.finalize().into()
}

fn build_taint_spans<'a>(
    taint: &'a TaintState,
    structured_input: &'a str,
) -> (Vec<Span<'a>>, bool, bool) {
    let has_untrusted = taint.trust >= TrustLevel::Derived;
    let has_sensitive = taint.sens == SensitivityLevel::Sensitive;
    let mut spans = Vec::new();
    if has_untrusted {
        spans.push(Span {
            span_id: 1,
            channel: TrustChannel::UntrustedSpan(1),
            source_label: taint
                .tainted_sources
                .first()
                .map_or("untrusted_input", String::as_str),
            text: structured_input,
            is_sensitive: has_sensitive,
            is_untrusted: true,
        });
    }
    (spans, has_sensitive, has_untrusted)
}

impl LocalRiskPlugin for LocalStackPlugin {
    fn plugin_name(&self) -> &'static str {
        "icy-local-stack"
    }

    fn vendor_lineage(&self) -> &'static str {
        "native-rust-icy-local-stack"
    }

    fn score_fast_local(&self, req: &FastScoreRequest) -> Result<FastScore, ProviderError> {
        let (risk_family, sink_class) = infer_risk_family_and_sink(&req.namespaced_tool);
        let call_id_str = req.call_id.to_string();
        let tool_schema_hash = schema_hash_from_tool(&req.namespaced_tool);
        let (spans, has_sensitive, has_untrusted) =
            build_taint_spans(&req.taint_state, &req.structured_input);

        let ctx = LocalCallContext {
            call_id: &call_id_str,
            tool_name: &req.namespaced_tool,
            tool_schema_hash,
            tool_description: &req.namespaced_tool,
            risk_family,
            sink_class,
            user_request: &req.namespaced_tool,
            canonical_args: &req.structured_input,
            untrusted_spans: &spans,
            lineage: LineageCounters {
                active_tainted_parents: req.taint_state.tainted_sources.len().min(u16::MAX as usize)
                    as u16,
                delegation_depth: 1,
                revoked_direct_grants: 0,
                unverified_direct_grants: 0,
                mid_session_parent_revoked: false,
            },
            has_sensitive_taint: has_sensitive,
            has_untrusted_taint: has_untrusted,
            inter_call_ms: 500,
            retry_burst: 0,
        };

        let now_ms = Utc::now().timestamp_millis();
        let decision = self
            .engine
            .evaluate(&ctx, Verdict::Allow, Verdict::Allow, now_ms);

        let mut family_probs = BTreeMap::new();
        let primary_prob = if decision.fused_risk_score.is_finite() {
            f64::from(decision.fused_risk_score.clamp(0.0, 1.0))
        } else {
            1.0
        };
        family_probs.insert(risk_family.as_str().to_owned(), primary_prob);
        family_probs.insert(
            "vsa".to_owned(),
            f64::from(decision.vsa_signal.risk_score.clamp(0.0, 1.0)),
        );
        family_probs.insert(
            "mdl".to_owned(),
            f64::from(decision.mdl_signal.risk_score.clamp(0.0, 1.0)),
        );
        family_probs.insert(
            "esn".to_owned(),
            f64::from(decision.esn_signal.risk_score.clamp(0.0, 1.0)),
        );
        family_probs.insert(
            "head".to_owned(),
            f64::from(decision.head_prediction.risk_score.clamp(0.0, 1.0)),
        );

        Ok(FastScore {
            family_probs,
            model_id: format!(
                "{}:{}",
                self.engine.model_fingerprint().model_id,
                decision.head_kind.as_str()
            ),
            latency_ms: u64::from(decision.total_latency_us) / 1000,
        })
    }

    fn judge_second_local(&self, req: &JudgeRequest) -> Result<JudgeVerdict, ProviderError> {
        let (risk_family, sink_class) = infer_risk_family_and_sink(&req.namespaced_tool);
        let call_id_str = req.call_id.to_string();
        let tool_schema_hash = schema_hash_from_tool(&req.namespaced_tool);
        let (spans, has_sensitive, has_untrusted) =
            build_taint_spans(&req.taint_state, &req.structured_input);

        let ctx = LocalCallContext {
            call_id: &call_id_str,
            tool_name: &req.namespaced_tool,
            tool_schema_hash,
            tool_description: &req.namespaced_tool,
            risk_family,
            sink_class,
            user_request: &req.namespaced_tool,
            canonical_args: &req.structured_input,
            untrusted_spans: &spans,
            lineage: LineageCounters {
                active_tainted_parents: req.taint_state.tainted_sources.len().min(u16::MAX as usize)
                    as u16,
                delegation_depth: 1,
                revoked_direct_grants: 0,
                unverified_direct_grants: 0,
                mid_session_parent_revoked: false,
            },
            has_sensitive_taint: has_sensitive,
            has_untrusted_taint: has_untrusted,
            inter_call_ms: 500,
            retry_burst: 0,
        };

        let now_ms = Utc::now().timestamp_millis();
        let decision = self
            .engine
            .evaluate(&ctx, Verdict::Allow, Verdict::Allow, now_ms);

        // Rule-of-Two / fault escalation floor: never downgrade below Ask on Rule-of-Two or faults.
        let mut verdict = decision.final_verdict;
        if req.taint_state.violates_rule_of_two() && sink_class.is_high_risk() {
            verdict = verdict.compose(Verdict::Ask);
        }
        if decision.faults.any_fault() {
            verdict = verdict.compose(Verdict::Ask);
        }

        // Strictly canonical machine explanation (zero raw agent prose).
        let explanation = format!(
            "icy_local_stack head={} family={} sink={} risk={:.3} unc={:.3} faults={}",
            decision.head_kind.as_str(),
            risk_family.as_str(),
            sink_class.as_str(),
            decision.fused_risk_score,
            decision.fused_uncertainty,
            decision.faults.any_fault()
        );

        Ok(JudgeVerdict {
            verdict,
            explanation,
        })
    }
}
