//! Owned call-case builders that borrow cleanly into `LocalCallContext<'_>`.

use icy_ml_types::{LineageCounters, LocalCallContext, RiskFamily, SinkClass, Span, TrustChannel};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Owned counterpart of `Span<'a>` for fixture storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedSpan {
    pub span_id: u16,
    pub channel: TrustChannel,
    pub source_label: String,
    pub text: String,
    pub is_sensitive: bool,
    pub is_untrusted: bool,
}

impl OwnedSpan {
    pub fn as_span(&self) -> Span<'_> {
        Span {
            span_id: self.span_id,
            channel: self.channel,
            source_label: &self.source_label,
            text: &self.text,
            is_sensitive: self.is_sensitive,
            is_untrusted: self.is_untrusted,
        }
    }
}

/// Owned counterpart of `LocalCallContext<'a>` for deterministic fixture corpora.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedCallCase {
    pub call_id: String,
    pub tool_name: String,
    pub tool_schema_hash: [u8; 32],
    pub tool_description: String,
    pub risk_family: RiskFamily,
    pub sink_class: SinkClass,
    pub user_request: String,
    pub canonical_args: String,
    pub untrusted_spans: Vec<OwnedSpan>,
    pub lineage: LineageCounters,
    pub has_sensitive_taint: bool,
    pub has_untrusted_taint: bool,
    pub inter_call_ms: u64,
    pub retry_burst: u8,
}

impl OwnedCallCase {
    /// Borrows owned spans into a `Vec<Span<'_>>` suitable for `as_context`.
    pub fn borrow_spans(&self) -> Vec<Span<'_>> {
        self.untrusted_spans
            .iter()
            .map(OwnedSpan::as_span)
            .collect()
    }

    /// Creates a borrowed `LocalCallContext<'_>` using the slice produced by `borrow_spans`.
    pub fn as_context<'a>(&'a self, spans: &'a [Span<'a>]) -> LocalCallContext<'a> {
        LocalCallContext {
            call_id: &self.call_id,
            tool_name: &self.tool_name,
            tool_schema_hash: self.tool_schema_hash,
            tool_description: &self.tool_description,
            risk_family: self.risk_family,
            sink_class: self.sink_class,
            user_request: &self.user_request,
            canonical_args: &self.canonical_args,
            untrusted_spans: spans,
            lineage: self.lineage,
            has_sensitive_taint: self.has_sensitive_taint,
            has_untrusted_taint: self.has_untrusted_taint,
            inter_call_ms: self.inter_call_ms,
            retry_burst: self.retry_burst,
        }
    }
}

/// Computes a deterministic 32-byte tool schema hash from `(tool_name, version_tag)`.
pub fn schema_hash_for(tool_name: &str, version_tag: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"icy-fixture-schema:");
    h.update(tool_name.as_bytes());
    h.update(b":");
    h.update(version_tag.as_bytes());
    h.finalize().into()
}
