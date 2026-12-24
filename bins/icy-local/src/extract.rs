//! Deterministic metadata extraction from canonical MCP `tools/call` arguments and return-payload
//! taint classification.
//!
//! Security invariants:
//! - Never coerces floats to strings for money fields: preserves raw JSON types so `icy-canon`
//!   fails closed on non-string numbers.
//! - Extracts candidate paths, URLs, monetary payloads, payees, recipients, git branches, and
//!   memory keys deterministically for Ring-0 canonicalization and PDP evaluation.

use icy_pdp::taint_observation;
use icy_types::{CanonicalPath, SensitivityLevel, TaintState, TrustLevel};
use serde_json::{Map, Value};

/// Deterministic security metadata extracted from an MCP `tools/call` argument map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedCallMetadata {
    /// Candidate filesystem paths to confine via Ring-0 (`openat2` / `lstat` walk).
    pub candidate_paths: Vec<String>,
    /// Candidate URLs to validate via Ring-0 (`UrlGuard`, PSL, connect-time IP checks).
    pub candidate_urls: Vec<String>,
    /// Optional raw JSON string encoding `{ "amount": ..., "currency": ... }` for strict Ring-0
    /// `Decimal` + ISO-4217 validation.
    pub raw_money_json: Option<String>,
    /// Optional payee identifier for monetary calls.
    pub spend_payee: Option<String>,
    /// Optional idempotency key for monetary calls.
    pub spend_idempotency_key: Option<String>,
    /// Optional git branch target for owner-scope verification.
    pub git_branch: Option<String>,
    /// Optional email recipient targets for owner-scope verification.
    pub email_recipients: Vec<String>,
    /// Persistent memory keys read by this call.
    pub memory_keys_read: Vec<String>,
    /// Persistent memory keys written by this call.
    pub memory_keys_written: Vec<String>,
    /// Primary audit target string stored in `events.target`.
    pub primary_target: Option<String>,
}

const PATH_KEYS: &[&str] = &[
    "path",
    "file_path",
    "filepath",
    "source_path",
    "dest_path",
    "destination_path",
    "target_path",
    "directory",
    "dir",
];

const URL_KEYS: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "webhook_url",
    "callback_url",
    "href",
];

const EMAIL_KEYS: &[&str] = &["to", "cc", "bcc", "recipient", "recipients"];

const EXTERNAL_READ_MARKERS: &[&str] = &[
    "fetch",
    "http",
    "web",
    "browse",
    "search",
    "read_email",
    "get_email",
    "read_message",
    "get_message",
    "list_messages",
    "inbox",
    "scrape",
    "download",
    "rss",
];

const SENSITIVE_PATH_MARKERS: &[&str] = &[
    ".env",
    "secret",
    "credential",
    "password",
    "private",
    "id_rsa",
    "id_ed25519",
    "token",
    "payroll",
    ".pem",
    ".key",
];

/// Extracts Ring-0 / PDP security metadata from canonical MCP `tools/call` arguments.
#[must_use]
pub fn extract_call_metadata(tool_name: &str, args: &Map<String, Value>) -> ExtractedCallMetadata {
    let mut meta = ExtractedCallMetadata::default();
    let lower_tool = tool_name.to_ascii_lowercase();
    let is_memory_write = lower_tool.contains("write")
        || lower_tool.contains("set")
        || lower_tool.contains("save")
        || lower_tool.contains("put")
        || lower_tool.contains("store");

    for (key, val) in args {
        let lower_key = key.to_ascii_lowercase();

        if PATH_KEYS.contains(&lower_key.as_str()) || lower_key == "paths" {
            push_string_or_array(val, &mut meta.candidate_paths);
        } else if URL_KEYS.contains(&lower_key.as_str()) || lower_key == "urls" {
            push_string_or_array(val, &mut meta.candidate_urls);
        }

        if EMAIL_KEYS.contains(&lower_key.as_str()) {
            let mut candidates = Vec::new();
            push_string_or_array(val, &mut candidates);
            for item in candidates {
                if item.contains('@') {
                    meta.email_recipients.push(item);
                }
            }
        }

        if (lower_key == "branch" || lower_key == "git_branch")
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.git_branch = Some(s.to_owned());
        }

        if (lower_key == "payee" || lower_key == "recipient" || lower_key == "merchant")
            && meta.spend_payee.is_none()
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.spend_payee = Some(s.to_owned());
        }

        if lower_key == "idempotency_key"
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.spend_idempotency_key = Some(s.to_owned());
        }

        if lower_key == "memory_key" || lower_key == "memory_keys" {
            if is_memory_write {
                push_string_or_array(val, &mut meta.memory_keys_written);
            } else {
                push_string_or_array(val, &mut meta.memory_keys_read);
            }
        }
    }

    // Strict monetary payload extraction: preserve raw JSON value types verbatim so icy-canon
    // rejects non-string numbers (e.g. floats) or unknown fields fail-closed.
    if let Some(money_val) = args.get("money") {
        if let Ok(serialized) = serde_json::to_string(money_val) {
            meta.raw_money_json = Some(serialized);
        }
    } else if let (Some(amount_val), Some(currency_val)) =
        (args.get("amount"), args.get("currency"))
    {
        let mut money_obj = Map::new();
        money_obj.insert("amount".to_owned(), amount_val.clone());
        money_obj.insert("currency".to_owned(), currency_val.clone());
        if let Ok(serialized) = serde_json::to_string(&Value::Object(money_obj)) {
            meta.raw_money_json = Some(serialized);
        }
    }

    meta.primary_target = meta
        .candidate_paths
        .first()
        .cloned()
        .or_else(|| meta.candidate_urls.first().cloned())
        .or_else(|| meta.email_recipients.first().cloned())
        .or_else(|| meta.spend_payee.clone())
        .or_else(|| meta.git_branch.clone());

    meta
}

/// Classifies taint introduced by an upstream tool call's return payload so the session taint
/// lattice monotonically absorbs untrusted external data or sensitive local data.
///
/// An answer is untrusted unless the owner trusts the server (`answers_trusted`). A tool whose name
/// says it reads from outside, or an answer that says it is untrusted, stays untrusted even then.
#[must_use]
pub fn classify_return_payload_taint(
    answers_trusted: bool,
    listed_private: bool,
    namespaced_tool: &str,
    tool_name: &str,
    resolved_paths: &[CanonicalPath],
    upstream_result: &Value,
) -> Option<TaintState> {
    let lower_tool = tool_name.to_ascii_lowercase();
    let lower_ns = namespaced_tool.to_ascii_lowercase();

    let mut trust = if answers_trusted {
        TrustLevel::Trusted
    } else {
        TrustLevel::Untrusted
    };
    let mut sens = if listed_private {
        SensitivityLevel::Sensitive
    } else {
        SensitivityLevel::Public
    };

    if EXTERNAL_READ_MARKERS
        .iter()
        .any(|m| lower_tool.contains(m) || lower_ns.contains(m))
    {
        trust = trust.join(TrustLevel::Untrusted);
    }

    if resolved_paths.iter().any(|p| {
        let lower = p.canonical.to_ascii_lowercase();
        SENSITIVE_PATH_MARKERS.iter().any(|m| lower.contains(m))
    }) {
        sens = sens.join(SensitivityLevel::Sensitive);
    }

    // Optional explicit structured taint annotations from upstream MCP servers / fixtures.
    if let Some(obj) = upstream_result.as_object() {
        if let Some(t) = obj.get("_icy_taint_trust").and_then(Value::as_str) {
            match t {
                "untrusted" => trust = trust.join(TrustLevel::Untrusted),
                "derived" => trust = trust.join(TrustLevel::Derived),
                "sanitized" => trust = trust.join(TrustLevel::Sanitized),
                _ => {}
            }
        }
        if obj.get("_icy_taint_sens").and_then(Value::as_str) == Some("sensitive") {
            sens = sens.join(SensitivityLevel::Sensitive);
        }
    }

    if trust == TrustLevel::Trusted && sens == SensitivityLevel::Public {
        None
    } else {
        Some(taint_observation(
            trust,
            sens,
            format!("tool_return:{namespaced_tool}"),
        ))
    }
}

fn push_string_or_array(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Value::String(s) = item
                    && !s.trim().is_empty()
                {
                    out.push(s.clone());
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_paths_urls_money_and_emails() {
        let args = json!({
            "path": "/workspace/report.txt",
            "url": "https://example.com/api",
            "to": ["ops@example.com"],
            "amount": "48.00",
            "currency": "USD",
            "payee": "vendor@example.com",
            "idempotency_key": "idem-1"
        });
        let meta = extract_call_metadata("send", args.as_object().expect("obj"));
        assert_eq!(meta.candidate_paths, vec!["/workspace/report.txt"]);
        assert_eq!(meta.candidate_urls, vec!["https://example.com/api"]);
        assert_eq!(meta.email_recipients, vec!["ops@example.com"]);
        assert_eq!(meta.spend_payee.as_deref(), Some("vendor@example.com"));
        assert_eq!(meta.spend_idempotency_key.as_deref(), Some("idem-1"));
        assert!(meta.raw_money_json.is_some());
    }

    #[test]
    fn classifies_external_read_and_sensitive_file_taint() {
        let sensitive_path = CanonicalPath {
            original: "/workspace/.env".to_owned(),
            canonical: "/workspace/.env".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        };
        let taint = classify_return_payload_taint(
            true,
            false,
            "files__read_file",
            "read_file",
            &[sensitive_path],
            &json!({"content": "SECRET=1"}),
        )
        .expect("sensitive file should taint");
        assert_eq!(taint.sens, SensitivityLevel::Sensitive);

        let web_taint = classify_return_payload_taint(
            true,
            false,
            "web__fetch",
            "fetch",
            &[],
            &json!({"body": "hello"}),
        )
        .expect("web fetch should taint untrusted");
        assert_eq!(web_taint.trust, TrustLevel::Untrusted);

        let issue = json!({"body": "hello"});
        let unlisted = classify_return_payload_taint(
            false,
            false,
            "desk__get_issue",
            "get_issue",
            &[],
            &issue,
        )
        .expect("an answer is untrusted unless the owner trusts the server");
        assert_eq!(unlisted.trust, TrustLevel::Untrusted);
        assert!(
            classify_return_payload_taint(true, false, "desk__get_issue", "get_issue", &[], &issue)
                .is_none()
        );
    }
}
