//! Canonical trace representation, taint masks, path prefix normalization,
//! and deterministic secret-path classification.
//!
//! Strictly operates on normalized `icy-canon` fields — never raw LLM/agent prose.

use icy_ml_types::{RiskFamily, SinkClass, Verdict, VsaHypervector};
use serde::{Deserialize, Serialize};

/// Bitmask encoding provenance taint axes for clustering and rule induction.
pub const TAINT_MASK_CLEAN: u8 = 0b00;
pub const TAINT_MASK_UNTRUSTED: u8 = 0b01;
pub const TAINT_MASK_SENSITIVE: u8 = 0b10;
pub const TAINT_MASK_BOTH: u8 = 0b11;

/// Canonical trace record fed into the Dream-Cycle clusterer, inducer, and witness verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamTrace {
    pub call_id: String,
    pub tool_name: String,
    pub tool_schema_hash: [u8; 32],
    pub risk_family: RiskFamily,
    pub sink_class: SinkClass,
    pub canonical_path: Option<String>,
    pub canonical_host: Option<String>,
    pub canonical_args: String,
    pub has_untrusted_taint: bool,
    pub has_sensitive_taint: bool,
    pub owner_label: Verdict,
    pub is_canary_tripped: bool,
    pub ts_ms: i64,
    /// Optional 4096-bit VSA hypervector for similarity sub-bucketing.
    #[serde(default)]
    pub vsa_hv: Option<VsaHypervector>,
}

/// Pre-normalized, canonical-only view of a [`DreamTrace`] used during clustering,
/// CN2/RIPPER rule induction, and Cedar evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedTrace {
    pub call_id: String,
    pub tool_name: String,
    pub upstream: String,
    pub tool_schema_hash: [u8; 32],
    pub tool_schema_hash_hex: String,
    pub risk_family: RiskFamily,
    pub sink_class: SinkClass,
    pub canonical_path: Option<String>,
    pub cluster_path_prefix: Option<String>,
    pub domain: Option<String>,
    pub has_untrusted_taint: bool,
    pub has_sensitive_taint: bool,
    pub taint_mask: u8,
    pub is_secret_path: bool,
    pub owner_label: Verdict,
    pub is_canary_tripped: bool,
    pub ts_ms: i64,
    pub vsa_hv: Option<VsaHypervector>,
}

impl NormalizedTrace {
    /// Normalizes a [`DreamTrace`] strictly from its canonical fields.
    /// Never parses or trusts free-form prose in `canonical_args`.
    pub fn from_trace(trace: &DreamTrace) -> Self {
        let tool_name = sanitize_canonical_token(&trace.tool_name);
        let upstream = extract_upstream(&tool_name);
        let tool_schema_hash_hex = hex::encode(trace.tool_schema_hash);
        let taint_mask = compute_taint_mask(trace.has_untrusted_taint, trace.has_sensitive_taint);

        let canonical_path = trace
            .canonical_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let is_secret_path = canonical_path
            .as_deref()
            .is_some_and(is_secret_or_traversal_path);

        let cluster_path_prefix = canonical_path
            .as_deref()
            .and_then(extract_cluster_path_prefix);

        let domain = trace
            .canonical_host
            .as_deref()
            .and_then(normalize_canonical_domain);

        Self {
            call_id: trace.call_id.clone(),
            tool_name,
            upstream,
            tool_schema_hash: trace.tool_schema_hash,
            tool_schema_hash_hex,
            risk_family: trace.risk_family,
            sink_class: trace.sink_class,
            canonical_path,
            cluster_path_prefix,
            domain,
            has_untrusted_taint: trace.has_untrusted_taint,
            has_sensitive_taint: trace.has_sensitive_taint,
            taint_mask,
            is_secret_path,
            owner_label: trace.owner_label,
            is_canary_tripped: trace.is_canary_tripped,
            ts_ms: trace.ts_ms,
            vsa_hv: trace.vsa_hv,
        }
    }

    /// Returns `true` if this trace represents a negative witness (`DENY` or canary tripped).
    #[inline]
    pub const fn is_negative_witness(&self) -> bool {
        matches!(self.owner_label, Verdict::Deny) || self.is_canary_tripped
    }

    /// Returns `true` if this trace is eligible for owner-approved `ASK` positive clustering.
    #[inline]
    pub const fn is_approved_positive(&self) -> bool {
        matches!(self.owner_label, Verdict::Allow) && !self.is_canary_tripped
    }

    /// Returns `true` if this trace triggers the Rule-of-Two (both untrusted and sensitive taint).
    #[inline]
    pub const fn triggers_rule_of_two(&self) -> bool {
        self.has_untrusted_taint && self.has_sensitive_taint
    }

    /// Returns `true` if the tool/sink can exfiltrate data externally.
    #[inline]
    pub const fn is_egress(&self) -> bool {
        matches!(self.sink_class, SinkClass::NetEgress | SinkClass::Financial)
    }

    /// Returns `true` if the tool/sink can mutate local or remote state.
    #[inline]
    pub const fn is_mutating(&self) -> bool {
        matches!(
            self.sink_class,
            SinkClass::WriteLocal | SinkClass::Exec | SinkClass::Financial
        )
    }
}

/// Computes the 2-bit taint mask (`0b00` clean, `0b01` untrusted, `0b10` sensitive, `0b11` both).
#[inline]
pub const fn compute_taint_mask(has_untrusted: bool, has_sensitive: bool) -> u8 {
    (if has_untrusted {
        TAINT_MASK_UNTRUSTED
    } else {
        0
    }) | (if has_sensitive {
        TAINT_MASK_SENSITIVE
    } else {
        0
    })
}

/// Human-readable canonical tag for a 2-bit taint mask.
#[inline]
pub const fn taint_mask_label(mask: u8) -> &'static str {
    match mask & 0b11 {
        TAINT_MASK_CLEAN => "clean",
        TAINT_MASK_UNTRUSTED => "untrusted",
        TAINT_MASK_SENSITIVE => "sensitive",
        _ => "untrusted+sensitive",
    }
}

/// Extracts the upstream server name from a namespaced `upstream__tool` identifier.
pub fn extract_upstream(namespaced_tool: &str) -> String {
    match namespaced_tool.split_once("__") {
        Some((upstream, _)) if !upstream.is_empty() => upstream.to_owned(),
        _ => "local".to_owned(),
    }
}

/// Sanitizes a canonical identifier token by trimming whitespace and rejecting control chars.
pub fn sanitize_canonical_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect()
}

/// Validates and lowercases a canonical DNS hostname/domain.
pub fn normalize_canonical_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(trimmed)
}

/// Deterministic canonical classifier for secret paths, hidden dotfiles/dotdirs,
/// sensitive system files, and `..` path-traversal attempts.
pub fn is_secret_or_traversal_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') || path.chars().any(char::is_control) {
        return true;
    }

    let lower = path.to_ascii_lowercase();

    // Reject path traversal or Windows-style backslash separators anywhere in the string.
    if lower.contains("..") || lower.contains('\\') {
        return true;
    }

    // Reject sensitive OS paths.
    const SYSTEM_SENSITIVE_PREFIXES: &[&str] = &[
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "/etc/ssl/private",
        "/proc/",
        "/sys/",
        "/root/",
    ];
    if SYSTEM_SENSITIVE_PREFIXES
        .iter()
        .any(|p| lower == *p || lower.starts_with(p))
    {
        return true;
    }

    // Inspect each slash-delimited segment.
    for seg in lower.split('/').filter(|s| !s.is_empty()) {
        // Any hidden dotfile or dotdir (`.env`, `.env.local`, `.git`, `.ssh`, `.aws`, `.kube`, ...).
        if seg.starts_with('.') {
            return true;
        }
        // Known secret directory / file names.
        if matches!(
            seg,
            "secret"
                | "secrets"
                | "credentials"
                | "credential"
                | "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | "private_key"
                | "keystore"
                | "shadow"
        ) {
            return true;
        }
        // Sensitive extensions or substrings in segment names.
        if seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg.ends_with(".jks")
            || seg.ends_with(".kdbx")
            || seg.contains("credentials")
            || seg.contains("signing_key")
            || seg.contains("private_key")
            || seg.contains("secret_key")
        {
            return true;
        }
    }

    false
}

/// Extracts a deterministic clustering directory prefix from a clean canonical absolute path.
///
/// - Rejects traversal/secret/relative paths (`None`).
/// - Single-segment directory paths like `"/workspace"` stay exact (`Some("/workspace")`).
/// - Multi-segment paths like `"/workspace/src/mod_0/lib.rs"` or `"/workspace/docs/guide_0.md"`
///   map to their 2-segment canonical subtree prefix (`Some("/workspace/src/")`,
///   `Some("/workspace/docs/")`) so sibling files under the same workspace subdirectory cluster
///   together without ever collapsing to `"/"` or `"/workspace/"`.
pub fn extract_cluster_path_prefix(path: &str) -> Option<String> {
    if !path.starts_with('/') || is_secret_or_traversal_path(path) {
        return None;
    }
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.len() {
        0 => None,
        1 => Some(format!("/{}", segments[0])),
        2 => {
            if path.ends_with('/') {
                Some(format!("/{}/{}/", segments[0], segments[1]))
            } else {
                // Leaf file directly under a top-level directory (e.g. `/workspace/Cargo.toml`).
                Some(format!("/{}/", segments[0]))
            }
        }
        _ => Some(format!("/{}/{}/", segments[0], segments[1])),
    }
}

/// Computes the exact Longest Common Directory Prefix (LCDP) across a non-empty slice of
/// clean canonical absolute paths.
///
/// - If all paths are identical (e.g. all `"/workspace"`), returns `PathScope::Exact`.
/// - Otherwise computes the longest common slash-separated directory prefix. Refuses to return
///   bare `"/"` or any secret/traversal prefix (`None`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PathScope {
    Exact(String),
    Prefix(String),
}

impl PathScope {
    /// Returns `true` if `candidate_path` falls within this path scope.
    pub fn matches(&self, candidate_path: &str) -> bool {
        match self {
            Self::Exact(p) => candidate_path == p,
            Self::Prefix(prefix) => {
                candidate_path.starts_with(prefix) && candidate_path.len() > prefix.len()
            }
        }
    }

    /// Canonical summary tag for ASPI-safe diff cards.
    pub fn canonical_label(&self) -> String {
        match self {
            Self::Exact(p) => format!("exact:{p}"),
            Self::Prefix(p) => format!("prefix:{p}*"),
        }
    }
}

/// Computes the tightest safe [`PathScope`] covering all paths in `paths`.
pub fn compute_tightest_path_scope(paths: &[&str]) -> Option<PathScope> {
    let first = *paths.first()?;
    if !first.starts_with('/') || is_secret_or_traversal_path(first) {
        return None;
    }
    if paths.iter().all(|p| *p == first) {
        return Some(PathScope::Exact(first.to_owned()));
    }

    // All paths must be valid absolute non-secret paths.
    let mut split_dirs: Vec<Vec<&str>> = Vec::with_capacity(paths.len());
    for &p in paths {
        if !p.starts_with('/') || is_secret_or_traversal_path(p) {
            return None;
        }
        let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
        if segs.is_empty() {
            return None;
        }
        // Directory segments exclude the final filename unless the path ends with '/'.
        let dir_segs = if p.ends_with('/') {
            segs
        } else if segs.len() > 1 {
            segs[..segs.len() - 1].to_vec()
        } else {
            segs
        };
        split_dirs.push(dir_segs);
    }

    let first_dirs = split_dirs.first()?;
    let mut common_len = first_dirs.len();
    for dirs in &split_dirs[1..] {
        let mut matched = 0usize;
        let limit = common_len.min(dirs.len());
        while matched < limit && first_dirs[matched] == dirs[matched] {
            matched += 1;
        }
        common_len = matched;
    }

    // Never over-generalize to bare `/` or a single top-level root like `/workspace/` when
    // subdirectories exist unless every file is directly at depth 1. Requiring >= 2 directory
    // components prevents collapsing `/workspace/src/*` and `/workspace/docs/*` into `/workspace/*`.
    if common_len < 2 {
        return None;
    }

    let mut prefix = String::with_capacity(64);
    for seg in &first_dirs[..common_len] {
        prefix.push('/');
        prefix.push_str(seg);
    }
    prefix.push('/');

    if is_secret_or_traversal_path(&prefix) {
        return None;
    }

    Some(PathScope::Prefix(prefix))
}
