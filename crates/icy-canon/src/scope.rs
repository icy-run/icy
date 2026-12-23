//! Owner-scope allowlist verifier tagging verified workspace targets (`__pycache__`, `build/`,
//! `dist/`, own feature branch, own email) with `scope_verified = true`.
//!
//! Security invariants:
//! - Filesystem targets are ONLY eligible for `scope_verified = true` when ALREADY verified
//!   beneath the configured `workspace_root` (`CanonicalPath.verified_beneath_root == true` and
//!   `CanonicalPath.root == workspace_root_canonical`).
//! - Never uses lexical `Path::starts_with`.
//! - Protected branches (`main`, `master`, `release`, `production`, etc.) and traversal-like
//!   branch names are never marked `scope_verified`.
//! - Email recipients must be strict single RFC-like email addresses matching the owner's
//!   configured email set (zero header-injection or display-name spoofing).
//! - Conjunctive & fail-closed: an empty target set yields `false`, and EVERY target in a call
//!   must be verified for `scope_verified` to be `true`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use icy_types::CanonicalPath;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::CanonError;

static SAFE_GIT_BRANCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
        .expect("static safe git branch regex is valid")
});

static STRICT_EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")
        .expect("static strict email regex is valid")
});

/// Configuration for owner-scope verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerScopePolicy {
    /// Workspace root directory under which build/cache artifacts may be verified.
    pub workspace_root: PathBuf,
    /// Workspace artifact directory names eligible for owner-scope verification
    /// (defaults to `["__pycache__", "build", "dist"]`).
    #[serde(default = "default_artifact_dirs")]
    pub artifact_dirs: BTreeSet<String>,
    /// Explicit owner feature branch names (e.g. `"feat/my-task"`).
    #[serde(default)]
    pub own_branches: BTreeSet<String>,
    /// Allowed owner feature branch prefixes (e.g. `"feat/"`, `"feature/"`, `"daniel/"`).
    #[serde(default)]
    pub own_branch_prefixes: Vec<String>,
    /// Protected branches that are NEVER eligible for `scope_verified = true`.
    #[serde(default = "default_protected_branches")]
    pub protected_branches: BTreeSet<String>,
    /// Owner's own verified email addresses (compared case-insensitively).
    #[serde(default)]
    pub own_emails: BTreeSet<String>,
}

fn default_artifact_dirs() -> BTreeSet<String> {
    ["__pycache__", "build", "dist"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn default_protected_branches() -> BTreeSet<String> {
    ["main", "master", "release", "production", "prod", "develop"]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

impl OwnerScopePolicy {
    /// Creates a policy with the default artifact directories (`__pycache__`, `build`, `dist`)
    /// and default protected branches (`main`, `master`, `release`, `production`, `prod`, `develop`).
    #[must_use]
    pub fn with_workspace_root(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            artifact_dirs: default_artifact_dirs(),
            own_branches: BTreeSet::new(),
            own_branch_prefixes: Vec::new(),
            protected_branches: default_protected_branches(),
            own_emails: BTreeSet::new(),
        }
    }
}

/// Evaluates whether verified targets belong strictly to the owner's safe workspace scope.
#[derive(Clone, Debug)]
pub struct OwnerScopeVerifier {
    workspace_root_canonical: String,
    workspace_root_segments: Vec<String>,
    artifact_dirs: BTreeSet<String>,
    own_branches: BTreeSet<String>,
    own_branch_prefixes: Vec<String>,
    protected_branches: BTreeSet<String>,
    own_emails: BTreeSet<String>,
}

impl OwnerScopeVerifier {
    /// Constructs a verifier by canonicalizing the policy's `workspace_root` on disk.
    ///
    /// Fails closed if `workspace_root` does not exist or is not a directory.
    pub fn new(policy: OwnerScopePolicy) -> Result<Self, CanonError> {
        let canonical_root = std::fs::canonicalize(&policy.workspace_root)?;
        if !canonical_root.is_dir() {
            return Err(CanonError::InvalidConfig(format!(
                "workspace_root '{}' is not a directory",
                canonical_root.display()
            )));
        }
        let workspace_root_canonical = canonical_root
            .to_str()
            .and_then(portable_root_string)
            .ok_or_else(|| {
                CanonError::InvalidConfig(
                    "workspace_root is not a local path in valid UTF-8".to_owned(),
                )
            })?;
        let workspace_root_segments = split_segments(&workspace_root_canonical);

        let mut own_emails = BTreeSet::new();
        for email in policy.own_emails {
            let norm = email.trim().to_ascii_lowercase();
            if !STRICT_EMAIL_RE.is_match(&norm) {
                return Err(CanonError::InvalidConfig(format!(
                    "invalid email in own_emails: '{email}'"
                )));
            }
            own_emails.insert(norm);
        }

        let protected_branches = policy
            .protected_branches
            .into_iter()
            .map(|b| b.trim().to_owned())
            .filter(|b| !b.is_empty())
            .collect();

        Ok(Self {
            workspace_root_canonical,
            workspace_root_segments,
            artifact_dirs: policy.artifact_dirs,
            own_branches: policy.own_branches,
            own_branch_prefixes: policy.own_branch_prefixes,
            protected_branches,
            own_emails,
        })
    }

    /// Returns the canonical workspace root path string.
    #[must_use]
    pub fn workspace_root_canonical(&self) -> &str {
        &self.workspace_root_canonical
    }

    /// Returns `true` iff `path` is ALREADY verified beneath `workspace_root` AND targets an
    /// allowed workspace artifact directory (`__pycache__`, `build/`, `dist/`, etc.).
    #[must_use]
    pub fn is_verified_workspace_path(&self, path: &CanonicalPath) -> bool {
        if !path.verified_beneath_root {
            return false;
        }
        if path.root != self.workspace_root_canonical {
            return false;
        }

        let canon_segments = split_segments(&path.canonical);
        if canon_segments.len() <= self.workspace_root_segments.len()
            || canon_segments[..self.workspace_root_segments.len()]
                != self.workspace_root_segments[..]
        {
            return false;
        }

        let rel_segments = &canon_segments[self.workspace_root_segments.len()..];
        // Any exact path component matching an allowed artifact directory (e.g.
        // `<ws>/__pycache__/a.pyc`, `<ws>/src/__pycache__`, `<ws>/build/out.o`, `<ws>/dist/app.js`).
        // Rejects substring lookalikes like `my_build_script.py` or `distribution.txt`.
        rel_segments
            .iter()
            .any(|seg| self.artifact_dirs.contains(seg))
    }

    /// Returns `true` iff `branch` is a valid, non-protected owner feature branch.
    #[must_use]
    pub fn is_verified_own_branch(&self, branch: &str) -> bool {
        let trimmed = branch.trim();
        if trimmed != branch || trimmed.is_empty() {
            return false;
        }
        if !SAFE_GIT_BRANCH_RE.is_match(trimmed) {
            return false;
        }
        // Reject git ref traversal / lock / double-slash / leading-or-trailing slash/dot.
        if trimmed.contains("..")
            || trimmed.contains("//")
            || trimmed.contains("@{")
            || trimmed.starts_with('/')
            || trimmed.ends_with('/')
            || trimmed.starts_with('.')
            || trimmed.ends_with('.')
            || trimmed.ends_with(".lock")
        {
            return false;
        }

        if self.protected_branches.contains(trimmed) {
            return false;
        }

        if self.own_branches.contains(trimmed) {
            return true;
        }

        self.own_branch_prefixes.iter().any(|prefix| {
            !prefix.is_empty()
                && trimmed.len() > prefix.len()
                && trimmed.starts_with(prefix.as_str())
        })
    }

    /// Returns `true` iff `recipient` is a strict single email address matching `own_emails`.
    #[must_use]
    pub fn is_verified_own_email(&self, recipient: &str) -> bool {
        if recipient.is_empty() || recipient.contains(['\r', '\n', ',', ';', '<', '>', '"', ' ']) {
            return false;
        }
        let norm = recipient.to_ascii_lowercase();
        if !STRICT_EMAIL_RE.is_match(&norm) {
            return false;
        }
        self.own_emails.contains(&norm)
    }

    /// Evaluates all targets in a tool call conjunctively.
    ///
    /// Returns `true` ONLY when at least one target is present AND every provided target
    /// (paths, optional git branch, email recipients) is verified within owner scope.
    #[must_use]
    pub fn verify_targets(
        &self,
        resolved_paths: &[CanonicalPath],
        git_branch: Option<&str>,
        email_recipients: &[String],
    ) -> bool {
        let total_targets =
            resolved_paths.len() + usize::from(git_branch.is_some()) + email_recipients.len();

        // Fail closed on empty target sets.
        if total_targets == 0 {
            return false;
        }

        if !resolved_paths
            .iter()
            .all(|p| self.is_verified_workspace_path(p))
        {
            return false;
        }

        if let Some(branch) = git_branch
            && !self.is_verified_own_branch(branch)
        {
            return false;
        }

        email_recipients
            .iter()
            .all(|r| self.is_verified_own_email(r))
    }
}

fn split_segments(path_str: &str) -> Vec<String> {
    path_str
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Helper to check whether a workspace root path string matches a `Path`.
#[must_use]
pub fn canonical_workspace_root(path: &Path) -> Option<String> {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|p| portable_root_string(p.to_str()?))
}

/// Spells a canonicalized path the way [`crate::fs::AllowedRoot::canonical_str`] does.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn portable_root_string(path: &str) -> Option<String> {
    Some(path.to_owned())
}

/// Spells a canonicalized path the way [`crate::fs::AllowedRoot::canonical_str`] does.
#[cfg(windows)]
fn portable_root_string(path: &str) -> Option<String> {
    crate::win_fs::portable_path(path).ok()
}
