//! Stale-state drift guard for Morning Outbox (`STAGE`) actions.
//!
//! Before `ReleaseStaged` ("Ship" / "Ship All") executes a staged action, its captured
//! [`StatePrecondition`] (`GitHead`, `FileSha256`, or `ThreadCount`) is re-verified against live
//! state. Any drift, missing target, unreadable file, missing oracle, or malformed hash fails
//! closed with [`ApproveError::RejectedByStaleState`] so the action transitions to
//! [`StagedActionStatus::RejectedByStaleState`].

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use icy_types::{StagedAction, StagedActionStatus, StatePrecondition, StatePreconditionKind};
use sha2::{Digest, Sha256};

use crate::ApproveError;
use crate::crypto::ct_eq_32;
use crate::render::hex_encode_32;

const DOMAIN_THREAD_COUNT: &[u8] = b"icy.v1.thread_count\0";
const MAX_SYMREF_DEPTH: usize = 8;
const FILE_HASH_BUFFER_BYTES: usize = 64 * 1024;

/// Pluggable oracle supplying the current canonical count digest for a
/// [`StatePreconditionKind::ThreadCount`] target (e.g. an email thread, PR, or ticket).
///
/// Implementations fail closed by returning `Err(...)` whenever the target cannot be queried.
pub trait ThreadCountOracle: Send + Sync {
    /// Returns the current canonical count digest (or canonical count string) for `target`.
    fn current_thread_count_hash(&self, target: &str) -> Result<String, String>;
}

/// Computes a deterministic, domain-separated SHA-256 hex digest binding `(target, count)` for
/// [`StatePreconditionKind::ThreadCount`] preconditions.
#[must_use]
pub fn canonical_thread_count_hash(target: &str, count: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_THREAD_COUNT);
    let target_bytes = target.as_bytes();
    hasher.update((target_bytes.len() as u64).to_be_bytes());
    hasher.update(target_bytes);
    hasher.update(count.to_be_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    hex_encode_32(&digest)
}

/// Computes the lowercase 64-character hex SHA-256 digest of a regular file on disk.
///
/// Fails closed if `path` is empty, contains NUL bytes, does not exist, is not a regular file,
/// or cannot be read.
pub fn compute_file_sha256(path: &Path) -> Result<String, ApproveError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ApproveError::InvalidInput(
            "file path for SHA-256 precondition must be non-empty without NUL bytes".to_owned(),
        ));
    }
    let digest = compute_file_sha256_bytes(path).map_err(ApproveError::InvalidInput)?;
    Ok(hex_encode_32(&digest))
}

/// Captures a [`StatePreconditionKind::FileSha256`] snapshot for `path`.
pub fn capture_file_sha256_precondition(path: &Path) -> Result<StatePrecondition, ApproveError> {
    let expected_hash = compute_file_sha256(path)?;
    Ok(StatePrecondition {
        kind: StatePreconditionKind::FileSha256,
        target: path.to_string_lossy().into_owned(),
        expected_hash,
    })
}

/// Resolves the current lowercase hex `HEAD` commit OID (40-char SHA-1 or 64-char SHA-256)
/// for a Git repository or worktree at `repo_path` using pure Rust filesystem inspection.
///
/// Handles standard `.git/` directories, worktree/submodule `.git` gitdir files, `commondir`,
/// symbolic refs, loose refs, `packed-refs`, and detached `HEAD`. Fails closed on any error.
pub fn resolve_git_head_oid(repo_path: &Path) -> Result<String, ApproveError> {
    let raw = repo_path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(ApproveError::InvalidInput(
            "git repo path for GitHead precondition must be non-empty without NUL bytes".to_owned(),
        ));
    }
    resolve_git_head_inner(repo_path).map_err(ApproveError::InvalidInput)
}

/// Captures a [`StatePreconditionKind::GitHead`] snapshot for `repo_path`.
pub fn capture_git_head_precondition(repo_path: &Path) -> Result<StatePrecondition, ApproveError> {
    let expected_hash = resolve_git_head_oid(repo_path)?;
    Ok(StatePrecondition {
        kind: StatePreconditionKind::GitHead,
        target: repo_path.to_string_lossy().into_owned(),
        expected_hash,
    })
}

/// Verifier for Morning Outbox [`StatePrecondition`] snapshots checked immediately before
/// `ReleaseStaged` ("Ship" / "Ship All") executes.
pub struct StatePreconditionVerifier<'a> {
    thread_count_oracle: Option<&'a dyn ThreadCountOracle>,
}

impl Default for StatePreconditionVerifier<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for StatePreconditionVerifier<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatePreconditionVerifier")
            .field(
                "has_thread_count_oracle",
                &self.thread_count_oracle.is_some(),
            )
            .finish()
    }
}

impl<'a> StatePreconditionVerifier<'a> {
    /// Creates a verifier without a [`ThreadCountOracle`].
    ///
    /// `FileSha256` and `GitHead` preconditions are verified against the local filesystem;
    /// `ThreadCount` preconditions fail closed until an oracle is supplied via
    /// [`Self::with_thread_count_oracle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            thread_count_oracle: None,
        }
    }

    /// Creates a verifier backed by a pluggable [`ThreadCountOracle`].
    #[must_use]
    pub const fn with_thread_count_oracle(oracle: &'a dyn ThreadCountOracle) -> Self {
        Self {
            thread_count_oracle: Some(oracle),
        }
    }

    /// Verifies a single [`StatePrecondition`] fail-closed.
    pub fn verify(&self, precondition: &StatePrecondition) -> Result<(), ApproveError> {
        if precondition.target.trim().is_empty() || precondition.target.contains('\0') {
            return Err(stale_err(
                precondition,
                None,
                "precondition target must be non-empty without NUL bytes",
            ));
        }
        if precondition.expected_hash.trim().is_empty() || precondition.expected_hash.contains('\0')
        {
            return Err(stale_err(
                precondition,
                None,
                "precondition expected_hash must be non-empty without NUL bytes",
            ));
        }

        match precondition.kind {
            StatePreconditionKind::FileSha256 => verify_file_sha256(precondition),
            StatePreconditionKind::GitHead => verify_git_head(precondition),
            StatePreconditionKind::ThreadCount => {
                verify_thread_count(precondition, self.thread_count_oracle)
            }
        }
    }

    /// Verifies `action.state_precondition` (if present) before `ReleaseStaged`.
    pub fn verify_staged_action(&self, action: &StagedAction) -> Result<(), ApproveError> {
        let Some(precondition) = &action.state_precondition else {
            return Ok(());
        };
        self.verify(precondition)
    }
}

/// Verifies `action`'s attached [`StatePrecondition`] (if any) using `verifier`.
///
/// Returns `Ok(())` when no precondition is attached or the current state matches the snapshot;
/// returns `Err(ApproveError::RejectedByStaleState { .. })` when state has drifted or cannot be
/// verified fail-closed.
pub fn verify_staged_precondition(
    action: &StagedAction,
    verifier: &StatePreconditionVerifier<'_>,
) -> Result<(), ApproveError> {
    verifier.verify_staged_action(action)
}

/// Transitions a [`StagedAction`] into [`StagedActionStatus::RejectedByStaleState`].
pub fn mark_rejected_by_stale_state(action: &mut StagedAction) -> StagedActionStatus {
    action.status = StagedActionStatus::RejectedByStaleState;
    action.status
}

/// Verifies `action` immediately before `ReleaseStaged` ("Ship" / "Ship All") and automatically
/// transitions `action.status` to [`StagedActionStatus::RejectedByStaleState`] if state drifted.
///
/// Fails closed if `action.status != StagedActionStatus::Pending`.
pub fn verify_and_transition_staged_action(
    action: &mut StagedAction,
    verifier: &StatePreconditionVerifier<'_>,
) -> Result<(), ApproveError> {
    if action.status != StagedActionStatus::Pending {
        return Err(ApproveError::InvalidInput(format!(
            "cannot release staged action {} with non-pending status '{}'",
            action.stage_id, action.status
        )));
    }

    match verify_staged_precondition(action, verifier) {
        Ok(()) => Ok(()),
        Err(err @ ApproveError::RejectedByStaleState { .. }) => {
            mark_rejected_by_stale_state(action);
            Err(err)
        }
        Err(other) => Err(other),
    }
}

fn stale_err(
    precondition: &StatePrecondition,
    actual_hash: Option<String>,
    detail: impl Into<String>,
) -> ApproveError {
    ApproveError::RejectedByStaleState {
        kind: precondition.kind,
        target: precondition.target.clone(),
        expected_hash: precondition.expected_hash.clone(),
        actual_hash,
        detail: detail.into(),
    }
}

fn verify_file_sha256(precondition: &StatePrecondition) -> Result<(), ApproveError> {
    let expected = decode_hex32_ascii(&precondition.expected_hash).ok_or_else(|| {
        stale_err(
            precondition,
            None,
            "expected_hash must be a valid 64-character hex SHA-256 digest",
        )
    })?;

    let actual = compute_file_sha256_bytes(Path::new(&precondition.target))
        .map_err(|reason| stale_err(precondition, None, reason))?;

    if !ct_eq_32(&actual, &expected) {
        let actual_hex = hex_encode_32(&actual);
        return Err(stale_err(
            precondition,
            Some(actual_hex),
            "target file SHA-256 drifted since action was staged",
        ));
    }

    Ok(())
}

fn verify_git_head(precondition: &StatePrecondition) -> Result<(), ApproveError> {
    let expected_norm = normalize_git_oid(&precondition.expected_hash).ok_or_else(|| {
        stale_err(
            precondition,
            None,
            "expected_hash must be a valid 40-char SHA-1 or 64-char SHA-256 git commit OID",
        )
    })?;

    let actual = resolve_git_head_inner(Path::new(&precondition.target))
        .map_err(|reason| stale_err(precondition, None, reason))?;

    if !ct_eq_bytes(actual.as_bytes(), expected_norm.as_bytes()) {
        return Err(stale_err(
            precondition,
            Some(actual),
            "git HEAD commit OID drifted since action was staged",
        ));
    }

    Ok(())
}

fn verify_thread_count(
    precondition: &StatePrecondition,
    oracle: Option<&dyn ThreadCountOracle>,
) -> Result<(), ApproveError> {
    let Some(oracle) = oracle else {
        return Err(stale_err(
            precondition,
            None,
            "no ThreadCountOracle configured (fail-closed)",
        ));
    };

    let actual_raw = oracle
        .current_thread_count_hash(&precondition.target)
        .map_err(|reason| {
            stale_err(
                precondition,
                None,
                format!("thread count oracle lookup failed: {reason}"),
            )
        })?;

    let actual_norm = actual_raw.trim().to_ascii_lowercase();
    let expected_norm = precondition.expected_hash.trim().to_ascii_lowercase();
    if actual_norm.is_empty() {
        return Err(stale_err(
            precondition,
            None,
            "thread count oracle returned empty digest (fail-closed)",
        ));
    }

    if !ct_eq_bytes(actual_norm.as_bytes(), expected_norm.as_bytes()) {
        return Err(stale_err(
            precondition,
            Some(actual_raw),
            "thread count digest drifted since action was staged",
        ));
    }

    Ok(())
}

fn compute_file_sha256_bytes(path: &Path) -> Result<[u8; 32], String> {
    let mut file = File::open(path)
        .map_err(|err| format!("failed to open target file '{}': {err}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|err| format!("failed to stat target file '{}': {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("target '{}' is not a regular file", path.display()));
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; FILE_HASH_BUFFER_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed to read target file '{}': {err}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    Ok(hasher.finalize().into())
}

fn resolve_git_head_inner(repo_path: &Path) -> Result<String, String> {
    let meta = fs::metadata(repo_path).map_err(|err| {
        format!(
            "git repository path '{}' unavailable: {err}",
            repo_path.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!(
            "git repository path '{}' is not a directory",
            repo_path.display()
        ));
    }

    let git_dir = locate_git_dir(repo_path)?;
    let common_dir = locate_common_dir(&git_dir)?;

    let head_path = git_dir.join("HEAD");
    let mut current = fs::read_to_string(&head_path)
        .map_err(|err| format!("failed to read git HEAD '{}': {err}", head_path.display()))?;

    for _ in 0..MAX_SYMREF_DEPTH {
        let trimmed = current.trim();
        if let Some(rest) = trimmed.strip_prefix("ref:") {
            let ref_name = rest.trim();
            validate_git_ref_name(ref_name)?;
            if let Some(loose) = read_loose_ref(&git_dir, &common_dir, ref_name)? {
                current = loose;
                continue;
            }
            if let Some(packed_oid) = lookup_packed_ref(&git_dir, &common_dir, ref_name)? {
                return normalize_git_oid(&packed_oid)
                    .ok_or_else(|| format!("malformed OID in packed-refs for ref '{ref_name}'"));
            }
            return Err(format!(
                "unable to resolve git ref '{ref_name}' (unborn or missing ref)"
            ));
        }

        return normalize_git_oid(trimmed).ok_or_else(|| {
            format!(
                "invalid git HEAD OID in '{}': expected 40-char or 64-char hex commit hash",
                head_path.display()
            )
        });
    }

    Err("git HEAD symbolic ref depth exceeded limit".to_owned())
}

fn locate_git_dir(repo_path: &Path) -> Result<PathBuf, String> {
    let dot_git = repo_path.join(".git");
    if let Ok(meta) = fs::metadata(&dot_git) {
        if meta.is_dir() {
            return Ok(dot_git);
        }
        if meta.is_file() {
            let content = fs::read_to_string(&dot_git)
                .map_err(|err| format!("failed to read '{}': {err}", dot_git.display()))?;
            let line = content.trim();
            let raw_dir = line
                .strip_prefix("gitdir:")
                .map(str::trim)
                .filter(|p| !p.is_empty() && !p.contains('\0'))
                .ok_or_else(|| format!("malformed .git file '{}'", dot_git.display()))?;
            let resolved = {
                let candidate = PathBuf::from(raw_dir);
                if candidate.is_absolute() {
                    candidate
                } else {
                    repo_path.join(candidate)
                }
            };
            if resolved.is_dir() {
                return Ok(resolved);
            }
            return Err(format!(
                "resolved gitdir '{}' does not exist or is not a directory",
                resolved.display()
            ));
        }
    }

    // Bare repository fallback (repo_path itself contains HEAD).
    if repo_path.join("HEAD").is_file() {
        return Ok(repo_path.to_path_buf());
    }

    Err(format!(
        "path '{}' is not a git repository (missing .git and HEAD)",
        repo_path.display()
    ))
}

fn locate_common_dir(git_dir: &Path) -> Result<PathBuf, String> {
    let commondir_file = git_dir.join("commondir");
    if !commondir_file.is_file() {
        return Ok(git_dir.to_path_buf());
    }
    let content = fs::read_to_string(&commondir_file)
        .map_err(|err| format!("failed to read '{}': {err}", commondir_file.display()))?;
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(format!(
            "malformed commondir '{}'",
            commondir_file.display()
        ));
    }
    let candidate = PathBuf::from(trimmed);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        git_dir.join(candidate)
    };
    if resolved.is_dir() {
        Ok(resolved)
    } else {
        Err(format!(
            "resolved git commondir '{}' is not a directory",
            resolved.display()
        ))
    }
}

fn validate_git_ref_name(ref_name: &str) -> Result<(), String> {
    if ref_name.is_empty()
        || ref_name.starts_with('/')
        || ref_name.contains('\0')
        || ref_name.contains('\\')
        || ref_name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("invalid git ref name '{ref_name}'"));
    }
    Ok(())
}

fn read_loose_ref(
    git_dir: &Path,
    common_dir: &Path,
    ref_name: &str,
) -> Result<Option<String>, String> {
    for base in [git_dir, common_dir] {
        let candidate = base.join(ref_name);
        if candidate.is_file() {
            let content = fs::read_to_string(&candidate).map_err(|err| {
                format!("failed to read loose ref '{}': {err}", candidate.display())
            })?;
            return Ok(Some(content));
        }
    }
    Ok(None)
}

fn lookup_packed_ref(
    git_dir: &Path,
    common_dir: &Path,
    ref_name: &str,
) -> Result<Option<String>, String> {
    for base in [common_dir, git_dir] {
        let packed = base.join("packed-refs");
        if !packed.is_file() {
            continue;
        }
        let content = fs::read_to_string(&packed)
            .map_err(|err| format!("failed to read '{}': {err}", packed.display()))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let (Some(oid), Some(name), None) = (parts.next(), parts.next(), parts.next())
                && name == ref_name
            {
                return Ok(Some(oid.to_owned()));
            }
        }
    }
    Ok(None)
}

fn normalize_git_oid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if (trimmed.len() == 40 || trimmed.len() == 64)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn decode_hex32_ascii(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
