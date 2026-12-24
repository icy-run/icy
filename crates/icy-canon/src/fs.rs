//! Ring-0 filesystem confinement using kernel `openat2` (Linux) and component-wise
//! `statat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW)` traversal (non-Linux & cross-verified).
//! Windows uses handle-relative `NtCreateFile` traversal (see `win_fs`).
//!
//! Security invariants:
//! - Never uses lexical `Path::starts_with` for path containment.
//! - Rejects `..` traversal, null bytes, symlinks (intermediate, final, and dangling),
//!   magiclinks, TOCTOU races, and paths outside configured `allowed_roots`.
//! - Supports both existing targets and not-yet-created leaf files beneath an existing,
//!   symlink-free parent directory inside an allowed root.

#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use icy_types::CanonicalPath;
#[cfg(unix)]
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, openat, statat};
#[cfg(target_os = "linux")]
use rustix::fs::{ResolveFlags, openat2};
#[cfg(unix)]
use rustix::io::Errno;

use crate::CanonError;

/// Owned kernel reference to an open file or directory on this platform.
#[cfg(unix)]
pub type PinnedHandle = OwnedFd;
/// Owned kernel reference to an open file or directory on this platform.
#[cfg(windows)]
pub type PinnedHandle = std::os::windows::io::OwnedHandle;

/// A pinned allowed filesystem root directory kept open via an `OwnedFd` to defeat root swaps.
#[derive(Debug)]
pub struct AllowedRoot {
    /// Original configured path string (for alias matching when ancestors contain system symlinks).
    configured: PathBuf,
    /// Canonical absolute path of the allowed root directory.
    canonical: PathBuf,
    /// Canonical string representation of the root directory.
    canonical_str: String,
    /// Path segments of `canonical` (without leading `/`).
    canonical_segments: Vec<String>,
    /// Path segments of `configured` (if absolute and distinct from `canonical`).
    configured_segments: Option<Vec<String>>,
    /// Open directory file descriptor pinned to the root directory inode.
    #[cfg(unix)]
    dirfd: OwnedFd,
    /// Open directory handle pinned to the root directory.
    #[cfg(windows)]
    dir: std::fs::File,
    /// Device and inode pair of the root directory captured at initialization.
    dev_ino: (u64, u64),
}

impl AllowedRoot {
    /// Opens and pins an allowed root directory.
    ///
    /// Fails closed if the root does not exist, is not a directory, or cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CanonError> {
        let configured = path.as_ref().to_path_buf();
        if configured.as_os_str().is_empty() {
            return Err(CanonError::InvalidPath {
                path: String::new(),
                reason: "allowed root path is empty".to_owned(),
            });
        }

        Self::open_platform(configured)
    }

    #[cfg(windows)]
    fn open_platform(configured: PathBuf) -> Result<Self, CanonError> {
        let (canonical, canonical_str, dir, dev_ino) = crate::win_fs::open_root(&configured)?;
        let canonical_segments = split_absolute_segments(&canonical_str)?;
        let configured_segments = configured
            .to_str()
            .and_then(|s| split_absolute_segments(s).ok())
            .filter(|segs| *segs != canonical_segments);
        Ok(Self {
            configured,
            canonical,
            canonical_str,
            canonical_segments,
            configured_segments,
            dir,
            dev_ino,
        })
    }

    #[cfg(unix)]
    fn open_platform(configured: PathBuf) -> Result<Self, CanonError> {
        let canonical = std::fs::canonicalize(&configured)?;
        let canonical_str = canonical
            .to_str()
            .ok_or_else(|| CanonError::InvalidPath {
                path: canonical.display().to_string(),
                reason: "allowed root path is not valid UTF-8".to_owned(),
            })?
            .to_owned();

        let dirfd = openat(
            CWD,
            &canonical,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;

        let st = fstat(&dirfd).map_err(std::io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(CanonError::InvalidPath {
                path: canonical_str,
                reason: "allowed root is not a directory".to_owned(),
            });
        }

        let canonical_segments = split_absolute_segments(&canonical_str)?;
        let configured_segments = configured
            .to_str()
            .filter(|s| s.starts_with('/') && *s != canonical_str)
            .and_then(|s| split_absolute_segments(s).ok());

        #[allow(clippy::unnecessary_cast)]
        let dev_ino = (st.st_dev as u64, st.st_ino as u64);

        Ok(Self {
            configured,
            canonical,
            canonical_str,
            canonical_segments,
            configured_segments,
            dirfd,
            dev_ino,
        })
    }

    /// Returns the canonical path of this allowed root.
    #[must_use]
    pub fn canonical_path(&self) -> &Path {
        &self.canonical
    }

    /// Returns the canonical UTF-8 string of this allowed root.
    #[must_use]
    pub fn canonical_str(&self) -> &str {
        &self.canonical_str
    }

    /// Returns the originally configured path of this allowed root.
    #[must_use]
    pub fn configured_path(&self) -> &Path {
        &self.configured
    }

    /// Returns the pinned `(st_dev, st_ino)` identity of this allowed root.
    #[must_use]
    pub fn dev_ino(&self) -> (u64, u64) {
        self.dev_ino
    }

    /// Returns a borrowed view of the pinned root directory descriptor for crate-internal
    /// FD-backed operations (`fs_exec`).
    #[cfg(unix)]
    pub(crate) fn dirfd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.dirfd.as_fd()
    }

    /// Returns the pinned root directory handle for crate-internal handle-relative operations.
    #[cfg(windows)]
    pub(crate) fn pinned(&self) -> &std::fs::File {
        &self.dir
    }

    /// Checks whether an absolute path's segment slice falls under this root's segment prefix
    /// and returns the remaining relative segments for kernel confinement resolution.
    ///
    /// Note: This is strictly a candidate selector to derive the relative path passed into
    /// `openat2(dirfd, ...)` / `openat(dirfd, ...)`. Security containment is enforced solely by
    /// the kernel file-descriptor traversal rooted at `self.dirfd`.
    fn strip_root_segments<'a>(&self, abs_segments: &'a [String]) -> Option<&'a [String]> {
        if segment_prefix_matches(abs_segments, &self.canonical_segments) {
            return Some(&abs_segments[self.canonical_segments.len()..]);
        }
        if let Some(cfg_segs) = &self.configured_segments
            && segment_prefix_matches(abs_segments, cfg_segs)
        {
            return Some(&abs_segments[cfg_segs.len()..]);
        }
        None
    }
}

/// Pinned kernel handle returned by [`FsConfinement::open_confined`].
///
/// Downstream callers can safely operate on `target_fd` (for existing files/dirs) or
/// `parent_fd` + `leaf_name` with `openat(..., O_CREAT | O_NOFOLLOW)` for new files without
/// introducing a TOCTOU gap.
#[derive(Debug)]
pub struct ResolvedPathHandle {
    pub path: CanonicalPath,
    /// Open file descriptor for an existing target (pinned via `openat2`/`openat`).
    pub target_fd: Option<PinnedHandle>,
    /// Open directory descriptor for the verified parent when creating a not-yet-existing leaf.
    pub parent_fd: Option<PinnedHandle>,
    /// Validated leaf filename (no `/`, `\0`, `.`, `..`) when `target_fd` is `None`.
    pub pending_leaf: Option<String>,
}

/// Ring-0 filesystem confinement engine backed by pinned allowed root directory descriptors.
#[derive(Debug)]
pub struct FsConfinement {
    roots: Vec<AllowedRoot>,
}

impl FsConfinement {
    /// Creates a new confinement engine for the provided `allowed_roots`.
    ///
    /// Fails closed if `allowed_roots` is empty or any root cannot be opened as a directory.
    pub fn new<P: AsRef<Path>>(
        allowed_roots: impl IntoIterator<Item = P>,
    ) -> Result<Self, CanonError> {
        let mut roots = Vec::new();
        for root in allowed_roots {
            roots.push(AllowedRoot::open(root)?);
        }
        if roots.is_empty() {
            return Err(CanonError::EmptyAllowedRoots);
        }
        Ok(Self { roots })
    }

    /// Returns the pinned allowed roots.
    #[must_use]
    pub fn roots(&self) -> &[AllowedRoot] {
        &self.roots
    }

    /// Resolves and confines `raw_path` beneath one of the configured `allowed_roots`.
    ///
    /// - On Linux, uses `rustix::fs::openat2` with
    ///   `ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS`.
    /// - On non-Linux Unix targets, performs a component-wise `statat(AT_SYMLINK_NOFOLLOW)`
    ///   + `openat(O_NOFOLLOW)` traversal with `(st_dev, st_ino)` TOCTOU verification.
    pub fn resolve_path(&self, raw_path: &str) -> Result<CanonicalPath, CanonError> {
        Ok(self.open_confined(raw_path)?.path)
    }

    /// Resolves `raw_path` and retains the verified kernel file descriptor handle.
    pub fn open_confined(&self, raw_path: &str) -> Result<ResolvedPathHandle, CanonError> {
        #[cfg(target_os = "linux")]
        {
            self.open_confined_linux(raw_path)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.open_confined_component_walk(raw_path)
        }
    }

    /// Linux `openat2`-backed confinement implementation.
    #[cfg(target_os = "linux")]
    pub fn open_confined_linux(&self, raw_path: &str) -> Result<ResolvedPathHandle, CanonError> {
        let parsed = parse_and_prevalidate_input(raw_path)?;
        self.dispatch_resolution(raw_path, &parsed, resolve_under_root_linux)
    }

    /// Portable component-wise `statat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW)` confinement.
    ///
    /// Exposed publicly across all Unix platforms so it can be directly unit-tested on Linux as
    /// well as serving as the primary resolver on macOS / non-Linux targets.
    pub fn resolve_path_component_walk(&self, raw_path: &str) -> Result<CanonicalPath, CanonError> {
        Ok(self.open_confined_component_walk(raw_path)?.path)
    }

    /// Portable component-wise confinement returning the verified kernel handle.
    ///
    /// On Windows this is the only resolver: a handle-relative `NtCreateFile` walk.
    pub fn open_confined_component_walk(
        &self,
        raw_path: &str,
    ) -> Result<ResolvedPathHandle, CanonError> {
        let parsed = parse_and_prevalidate_input(raw_path)?;
        #[cfg(unix)]
        {
            self.dispatch_resolution(raw_path, &parsed, resolve_under_root_component_walk)
        }
        #[cfg(windows)]
        {
            self.dispatch_resolution(raw_path, &parsed, crate::win_fs::resolve_under_root)
        }
    }

    pub(crate) fn dispatch_resolution<T, F>(
        &self,
        raw_path: &str,
        parsed: &ParsedInputPath,
        resolver: F,
    ) -> Result<T, CanonError>
    where
        F: Fn(&AllowedRoot, &str, &[String]) -> Result<T, CanonError>,
    {
        if self.roots.is_empty() {
            return Err(CanonError::EmptyAllowedRoots);
        }

        match parsed {
            ParsedInputPath::Absolute(abs_segments) => {
                let mut matched_any_root = false;
                let mut last_err: Option<CanonError> = None;

                for root in &self.roots {
                    if let Some(rel_segments) = root.strip_root_segments(abs_segments) {
                        matched_any_root = true;
                        match resolver(root, raw_path, rel_segments) {
                            Ok(handle) => return Ok(handle),
                            Err(err) if is_fatal_security_error(&err) => return Err(err),
                            Err(err) => last_err = Some(err),
                        }
                    }
                }

                if !matched_any_root {
                    return Err(CanonError::OutsideAllowedRoots {
                        path: raw_path.to_owned(),
                    });
                }

                Err(last_err.unwrap_or_else(|| CanonError::OutsideAllowedRoots {
                    path: raw_path.to_owned(),
                }))
            }
            ParsedInputPath::Relative(rel_segments) => {
                let mut last_err: Option<CanonError> = None;
                for root in &self.roots {
                    match resolver(root, raw_path, rel_segments) {
                        Ok(handle) => return Ok(handle),
                        Err(err) if is_fatal_security_error(&err) => return Err(err),
                        Err(err) => last_err = Some(err),
                    }
                }

                Err(last_err.unwrap_or_else(|| CanonError::OutsideAllowedRoots {
                    path: raw_path.to_owned(),
                }))
            }
        }
    }
}

/// Validates a single leaf filename for a not-yet-created file.
///
/// Rejects empty names, `/`, `\0`, `.`, and `..`.
pub fn validate_leaf_name(leaf: &str, raw_path: &str) -> Result<(), CanonError> {
    if leaf.is_empty() {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "empty leaf filename".to_owned(),
        });
    }
    if leaf.contains('\0') {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "null byte in leaf filename".to_owned(),
        });
    }
    if leaf.contains('/') {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "path separator '/' in leaf filename".to_owned(),
        });
    }
    if leaf == ".." {
        return Err(CanonError::PathTraversal {
            path: raw_path.to_owned(),
        });
    }
    if leaf == "." {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "leaf filename '.' is forbidden".to_owned(),
        });
    }
    #[cfg(windows)]
    crate::win_fs::validate_windows_name(leaf, raw_path)?;
    Ok(())
}

#[derive(Debug)]
pub(crate) enum ParsedInputPath {
    Absolute(Vec<String>),
    Relative(Vec<String>),
}

/// Pre-validates raw path input before kernel resolution.
///
/// Rejects empty strings, null bytes, any `..` traversal component (including backslash-delimited
/// traversal), and trailing `/.` components.
/// Whether `path` hides `/`, `\\`, `.` or NUL behind percent-encoding, however often encoded.
fn has_encoded_separator(path: &str) -> bool {
    path.match_indices('%').any(|(at, _)| {
        // `%252f` decodes to `%2f`: skip every nested `25`.
        let mut code = &path.as_bytes()[at + 1..];
        while let Some(rest) = code.strip_prefix(b"25") {
            code = rest;
        }
        code.get(..2).is_some_and(|hex| {
            [b"2f", b"5c", b"2e", b"00"]
                .iter()
                .any(|encoded| hex.eq_ignore_ascii_case(*encoded))
        })
    })
}

pub(crate) fn parse_and_prevalidate_input(raw_path: &str) -> Result<ParsedInputPath, CanonError> {
    if raw_path.is_empty() {
        return Err(CanonError::InvalidPath {
            path: String::new(),
            reason: "path cannot be empty".to_owned(),
        });
    }

    if raw_path.contains('\0') {
        return Err(CanonError::InvalidPath {
            path: raw_path.replace('\0', "\\0"),
            reason: "null byte in path".to_owned(),
        });
    }

    // An upstream that decodes the path would see a separator icy never checked.
    if has_encoded_separator(raw_path) {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "percent-encoded separator, dot or null byte in path".to_owned(),
        });
    }

    // Reject Windows-style backslash traversal (`..\secret`, `a\..\b`).
    for seg in raw_path.split(['/', '\\']) {
        if seg == ".." {
            return Err(CanonError::PathTraversal {
                path: raw_path.to_owned(),
            });
        }
    }

    // Exact "." refers to the root directory itself.
    if raw_path == "." {
        return Ok(ParsedInputPath::Relative(Vec::new()));
    }

    let (drive, rest) = split_drive(raw_path)?;
    let is_absolute = drive.is_some() || rest.starts_with('/');
    let raw_parts: Vec<&str> = rest.split(SEPARATORS).filter(|s| !s.is_empty()).collect();

    // Reject any trailing "." segment (e.g. "/workspace/dir/." or "dir/.").
    if raw_parts.last().copied() == Some(".") {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "trailing '.' path component is forbidden".to_owned(),
        });
    }

    let mut normalized_parts = Vec::with_capacity(raw_parts.len() + 1);
    normalized_parts.extend(drive);
    for part in raw_parts {
        if part == "." {
            // Allow leading/intermediate "./" normalization only when followed by valid segments.
            continue;
        }
        validate_leaf_name(part, raw_path)?;
        normalized_parts.push(part.to_owned());
    }

    if is_absolute {
        Ok(ParsedInputPath::Absolute(normalized_parts))
    } else {
        Ok(ParsedInputPath::Relative(normalized_parts))
    }
}

/// Characters that separate path components on this platform.
#[cfg(unix)]
const SEPARATORS: &[char] = &['/'];
#[cfg(windows)]
const SEPARATORS: &[char] = &['/', '\\'];

/// Splits an uppercase `C:` drive component off an absolute Windows path.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn split_drive(raw_path: &str) -> Result<(Option<String>, &str), CanonError> {
    Ok((None, raw_path))
}

/// Splits an uppercase `C:` drive component off an absolute Windows path.
///
/// Refuses drive-relative (`C:x`), rooted without a drive (`\x`), network (`\\server\share`) and
/// device (`\\?\`, `\\.\`) paths, which depend on process state or leave the local file system.
#[cfg(windows)]
fn split_drive(raw_path: &str) -> Result<(Option<String>, &str), CanonError> {
    let bytes = raw_path.as_bytes();
    if raw_path.starts_with(SEPARATORS) {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "absolute paths must start with a drive letter".to_owned(),
        });
    }
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Ok((None, raw_path));
    }
    let rest = &raw_path[2..];
    if !rest.starts_with(SEPARATORS) {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "drive-relative paths are not allowed".to_owned(),
        });
    }
    Ok((Some(raw_path[..2].to_ascii_uppercase()), rest))
}

#[cfg(windows)]
fn split_absolute_segments(path: &str) -> Result<Vec<String>, CanonError> {
    match split_drive(path)? {
        (Some(drive), rest) => Ok(std::iter::once(drive)
            .chain(
                rest.split(SEPARATORS)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            )
            .collect()),
        (None, _) => Err(CanonError::InvalidPath {
            path: path.to_owned(),
            reason: "expected absolute path".to_owned(),
        }),
    }
}

#[cfg(unix)]
fn split_absolute_segments(path: &str) -> Result<Vec<String>, CanonError> {
    if !path.starts_with('/') {
        return Err(CanonError::InvalidPath {
            path: path.to_owned(),
            reason: "expected absolute path".to_owned(),
        });
    }
    Ok(path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}

fn segment_prefix_matches(candidate: &[String], prefix: &[String]) -> bool {
    candidate.len() >= prefix.len()
        && candidate
            .iter()
            .zip(prefix)
            .all(|(a, b)| segments_equal(a, b))
}

#[cfg(unix)]
fn segments_equal(a: &str, b: &str) -> bool {
    a == b
}

/// Windows file names are case-insensitive. This only selects a candidate root; the handle walk
/// decides whether the path is really beneath it.
#[cfg(windows)]
fn segments_equal(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(unix)]
pub(crate) fn build_canonical_string(root: &AllowedRoot, rel_segments: &[String]) -> String {
    if rel_segments.is_empty() {
        return root.canonical_str.clone();
    }
    let mut out = String::with_capacity(
        root.canonical_str.len() + rel_segments.iter().map(|s| s.len() + 1).sum::<usize>(),
    );
    if root.canonical_str != "/" {
        out.push_str(&root.canonical_str);
    }
    for seg in rel_segments {
        out.push('/');
        out.push_str(seg);
    }
    out
}

fn is_fatal_security_error(err: &CanonError) -> bool {
    matches!(
        err,
        CanonError::PathTraversal { .. }
            | CanonError::SymlinkNotAllowed { .. }
            | CanonError::ToctouDetected { .. }
            | CanonError::InvalidPath { .. }
    )
}

#[cfg(unix)]
pub(crate) fn map_open_errno(errno: Errno, raw_path: &str) -> CanonError {
    match errno {
        Errno::LOOP => CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        },
        Errno::XDEV => CanonError::OutsideAllowedRoots {
            path: raw_path.to_owned(),
        },
        other => CanonError::Io(std::io::Error::from(other)),
    }
}

#[cfg(unix)]
/// Verifies the root directory descriptor has not been tampered with.
pub(crate) fn verify_root_fd(root: &AllowedRoot, raw_path: &str) -> Result<(), CanonError> {
    let st = fstat(&root.dirfd).map_err(std::io::Error::from)?;
    #[allow(clippy::unnecessary_cast)]
    let current = (st.st_dev as u64, st.st_ino as u64);
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || current != root.dev_ino {
        return Err(CanonError::ToctouDetected {
            path: raw_path.to_owned(),
        });
    }
    Ok(())
}

/// Linux `openat2` resolution beneath `root.dirfd` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
#[cfg(target_os = "linux")]
fn resolve_under_root_linux(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ResolvedPathHandle, CanonError> {
    verify_root_fd(root, raw_path)?;

    let resolve_flags =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;

    // Target is the allowed root itself.
    if rel_segments.is_empty() {
        let fd = openat2(
            &root.dirfd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            resolve_flags,
        )
        .map_err(|e| map_open_errno(e, raw_path))?;

        let st = fstat(&fd).map_err(std::io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || (st.st_dev as u64, st.st_ino as u64) != root.dev_ino
        {
            return Err(CanonError::ToctouDetected {
                path: raw_path.to_owned(),
            });
        }

        return Ok(ResolvedPathHandle {
            path: CanonicalPath {
                original: raw_path.to_owned(),
                canonical: root.canonical_str.clone(),
                root: root.canonical_str.clone(),
                verified_beneath_root: true,
            },
            target_fd: Some(fd),
            parent_fd: None,
            pending_leaf: None,
        });
    }

    let rel_joined = rel_segments.join("/");

    // First attempt to open an existing target directly with O_PATH + RESOLVE_BENEATH | NO_SYMLINKS | NO_MAGICLINKS.
    match openat2(
        &root.dirfd,
        &rel_joined,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        resolve_flags,
    ) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(std::io::Error::from)?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                return Err(CanonError::SymlinkNotAllowed {
                    path: raw_path.to_owned(),
                });
            }
            // If raw_path ended with '/', require target to be a directory.
            if raw_path.ends_with('/') && FileType::from_raw_mode(st.st_mode) != FileType::Directory
            {
                return Err(CanonError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "trailing slash on non-directory target".to_owned(),
                });
            }

            Ok(ResolvedPathHandle {
                path: CanonicalPath {
                    original: raw_path.to_owned(),
                    canonical: build_canonical_string(root, rel_segments),
                    root: root.canonical_str.clone(),
                    verified_beneath_root: true,
                },
                target_fd: Some(fd),
                parent_fd: None,
                pending_leaf: None,
            })
        }
        Err(Errno::NOENT) => {
            // Handle not-yet-created leaf file:
            // 1. Reject trailing slash on a non-existent path.
            if raw_path.ends_with('/') {
                return Err(CanonError::Io(std::io::Error::from(Errno::NOENT)));
            }

            // 2. Split into parent + leaf and strictly validate leaf.
            let (leaf, parent_segments) =
                rel_segments
                    .split_last()
                    .ok_or_else(|| CanonError::InvalidPath {
                        path: raw_path.to_owned(),
                        reason: "missing leaf component".to_owned(),
                    })?;
            validate_leaf_name(leaf, raw_path)?;

            // 3. Open the parent directory strictly beneath root with openat2.
            let parent_rel = if parent_segments.is_empty() {
                ".".to_owned()
            } else {
                parent_segments.join("/")
            };

            let parent_fd = openat2(
                &root.dirfd,
                &parent_rel,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                resolve_flags,
            )
            .map_err(|e| map_open_errno(e, raw_path))?;

            let parent_st = fstat(&parent_fd).map_err(std::io::Error::from)?;
            if FileType::from_raw_mode(parent_st.st_mode) != FileType::Directory {
                return Err(CanonError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "parent path is not a directory".to_owned(),
                });
            }

            // 4. Verify via statat(AT_SYMLINK_NOFOLLOW) that the leaf is NOT a symlink (catches
            //    dangling symlinks or TOCTOU symlink creation raced after the initial openat2).
            match statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => Ok(ResolvedPathHandle {
                    path: CanonicalPath {
                        original: raw_path.to_owned(),
                        canonical: build_canonical_string(root, rel_segments),
                        root: root.canonical_str.clone(),
                        verified_beneath_root: true,
                    },
                    target_fd: None,
                    parent_fd: Some(parent_fd),
                    pending_leaf: Some(leaf.clone()),
                }),
                Ok(leaf_st) => {
                    if FileType::from_raw_mode(leaf_st.st_mode) == FileType::Symlink {
                        return Err(CanonError::SymlinkNotAllowed {
                            path: raw_path.to_owned(),
                        });
                    }
                    // A non-symlink file raced into existence between openat2 and statat;
                    // re-open it safely via openat2 rooted at parent_fd.
                    let fd = openat2(
                        &parent_fd,
                        leaf,
                        OFlags::PATH | OFlags::CLOEXEC,
                        Mode::empty(),
                        resolve_flags,
                    )
                    .map_err(|e| map_open_errno(e, raw_path))?;
                    let fd_st = fstat(&fd).map_err(std::io::Error::from)?;
                    #[allow(clippy::unnecessary_cast)]
                    if FileType::from_raw_mode(fd_st.st_mode) == FileType::Symlink
                        || (fd_st.st_dev as u64, fd_st.st_ino as u64)
                            != (leaf_st.st_dev as u64, leaf_st.st_ino as u64)
                    {
                        return Err(CanonError::ToctouDetected {
                            path: raw_path.to_owned(),
                        });
                    }
                    Ok(ResolvedPathHandle {
                        path: CanonicalPath {
                            original: raw_path.to_owned(),
                            canonical: build_canonical_string(root, rel_segments),
                            root: root.canonical_str.clone(),
                            verified_beneath_root: true,
                        },
                        target_fd: Some(fd),
                        parent_fd: None,
                        pending_leaf: None,
                    })
                }
                Err(other) => Err(map_open_errno(other, raw_path)),
            }
        }
        Err(other) => Err(map_open_errno(other, raw_path)),
    }
}

#[cfg(unix)]
/// Portable component-wise `statat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW)` walk.
///
/// Steps one path component at a time starting from `root.dirfd`, rejecting any symlink,
/// non-directory intermediate component, or `(st_dev, st_ino)` TOCTOU swap between `statat`
/// and `openat`.
fn resolve_under_root_component_walk(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ResolvedPathHandle, CanonError> {
    verify_root_fd(root, raw_path)?;

    let mut owned_current: Option<OwnedFd> = None;

    if rel_segments.is_empty() {
        let fd = openat(
            &root.dirfd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_open_errno(e, raw_path))?;
        let st = fstat(&fd).map_err(std::io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || (st.st_dev as u64, st.st_ino as u64) != root.dev_ino
        {
            return Err(CanonError::ToctouDetected {
                path: raw_path.to_owned(),
            });
        }
        return Ok(ResolvedPathHandle {
            path: CanonicalPath {
                original: raw_path.to_owned(),
                canonical: root.canonical_str.clone(),
                root: root.canonical_str.clone(),
                verified_beneath_root: true,
            },
            target_fd: Some(fd),
            parent_fd: None,
            pending_leaf: None,
        });
    }

    let (leaf, parent_segments) =
        rel_segments
            .split_last()
            .ok_or_else(|| CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: "missing leaf component".to_owned(),
            })?;

    // Walk all intermediate directory components with statat(NOFOLLOW) + openat(DIRECTORY | NOFOLLOW).
    for comp in parent_segments {
        validate_leaf_name(comp, raw_path)?;
        let current_fd = owned_current
            .as_ref()
            .map_or_else(|| root.dirfd.as_fd(), AsFd::as_fd);

        let st = statat(current_fd, comp, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| map_open_errno(e, raw_path))?;
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink {
            return Err(CanonError::SymlinkNotAllowed {
                path: raw_path.to_owned(),
            });
        }
        if ft != FileType::Directory {
            return Err(CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: format!("intermediate component '{comp}' is not a directory"),
            });
        }

        let next_fd = openat(
            current_fd,
            comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| map_open_errno(e, raw_path))?;

        let next_st = fstat(&next_fd).map_err(std::io::Error::from)?;
        #[allow(clippy::unnecessary_cast)]
        if FileType::from_raw_mode(next_st.st_mode) != FileType::Directory
            || (next_st.st_dev as u64, next_st.st_ino as u64)
                != (st.st_dev as u64, st.st_ino as u64)
        {
            return Err(CanonError::ToctouDetected {
                path: raw_path.to_owned(),
            });
        }

        owned_current = Some(next_fd);
    }

    // Validate and resolve the leaf component relative to the verified parent dirfd.
    validate_leaf_name(leaf, raw_path)?;
    let parent_borrowed = owned_current
        .as_ref()
        .map_or_else(|| root.dirfd.as_fd(), AsFd::as_fd);

    match statat(parent_borrowed, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => {
            if raw_path.ends_with('/') {
                return Err(CanonError::Io(std::io::Error::from(Errno::NOENT)));
            }
            let parent_fd = match owned_current {
                Some(fd) => fd,
                None => openat(
                    &root.dirfd,
                    ".",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| map_open_errno(e, raw_path))?,
            };
            Ok(ResolvedPathHandle {
                path: CanonicalPath {
                    original: raw_path.to_owned(),
                    canonical: build_canonical_string(root, rel_segments),
                    root: root.canonical_str.clone(),
                    verified_beneath_root: true,
                },
                target_fd: None,
                parent_fd: Some(parent_fd),
                pending_leaf: Some(leaf.clone()),
            })
        }
        Ok(leaf_st) => {
            let ft = FileType::from_raw_mode(leaf_st.st_mode);
            if ft == FileType::Symlink {
                return Err(CanonError::SymlinkNotAllowed {
                    path: raw_path.to_owned(),
                });
            }
            if raw_path.ends_with('/') && ft != FileType::Directory {
                return Err(CanonError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "trailing slash on non-directory target".to_owned(),
                });
            }

            let open_flags = if ft == FileType::Directory {
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
            } else {
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
            };

            let target_fd = match openat(parent_borrowed, leaf, open_flags, Mode::empty()) {
                Ok(fd) => {
                    let fd_st = fstat(&fd).map_err(std::io::Error::from)?;
                    #[allow(clippy::unnecessary_cast)]
                    if FileType::from_raw_mode(fd_st.st_mode) == FileType::Symlink
                        || (fd_st.st_dev as u64, fd_st.st_ino as u64)
                            != (leaf_st.st_dev as u64, leaf_st.st_ino as u64)
                    {
                        return Err(CanonError::ToctouDetected {
                            path: raw_path.to_owned(),
                        });
                    }
                    Some(fd)
                }
                Err(Errno::ACCESS) if ft != FileType::Directory => {
                    // Write-only regular file: re-verify statat(NOFOLLOW) matches exact inode.
                    let re_st = statat(parent_borrowed, leaf, AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|e| map_open_errno(e, raw_path))?;
                    #[allow(clippy::unnecessary_cast)]
                    if FileType::from_raw_mode(re_st.st_mode) == FileType::Symlink
                        || (re_st.st_dev as u64, re_st.st_ino as u64)
                            != (leaf_st.st_dev as u64, leaf_st.st_ino as u64)
                    {
                        return Err(CanonError::ToctouDetected {
                            path: raw_path.to_owned(),
                        });
                    }
                    None
                }
                Err(other) => return Err(map_open_errno(other, raw_path)),
            };

            Ok(ResolvedPathHandle {
                path: CanonicalPath {
                    original: raw_path.to_owned(),
                    canonical: build_canonical_string(root, rel_segments),
                    root: root.canonical_str.clone(),
                    verified_beneath_root: true,
                },
                target_fd,
                parent_fd: None,
                pending_leaf: None,
            })
        }
        Err(other) => Err(map_open_errno(other, raw_path)),
    }
}
