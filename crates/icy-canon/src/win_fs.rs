//! Windows Ring-0 filesystem confinement: handle-relative `NtCreateFile` traversal.
//!
//! This is the Windows counterpart of the `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and
//! `openat(O_NOFOLLOW)` resolvers in [`crate::fs`] and [`crate::fs_exec`].
//!
//! Security invariants:
//! - Every component is opened relative to the handle of its verified parent, one name at a time,
//!   so replacing a parent directory on disk cannot redirect the walk.
//! - `OBJ_DONT_REPARSE` makes the kernel refuse to traverse any reparse point (symlinks, junctions,
//!   mount points). `FILE_OPEN_REPARSE_POINT` opens a final link itself, which is then rejected
//!   from the attributes of the open handle.
//! - The canonical path is read back from the open handle (`GetFinalPathNameByHandleW`), so 8.3
//!   short names and case variants collapse to one spelling, and an object that is not exactly
//!   `depth` components beneath the pinned root is refused.
//! - Names that Win32 would silently rewrite (trailing dots or spaces, `file:stream`, `CON`) are
//!   rejected before any handle is opened.

use std::fs::File;
use std::io::{self, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use icy_sandbox::win_handle as sys;
use icy_types::CanonicalPath;
use uuid::Uuid;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_OPEN, FILE_OPEN_IF, NTCREATEFILE_CREATE_DISPOSITION,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CANT_ACCESS_FILE, ERROR_REPARSE_POINT_ENCOUNTERED,
    ERROR_SHARING_VIOLATION, ERROR_STOPPED_ON_SYMLINK,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, SYNCHRONIZE,
};

use crate::CanonError;
use crate::fs::{AllowedRoot, ResolvedPathHandle, validate_leaf_name};
use crate::fs_exec::{ConfinedReadFile, ConfinedWriteFile};

/// Rejects names that Win32 rewrites or treats as something other than a plain file name.
pub(crate) fn validate_windows_name(name: &str, raw_path: &str) -> Result<(), CanonError> {
    let reject = |reason: &str| {
        Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: reason.to_owned(),
        })
    };
    if name
        .chars()
        .any(|c| c < ' ' || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\'))
    {
        return reject("character not allowed in a Windows file name");
    }
    if name.ends_with(['.', ' ']) {
        return reject("trailing dot or space in a Windows file name");
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end()
        .to_ascii_uppercase();
    let numbered_device = ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            let mut chars = rest.chars();
            matches!(chars.next(), Some('0'..='9' | '¹' | '²' | '³')) && chars.next().is_none()
        })
    });
    if numbered_device
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
    {
        return reject("reserved Windows device name");
    }
    Ok(())
}

/// Turns `\\?\C:\a\b` into `C:/a/b`. Network and device paths are refused.
pub(crate) fn portable_path(final_path: &str) -> Result<String, CanonError> {
    let plain = final_path.strip_prefix(r"\\?\").unwrap_or(final_path);
    let bytes = plain.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(CanonError::InvalidPath {
            path: final_path.to_owned(),
            reason: "path must be on a local drive".to_owned(),
        });
    }
    let mut out = plain.replace('\\', "/");
    out[..1].make_ascii_uppercase();
    Ok(out)
}

fn is_reparse(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

fn map_err(err: io::Error, raw_path: &str) -> CanonError {
    let code = err.raw_os_error().map(i32::cast_unsigned);
    match code {
        Some(
            ERROR_REPARSE_POINT_ENCOUNTERED | ERROR_STOPPED_ON_SYMLINK | ERROR_CANT_ACCESS_FILE,
        ) => CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        },
        _ => CanonError::Io(err),
    }
}

fn toctou(raw_path: &str) -> CanonError {
    CanonError::ToctouDetected {
        path: raw_path.to_owned(),
    }
}

fn invalid(raw_path: &str, reason: impl Into<String>) -> CanonError {
    CanonError::InvalidPath {
        path: raw_path.to_owned(),
        reason: reason.into(),
    }
}

/// Opens an allowed root and returns its canonical path, portable string, handle and identity.
pub(crate) fn open_root(
    configured: &Path,
) -> Result<(PathBuf, String, File, (u64, u64)), CanonError> {
    let resolved = std::fs::canonicalize(configured)?;
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&resolved)?;
    let shown = configured.display().to_string();
    if is_reparse(&dir)? {
        return Err(CanonError::SymlinkNotAllowed { path: shown });
    }
    if !dir.metadata()?.is_dir() {
        return Err(invalid(&shown, "allowed root is not a directory"));
    }
    // Name the root from the handle, not from the earlier lookup.
    let canonical_str = portable_path(&sys::final_path(&dir)?)?;
    let canonical = PathBuf::from(canonical_str.replace('/', "\\"));
    let identity = sys::identity(&dir)?;
    Ok((canonical, canonical_str, dir, identity))
}

fn verify_root(root: &AllowedRoot, raw_path: &str) -> Result<(), CanonError> {
    let dir = root.pinned();
    if !dir.metadata()?.is_dir()
        || is_reparse(dir)?
        || sys::identity(dir)? != root.dev_ino()
        || portable_path(&sys::final_path(dir)?)? != root.canonical_str()
    {
        return Err(toctou(raw_path));
    }
    Ok(())
}

/// Reads the canonical path back from `file` and requires it to be exactly `depth` components
/// beneath `root`.
fn confirm_beneath(
    root: &AllowedRoot,
    file: &File,
    depth: usize,
    raw_path: &str,
) -> Result<String, CanonError> {
    let canonical = portable_path(&sys::final_path(file)?)?;
    let prefix = root.canonical_str().trim_end_matches('/');
    let rest = canonical
        .strip_prefix(prefix)
        .ok_or_else(|| toctou(raw_path))?;
    if depth == 0 {
        return if rest.is_empty() || rest == "/" {
            Ok(root.canonical_str().to_owned())
        } else {
            Err(toctou(raw_path))
        };
    }
    let rest = rest.strip_prefix('/').ok_or_else(|| toctou(raw_path))?;
    if rest.is_empty() || rest.split('/').count() != depth {
        return Err(toctou(raw_path));
    }
    Ok(canonical)
}

fn canonical_path(root: &AllowedRoot, raw_path: &str, canonical: String) -> CanonicalPath {
    CanonicalPath {
        original: raw_path.to_owned(),
        canonical,
        root: root.canonical_str().to_owned(),
        verified_beneath_root: true,
    }
}

/// A verified parent directory, plus the validated name of the leaf inside it.
struct Parent {
    dir: File,
    canonical: String,
    depth: usize,
    leaf: String,
}

impl Parent {
    fn leaf_canonical(&self) -> String {
        format!("{}/{}", self.canonical.trim_end_matches('/'), self.leaf)
    }
}

fn resolve_parent(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<Parent, CanonError> {
    verify_root(root, raw_path)?;
    let (leaf, parents) = rel_segments
        .split_last()
        .ok_or_else(|| invalid(raw_path, "target path must be beneath an allowed root"))?;
    validate_leaf_name(leaf, raw_path)?;

    let mut dir = root.pinned().try_clone()?;
    for name in parents {
        validate_leaf_name(name, raw_path)?;
        let next = sys::open_at(&dir, name, FILE_GENERIC_READ, FILE_OPEN, 0)
            .map_err(|e| map_err(e, raw_path))?;
        if is_reparse(&next)? {
            return Err(CanonError::SymlinkNotAllowed {
                path: raw_path.to_owned(),
            });
        }
        if !next.metadata()?.is_dir() {
            return Err(invalid(
                raw_path,
                format!("intermediate component '{name}' is not a directory"),
            ));
        }
        dir = next;
    }
    let canonical = confirm_beneath(root, &dir, parents.len(), raw_path)?;
    Ok(Parent {
        dir,
        canonical,
        depth: rel_segments.len(),
        leaf: leaf.clone(),
    })
}

/// Opens an existing leaf without following it. Returns `None` if it does not exist.
fn open_leaf(parent: &Parent, access: u32, raw_path: &str) -> Result<Option<File>, CanonError> {
    match sys::open_at(&parent.dir, &parent.leaf, access, FILE_OPEN, 0) {
        Ok(file) if is_reparse(&file)? => Err(CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        }),
        Ok(file) => Ok(Some(file)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(map_err(err, raw_path)),
    }
}

/// Attributes can be read even when the contents are locked or not readable by this user.
fn open_leaf_for_check(parent: &Parent, raw_path: &str) -> Result<Option<File>, CanonError> {
    match open_leaf(parent, FILE_GENERIC_READ, raw_path) {
        Err(CanonError::Io(err))
            if matches!(
                err.raw_os_error().map(i32::cast_unsigned),
                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)
            ) =>
        {
            open_leaf(parent, FILE_READ_ATTRIBUTES | SYNCHRONIZE, raw_path)
        }
        other => other,
    }
}

pub(crate) fn resolve_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ResolvedPathHandle, CanonError> {
    if rel_segments.is_empty() {
        verify_root(root, raw_path)?;
        let dir = root.pinned().try_clone()?;
        let canonical = confirm_beneath(root, &dir, 0, raw_path)?;
        return Ok(ResolvedPathHandle {
            path: canonical_path(root, raw_path, canonical),
            target_fd: Some(dir.into()),
            parent_fd: None,
            pending_leaf: None,
        });
    }

    let parent = resolve_parent(root, raw_path, rel_segments)?;
    let wants_dir = raw_path.ends_with(['/', '\\']);
    match open_leaf_for_check(&parent, raw_path)? {
        Some(file) => {
            if wants_dir && !file.metadata()?.is_dir() {
                return Err(invalid(raw_path, "trailing slash on non-directory target"));
            }
            let canonical = confirm_beneath(root, &file, parent.depth, raw_path)?;
            Ok(ResolvedPathHandle {
                path: canonical_path(root, raw_path, canonical),
                target_fd: Some(file.into()),
                parent_fd: None,
                pending_leaf: None,
            })
        }
        None if wants_dir => Err(CanonError::Io(io::ErrorKind::NotFound.into())),
        None => Ok(ResolvedPathHandle {
            path: canonical_path(root, raw_path, parent.leaf_canonical()),
            target_fd: None,
            parent_fd: Some(parent.dir.into()),
            pending_leaf: Some(parent.leaf),
        }),
    }
}

pub(crate) fn open_read_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ConfinedReadFile, CanonError> {
    let parent = resolve_parent(root, raw_path, rel_segments)?;
    let file = open_leaf(&parent, FILE_GENERIC_READ, raw_path)?
        .ok_or_else(|| CanonError::Io(io::ErrorKind::NotFound.into()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid(
            raw_path,
            "confined read target must be a regular file",
        ));
    }
    let canonical = confirm_beneath(root, &file, parent.depth, raw_path)?;
    Ok(ConfinedReadFile {
        path: canonical_path(root, raw_path, canonical),
        dev_ino: sys::identity(&file)?,
        byte_len: meta.len(),
        file,
    })
}

fn create_leaf(
    dir: &File,
    leaf: &str,
    extra_access: u32,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    raw_path: &str,
) -> Result<File, CanonError> {
    let file = sys::open_at(
        dir,
        leaf,
        FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | extra_access,
        disposition,
        0,
    )
    .map_err(|e| map_err(e, raw_path))?;
    // The open never follows a link, so a raced link is caught here before any byte is written.
    if is_reparse(&file)? {
        return Err(CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        });
    }
    if !file.metadata()?.is_file() {
        return Err(invalid(
            raw_path,
            "confined write target must be a regular file",
        ));
    }
    Ok(file)
}

/// Refuses an existing link, directory or device at the leaf.
fn check_write_target(parent: &Parent, raw_path: &str) -> Result<(), CanonError> {
    match open_leaf(parent, FILE_READ_ATTRIBUTES | SYNCHRONIZE, raw_path)? {
        Some(file) if !file.metadata()?.is_file() => Err(invalid(
            raw_path,
            "confined write target exists and is not a regular file",
        )),
        _ => Ok(()),
    }
}

pub(crate) fn open_write_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
    create_new: bool,
) -> Result<ConfinedWriteFile, CanonError> {
    let parent = resolve_parent(root, raw_path, rel_segments)?;
    check_write_target(&parent, raw_path)?;
    let disposition = if create_new {
        FILE_CREATE
    } else {
        FILE_OPEN_IF
    };
    let file = create_leaf(&parent.dir, &parent.leaf, 0, disposition, raw_path)?;
    let canonical = confirm_beneath(root, &file, parent.depth, raw_path)?;
    // Truncate only after the handle is known to be the right regular file.
    if !create_new {
        file.set_len(0)?;
    }
    Ok(ConfinedWriteFile {
        path: canonical_path(root, raw_path, canonical),
        dev_ino: sys::identity(&file)?,
        file,
    })
}

pub(crate) fn write_atomic_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
    contents: &[u8],
) -> Result<CanonicalPath, CanonError> {
    let parent = resolve_parent(root, raw_path, rel_segments)?;
    check_write_target(&parent, raw_path)?;

    let tmp_name = format!(".icy-atomic-{}", Uuid::now_v7().simple());
    let mut tmp = create_leaf(&parent.dir, &tmp_name, DELETE, FILE_CREATE, raw_path)?;
    let written = (|| {
        tmp.write_all(contents)?;
        tmp.sync_all()?;
        // Re-check right before the rename so a raced link fails instead of being replaced.
        check_write_target(&parent, raw_path)?;
        sys::rename_at(&tmp, &parent.dir, &parent.leaf).map_err(|e| map_err(e, raw_path))?;
        confirm_beneath(root, &tmp, parent.depth, raw_path)
    })();
    match written {
        Ok(canonical) => Ok(canonical_path(root, raw_path, canonical)),
        Err(err) => {
            let _ = sys::delete_on_close(&tmp);
            Err(err)
        }
    }
}

/// Creates `leaf` exclusively inside an already verified parent directory.
pub(crate) fn create_in_parent(
    parent: &std::os::windows::io::OwnedHandle,
    leaf: &str,
    contents: &[u8],
    raw_path: &str,
) -> Result<(), CanonError> {
    let dir = File::from(parent.try_clone()?);
    let mut file = create_leaf(&dir, leaf, 0, FILE_CREATE, raw_path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}
