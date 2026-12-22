//! TOCTOU-free, file-descriptor-backed local workspace file reader and atomic writer.
//!
//! Built directly on [`FsConfinement`]'s pinned allowed-root directory descriptors (`dirfd`) and
//! kernel `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` on Linux (with
//! component-wise `statat(AT_SYMLINK_NOFOLLOW)` + `openat(O_NOFOLLOW)` + `(st_dev, st_ino)`
//! verification on non-Linux Unix targets, and handle-relative `NtCreateFile` on Windows).
//!
//! Security invariants:
//! - Zero `unsafe` code here (`std::fs::File::from(OwnedFd)` is safe Rust). The Windows backend
//!   keeps its system calls in one module, `icy_sandbox::win_handle`.
//! - Never re-opens a resolved string path; all reads and writes operate strictly through the
//!   kernel-validated file descriptor or pinned parent directory descriptor.
//! - Rejects symlinks (intermediate, final, dangling, or raced), magiclinks, `..` traversal,
//!   paths outside `allowed_roots`, and non-regular files (FIFOs, sockets, devices, directories).
//! - Atomic writes stage into a unique `O_CREAT | O_EXCL | O_NOFOLLOW` sibling inside the
//!   verified `parent_fd`, `sync_all`, re-verify the target is not a symlink, and `renameat`
//!   strictly within `parent_fd`.

use std::fs::File;
use std::io::Read;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};

use icy_types::CanonicalPath;
#[cfg(all(unix, not(target_os = "linux")))]
use rustix::fs::openat;
#[cfg(unix)]
use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, fsync, renameat, statat, unlinkat};
#[cfg(target_os = "linux")]
use rustix::fs::{ResolveFlags, openat2};
#[cfg(unix)]
use rustix::io::Errno;
#[cfg(unix)]
use uuid::Uuid;

use crate::CanonError;
#[cfg(unix)]
use crate::fs::{AllowedRoot, build_canonical_string, map_open_errno, verify_root_fd};
use crate::fs::{
    FsConfinement, ResolvedPathHandle, parse_and_prevalidate_input, validate_leaf_name,
};
#[cfg(windows)]
use crate::win_fs::{open_read_under_root, open_write_under_root, write_atomic_under_root};

/// Default upper bound for [`ConfinedFileExecutor::read_confined_bytes`] (64 MiB).
pub const DEFAULT_MAX_READ_BYTES: usize = 64 * 1024 * 1024;

/// A validated, open read-only regular file handle strictly confined beneath an allowed root.
#[derive(Debug)]
pub struct ConfinedReadFile {
    pub path: CanonicalPath,
    pub file: File,
    pub dev_ino: (u64, u64),
    pub byte_len: u64,
}

/// A validated, open write-only regular file handle strictly confined beneath an allowed root.
#[derive(Debug)]
pub struct ConfinedWriteFile {
    pub path: CanonicalPath,
    pub file: File,
    pub dev_ino: (u64, u64),
}

/// FD-backed local file executor eliminating string-path TOCTOU races for confined workspace files.
#[derive(Debug)]
pub struct ConfinedFileExecutor<'a> {
    fs: &'a FsConfinement,
    max_read_bytes: usize,
}

impl<'a> ConfinedFileExecutor<'a> {
    /// Creates a new [`ConfinedFileExecutor`] backed by `fs` with [`DEFAULT_MAX_READ_BYTES`].
    #[must_use]
    pub const fn new(fs: &'a FsConfinement) -> Self {
        Self {
            fs,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        }
    }

    /// Overrides the maximum read size enforced by [`Self::read_confined_bytes`].
    #[must_use]
    pub const fn with_max_read_bytes(mut self, max_read_bytes: usize) -> Self {
        self.max_read_bytes = max_read_bytes;
        self
    }

    /// Returns the configured maximum read size in bytes.
    #[must_use]
    pub const fn max_read_bytes(&self) -> usize {
        self.max_read_bytes
    }

    /// Opens an existing regular file strictly beneath an allowed root for reading via kernel
    /// FD-backed resolution (`openat2` on Linux, component walk on non-Linux).
    pub fn open_confined_read(&self, raw_path: &str) -> Result<ConfinedReadFile, CanonError> {
        if ends_with_separator(raw_path) {
            return Err(CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: "cannot open trailing-slash directory path for file read".to_owned(),
            });
        }
        let parsed = parse_and_prevalidate_input(raw_path)?;
        #[cfg(target_os = "linux")]
        {
            self.fs
                .dispatch_resolution(raw_path, &parsed, open_read_under_root_linux)
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            self.fs
                .dispatch_resolution(raw_path, &parsed, open_read_under_root_component_walk)
        }
        #[cfg(windows)]
        {
            self.fs
                .dispatch_resolution(raw_path, &parsed, open_read_under_root)
        }
    }

    /// Reads an existing confined regular file directly from its verified file descriptor,
    /// enforcing [`Self::max_read_bytes`].
    pub fn read_confined_bytes(
        &self,
        raw_path: &str,
    ) -> Result<(CanonicalPath, Vec<u8>), CanonError> {
        self.read_confined_bytes_bounded(raw_path, self.max_read_bytes)
    }

    /// Reads an existing confined regular file directly from its verified file descriptor,
    /// failing closed if the file exceeds `max_bytes`.
    pub fn read_confined_bytes_bounded(
        &self,
        raw_path: &str,
        max_bytes: usize,
    ) -> Result<(CanonicalPath, Vec<u8>), CanonError> {
        let mut handle = self.open_confined_read(raw_path)?;
        if handle.byte_len > max_bytes as u64 {
            return Err(CanonError::InvalidPath {
                path: handle.path.canonical,
                reason: format!(
                    "file size {} bytes exceeds confined read limit ({max_bytes} bytes)",
                    handle.byte_len
                ),
            });
        }

        let mut buf =
            Vec::with_capacity(usize::try_from(handle.byte_len).unwrap_or(0).min(max_bytes));
        let limit = (max_bytes as u64).saturating_add(1);
        let mut limited = (&mut handle.file).take(limit);
        limited.read_to_end(&mut buf)?;

        if buf.len() > max_bytes {
            return Err(CanonError::InvalidPath {
                path: handle.path.canonical,
                reason: format!("file grew past confined read limit ({max_bytes} bytes)"),
            });
        }

        Ok((handle.path, buf))
    }

    /// Opens a regular file strictly beneath an allowed root for writing via pinned `parent_fd`
    /// and `openat2` / `openat(..., O_CREAT | O_NOFOLLOW | O_CLOEXEC)`.
    ///
    /// When `create_new` is `true`, uses `O_EXCL` so an existing file fails instead of truncating.
    /// When `create_new` is `false`, truncates an existing regular file (still refusing symlinks).
    pub fn open_confined_write(
        &self,
        raw_path: &str,
        create_new: bool,
    ) -> Result<ConfinedWriteFile, CanonError> {
        if ends_with_separator(raw_path) {
            return Err(CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: "cannot open trailing-slash directory path for file write".to_owned(),
            });
        }
        let parsed = parse_and_prevalidate_input(raw_path)?;
        self.fs
            .dispatch_resolution(raw_path, &parsed, |root, raw, rel_segments| {
                open_write_under_root(root, raw, rel_segments, create_new)
            })
    }

    /// Atomically writes `contents` to `raw_path` using only pinned kernel descriptors:
    /// 1. Resolves the parent directory strictly beneath `allowed_roots` (`openat2` / component walk).
    /// 2. Rejects any existing symlink or directory at the leaf name via `statat(SYMLINK_NOFOLLOW)`.
    /// 3. Creates a unique sibling temp file inside `parent_fd` with `O_CREAT | O_EXCL | O_NOFOLLOW`.
    /// 4. Writes `contents` and calls `sync_all()`.
    /// 5. Re-verifies via `statat(SYMLINK_NOFOLLOW)` that no symlink raced into `leaf`.
    /// 6. Atomically `renameat(&parent_fd, tmp, &parent_fd, leaf)` and best-effort `fsync(&parent_fd)`.
    pub fn write_confined_bytes_atomic(
        &self,
        raw_path: &str,
        contents: &[u8],
    ) -> Result<CanonicalPath, CanonError> {
        if ends_with_separator(raw_path) {
            return Err(CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: "cannot write to trailing-slash directory path".to_owned(),
            });
        }
        let parsed = parse_and_prevalidate_input(raw_path)?;
        self.fs
            .dispatch_resolution(raw_path, &parsed, |root, raw, rel_segments| {
                write_atomic_under_root(root, raw, rel_segments, contents)
            })
    }

    /// Creates a new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) directly from a
    /// [`ResolvedPathHandle`] whose `parent_fd` and `pending_leaf` were already validated by
    /// [`FsConfinement::open_confined`].
    pub fn create_from_handle(
        handle: &ResolvedPathHandle,
        contents: &[u8],
    ) -> Result<CanonicalPath, CanonError> {
        let parent_fd = handle
            .parent_fd
            .as_ref()
            .ok_or_else(|| CanonError::InvalidPath {
                path: handle.path.canonical.clone(),
                reason: "ResolvedPathHandle does not carry a pending parent_fd".to_owned(),
            })?;
        let leaf = handle
            .pending_leaf
            .as_deref()
            .ok_or_else(|| CanonError::InvalidPath {
                path: handle.path.canonical.clone(),
                reason: "ResolvedPathHandle does not carry a pending_leaf".to_owned(),
            })?;
        validate_leaf_name(leaf, &handle.path.original)?;
        write_new_leaf(parent_fd, leaf, contents, &handle.path.original)?;
        Ok(handle.path.clone())
    }
}

#[cfg(unix)]
fn ends_with_separator(raw_path: &str) -> bool {
    raw_path.ends_with('/')
}

#[cfg(windows)]
fn ends_with_separator(raw_path: &str) -> bool {
    raw_path.ends_with(['/', '\\'])
}

#[cfg(windows)]
use crate::win_fs::create_in_parent as write_new_leaf;

#[cfg(unix)]
fn write_new_leaf(
    parent_fd: &OwnedFd,
    leaf: &str,
    contents: &[u8],
    raw_path: &str,
) -> Result<(), CanonError> {
    let fd = open_leaf_under_parent(
        parent_fd.as_fd(),
        leaf,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
        raw_path,
    )?;
    let st = fstat(&fd).map_err(std::io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(CanonError::ToctouDetected {
            path: raw_path.to_owned(),
        });
    }

    let mut file = File::from(fd);
    file.write_all(contents)?;
    file.sync_all()?;
    let _ = fsync(parent_fd);
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_read_under_root_linux(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ConfinedReadFile, CanonError> {
    verify_root_fd(root, raw_path)?;
    if rel_segments.is_empty() {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "cannot read allowed root directory as a regular file".to_owned(),
        });
    }

    let rel_joined = rel_segments.join("/");
    let resolve_flags =
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
    let fd = openat2(
        root.dirfd(),
        &rel_joined,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        resolve_flags,
    )
    .map_err(|e| map_open_errno(e, raw_path))?;

    validate_regular_read_fd(root, raw_path, rel_segments, fd)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_read_under_root_component_walk(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<ConfinedReadFile, CanonError> {
    let (parent_fd, leaf) = resolve_parent_dirfd(root, raw_path, rel_segments)?;
    let leaf_st = statat(&parent_fd, &leaf, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| map_open_errno(e, raw_path))?;
    let ft = FileType::from_raw_mode(leaf_st.st_mode);
    if ft == FileType::Symlink {
        return Err(CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        });
    }
    if ft != FileType::RegularFile {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "confined read target must be a regular file".to_owned(),
        });
    }

    let fd = openat(
        &parent_fd,
        &leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| map_open_errno(e, raw_path))?;

    let fd_st = fstat(&fd).map_err(std::io::Error::from)?;
    #[allow(clippy::unnecessary_cast)]
    if FileType::from_raw_mode(fd_st.st_mode) != FileType::RegularFile
        || (fd_st.st_dev as u64, fd_st.st_ino as u64)
            != (leaf_st.st_dev as u64, leaf_st.st_ino as u64)
    {
        return Err(CanonError::ToctouDetected {
            path: raw_path.to_owned(),
        });
    }

    validate_regular_read_fd(root, raw_path, rel_segments, fd)
}

#[cfg(unix)]
fn validate_regular_read_fd(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
    fd: OwnedFd,
) -> Result<ConfinedReadFile, CanonError> {
    let st = fstat(&fd).map_err(std::io::Error::from)?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Symlink {
        return Err(CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        });
    }
    if ft != FileType::RegularFile {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "confined read target must be a regular file".to_owned(),
        });
    }

    #[allow(clippy::unnecessary_cast)]
    let dev_ino = (st.st_dev as u64, st.st_ino as u64);
    #[allow(clippy::unnecessary_cast)]
    let byte_len = u64::try_from(st.st_size).unwrap_or(0);

    Ok(ConfinedReadFile {
        path: CanonicalPath {
            original: raw_path.to_owned(),
            canonical: build_canonical_string(root, rel_segments),
            root: root.canonical_str().to_owned(),
            verified_beneath_root: true,
        },
        file: File::from(fd),
        dev_ino,
        byte_len,
    })
}

#[cfg(unix)]
fn open_write_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
    create_new: bool,
) -> Result<ConfinedWriteFile, CanonError> {
    let (parent_fd, leaf) = resolve_parent_dirfd(root, raw_path, rel_segments)?;
    reject_existing_symlink_or_non_regular(&parent_fd, &leaf, raw_path)?;

    let mut flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    if create_new {
        flags |= OFlags::EXCL;
    } else {
        flags |= OFlags::TRUNC;
    }

    let fd = open_leaf_under_parent(
        parent_fd.as_fd(),
        &leaf,
        flags,
        Mode::from_bits_truncate(0o600),
        raw_path,
    )?;

    let st = fstat(&fd).map_err(std::io::Error::from)?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Symlink {
        return Err(CanonError::SymlinkNotAllowed {
            path: raw_path.to_owned(),
        });
    }
    if ft != FileType::RegularFile {
        return Err(CanonError::InvalidPath {
            path: raw_path.to_owned(),
            reason: "confined write target must be a regular file".to_owned(),
        });
    }

    #[allow(clippy::unnecessary_cast)]
    let dev_ino = (st.st_dev as u64, st.st_ino as u64);

    Ok(ConfinedWriteFile {
        path: CanonicalPath {
            original: raw_path.to_owned(),
            canonical: build_canonical_string(root, rel_segments),
            root: root.canonical_str().to_owned(),
            verified_beneath_root: true,
        },
        file: File::from(fd),
        dev_ino,
    })
}

#[cfg(unix)]
fn write_atomic_under_root(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
    contents: &[u8],
) -> Result<CanonicalPath, CanonError> {
    let (parent_fd, leaf) = resolve_parent_dirfd(root, raw_path, rel_segments)?;
    reject_existing_symlink_or_non_regular(&parent_fd, &leaf, raw_path)?;

    let tmp_name = format!(".icy-atomic-{}", Uuid::now_v7().simple());
    let tmp_fd = open_leaf_under_parent(
        parent_fd.as_fd(),
        &tmp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
        raw_path,
    )?;

    let write_res: Result<(), CanonError> = (|| {
        let mut tmp_file = File::from(tmp_fd);
        tmp_file.write_all(contents)?;
        tmp_file.sync_all()?;
        drop(tmp_file);

        // Re-check right before rename so a raced symlink fails closed instead of silently swapping.
        reject_existing_symlink_or_non_regular(&parent_fd, &leaf, raw_path)?;

        renameat(&parent_fd, &tmp_name, &parent_fd, &leaf)
            .map_err(|e| map_open_errno(e, raw_path))?;
        let _ = fsync(&parent_fd);
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = unlinkat(&parent_fd, &tmp_name, AtFlags::empty());
        return Err(err);
    }

    Ok(CanonicalPath {
        original: raw_path.to_owned(),
        canonical: build_canonical_string(root, rel_segments),
        root: root.canonical_str().to_owned(),
        verified_beneath_root: true,
    })
}

#[cfg(unix)]
fn reject_existing_symlink_or_non_regular(
    parent_fd: &OwnedFd,
    leaf: &str,
    raw_path: &str,
) -> Result<(), CanonError> {
    match statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Symlink {
                return Err(CanonError::SymlinkNotAllowed {
                    path: raw_path.to_owned(),
                });
            }
            if ft != FileType::RegularFile {
                return Err(CanonError::InvalidPath {
                    path: raw_path.to_owned(),
                    reason: "confined write target exists and is not a regular file".to_owned(),
                });
            }
            Ok(())
        }
        Err(other) => Err(map_open_errno(other, raw_path)),
    }
}

#[cfg(unix)]
fn resolve_parent_dirfd(
    root: &AllowedRoot,
    raw_path: &str,
    rel_segments: &[String],
) -> Result<(OwnedFd, String), CanonError> {
    verify_root_fd(root, raw_path)?;
    let (leaf, parent_segments) =
        rel_segments
            .split_last()
            .ok_or_else(|| CanonError::InvalidPath {
                path: raw_path.to_owned(),
                reason: "target path must refer to a file beneath an allowed root".to_owned(),
            })?;
    validate_leaf_name(leaf, raw_path)?;

    #[cfg(target_os = "linux")]
    {
        let resolve_flags =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        let parent_rel = if parent_segments.is_empty() {
            ".".to_owned()
        } else {
            parent_segments.join("/")
        };
        let parent_fd = openat2(
            root.dirfd(),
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
        Ok((parent_fd, leaf.clone()))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut owned_current: Option<OwnedFd> = None;
        for comp in parent_segments {
            validate_leaf_name(comp, raw_path)?;
            let current_fd = owned_current
                .as_ref()
                .map_or_else(|| root.dirfd(), AsFd::as_fd);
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
        let parent_fd = match owned_current {
            Some(fd) => fd,
            None => openat(
                root.dirfd(),
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| map_open_errno(e, raw_path))?,
        };
        Ok((parent_fd, leaf.clone()))
    }
}

#[cfg(unix)]
fn open_leaf_under_parent(
    parent_fd: std::os::fd::BorrowedFd<'_>,
    leaf: &str,
    flags: OFlags,
    mode: Mode,
    raw_path: &str,
) -> Result<OwnedFd, CanonError> {
    #[cfg(target_os = "linux")]
    {
        let resolve_flags =
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS;
        openat2(parent_fd, leaf, flags, mode, resolve_flags)
            .map_err(|e| map_open_errno(e, raw_path))
    }
    #[cfg(not(target_os = "linux"))]
    {
        openat(parent_fd, leaf, flags, mode).map_err(|e| map_open_errno(e, raw_path))
    }
}
