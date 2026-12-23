//! Safe Unix domain socket (`$XDG_RUNTIME_DIR/icy.sock`) listener and `SO_PEERCRED` /
//! `LOCAL_PEERCRED` peer credential extraction with ZERO `unsafe` code.
//!
//! Security invariants:
//! - Socket file permissions are strictly locked to `0600` immediately upon bind.
//! - Refuses to unlink symlinks, regular files, or directories at the target socket path
//!   (only unlinks stale Unix domain sockets).
//! - Uses `tokio::net::UnixStream::peer_cred()` (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on
//!   macOS) to inspect caller UID/GID/PID safely and fails closed if credentials cannot be read.

use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};

#[cfg(unix)]
use axum::extract::connect_info::Connected;
#[cfg(unix)]
use axum::serve::IncomingStream;
#[cfg(unix)]
use tokio::net::UnixListener;

#[cfg(unix)]
use crate::error::{LocalError, LocalResult};

/// Default filename under `$XDG_RUNTIME_DIR` for the local Unix domain socket.
pub const DEFAULT_UNIX_SOCKET_FILENAME: &str = "icy.sock";

/// Verified Unix domain socket peer credentials extracted from `SO_PEERCRED` / `LOCAL_PEERCRED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixPeerCred {
    /// Effective Unix user ID of the connecting process.
    pub uid: u32,
    /// Effective Unix group ID of the connecting process.
    pub gid: u32,
    /// Process ID of the connecting process (if provided by the OS kernel).
    pub pid: Option<i32>,
}

/// Axum `ConnectInfo` attached to every request arriving over a Unix domain socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixConnectInfo {
    /// Verified peer credentials (`None` if `peer_cred()` failed — treated fail-closed).
    pub peer_cred: Option<UnixPeerCred>,
}

#[cfg(unix)]
impl Connected<IncomingStream<'_, UnixListener>> for UnixConnectInfo {
    fn connect_info(stream: IncomingStream<'_, UnixListener>) -> Self {
        match stream.io().peer_cred() {
            Ok(cred) => Self {
                peer_cred: Some(UnixPeerCred {
                    uid: cred.uid(),
                    gid: cred.gid(),
                    pid: cred.pid(),
                }),
            },
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "failed to read Unix domain socket peer credentials (SO_PEERCRED); failing closed"
                );
                Self { peer_cred: None }
            }
        }
    }
}

/// Resolves the default `$XDG_RUNTIME_DIR/icy.sock` path when `$XDG_RUNTIME_DIR` is set and
/// non-empty.
#[must_use]
pub fn default_xdg_socket_path() -> Option<PathBuf> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")?;
    if dir.is_empty() {
        return None;
    }
    Some(PathBuf::from(dir).join(DEFAULT_UNIX_SOCKET_FILENAME))
}

/// RAII cleanup guard that removes a bound Unix domain socket file when dropped (only if the path
/// is still a socket, never clobbering symlinks or regular files).
#[derive(Debug)]
pub struct UnixSocketCleanup {
    path: PathBuf,
}

impl UnixSocketCleanup {
    /// Creates a new cleanup guard for `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Returns the managed socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UnixSocketCleanup {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Ok(meta) = fs::symlink_metadata(&self.path)
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Safely binds a [`UnixListener`] at `path` with strict `0600` socket file permissions.
///
/// Security checks:
/// - Creates parent directories if missing.
/// - Inspects `symlink_metadata(path)`: refuses to unlink symlinks, regular files, or directories;
///   only removes a stale Unix domain socket file before binding.
/// - Immediately sets permissions to `0o600` (`rw-------`).
#[cfg(unix)]
pub fn bind_unix_listener(path: &Path) -> LocalResult<(UnixListener, UnixSocketCleanup)> {
    if path.as_os_str().is_empty() {
        return Err(LocalError::Gateway(
            "Unix socket path must be non-empty".to_owned(),
        ));
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(LocalError::Gateway(format!(
                    "refusing to bind Unix socket over symlink: {}",
                    path.display()
                )));
            }
            if !meta.file_type().is_socket() {
                return Err(LocalError::Gateway(format!(
                    "refusing to overwrite non-socket path: {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(LocalError::Io(err)),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

    Ok((listener, UnixSocketCleanup::new(path.to_path_buf())))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[tokio::test]
    async fn bind_unix_listener_sets_0600_and_reads_peer_cred() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("icy.sock");

        let (listener, guard) = bind_unix_listener(&sock_path).expect("bind unix socket");
        let mode = fs::symlink_metadata(&sock_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "Unix socket permissions must be 0600");

        let client_fut = UnixStream::connect(&sock_path);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let _client = client_res.expect("connect");
        let (server_stream, _addr) = accept_res.expect("accept");

        let cred = server_stream.peer_cred().expect("SO_PEERCRED");
        assert_eq!(cred.pid(), Some(std::process::id() as i32));

        drop(listener);
        drop(guard);
        assert!(
            !sock_path.exists(),
            "UnixSocketCleanup should remove socket file on drop"
        );
    }

    #[test]
    fn bind_unix_listener_refuses_regular_file_and_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let regular = dir.path().join("regular.txt");
        fs::write(&regular, b"do not clobber").expect("write");

        assert!(bind_unix_listener(&regular).is_err());
        assert_eq!(fs::read(&regular).expect("read"), b"do not clobber");

        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&regular, &link).expect("symlink");
        assert!(bind_unix_listener(&link).is_err());
    }
}
