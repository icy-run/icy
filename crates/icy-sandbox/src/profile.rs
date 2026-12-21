//! Declarative, deny-by-default [`SandboxProfile`] specification and strict validator.

use std::path::{Component, Path, PathBuf};

use crate::error::SandboxError;

/// OS-level confinement policy applied to a spawned child process before `execve`.
///
/// Defaults are strictly **deny-by-default**:
/// - No user filesystem paths are readable or writable unless explicitly listed
///   (minimal OS runtime loader paths such as `/usr`, `/lib`, `/bin`, `/dev/null` are granted
///   read-only by the platform backend so standard executables can launch).
/// - All outbound and inbound network access is denied (`allow_network = false`,
///   `allowed_tcp_ports = []`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SandboxProfile {
    /// Absolute filesystem paths (files or directories) the child may read (and execute).
    pub allowed_read_paths: Vec<PathBuf>,
    /// Absolute filesystem paths (files or directories) the child may read and write.
    pub allowed_write_paths: Vec<PathBuf>,
    /// Explicit TCP ports the child may connect to when `allow_network` is `false`.
    pub allowed_tcp_ports: Vec<u16>,
    /// Whether unrestricted network access is permitted (`false` by default).
    pub allow_network: bool,
}

impl SandboxProfile {
    /// Creates a strictly deny-by-default [`SandboxProfile`] with no allowed paths or network.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a single read-only path to [`Self::allowed_read_paths`].
    #[must_use]
    pub fn with_read_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.allowed_read_paths.push(path.into());
        self
    }

    /// Extends [`Self::allowed_read_paths`] with multiple paths.
    #[must_use]
    pub fn with_read_paths<I, P>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.allowed_read_paths
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Adds a single read-write path to [`Self::allowed_write_paths`].
    #[must_use]
    pub fn with_write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.allowed_write_paths.push(path.into());
        self
    }

    /// Extends [`Self::allowed_write_paths`] with multiple paths.
    #[must_use]
    pub fn with_write_paths<I, P>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.allowed_write_paths
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Allows outbound TCP connections to `port` (used when `allow_network` is `false`).
    #[must_use]
    pub fn with_tcp_port(mut self, port: u16) -> Self {
        self.allowed_tcp_ports.push(port);
        self
    }

    /// Extends [`Self::allowed_tcp_ports`] with multiple ports.
    #[must_use]
    pub fn with_tcp_ports<I>(mut self, ports: I) -> Self
    where
        I: IntoIterator<Item = u16>,
    {
        self.allowed_tcp_ports.extend(ports);
        self
    }

    /// Sets whether unrestricted network access is allowed.
    #[must_use]
    pub fn with_allow_network(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self
    }

    /// Validates every path and port in the profile before applying OS confinement.
    ///
    /// Rejects:
    /// - Empty or relative paths
    /// - Paths containing parent traversal (`..`)
    /// - Paths containing NUL (`\0`) or ASCII newline/carriage-return control characters
    /// - TCP port `0`
    pub fn validate(&self) -> Result<(), SandboxError> {
        for path in &self.allowed_read_paths {
            validate_sandbox_path(path)?;
        }
        for path in &self.allowed_write_paths {
            validate_sandbox_path(path)?;
        }
        for &port in &self.allowed_tcp_ports {
            if port == 0 {
                return Err(SandboxError::InvalidPort(port));
            }
        }
        Ok(())
    }
}

/// Validates a single sandbox path for absoluteness, traversal absence, and safe encoding.
pub(crate) fn validate_sandbox_path(path: &Path) -> Result<(), SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if !path.is_absolute() {
        return Err(SandboxError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must be absolute".to_owned(),
        });
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(SandboxError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not contain NUL bytes".to_owned(),
        });
    }
    if raw.contains('\n') || raw.contains('\r') {
        return Err(SandboxError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not contain newline or carriage-return characters".to_owned(),
        });
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(SandboxError::InvalidPath {
                path: path.to_path_buf(),
                reason: "path must not contain '..' traversal segments".to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_is_deny_all_and_valid() {
        let p = SandboxProfile::new();
        assert!(!p.allow_network);
        assert!(p.allowed_read_paths.is_empty());
        assert!(p.allowed_write_paths.is_empty());
        assert!(p.allowed_tcp_ports.is_empty());
        assert!(p.validate().is_ok());
    }

    #[test]
    fn rejects_relative_traversal_nul_and_zero_port() {
        let rel = SandboxProfile::new().with_read_path("relative/path");
        assert!(matches!(
            rel.validate(),
            Err(SandboxError::InvalidPath { .. })
        ));

        let trav = SandboxProfile::new().with_read_path("/tmp/ok/../secret");
        assert!(matches!(
            trav.validate(),
            Err(SandboxError::InvalidPath { .. })
        ));

        let nl = SandboxProfile::new().with_write_path("/tmp/bad\npath");
        assert!(matches!(
            nl.validate(),
            Err(SandboxError::InvalidPath { .. })
        ));

        let zero_port = SandboxProfile::new().with_tcp_port(0);
        assert!(matches!(
            zero_port.validate(),
            Err(SandboxError::InvalidPort(0))
        ));
    }
}
