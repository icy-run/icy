//! Pure-data child process confinement profile builders derived from session `allowed_roots`.
//!
//! Produces validated, deny-by-default [`ChildConfinementPolicy`] values and converts them
//! directly into [`icy_sandbox::SandboxProfile`] for both stdio MCP servers and native shell
//! child processes—with zero `unsafe` code.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use icy_sandbox::SandboxProfile;
use serde::{Deserialize, Serialize};

use crate::CanonError;
use crate::fs::{AllowedRoot, FsConfinement};
use crate::shell_ast::is_sensitive_path;

/// Target child workload class for confinement profile derivation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChildConfinementKind {
    /// Local stdio MCP server spawned by `icy-local`.
    StdioMcpServer,
    /// Native shell / subprocess spawned on behalf of an agent tool call.
    NativeShell,
}

/// Pure-data, deny-by-default child confinement specification compatible with
/// [`icy_sandbox::SandboxProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildConfinementPolicy {
    pub kind: ChildConfinementKind,
    pub allowed_read_paths: Vec<PathBuf>,
    pub allowed_write_paths: Vec<PathBuf>,
    pub allowed_tcp_ports: Vec<u16>,
    pub allow_network: bool,
    pub working_dir: Option<PathBuf>,
}

impl ChildConfinementPolicy {
    /// Validates and converts this policy into an [`icy_sandbox::SandboxProfile`].
    pub fn to_sandbox_profile(&self) -> Result<SandboxProfile, CanonError> {
        let profile = SandboxProfile::new()
            .with_read_paths(self.allowed_read_paths.iter().cloned())
            .with_write_paths(self.allowed_write_paths.iter().cloned())
            .with_tcp_ports(self.allowed_tcp_ports.iter().copied())
            .with_allow_network(self.allow_network);

        profile
            .validate()
            .map_err(|err| CanonError::InvalidConfig(format!("invalid SandboxProfile: {err}")))?;
        Ok(profile)
    }
}

impl TryFrom<&ChildConfinementPolicy> for SandboxProfile {
    type Error = CanonError;

    fn try_from(policy: &ChildConfinementPolicy) -> Result<Self, Self::Error> {
        policy.to_sandbox_profile()
    }
}

/// Fail-closed builder for [`ChildConfinementPolicy`] and [`SandboxProfile`] derived from
/// session `allowed_roots`.
#[derive(Clone, Debug)]
pub struct ChildConfinementBuilder {
    kind: ChildConfinementKind,
    root_paths: Vec<PathBuf>,
    extra_read_paths: Vec<PathBuf>,
    extra_write_paths: Vec<PathBuf>,
    tcp_ports: Vec<u16>,
    allow_network: bool,
    read_only: bool,
    working_dir: Option<PathBuf>,
}

impl ChildConfinementBuilder {
    /// Initializes a builder from an already-pinned [`FsConfinement`].
    #[must_use]
    pub fn from_fs_confinement(fs: &FsConfinement, kind: ChildConfinementKind) -> Self {
        let root_paths: Vec<PathBuf> = fs
            .roots()
            .iter()
            .map(|r| r.canonical_path().to_path_buf())
            .collect();
        let working_dir = root_paths.first().cloned();
        Self {
            kind,
            root_paths,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            tcp_ports: Vec::new(),
            allow_network: false,
            read_only: false,
            working_dir,
        }
    }

    /// Initializes a builder from raw `allowed_roots` paths by opening and canonicalizing each
    /// root via [`AllowedRoot::open`]. Fails closed if `allowed_roots` is empty or invalid.
    pub fn from_allowed_roots<I, P>(
        allowed_roots: I,
        kind: ChildConfinementKind,
    ) -> Result<Self, CanonError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut root_paths = Vec::new();
        for raw in allowed_roots {
            let opened = AllowedRoot::open(raw)?;
            root_paths.push(opened.canonical_path().to_path_buf());
        }
        if root_paths.is_empty() {
            return Err(CanonError::EmptyAllowedRoots);
        }
        let working_dir = root_paths.first().cloned();
        Ok(Self {
            kind,
            root_paths,
            extra_read_paths: Vec::new(),
            extra_write_paths: Vec::new(),
            tcp_ports: Vec::new(),
            allow_network: false,
            read_only: false,
            working_dir,
        })
    }

    /// Restricts `allowed_roots` to read-only access (leaving `allowed_write_paths` empty).
    #[must_use]
    pub const fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Grants read-only access to the resolved child executable path (if clean and absolute).
    #[must_use]
    pub fn with_executable(mut self, command: &str) -> Self {
        if let Some(exe) = resolve_executable_path(command)
            && is_clean_absolute(&exe)
            && !is_sensitive_path(&exe.to_string_lossy())
        {
            self.extra_read_paths.push(exe);
        }
        self
    }

    /// Grants read-only access to existing clean absolute script paths passed as CLI arguments
    /// (for stdio MCP server entrypoints), while strictly refusing sensitive credential paths.
    #[must_use]
    pub fn with_script_args(mut self, args: &[String]) -> Self {
        for arg in args {
            let p = Path::new(arg);
            if !is_clean_absolute(p) || !p.exists() {
                continue;
            }
            let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            if is_clean_absolute(&resolved) && !is_sensitive_path(&resolved.to_string_lossy()) {
                self.extra_read_paths.push(resolved);
            }
        }
        self
    }

    /// Explicitly adds a validated clean absolute read-only path.
    pub fn with_extra_read_path(mut self, path: impl AsRef<Path>) -> Result<Self, CanonError> {
        let p = validate_clean_policy_path(path.as_ref())?;
        self.extra_read_paths.push(p);
        Ok(self)
    }

    /// Explicitly adds a validated clean absolute read-write path.
    pub fn with_extra_write_path(mut self, path: impl AsRef<Path>) -> Result<Self, CanonError> {
        let p = validate_clean_policy_path(path.as_ref())?;
        self.extra_write_paths.push(p);
        Ok(self)
    }

    /// Allows specific outbound TCP ports (rejecting port `0`).
    pub fn with_tcp_ports(
        mut self,
        ports: impl IntoIterator<Item = u16>,
    ) -> Result<Self, CanonError> {
        for port in ports {
            if port == 0 {
                return Err(CanonError::InvalidConfig(
                    "TCP port 0 is forbidden in child confinement profile".to_owned(),
                ));
            }
            self.tcp_ports.push(port);
        }
        Ok(self)
    }

    /// Controls whether unrestricted network access is permitted (`false` by default).
    #[must_use]
    pub const fn with_allow_network(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self
    }

    /// Sets the child working directory (must be clean and absolute).
    pub fn with_working_dir(mut self, dir: impl AsRef<Path>) -> Result<Self, CanonError> {
        let p = validate_clean_policy_path(dir.as_ref())?;
        self.working_dir = Some(p);
        Ok(self)
    }

    /// Builds a deterministic, deduplicated, validated [`ChildConfinementPolicy`].
    pub fn build(self) -> Result<ChildConfinementPolicy, CanonError> {
        if self.root_paths.is_empty() {
            return Err(CanonError::EmptyAllowedRoots);
        }

        let mut read_set = BTreeSet::new();
        let mut write_set = BTreeSet::new();
        let mut port_set = BTreeSet::new();

        for root in &self.root_paths {
            let clean = validate_clean_policy_path(root)?;
            read_set.insert(clean.clone());
            if !self.read_only {
                write_set.insert(clean);
            }
        }

        for extra_r in self.extra_read_paths {
            let clean = validate_clean_policy_path(&extra_r)?;
            read_set.insert(clean);
        }

        if !self.read_only {
            for extra_w in self.extra_write_paths {
                let clean = validate_clean_policy_path(&extra_w)?;
                read_set.insert(clean.clone());
                write_set.insert(clean);
            }
        }

        for port in self.tcp_ports {
            if port == 0 {
                return Err(CanonError::InvalidConfig(
                    "TCP port 0 is forbidden in child confinement profile".to_owned(),
                ));
            }
            port_set.insert(port);
        }

        let policy = ChildConfinementPolicy {
            kind: self.kind,
            allowed_read_paths: read_set.into_iter().collect(),
            allowed_write_paths: write_set.into_iter().collect(),
            allowed_tcp_ports: port_set.into_iter().collect(),
            allow_network: self.allow_network,
            working_dir: self.working_dir,
        };

        // Ensure compatibility with icy_sandbox::SandboxProfile::validate().
        let _ = policy.to_sandbox_profile()?;
        Ok(policy)
    }
}

/// Builds a deny-by-default [`SandboxProfile`] for a spawned stdio MCP child server from
/// `fs`'s pinned `allowed_roots`, executable `command`, and CLI `args`.
pub fn build_stdio_mcp_sandbox_profile(
    fs: &FsConfinement,
    command: &str,
    args: &[String],
) -> Result<SandboxProfile, CanonError> {
    let policy =
        ChildConfinementBuilder::from_fs_confinement(fs, ChildConfinementKind::StdioMcpServer)
            .with_executable(command)
            .with_script_args(args)
            .build()?;
    policy.to_sandbox_profile()
}

/// Builds a deny-by-default [`SandboxProfile`] for a native shell child process confined strictly
/// to `fs`'s pinned `allowed_roots` (with optional `read_only` mode for read-only shell commands).
pub fn build_shell_sandbox_profile(
    fs: &FsConfinement,
    read_only: bool,
) -> Result<SandboxProfile, CanonError> {
    let policy =
        ChildConfinementBuilder::from_fs_confinement(fs, ChildConfinementKind::NativeShell)
            .read_only(read_only)
            .build()?;
    policy.to_sandbox_profile()
}

/// Builds a [`ChildConfinementPolicy`] directly from raw `allowed_roots` paths.
pub fn build_confinement_from_roots<I, P>(
    allowed_roots: I,
    kind: ChildConfinementKind,
    read_only: bool,
) -> Result<ChildConfinementPolicy, CanonError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    ChildConfinementBuilder::from_allowed_roots(allowed_roots, kind)?
        .read_only(read_only)
        .build()
}

fn is_clean_absolute(path: &Path) -> bool {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return false;
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return false;
    }
    !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn validate_clean_policy_path(path: &Path) -> Result<PathBuf, CanonError> {
    if path.as_os_str().is_empty() {
        return Err(CanonError::InvalidPath {
            path: String::new(),
            reason: "confinement path cannot be empty".to_owned(),
        });
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') || raw.contains('\n') || raw.contains('\r') {
        return Err(CanonError::InvalidPath {
            path: raw.into_owned(),
            reason: "confinement path contains NUL or newline control characters".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CanonError::PathTraversal {
            path: raw.into_owned(),
        });
    }
    if !path.is_absolute() {
        return Err(CanonError::InvalidPath {
            path: raw.into_owned(),
            reason: "confinement path must be absolute".to_owned(),
        });
    }
    Ok(path.to_path_buf())
}

fn resolve_executable_path(command: &str) -> Option<PathBuf> {
    let candidate = Path::new(command);
    if candidate.is_absolute() {
        return std::fs::canonicalize(candidate).ok().or_else(|| {
            if is_clean_absolute(candidate) {
                Some(candidate.to_path_buf())
            } else {
                None
            }
        });
    }

    if command.contains('/') {
        let joined = std::env::current_dir().ok()?.join(candidate);
        return std::fs::canonicalize(&joined).ok();
    }

    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(command);
        if full.is_file() {
            return std::fs::canonicalize(&full).ok().or(Some(full));
        }
    }
    None
}
