//! Error types for [`crate`] OS-level child process sandboxing.

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned while validating a [`crate::SandboxProfile`] or configuring OS confinement.
#[derive(Debug, Error)]
pub enum SandboxError {
    /// Profile configuration failed validation.
    #[error("invalid sandbox profile: {0}")]
    InvalidProfile(String),

    /// A configured filesystem path failed strict validation (must be absolute, no `..`, no NUL).
    #[error("invalid sandbox path '{}': {reason}", path.display())]
    InvalidPath {
        /// The offending path.
        path: PathBuf,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// A configured TCP port was invalid (e.g., port 0).
    #[error("invalid sandbox TCP port {0}: port must be non-zero (1..=65535)")]
    InvalidPort(u16),

    /// Linux Landlock ruleset construction or enforcement failed.
    #[error("landlock confinement error: {0}")]
    Landlock(String),

    /// Linux seccomp-bpf filter compilation or application failed.
    #[error("seccomp-bpf confinement error: {0}")]
    Seccomp(String),

    /// Linux user/mount namespace fallback setup failed.
    #[error("mount namespace confinement error: {0}")]
    Namespace(String),

    /// macOS Seatbelt profile generation or invocation failed.
    #[error("macos seatbelt confinement error: {0}")]
    Seatbelt(String),

    /// Underlying I/O error.
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Current target OS does not have an implemented confinement backend.
    #[error("unsupported sandbox platform: {0}")]
    UnsupportedPlatform(&'static str),
}
