#![deny(unsafe_code)]

//! OS-level child process sandboxing for `icy-local` MCP stdio upstreams.
//!
//! Provides cross-platform confinement applied before child `execve`:
//! - **Linux**: Landlock LSM (`AccessFs` + ABI v4+ `AccessNet`) + `PR_SET_NO_NEW_PRIVS` +
//!   `PR_CAP_AMBIENT_CLEAR_ALL` + `seccompiler` BPF filter (`x86_64` + `aarch64`). On kernels
//!   without Landlock (`ENOSYS` / `NotEnforced`), emits a structured `tracing::warn!` and falls
//!   back to unprivileged user+mount namespace filesystem isolation + seccomp-bpf.
//! - **macOS**: Dynamic Seatbelt (SBPL) deny-by-default profile generator
//!   ([`generate_seatbelt_profile`]) and `/usr/bin/sandbox-exec` invocation wrapper.
//! - **Windows**: a separate `AppContainer` for each profile, started by a launcher built into
//!   the `icy` binary.

pub mod error;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod profile;
pub mod seatbelt;
#[cfg(windows)]
pub mod win_handle;
#[cfg(windows)]
mod windows;

pub use crate::error::SandboxError;
#[cfg(target_os = "linux")]
pub use crate::linux::{LandlockKernelSupport, probe_landlock_support};
pub use crate::profile::SandboxProfile;
pub use crate::seatbelt::generate_seatbelt_profile;
#[cfg(windows)]
pub use crate::windows::init_launcher;

/// Configures OS-level confinement on `cmd` (`tokio::process::Command`) according to `profile`
/// before `execve`.
///
/// # Ordering Note
/// Call `apply_pre_exec` **before** configuring `.stdin(...)`, `.stdout(...)`, `.stderr(...)`, or
/// `.kill_on_drop(...)` so macOS and Windows command wrapping preserves all subsequent stdio settings.
///
/// # Errors
/// Returns [`SandboxError`] if `profile` fails strict validation or if the platform confinement
/// rules/filters cannot be constructed.
pub fn apply_pre_exec(
    cmd: &mut tokio::process::Command,
    profile: &SandboxProfile,
) -> Result<(), SandboxError> {
    profile.validate()?;

    #[cfg(target_os = "linux")]
    {
        linux::apply_tokio_pre_exec(cmd, profile)
    }

    #[cfg(target_os = "macos")]
    {
        seatbelt::wrap_tokio_command(cmd, profile)
    }

    #[cfg(windows)]
    {
        windows::wrap_std_command(cmd.as_std_mut(), profile)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = cmd;
        Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
    }
}

/// Configures OS-level confinement on `cmd` (`std::process::Command`) according to `profile`
/// before `execve`.
///
/// # Ordering Note
/// Call `apply_std_pre_exec` **before** configuring `.stdin(...)`, `.stdout(...)`, or `.stderr(...)`
/// so macOS and Windows command wrapping preserves all subsequent stdio settings.
///
/// # Errors
/// Returns [`SandboxError`] if `profile` fails strict validation or if the platform confinement
/// rules/filters cannot be constructed.
pub fn apply_std_pre_exec(
    cmd: &mut std::process::Command,
    profile: &SandboxProfile,
) -> Result<(), SandboxError> {
    profile.validate()?;

    #[cfg(target_os = "linux")]
    {
        linux::apply_std_pre_exec(cmd, profile)
    }

    #[cfg(target_os = "macos")]
    {
        seatbelt::wrap_std_command(cmd, profile)
    }

    #[cfg(windows)]
    {
        windows::wrap_std_command(cmd, profile)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = cmd;
        Err(SandboxError::UnsupportedPlatform(std::env::consts::OS))
    }
}
