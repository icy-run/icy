//! macOS Seatbelt (SBPL) dynamic profile generator and `/usr/bin/sandbox-exec` wrapper.
//!
//! [`generate_seatbelt_profile`] is intentionally platform-agnostic so SBPL generation can
//! be thoroughly unit-tested on Linux as well as macOS.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use crate::profile::SandboxProfile;

/// Standard read-only macOS system paths required for dynamic linking and standard runtimes.
const MACOS_RUNTIME_READ_SUBPATHS: &[&str] = &[
    "/usr/lib",
    "/usr/share",
    "/usr/bin",
    "/bin",
    "/sbin",
    "/usr/sbin",
    "/System/Library",
    "/Library/Frameworks",
    "/private/var/db/dyld",
];

/// Standard macOS device literals readable by sandboxed children.
const MACOS_RUNTIME_READ_LITERALS: &[&str] =
    &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

/// Standard macOS device literals writable by sandboxed children.
const MACOS_RUNTIME_WRITE_LITERALS: &[&str] = &["/dev/null"];

/// Escapes a filesystem path for safe embedding inside an SBPL double-quoted string literal.
fn escape_sbpl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

fn normalized_display(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw.as_ref()
    };
    escape_sbpl_string(trimmed)
}

/// Generates a deny-by-default macOS Seatbelt (SBPL v1) profile string for `profile`.
///
/// The generated profile:
/// - Begins with `(version 1)` and `(deny default)`.
/// - Grants minimal runtime execution, dynamic linker reads, and `/dev/null` access.
/// - Grants read + execute access to every path in `profile.allowed_read_paths`.
/// - Grants read + write + execute access to every path in `profile.allowed_write_paths`.
/// - Denies all network access when `!profile.allow_network && profile.allowed_tcp_ports.is_empty()`,
///   allows only the specified outbound TCP ports when `!profile.allow_network`, or allows
///   network access when `profile.allow_network` is `true`.
#[must_use]
pub fn generate_seatbelt_profile(profile: &SandboxProfile) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("(version 1)\n");
    out.push_str("(deny default)\n");
    out.push('\n');

    // Minimal process lifecycle & runtime metadata required for binaries/scripts to launch.
    out.push_str("; Minimal process runtime primitives\n");
    out.push_str("(allow process-fork)\n");
    out.push_str("(allow signal (target self))\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow file-read-metadata)\n");
    out.push_str("(allow process-exec\n");
    for dir in [
        "/usr/bin",
        "/bin",
        "/sbin",
        "/usr/sbin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
    ] {
        let _ = writeln!(out, "    (subpath \"{dir}\")");
    }
    out.push_str(")\n\n");

    // Standard read-only macOS runtime libraries and devices.
    out.push_str("; Read-only OS runtime libraries and devices\n");
    out.push_str("(allow file-read*\n");
    for dir in MACOS_RUNTIME_READ_SUBPATHS {
        let _ = writeln!(out, "    (subpath \"{dir}\")");
    }
    for dev in MACOS_RUNTIME_READ_LITERALS {
        let _ = writeln!(out, "    (literal \"{dev}\")");
    }
    out.push_str(")\n");

    out.push_str("(allow file-write*\n");
    for dev in MACOS_RUNTIME_WRITE_LITERALS {
        let _ = writeln!(out, "    (literal \"{dev}\")");
    }
    out.push_str(")\n\n");

    // Deduplicated, deterministically sorted read-only allowlist.
    let read_paths: BTreeSet<String> = profile
        .allowed_read_paths
        .iter()
        .map(|p| normalized_display(p))
        .filter(|s| !s.is_empty())
        .collect();

    if !read_paths.is_empty() {
        out.push_str("; Allowed read paths\n");
        out.push_str("(allow file-read* process-exec\n");
        for p in &read_paths {
            let _ = writeln!(out, "    (subpath \"{p}\")");
        }
        out.push_str(")\n\n");
    }

    // Deduplicated, deterministically sorted read-write allowlist.
    let write_paths: BTreeSet<String> = profile
        .allowed_write_paths
        .iter()
        .map(|p| normalized_display(p))
        .filter(|s| !s.is_empty())
        .collect();

    if !write_paths.is_empty() {
        out.push_str("; Allowed write paths\n");
        out.push_str("(allow file-read* file-write* process-exec\n");
        for p in &write_paths {
            let _ = writeln!(out, "    (subpath \"{p}\")");
        }
        out.push_str(")\n\n");
    }

    // Network policy.
    out.push_str("; Network policy\n");
    if profile.allow_network {
        out.push_str("(allow network*)\n");
    } else {
        out.push_str("(deny network*)\n");
        let ports: BTreeSet<u16> = profile
            .allowed_tcp_ports
            .iter()
            .copied()
            .filter(|&p| p != 0)
            .collect();
        for port in ports {
            let _ = writeln!(out, "(allow network-outbound (remote tcp \"*:{port}\"))");
        }
    }

    out
}

/// Path to macOS Seatbelt launcher binary.
#[cfg(target_os = "macos")]
pub(crate) const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

/// Rewrites a `std::process::Command` in place to run under `/usr/bin/sandbox-exec -p <sbpl> -- <cmd> <args>`.
#[cfg(target_os = "macos")]
pub(crate) fn wrap_std_command(
    cmd: &mut std::process::Command,
    profile: &SandboxProfile,
) -> Result<(), crate::error::SandboxError> {
    let sbpl = generate_seatbelt_profile(profile);
    let orig_program = cmd.get_program().to_os_string();
    let orig_args: Vec<std::ffi::OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let orig_cwd = cmd.get_current_dir().map(ToOwned::to_owned);
    let orig_envs: Vec<(std::ffi::OsString, Option<std::ffi::OsString>)> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(ToOwned::to_owned)))
        .collect();

    let mut wrapped = std::process::Command::new(SANDBOX_EXEC_PATH);
    wrapped.arg("-p").arg(sbpl).arg("--").arg(orig_program);
    wrapped.args(orig_args);
    if let Some(cwd) = orig_cwd {
        wrapped.current_dir(cwd);
    }
    for (k, v) in orig_envs {
        match v {
            Some(val) => {
                wrapped.env(k, val);
            }
            None => {
                wrapped.env_remove(k);
            }
        }
    }

    *cmd = wrapped;
    Ok(())
}

/// Rewrites a `tokio::process::Command` in place to run under `/usr/bin/sandbox-exec -p <sbpl> -- <cmd> <args>`.
#[cfg(target_os = "macos")]
pub(crate) fn wrap_tokio_command(
    cmd: &mut tokio::process::Command,
    profile: &SandboxProfile,
) -> Result<(), crate::error::SandboxError> {
    wrap_std_command(cmd.as_std_mut(), profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seatbelt_profile_is_deny_default_with_allowlisted_paths_and_network_denial() {
        let profile = SandboxProfile::new()
            .with_read_path("/Users/alice/workspace/docs")
            .with_write_path("/Users/alice/workspace/out");

        let sbpl = generate_seatbelt_profile(&profile);

        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
        assert!(sbpl.contains(
            "(allow file-read* process-exec\n    (subpath \"/Users/alice/workspace/docs\")\n)"
        ));
        assert!(sbpl.contains("(allow file-read* file-write* process-exec\n    (subpath \"/Users/alice/workspace/out\")\n)"));
        assert!(sbpl.contains("(deny network*)\n"));
        assert!(!sbpl.contains("(allow network*)"));
        assert!(!sbpl.contains(".ssh"));
    }

    #[test]
    fn seatbelt_profile_allows_explicit_tcp_ports_when_network_restricted() {
        let profile = SandboxProfile::new()
            .with_read_path("/opt/mcp/data")
            .with_tcp_port(443)
            .with_tcp_port(8737);

        let sbpl = generate_seatbelt_profile(&profile);

        assert!(sbpl.contains("(deny network*)\n"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"*:443\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"*:8737\"))"));
        assert!(!sbpl.contains("(allow network*)"));
    }

    #[test]
    fn seatbelt_profile_allows_network_when_enabled() {
        let profile = SandboxProfile::new().with_allow_network(true);
        let sbpl = generate_seatbelt_profile(&profile);

        assert!(sbpl.contains("(allow network*)\n"));
        assert!(!sbpl.contains("(deny network*)"));
    }

    #[test]
    fn seatbelt_profile_escapes_quotes_and_backslashes() {
        let profile = SandboxProfile::new().with_read_path(r#"/tmp/dir"with\chars"#);
        let sbpl = generate_seatbelt_profile(&profile);

        assert!(sbpl.contains(r#"(subpath "/tmp/dir\"with\\chars")"#));
    }
}
