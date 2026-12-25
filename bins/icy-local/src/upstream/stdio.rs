//! Sandboxed `stdio` MCP upstream child process client.
//!
//! Spawns local stdio MCP servers with OS-level confinement via [`icy_sandbox::apply_pre_exec`]
//! derived from each upstream's `allowed_roots` in `icy.toml` (`allow_network = false` by default).

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use icy_sandbox::SandboxProfile;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

use crate::error::{LocalError, LocalResult};
use crate::upstream::{MAX_RESPONSE_BYTES, MCP_PROTOCOL_VERSION, extract_jsonrpc_result};

/// Resolves an executable name or path to an existing absolute path on disk, if found.
fn resolve_command_path(command: &str) -> Option<PathBuf> {
    let raw = Path::new(command);
    if raw.components().count() > 1 || raw.is_absolute() {
        let abs = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(raw)
        };
        if abs.exists() {
            return Some(std::fs::canonicalize(&abs).unwrap_or(abs));
        }
        return None;
    }

    #[cfg(windows)]
    let command = if raw.extension().is_none() {
        &format!("{command}.exe")
    } else {
        command
    };
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(command);
        if candidate.is_file() {
            return Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
        }
    }
    None
}

/// Returns `true` if `path` is a clean absolute path without `..` traversal components.
fn is_clean_absolute(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Derives a deny-by-default [`SandboxProfile`] for a spawned stdio MCP child server.
///
/// Confinement policy:
/// - Network access is denied by default (`allow_network = false`, no TCP ports allowed).
/// - All configured `allowed_roots` from `icy.toml` are granted read+write access.
/// - The resolved executable path (e.g., a binary in `target/` or `/usr/local/bin`) and any
///   existing absolute file paths passed as arguments (e.g., an MCP entrypoint script) are
///   granted read-only access so the server can launch cleanly.
/// - If an argument is an existing file inside a dedicated subdirectory of the OS temporary
///   directory (e.g., `/tmp/.tmpXXXXXX/mock_stdio_mcp.sh`, strictly below `temp_dir`), that
///   specific subdirectory is permitted so ephemeral harness scripts can access sibling state
///   files without exposing `$HOME`, `~/.ssh`, `/etc/shadow`, or other temp directories.
#[must_use]
pub(crate) fn build_stdio_sandbox_profile(
    command: &str,
    args: &[String],
    allowed_roots: &[PathBuf],
) -> SandboxProfile {
    let mut profile = SandboxProfile::new();

    // 1. Upstream's configured `allowed_roots` from `icy.toml`.
    for root in allowed_roots {
        if is_clean_absolute(root) {
            profile.allowed_read_paths.push(root.clone());
            profile.allowed_write_paths.push(root.clone());
        }
    }

    // 2. Allow reading/executing the resolved executable path (e.g., binaries in `target/`).
    if let Some(exe_path) = resolve_command_path(command)
        && is_clean_absolute(&exe_path)
    {
        profile.allowed_read_paths.push(exe_path);
    }

    // 3. Allow reading existing absolute file paths passed as CLI arguments (e.g., script paths).
    let canonical_temp_dir =
        std::fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let raw_temp_dir = std::env::temp_dir();

    for arg in args {
        let p = Path::new(arg);
        if !is_clean_absolute(p) || !p.exists() {
            continue;
        }
        let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        if is_clean_absolute(&resolved) {
            profile.allowed_read_paths.push(resolved.clone());

            // For ephemeral scripts staged in a dedicated subdirectory under temp_dir
            // (never temp_dir itself), allow that isolated subdirectory.
            if resolved.is_file()
                && let Some(parent) = resolved.parent()
                && ((parent.starts_with(&canonical_temp_dir) && parent != canonical_temp_dir)
                    || (parent.starts_with(&raw_temp_dir) && parent != raw_temp_dir))
                && is_clean_absolute(parent)
            {
                profile.allowed_read_paths.push(parent.to_path_buf());
                profile.allowed_write_paths.push(parent.to_path_buf());
            }
        }
    }

    profile
}

/// Stops other programs of the same user from reading this process's environment and memory through
/// `/proc`. On a kernel without Landlock the sandbox still shows a tool server `/proc`.
fn hide_from_other_processes() {
    #[cfg(target_os = "linux")]
    if let Err(err) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        tracing::warn!(error = %err, "icy couldn't hide its environment from other programs");
    }
}

/// Environment variables every tool server gets, if they are set. None of them holds a secret.
const BASE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    // Lets Node start inside the Linux sandbox; see the README.
    "OPENSSL_CONF",
    // Windows programs often don't start without these.
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERNAME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
];

/// Whether a tool server gets the environment variable `name`.
fn passes_env(name: &OsStr, env_allow: &[String]) -> bool {
    // Windows ignores case in these names.
    let same = |a: &str, b: &str| a == b || (cfg!(windows) && a.eq_ignore_ascii_case(b));
    name.to_str().is_some_and(|name| {
        name.starts_with("LC_")
            || BASE_ENV.iter().any(|base| same(name, base))
            || env_allow.iter().any(|allowed| same(name, allowed))
    })
}

struct StdioSession {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

pub(crate) struct StdioUpstreamClient {
    upstream: String,
    command: String,
    args: Vec<String>,
    allowed_roots: Vec<PathBuf>,
    env_allow: Vec<String>,
    /// Kept apart from `session`, because a stuck call holds `session` until it times out.
    /// `None` after a hard freeze.
    child: Mutex<Option<Child>>,
    /// `None` after a hard freeze.
    session: Mutex<Option<StdioSession>>,
    next_id: AtomicI64,
    timeout: Duration,
}

impl std::fmt::Debug for StdioUpstreamClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StdioUpstreamClient")
            .field("upstream", &self.upstream)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Reads one line of at most `max` bytes, or `None` at end of stream. A longer line is read to
/// its end and dropped, so the next reply still starts at a line boundary.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut total = 0usize;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
        }
        let end = chunk.iter().position(|b| *b == b'\n').map(|i| i + 1);
        let used = end.unwrap_or(chunk.len());
        total = total.saturating_add(used);
        if total <= max {
            line.extend_from_slice(&chunk[..used]);
        }
        reader.consume(used);
        if end.is_some() {
            break;
        }
    }
    if total > max {
        return Err(std::io::Error::other(format!("reply is over {max} bytes")));
    }
    String::from_utf8(line)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

impl StdioUpstreamClient {
    pub(crate) async fn spawn(
        upstream: &str,
        command: &str,
        args: &[String],
        allowed_roots: &[PathBuf],
        env_allow: &[String],
        timeout: Duration,
    ) -> LocalResult<Self> {
        for name in env_allow {
            if std::env::var_os(name).is_none() {
                tracing::warn!(
                    upstream,
                    name,
                    "env_allow names a variable that isn't set for icy"
                );
            }
        }
        let (child, session) = Self::launch(upstream, command, args, allowed_roots, env_allow)?;
        let client = Self {
            upstream: upstream.to_owned(),
            command: command.to_owned(),
            args: args.to_vec(),
            allowed_roots: allowed_roots.to_vec(),
            env_allow: env_allow.to_vec(),
            child: Mutex::new(Some(child)),
            session: Mutex::new(Some(session)),
            next_id: AtomicI64::new(1),
            timeout,
        };
        client.initialize().await?;
        Ok(client)
    }

    /// Starts the sandboxed server process.
    fn launch(
        upstream: &str,
        command: &str,
        args: &[String],
        allowed_roots: &[PathBuf],
        env_allow: &[String],
    ) -> LocalResult<(Child, StdioSession)> {
        let profile = build_stdio_sandbox_profile(command, args, allowed_roots);

        hide_from_other_processes();
        let mut cmd = Command::new(command);
        cmd.args(args);
        // icy's own environment can hold its bot tokens and admin password. Removed one by one,
        // because the sandbox wrappers on macOS and Windows don't carry over `env_clear`.
        for (name, _) in std::env::vars_os() {
            if !passes_env(&name, env_allow) {
                cmd.env_remove(name);
            }
        }

        // Apply OS-level confinement BEFORE configuring stdio pipes / kill_on_drop so macOS
        // Seatbelt command wrapping preserves all stdio settings cleanly.
        icy_sandbox::apply_pre_exec(&mut cmd, &profile).map_err(|e| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: format!(
                "failed to configure OS sandbox for stdio MCP command '{command}': {e}"
            ),
        })?;

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // Its own process group, so a hard freeze also ends anything the server started.
        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd.spawn().map_err(|e| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: format!("failed to spawn stdio MCP command '{command}': {e}"),
        })?;

        let stdin = child.stdin.take().ok_or_else(|| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: "failed to capture child stdin".to_owned(),
        })?;
        let stdout = child.stdout.take().ok_or_else(|| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: "failed to capture child stdout".to_owned(),
        })?;

        Ok((
            child,
            StdioSession {
                stdin,
                stdout: BufReader::new(stdout),
            },
        ))
    }

    /// Ends the server and anything it started, and waits until it is gone. Returns `false` if it
    /// was already stopped. A call that was in progress fails with an unknown result.
    pub(crate) async fn stop(&self) -> LocalResult<bool> {
        {
            let mut slot = self.child.lock().await;
            let Some(child) = slot.as_mut() else {
                return Ok(false);
            };
            #[cfg(unix)]
            if let Some(group) = child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .and_then(rustix::process::Pid::from_raw)
            {
                match rustix::process::kill_process_group(group, rustix::process::Signal::KILL) {
                    Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                    Err(err) => return Err(LocalError::Io(err.into())),
                }
            }
            #[cfg(not(unix))]
            child.start_kill()?;
            child.wait().await?;
            *slot = None;
        }
        // Any stuck call has now seen its pipe close and released this lock.
        *self.session.lock().await = None;
        Ok(true)
    }

    /// Starts the server again after [`Self::stop`]. Does nothing if it is running.
    pub(crate) async fn restart(&self) -> LocalResult<bool> {
        {
            let mut slot = self.child.lock().await;
            if slot.is_some() {
                return Ok(false);
            }
            let (child, session) = Self::launch(
                &self.upstream,
                &self.command,
                &self.args,
                &self.allowed_roots,
                &self.env_allow,
            )?;
            *slot = Some(child);
            *self.session.lock().await = Some(session);
        }
        self.initialize().await?;
        Ok(true)
    }

    fn stopped(&self) -> LocalError {
        LocalError::UpstreamRejected {
            upstream: self.upstream.clone(),
            message: "stopped by a hard freeze; unfreeze to start it again".to_owned(),
        }
    }

    async fn initialize(&self) -> LocalResult<()> {
        let init_params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "icy-local",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });
        let _ = self.send_request("initialize", init_params).await?;
        self.send_notification("notifications/initialized", json!({}))
            .await?;
        Ok(())
    }

    async fn send_notification(&self, method: &str, params: Value) -> LocalResult<()> {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload)?;
        line.push('\n');

        let mut guard = self.session.lock().await;
        let session = guard.as_mut().ok_or_else(|| self.stopped())?;
        tokio::time::timeout(self.timeout, async {
            session.stdin.write_all(line.as_bytes()).await?;
            session.stdin.flush().await
        })
        .await
        .map_err(|_| {
            LocalError::Timeout(format!("stdio upstream '{}' write timeout", self.upstream))
        })?
        .map_err(|e| LocalError::Upstream {
            upstream: self.upstream.clone(),
            message: format!("failed to write notification '{method}': {e}"),
        })?;
        Ok(())
    }

    pub(crate) async fn send_request(&self, method: &str, params: Value) -> LocalResult<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&payload)?;
        line.push('\n');

        let mut guard = self.session.lock().await;
        let session = guard.as_mut().ok_or_else(|| self.stopped())?;
        let response_val: Value = tokio::time::timeout(self.timeout, async {
            session
                .stdin
                .write_all(line.as_bytes())
                .await
                .map_err(|e| LocalError::Upstream {
                    upstream: self.upstream.clone(),
                    message: format!("stdin write error for '{method}': {e}"),
                })?;
            session
                .stdin
                .flush()
                .await
                .map_err(|e| LocalError::Upstream {
                    upstream: self.upstream.clone(),
                    message: format!("stdin flush error for '{method}': {e}"),
                })?;

            loop {
                let line = read_bounded_line(&mut session.stdout, MAX_RESPONSE_BYTES)
                    .await
                    .map_err(|e| LocalError::Upstream {
                        upstream: self.upstream.clone(),
                        message: format!("stdout read error for '{method}': {e}"),
                    })?;
                let Some(buf) = line else {
                    return Err(LocalError::Upstream {
                        upstream: self.upstream.clone(),
                        message: format!("stdio child closed stdout while awaiting '{method}'"),
                    });
                };
                let trimmed = buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parsed: Value =
                    serde_json::from_str(trimmed).map_err(|e| LocalError::Upstream {
                        upstream: self.upstream.clone(),
                        message: format!("invalid JSON-RPC line from stdio child: {e}"),
                    })?;
                // Skip server-initiated notifications without an id matching our request.
                if parsed.get("id").and_then(Value::as_i64) == Some(id) {
                    return Ok(parsed);
                }
            }
        })
        .await
        .map_err(|_| {
            LocalError::Timeout(format!(
                "stdio upstream '{}' timed out waiting for '{method}'",
                self.upstream
            ))
        })??;

        extract_jsonrpc_result(&self.upstream, method, response_val)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_sandbox_profile_derives_from_allowed_roots_and_denies_network() {
        let root = if cfg!(windows) {
            "C:/workspace/project"
        } else {
            "/workspace/project"
        };
        let roots = vec![PathBuf::from(root)];
        let profile = build_stdio_sandbox_profile("/bin/sh", &[], &roots);

        assert!(!profile.allow_network);
        assert!(profile.allowed_tcp_ports.is_empty());
        assert!(profile.allowed_read_paths.contains(&PathBuf::from(root)));
        assert!(profile.allowed_write_paths.contains(&PathBuf::from(root)));
        assert!(profile.validate().is_ok());
    }

    #[test]
    fn a_server_gets_only_ordinary_and_listed_variables() {
        let allow = ["GITHUB_TOKEN".to_owned()];
        for name in ["PATH", "HOME", "LC_ALL", "OPENSSL_CONF", "GITHUB_TOKEN"] {
            assert!(passes_env(OsStr::new(name), &allow), "{name}");
        }
        for name in [
            "ICY_TELEGRAM_TOKEN",
            "ICY_ADMIN_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN_2",
            "SSH_AUTH_SOCK",
            "LD_PRELOAD",
            "NODE_OPTIONS",
        ] {
            assert!(!passes_env(OsStr::new(name), &allow), "{name}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_started_server_does_not_see_the_rest_of_the_environment() {
        // Cargo sets CARGO_PKG_NAME and CARGO_MANIFEST_DIR for tests, so they stand in for secrets.
        assert!(std::env::var_os("CARGO_PKG_NAME").is_some());
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        let script = r#"while read -r line; do
case "$line" in *'"id":1'*) id=1;; *'"id":2'*) id=2;; *) continue;; esac
printf '{"jsonrpc":"2.0","id":%s,"result":{"path":"%s","listed":"%s","other":"%s","icy":"%s"}}\n' \
  "$id" "${PATH:+set}" "$CARGO_PKG_NAME" "$CARGO_MANIFEST_DIR" \
  "$(cat /proc/$PPID/environ /proc/$PPID/cmdline 2>/dev/null | head -c 9 | tr -cd a-zA-Z)"
done"#;
        let client = StdioUpstreamClient::spawn(
            "env",
            "/bin/sh",
            &["-c".to_owned(), script.to_owned()],
            &[],
            &["CARGO_PKG_NAME".to_owned()],
            Duration::from_secs(10),
        )
        .await
        .expect("spawn");
        let seen = client.send_request("show", json!({})).await.expect("show");
        assert_eq!(
            seen,
            json!({ "path": "set", "listed": "icy-local", "other": "", "icy": "" })
        );
    }
}
