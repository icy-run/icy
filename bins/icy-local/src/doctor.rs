//! Read-only host security coverage and runtime health audit (`icy doctor [--json]`).
//!
//! Security & operational invariants:
//! - Strictly read-only: NEVER creates, modifies, or deletes any user config, key, or database file.
//! - Inspects standard client config locations for Claude Code, Cursor, Codex, Hermes, and
//!   `icy-harness`, classifying each discovered agent/upstream as `PROTECTED`, `INSTALLED_UNSEEN`,
//!   or `BYPASSING` (with actionable fix hints).
//! - Verifies local Ed25519 private key permissions (`0600`, non-symlink), SQLite WAL integrity,
//!   OS confinement availability (Linux Landlock ABI v4+ / seccomp or macOS `sandbox-exec`),
//!   `icy.toml` schema + `cedar-policy-symcc` floor `π_0` parity, and optional outbound WSS relay
//!   reachability when `[cloud].enabled = true`.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use icy_config::compile_and_verify_file;
use icy_store_sqlite::SqliteStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::cli::OLD_TABLES;
use crate::error::LocalResult;
use crate::keys::{DEVICE_KEY_FILENAME, default_icy_home_dir};

const ICY_LOOPBACK_MCP_URL: &str = "http://127.0.0.1:8737/mcp";
const ICY_LOCALHOST_MCP_URL: &str = "http://localhost:8737/mcp";
const REQUIRED_HOOK_EVENTS: [&str; 3] = ["PreToolUse", "PreSkillShellCommand", "PostToolUse"];
const WSS_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Coverage classification for a discovered local AI agent / MCP harness.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentCoverageStatus {
    /// Routed through `http://127.0.0.1:8737/mcp` and/or `icy hook` with active observed traffic
    /// (or confirmed protected with no bypassing direct MCP servers).
    Protected,
    /// Client config/installation detected on disk with no active `icy-local` traffic recorded in
    /// SQLite `audit_log`.
    InstalledUnseen,
    /// Direct stdio/HTTP MCP server or unhooked local shell/write tool configured outside `icy-local`.
    Bypassing,
}

/// Overall pass/warn/fail/skip status for a runtime health check.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

/// Coverage finding for one discovered agent harness on the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCoverageFinding {
    /// Harness identifier (`claude-code`, `cursor`, `codex`, `hermes`, `icy-harness`).
    pub client: String,
    /// Classification (`PROTECTED`, `INSTALLED_UNSEEN`, or `BYPASSING`).
    pub status: AgentCoverageStatus,
    /// Inspected config file paths that existed on disk.
    pub config_paths: Vec<String>,
    /// Whether an `icy-local` MCP endpoint (`127.0.0.1:8737/mcp`) was found.
    pub routed_via_icy_mcp: bool,
    /// Whether `icy hook` was detected for supported hook events (`PreToolUse`, etc.).
    pub routed_via_icy_hook: bool,
    /// Whether active traffic for this client was seen in SQLite `audit_log`.
    pub seen_in_audit_log: bool,
    /// Any direct/unguarded MCP server names or unhooked tools bypassing `icy-local`.
    pub bypassing_entries: Vec<String>,
    /// Actionable remediation hint when status is not `PROTECTED`.
    pub fix_hint: Option<String>,
}

/// Individual runtime health check result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthCheckResult {
    /// Stable machine-readable check name.
    pub name: String,
    /// Pass / warn / fail / skipped status.
    pub status: CheckStatus,
    /// Concise human-readable summary.
    pub detail: String,
    /// Optional remediation hint.
    pub fix_hint: Option<String>,
}

/// Complete machine-readable report emitted by `icy doctor --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    /// UTC timestamp when the audit ran.
    pub generated_at: DateTime<Utc>,
    /// Host operating system and architecture.
    pub platform: String,
    /// Always `true`: confirms `icy doctor` modified zero files on disk.
    pub read_only: bool,
    /// Coverage findings for discovered agents/harnesses.
    pub agents: Vec<AgentCoverageFinding>,
    /// Runtime security and integrity checks.
    pub checks: Vec<HealthCheckResult>,
    /// Summary counts across agent coverage and health checks.
    pub summary: DoctorSummary,
}

/// Roll-up counts for [`DoctorReport`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorSummary {
    pub agents_protected: usize,
    pub agents_installed_unseen: usize,
    pub agents_bypassing: usize,
    pub checks_passed: usize,
    pub checks_warned: usize,
    pub checks_failed: usize,
    pub checks_skipped: usize,
}

/// Input options for [`run_doctor_audit`].
#[derive(Clone, Debug)]
pub struct DoctorOptions {
    pub config_path: PathBuf,
    pub db_path: PathBuf,
    pub key_dir: PathBuf,
    pub home_dir: PathBuf,
    pub cwd: PathBuf,
    /// Whether to attempt a live network TCP/TLS reachability check when `[cloud].enabled = true`.
    pub probe_cloud_network: bool,
}

impl DoctorOptions {
    /// Builds default host audit paths from standard CLI flags and environment.
    #[must_use]
    pub fn from_paths(config_path: PathBuf, db_path: PathBuf, key_dir: Option<PathBuf>) -> Self {
        let home_dir = crate::keys::user_home_dir().unwrap_or_else(|| PathBuf::from("/"));
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let key_dir = key_dir.unwrap_or_else(default_icy_home_dir);
        Self {
            config_path,
            db_path,
            key_dir,
            home_dir,
            cwd,
            probe_cloud_network: true,
        }
    }
}

/// Runs the full read-only `icy doctor` host audit and returns a structured [`DoctorReport`].
pub async fn run_doctor_audit(opts: &DoctorOptions) -> LocalResult<DoctorReport> {
    // 1. Read-only SQLite audit inspection (never creates or migrates DB).
    let (wal_check, seen_agents) = check_sqlite_readonly(&opts.db_path).await;

    // 2. Agent & MCP coverage scan across standard client config locations.
    let agents = scan_agent_coverage(&opts.home_dir, &opts.cwd, &seen_agents);

    // 3. Remaining runtime health checks.
    let key_check = check_device_key_permissions(&opts.key_dir);
    let sandbox_check = check_os_confinement();
    let (config_check, cloud_url) = check_config_and_symcc(&opts.config_path).await;
    let cloud_check =
        check_cloud_reachability(cloud_url.as_deref(), opts.probe_cloud_network).await;

    let checks = vec![
        key_check,
        wal_check,
        sandbox_check,
        config_check,
        cloud_check,
    ];

    let mut summary = DoctorSummary::default();
    for agent in &agents {
        match agent.status {
            AgentCoverageStatus::Protected => summary.agents_protected += 1,
            AgentCoverageStatus::InstalledUnseen => summary.agents_installed_unseen += 1,
            AgentCoverageStatus::Bypassing => summary.agents_bypassing += 1,
        }
    }
    for check in &checks {
        match check.status {
            CheckStatus::Pass => summary.checks_passed += 1,
            CheckStatus::Warn => summary.checks_warned += 1,
            CheckStatus::Fail => summary.checks_failed += 1,
            CheckStatus::Skipped => summary.checks_skipped += 1,
        }
    }

    Ok(DoctorReport {
        generated_at: Utc::now(),
        platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        read_only: true,
        agents,
        checks,
        summary,
    })
}

/// Renders a human-readable readout for `icy doctor` (non-JSON output).
#[must_use]
pub fn format_doctor_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "icy doctor (read-only audit | {})", report.platform);
    let _ = writeln!(out, "\nAgent & MCP Coverage:");
    if report.agents.is_empty() {
        let _ = writeln!(
            out,
            "  (no Claude Code, Cursor, Codex, Hermes, or icy-harness configs detected)"
        );
    } else {
        for finding in &report.agents {
            let badge = match finding.status {
                AgentCoverageStatus::Protected => "PROTECTED",
                AgentCoverageStatus::InstalledUnseen => "INSTALLED_UNSEEN",
                AgentCoverageStatus::Bypassing => "BYPASSING",
            };
            let _ = writeln!(
                out,
                "  [{badge:<16}] {:<12} mcp={} hook={} audit_seen={} ({})",
                finding.client,
                finding.routed_via_icy_mcp,
                finding.routed_via_icy_hook,
                finding.seen_in_audit_log,
                finding.config_paths.join(", ")
            );
            if !finding.bypassing_entries.is_empty() {
                let _ = writeln!(
                    out,
                    "      bypassing: {}",
                    finding.bypassing_entries.join(", ")
                );
            }
            if let Some(ref hint) = finding.fix_hint {
                let _ = writeln!(out, "      fix: {hint}");
            }
        }
    }

    let _ = writeln!(out, "\nRuntime Health Checks:");
    for check in &report.checks {
        let badge = match check.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "SKIP",
        };
        let _ = writeln!(out, "  [{badge:<4}] {}: {}", check.name, check.detail);
        if let Some(ref hint) = check.fix_hint {
            let _ = writeln!(out, "      fix: {hint}");
        }
    }

    let _ = write!(
        out,
        "\nSummary: agents(protected={}, unseen={}, bypassing={}) checks(pass={}, warn={}, fail={}, skip={})",
        report.summary.agents_protected,
        report.summary.agents_installed_unseen,
        report.summary.agents_bypassing,
        report.summary.checks_passed,
        report.summary.checks_warned,
        report.summary.checks_failed,
        report.summary.checks_skipped,
    );
    out
}

fn scan_agent_coverage(
    home: &Path,
    cwd: &Path,
    seen_agents: &BTreeSet<String>,
) -> Vec<AgentCoverageFinding> {
    let specs: [(&str, Vec<PathBuf>, Vec<PathBuf>); 5] = [
        (
            "claude-code",
            vec![
                home.join(".claude").join("settings.json"),
                cwd.join(".claude").join("settings.local.json"),
                home.join(".claude.json"),
                cwd.join(".mcp.json"),
            ],
            vec![home.join(".claude")],
        ),
        (
            "cursor",
            vec![
                home.join(".cursor").join("mcp.json"),
                cwd.join(".cursor").join("mcp.json"),
            ],
            vec![home.join(".cursor")],
        ),
        (
            "codex",
            vec![
                home.join(".codex").join("config.toml"),
                home.join(".codex").join("config.json"),
            ],
            vec![home.join(".codex")],
        ),
        (
            "hermes",
            vec![
                home.join(".hermes").join("config.yaml"),
                home.join(".hermes").join("mcp.json"),
            ],
            vec![home.join(".hermes")],
        ),
        (
            "icy-harness",
            vec![
                home.join(".icy-harness").join("config.toml"),
                home.join(".icy-harness").join("mcp.json"),
            ],
            vec![home.join(".icy-harness")],
        ),
    ];

    let mut findings = Vec::new();
    for (client, config_candidates, install_dirs) in specs {
        let existing_configs: Vec<PathBuf> = config_candidates
            .into_iter()
            .filter(|p| p.is_file())
            .collect();
        let installed_dir = install_dirs.iter().any(|d| d.is_dir());

        if existing_configs.is_empty() && !installed_dir {
            continue;
        }

        let mut routed_via_icy_mcp = false;
        let mut routed_via_icy_hook = false;
        let mut bypassing_entries: Vec<String> = Vec::new();

        for path in &existing_configs {
            inspect_client_config(
                path,
                &mut routed_via_icy_mcp,
                &mut routed_via_icy_hook,
                &mut bypassing_entries,
            );
        }
        bypassing_entries.sort();
        bypassing_entries.dedup();

        let seen_in_audit_log = agent_seen_in_audit(client, seen_agents);
        let config_paths: Vec<String> = if existing_configs.is_empty() {
            install_dirs
                .into_iter()
                .filter(|d| d.is_dir())
                .map(|d| d.display().to_string())
                .collect()
        } else {
            existing_configs
                .iter()
                .map(|p| p.display().to_string())
                .collect()
        };

        let (status, fix_hint) = if !bypassing_entries.is_empty() {
            (
                AgentCoverageStatus::Bypassing,
                Some(format!(
                    "Route {client} MCP servers through {ICY_LOOPBACK_MCP_URL} and disable direct servers (run integrations/skills/icy-setup/scripts/wire-harness.sh --lockdown)"
                )),
            )
        } else if (routed_via_icy_mcp || routed_via_icy_hook) && seen_in_audit_log {
            (AgentCoverageStatus::Protected, None)
        } else if routed_via_icy_mcp || routed_via_icy_hook {
            (
                AgentCoverageStatus::InstalledUnseen,
                Some(format!(
                    "{client} is wired to icy-local but has no recorded calls in SQLite audit_log yet; trigger a tool call while `icy up` is running to verify enforcement"
                )),
            )
        } else {
            (
                AgentCoverageStatus::InstalledUnseen,
                Some(format!(
                    "{client} detected on disk without icy-local wiring; configure {ICY_LOOPBACK_MCP_URL} and `icy hook` ({})",
                    REQUIRED_HOOK_EVENTS.join(", ")
                )),
            )
        };

        findings.push(AgentCoverageFinding {
            client: client.to_owned(),
            status,
            config_paths,
            routed_via_icy_mcp,
            routed_via_icy_hook,
            seen_in_audit_log,
            bypassing_entries,
            fix_hint,
        });
    }

    findings
}

fn agent_seen_in_audit(client: &str, seen_agents: &BTreeSet<String>) -> bool {
    if seen_agents.is_empty() {
        return false;
    }
    let client_norm = client.to_ascii_lowercase().replace('_', "-");
    seen_agents.iter().any(|agent| {
        let a = agent.to_ascii_lowercase().replace('_', "-");
        a == client_norm
            || a.starts_with(&format!("{client_norm}-"))
            || a.starts_with(&format!("{client_norm}:"))
            || (client_norm == "claude-code" && a == "claude")
    })
}

fn inspect_client_config(
    path: &Path,
    routed_via_icy_mcp: &mut bool,
    routed_via_icy_hook: &mut bool,
    bypassing_entries: &mut Vec<String>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    match ext.as_str() {
        "json" => {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                inspect_json_config(
                    &val,
                    routed_via_icy_mcp,
                    routed_via_icy_hook,
                    bypassing_entries,
                );
            }
        }
        "toml" => {
            if let Ok(toml_val) = toml::from_str::<toml::Value>(&raw)
                && let Ok(json_val) = serde_json::to_value(toml_val)
            {
                inspect_json_config(
                    &json_val,
                    routed_via_icy_mcp,
                    routed_via_icy_hook,
                    bypassing_entries,
                );
            }
        }
        "yaml" | "yml" => {
            inspect_yaml_config(
                &raw,
                routed_via_icy_mcp,
                routed_via_icy_hook,
                bypassing_entries,
            );
        }
        _ => {}
    }
}

fn inspect_json_config(
    val: &Value,
    routed_via_icy_mcp: &mut bool,
    routed_via_icy_hook: &mut bool,
    bypassing_entries: &mut Vec<String>,
) {
    // 1. Inspect MCP server maps (`mcpServers` or `mcp_servers`).
    for key in ["mcpServers", "mcp_servers"] {
        if let Some(servers) = val.get(key).and_then(Value::as_object) {
            for (name, cfg) in servers {
                let url = cfg
                    .get("url")
                    .or_else(|| cfg.get("serverUrl"))
                    .or_else(|| cfg.get("endpoint"))
                    .and_then(Value::as_str);
                let command = cfg.get("command").and_then(Value::as_str);
                let args: Vec<&str> = cfg
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();

                if url.is_some_and(is_icy_mcp_endpoint) {
                    *routed_via_icy_mcp = true;
                } else if is_icy_admin_stdio_server(command, &args) {
                    // Read-only `icy mcp-admin` server is safe and not a bypass.
                    continue;
                } else if let Some(direct_url) = url {
                    bypassing_entries.push(format!("mcp:{name} -> {direct_url}"));
                } else if let Some(cmd) = command {
                    bypassing_entries.push(format!("mcp-stdio:{name} ({cmd})"));
                }
            }
        }
    }

    // 2. Inspect Claude Code / harness hooks (`PreToolUse`, `PreSkillShellCommand`, `PostToolUse`).
    if let Some(hooks) = val.get("hooks").and_then(Value::as_object) {
        let mut saw_icy_hook = false;
        let mut saw_unhooked_local = false;
        for event in REQUIRED_HOOK_EVENTS {
            if let Some(event_val) = hooks.get(event) {
                let serialized = event_val.to_string();
                if serialized.contains("icy hook") || serialized.contains("icy-local") {
                    saw_icy_hook = true;
                } else if !serialized.is_empty() && serialized != "[]" && serialized != "{}" {
                    saw_unhooked_local = true;
                }
            }
        }
        if saw_icy_hook {
            *routed_via_icy_hook = true;
        } else if saw_unhooked_local {
            bypassing_entries.push("hooks:non-icy-hook-configured".to_owned());
        }
    }

    // 3. Detect unhooked direct local shell/write permissions when neither icy MCP nor icy hook is wired.
    if !*routed_via_icy_hook
        && let Some(allow_list) = val
            .get("permissions")
            .and_then(|p| p.get("allow"))
            .and_then(Value::as_array)
    {
        for entry in allow_list.iter().filter_map(Value::as_str) {
            let lower = entry.to_ascii_lowercase();
            if lower.starts_with("bash")
                || lower.starts_with("shell")
                || lower.starts_with("write")
                || lower.starts_with("edit")
            {
                bypassing_entries.push(format!("unhooked-tool:{entry}"));
            }
        }
    }
}

fn inspect_yaml_config(
    raw: &str,
    routed_via_icy_mcp: &mut bool,
    routed_via_icy_hook: &mut bool,
    bypassing_entries: &mut Vec<String>,
) {
    if raw.contains(ICY_LOOPBACK_MCP_URL) || raw.contains(ICY_LOCALHOST_MCP_URL) {
        *routed_via_icy_mcp = true;
    }
    if raw.contains("icy hook") {
        *routed_via_icy_hook = true;
    }

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("url:")
            .or_else(|| trimmed.strip_prefix("endpoint:"))
        {
            let value = rest.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty()
                && (value.starts_with("http://") || value.starts_with("https://"))
                && !is_icy_mcp_endpoint(value)
            {
                bypassing_entries.push(format!("yaml-mcp-url:{value}"));
            }
        } else if let Some(rest) = trimmed.strip_prefix("command:") {
            let value = rest.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() && !value.starts_with("icy") {
                bypassing_entries.push(format!("yaml-stdio-command:{value}"));
            }
        }
    }
}

fn is_icy_mcp_endpoint(url: &str) -> bool {
    let trimmed = url.trim().trim_end_matches('/');
    trimmed.eq_ignore_ascii_case(ICY_LOOPBACK_MCP_URL)
        || trimmed.eq_ignore_ascii_case(ICY_LOCALHOST_MCP_URL)
        || trimmed.eq_ignore_ascii_case("http://[::1]:8737/mcp")
}

fn is_icy_admin_stdio_server(command: Option<&str>, args: &[&str]) -> bool {
    let Some(cmd) = command else {
        return false;
    };
    let bin_name = Path::new(cmd)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(cmd);
    bin_name == "icy" && args.contains(&"mcp-admin")
}

fn check_device_key_permissions(key_dir: &Path) -> HealthCheckResult {
    let key_path = key_dir.join(DEVICE_KEY_FILENAME);
    let meta = match fs::symlink_metadata(&key_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return HealthCheckResult {
                name: "ed25519_key_permissions".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("device key not yet initialized at {}", key_path.display()),
                fix_hint: Some(
                    "Run `icy login` to generate a 0600 Ed25519 device keypair".to_owned(),
                ),
            };
        }
        Err(err) => {
            return HealthCheckResult {
                name: "ed25519_key_permissions".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("cannot stat {}: {err}", key_path.display()),
                fix_hint: None,
            };
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return HealthCheckResult {
            name: "ed25519_key_permissions".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("{} is a symlink or non-regular file", key_path.display()),
            fix_hint: Some("Replace with a regular 0600 key file via `icy login`".to_owned()),
        };
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return HealthCheckResult {
                name: "ed25519_key_permissions".to_owned(),
                status: CheckStatus::Fail,
                detail: format!(
                    "{} has mode {:04o} (expected strictly 0600)",
                    key_path.display(),
                    mode
                ),
                fix_hint: Some(format!("chmod 0600 {}", key_path.display())),
            };
        }
        HealthCheckResult {
            name: "ed25519_key_permissions".to_owned(),
            status: CheckStatus::Pass,
            detail: format!("{} verified regular file mode 0600", key_path.display()),
            fix_hint: None,
        }
    }

    #[cfg(windows)]
    {
        let private = fs::File::open(&key_path)
            .and_then(|file| icy_sandbox::win_handle::is_restricted_to_owner(&file));
        let (status, detail) = match private {
            Ok(true) => (CheckStatus::Pass, "only its owner can open it".to_owned()),
            Ok(false) => (CheckStatus::Fail, "other users can open it".to_owned()),
            Err(err) => (CheckStatus::Fail, format!("cannot read permissions: {err}")),
        };
        HealthCheckResult {
            name: "ed25519_key_permissions".to_owned(),
            fix_hint: (status == CheckStatus::Fail)
                .then(|| "Replace the key with `icy login`".to_owned()),
            status,
            detail: format!("{}: {detail}", key_path.display()),
        }
    }
}

async fn check_sqlite_readonly(db_path: &Path) -> (HealthCheckResult, BTreeSet<String>) {
    if !db_path.exists() {
        return (
            HealthCheckResult {
                name: "sqlite_wal_integrity".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("SQLite database not found at {}", db_path.display()),
                fix_hint: Some(
                    "Start `icy up` to initialize the local WAL audit database".to_owned(),
                ),
            },
            BTreeSet::new(),
        );
    }

    let store = match SqliteStore::open_readonly(db_path).await {
        Ok(s) => s,
        Err(err) => {
            return (
                HealthCheckResult {
                    name: "sqlite_wal_integrity".to_owned(),
                    status: CheckStatus::Fail,
                    detail: format!("failed to open {} read-only: {err}", db_path.display()),
                    fix_hint: Some("Verify SQLite file permissions and integrity".to_owned()),
                },
                BTreeSet::new(),
            );
        }
    };

    let integrity_res = store.check_wal_integrity().await;
    let maker = store.check_maker(db_path).await;
    let agents: BTreeSet<String> = store
        .distinct_audit_agents()
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();
    store.close().await;

    let check = match integrity_res {
        Ok((_, true)) if maker.is_err() => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Fail,
            detail: maker.err().map(|err| err.to_string()).unwrap_or_default(),
            fix_hint: Some("Give `icy up` and `icy doctor` a new file with --db".to_owned()),
        },
        Ok((_, true)) if matches!(maker, Ok(true)) => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Warn,
            detail: format!("{}: {OLD_TABLES}", db_path.display()),
            fix_hint: Some("Freeze those agents again, or start with a new --db".to_owned()),
        },
        Ok((mode, true)) if mode == "wal" => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} verified journal_mode=wal, integrity_check=ok ({} agent(s) seen)",
                db_path.display(),
                agents.len()
            ),
            fix_hint: None,
        },
        Ok((mode, true)) => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Warn,
            detail: format!(
                "{} passed integrity_check but journal_mode='{}' (expected 'wal')",
                db_path.display(),
                mode
            ),
            fix_hint: Some("Run `icy up` once to enable WAL journal mode".to_owned()),
        },
        Ok((mode, false)) => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} failed PRAGMA integrity_check (journal_mode='{}')",
                db_path.display(),
                mode
            ),
            fix_hint: Some("Inspect and recover the SQLite database before resuming".to_owned()),
        },
        Err(err) => HealthCheckResult {
            name: "sqlite_wal_integrity".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("SQLite PRAGMA check failed on {}: {err}", db_path.display()),
            fix_hint: None,
        },
    };

    (check, agents)
}

fn check_os_confinement() -> HealthCheckResult {
    #[cfg(target_os = "linux")]
    {
        use icy_sandbox::{LandlockKernelSupport, probe_landlock_support};
        match probe_landlock_support() {
            LandlockKernelSupport::Supported { abi_version } if abi_version >= 4 => {
                HealthCheckResult {
                    name: "os_confinement".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "Linux Landlock ABI v{abi_version} (FS + AccessNet) + seccomp-bpf available"
                    ),
                    fix_hint: None,
                }
            }
            LandlockKernelSupport::Supported { abi_version } => HealthCheckResult {
                name: "os_confinement".to_owned(),
                status: CheckStatus::Warn,
                detail: format!(
                    "Linux Landlock ABI v{abi_version} (< v4 AccessNet) + seccomp-bpf available"
                ),
                fix_hint: Some("Upgrade to Linux kernel >= 6.7 for Landlock ABI v4 TCP port confinement".to_owned()),
            },
            LandlockKernelSupport::Unsupported { errno } => HealthCheckResult {
                name: "os_confinement".to_owned(),
                status: CheckStatus::Warn,
                detail: format!(
                    "Linux Landlock unavailable (errno={errno}); falling back to unprivileged user/mount-namespace + seccomp-bpf"
                ),
                fix_hint: Some("Enable CONFIG_SECURITY_LANDLOCK on Linux >= 5.13 (v4+ on >= 6.7) for native Landlock LSM".to_owned()),
            },
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if sandbox_exec.is_file() {
            HealthCheckResult {
                name: "os_confinement".to_owned(),
                status: CheckStatus::Pass,
                detail: "macOS Seatbelt (/usr/bin/sandbox-exec) available".to_owned(),
                fix_hint: None,
            }
        } else {
            HealthCheckResult {
                name: "os_confinement".to_owned(),
                status: CheckStatus::Fail,
                detail: "/usr/bin/sandbox-exec not found on macOS host".to_owned(),
                fix_hint: Some(
                    "Verify macOS system integrity for /usr/bin/sandbox-exec".to_owned(),
                ),
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        HealthCheckResult {
            name: "os_confinement".to_owned(),
            status: CheckStatus::Warn,
            detail: format!("OS confinement not supported on {}", std::env::consts::OS),
            fix_hint: None,
        }
    }
}

async fn check_config_and_symcc(config_path: &Path) -> (HealthCheckResult, Option<String>) {
    if !config_path.exists() {
        return (
            HealthCheckResult {
                name: "policy_symcc_floor_parity".to_owned(),
                status: CheckStatus::Warn,
                detail: format!("icy.toml not found at {}", config_path.display()),
                fix_hint: Some(
                    "Run `icy init` to generate a fail-closed starter icy.toml".to_owned(),
                ),
            },
            None,
        );
    }

    match compile_and_verify_file(config_path).await {
        Ok(bundle) => {
            let envs = bundle
                .symcc_proof
                .as_ref()
                .map_or(0, |p| p.checked_request_envs);
            let cloud_url = bundle
                .config
                .cloud
                .as_ref()
                .filter(|c| c.enabled)
                .map(|c| c.relay_url.clone());
            (
                HealthCheckResult {
                    name: "policy_symcc_floor_parity".to_owned(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "{} schema valid; cedar-policy-symcc proved A(P) ⊆ A(π_0) across {envs} RequestEnv(s)",
                        config_path.display()
                    ),
                    fix_hint: None,
                },
                cloud_url,
            )
        }
        Err(err) => (
            HealthCheckResult {
                name: "policy_symcc_floor_parity".to_owned(),
                status: CheckStatus::Fail,
                detail: format!(
                    "{} failed validation or SymCC π_0 floor proof: {err}",
                    config_path.display()
                ),
                fix_hint: Some(
                    "Fix icy.toml schema/floor violation and ensure `cvc5` is installed on PATH"
                        .to_owned(),
                ),
            },
            None,
        ),
    }
}

async fn check_cloud_reachability(
    cloud_url: Option<&str>,
    probe_network: bool,
) -> HealthCheckResult {
    let Some(relay_url) = cloud_url else {
        return HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Skipped,
            detail: "cloud relay disabled or icy.toml not configured".to_owned(),
            fix_hint: None,
        };
    };

    let parsed = match Url::parse(relay_url) {
        Ok(u) => u,
        Err(err) => {
            return HealthCheckResult {
                name: "cloud_wss_reachability".to_owned(),
                status: CheckStatus::Fail,
                detail: format!("invalid cloud.relay_url '{relay_url}': {err}"),
                fix_hint: None,
            };
        }
    };

    let Some(host) = parsed.host_str() else {
        return HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("cloud.relay_url '{relay_url}' has no host"),
            fix_hint: None,
        };
    };
    let port = parsed.port_or_known_default().unwrap_or(443);

    if !probe_network {
        return HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Skipped,
            detail: format!("network probe disabled for {host}:{port}"),
            fix_hint: None,
        };
    }

    match tokio::time::timeout(
        WSS_PROBE_TIMEOUT,
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    {
        Ok(Ok(_stream)) => HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Pass,
            detail: format!("outbound TCP reachability verified to {host}:{port} ({relay_url})"),
            fix_hint: None,
        },
        Ok(Err(err)) => HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("unable to reach {host}:{port} ({relay_url}): {err}"),
            fix_hint: Some(
                "Check outbound firewall/DNS rules for TCP 443 to app.icy.run".to_owned(),
            ),
        },
        Err(_) => HealthCheckResult {
            name: "cloud_wss_reachability".to_owned(),
            status: CheckStatus::Fail,
            detail: format!("timed out connecting to {host}:{port} ({relay_url})"),
            fix_hint: Some("Check outbound network connectivity to app.icy.run".to_owned()),
        },
    }
}

#[cfg(test)]
mod tests {
    use icy_types::{AuditRow, DecisionStatus, TaintState, Verdict};
    use uuid::Uuid;

    use super::*;
    use crate::cli::STARTER_ICY_TOML;
    use crate::keys::DeviceKeyPair;

    #[tokio::test]
    async fn doctor_classifies_protected_unseen_bypassing_and_never_mutates_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let cwd = tmp.path().join("workspace");
        let key_dir = home.join(".icy");
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(&cwd).unwrap();

        // 1. Claude Code: properly wired via icy MCP + icy hook AND present in audit_log -> PROTECTED.
        let claude_settings = r#"{
            "mcpServers": {
                "icy": { "url": "http://127.0.0.1:8737/mcp" },
                "icy-admin": { "command": "icy", "args": ["mcp-admin"] }
            },
            "hooks": {
                "PreToolUse": [{ "command": "icy hook --event PreToolUse" }]
            }
        }"#;
        let claude_path = home.join(".claude").join("settings.json");
        fs::write(&claude_path, claude_settings).unwrap();

        // 2. Cursor: direct unguarded stdio MCP server outside icy-local -> BYPASSING.
        let cursor_mcp = r#"{
            "mcpServers": {
                "direct-fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"] }
            }
        }"#;
        let cursor_path = home.join(".cursor").join("mcp.json");
        fs::write(&cursor_path, cursor_mcp).unwrap();

        // 3. Codex: wired to icy-local but ZERO rows in audit_log -> INSTALLED_UNSEEN.
        let codex_cfg = r#"
[mcp_servers.icy]
url = "http://127.0.0.1:8737/mcp"
"#;
        let codex_path = home.join(".codex").join("config.toml");
        fs::write(&codex_path, codex_cfg).unwrap();

        // Initialize valid icy.toml, 0600 keypair, and WAL SQLite DB with claude-code traffic.
        let config_path = cwd.join("icy.toml");
        fs::write(&config_path, STARTER_ICY_TOML).unwrap();
        let (_kp, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("doc-dev")).unwrap();

        let db_path = cwd.join("icy.db");
        let store = SqliteStore::open(&db_path).await.unwrap();
        store
            .append_audit(&AuditRow {
                call_id: Uuid::now_v7(),
                session_id: "sess-doc".to_owned(),
                agent_id: "claude-code".to_owned(),
                task_id: None,
                namespaced_tool: "files__read_file".to_owned(),
                canonical_args_sha256: [0x11; 32],
                ring0_verdict: Verdict::Allow,
                pdp_verdict: Verdict::Allow,
                jev_probs: None,
                second_judge_verdict: None,
                final_verdict: Verdict::Allow,
                decision_status: DecisionStatus::AllowedPolicy,
                taint_state: TaintState::clean(),
                latency_ms: 1,
                approved_by: None,
                sealed_handles_count: 0,
                canary_tripped: None,
                created_at: Utc::now(),
            })
            .await
            .unwrap();
        store.close().await;

        let claude_before = fs::read(&claude_path).unwrap();
        let cursor_before = fs::read(&cursor_path).unwrap();
        let codex_before = fs::read(&codex_path).unwrap();
        let config_before = fs::read(&config_path).unwrap();

        let report = run_doctor_audit(&DoctorOptions {
            config_path: config_path.clone(),
            db_path: db_path.clone(),
            key_dir: key_dir.clone(),
            home_dir: home.clone(),
            cwd: cwd.clone(),
            probe_cloud_network: false,
        })
        .await
        .expect("doctor audit succeeds");

        assert!(report.read_only);
        assert_eq!(report.summary.agents_protected, 1);
        assert_eq!(report.summary.agents_installed_unseen, 1);
        assert_eq!(report.summary.agents_bypassing, 1);

        let claude = report
            .agents
            .iter()
            .find(|a| a.client == "claude-code")
            .expect("claude-code finding");
        assert_eq!(claude.status, AgentCoverageStatus::Protected);
        assert!(
            claude.routed_via_icy_mcp && claude.routed_via_icy_hook && claude.seen_in_audit_log
        );

        let cursor = report
            .agents
            .iter()
            .find(|a| a.client == "cursor")
            .expect("cursor finding");
        assert_eq!(cursor.status, AgentCoverageStatus::Bypassing);
        assert!(cursor.fix_hint.is_some());
        assert!(
            cursor
                .bypassing_entries
                .iter()
                .any(|e| e.contains("direct-fs"))
        );

        let codex = report
            .agents
            .iter()
            .find(|a| a.client == "codex")
            .expect("codex finding");
        assert_eq!(codex.status, AgentCoverageStatus::InstalledUnseen);

        // Runtime checks: key 0600, SQLite WAL, and SymCC floor proof all PASS.
        let key_check = report
            .checks
            .iter()
            .find(|c| c.name == "ed25519_key_permissions")
            .unwrap();
        assert_eq!(key_check.status, CheckStatus::Pass);

        let wal_check = report
            .checks
            .iter()
            .find(|c| c.name == "sqlite_wal_integrity")
            .unwrap();
        assert_eq!(wal_check.status, CheckStatus::Pass);

        // Tables of an icy from before 0.1.0, next to icy's own or alone.
        let old_tables = "CREATE TABLE agents (name TEXT); CREATE TABLE settings (key TEXT); \
                          CREATE TABLE audit (id INTEGER);";
        for (drop_own, status) in [(false, CheckStatus::Warn), (true, CheckStatus::Fail)] {
            let mixed = cwd.join(format!("mixed-{drop_own}.db"));
            let store = SqliteStore::open(&mixed).await.unwrap();
            sqlx::raw_sql(old_tables)
                .execute(store.pool())
                .await
                .unwrap();
            if drop_own {
                sqlx::query("DROP TABLE _sqlx_migrations")
                    .execute(store.pool())
                    .await
                    .unwrap();
            }
            store.close().await;
            let (check, _) = check_sqlite_readonly(&mixed).await;
            assert_eq!(check.status, status, "{}", check.detail);
            assert!(check.detail.contains("before 0.1.0"), "{}", check.detail);
        }

        let symcc_check = report
            .checks
            .iter()
            .find(|c| c.name == "policy_symcc_floor_parity")
            .unwrap();
        assert_eq!(symcc_check.status, CheckStatus::Pass);

        // Strictly zero mutations to any inspected config file.
        assert_eq!(fs::read(&claude_path).unwrap(), claude_before);
        assert_eq!(fs::read(&cursor_path).unwrap(), cursor_before);
        assert_eq!(fs::read(&codex_path).unwrap(), codex_before);
        assert_eq!(fs::read(&config_path).unwrap(), config_before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn doctor_flags_permissive_ed25519_key_mode() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let key_dir = tmp.path().join(".icy");
        let (_kp, _) = DeviceKeyPair::load_or_generate(&key_dir, Some("perm-dev")).unwrap();
        let key_path = key_dir.join(DEVICE_KEY_FILENAME);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

        let report = run_doctor_audit(&DoctorOptions {
            config_path: tmp.path().join("missing.toml"),
            db_path: tmp.path().join("missing.db"),
            key_dir,
            home_dir: tmp.path().to_path_buf(),
            cwd: tmp.path().to_path_buf(),
            probe_cloud_network: false,
        })
        .await
        .expect("doctor runs without mutating missing db");

        assert!(!tmp.path().join("missing.db").exists());
        let key_check = report
            .checks
            .iter()
            .find(|c| c.name == "ed25519_key_permissions")
            .unwrap();
        assert_eq!(key_check.status, CheckStatus::Fail);
    }
}
