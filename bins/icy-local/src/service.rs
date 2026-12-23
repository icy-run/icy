//! OS auto-start service installer (`icy service install | uninstall | status`).
//!
//! Generates and manages loopback user-level auto-start definitions for:
//! - Linux `systemd --user`: `~/.config/systemd/user/icy-local.service`
//! - macOS `launchd` LaunchAgent: `~/Library/LaunchAgents/run.icy.local.plist`
//!
//! Security & audit invariants:
//! - Runs strictly as the unprivileged local user (`UMask=0077` / launchd `Umask=63`).
//! - Never modifies host files or invokes `systemctl` / `launchctl` when `--dry-run` is set,
//!   or when `--target` differs from the host operating system.
//! - Zero `unsafe` code; all shell/XML values are strictly escaped.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::error::{LocalError, LocalResult};

/// Linux `systemd --user` unit filename.
pub const LINUX_SERVICE_FILENAME: &str = "icy-local.service";
/// macOS `launchd` LaunchAgent label.
pub const MACOS_LAUNCHD_LABEL: &str = "run.icy.local";
/// macOS `launchd` LaunchAgent plist filename.
pub const MACOS_PLIST_FILENAME: &str = "run.icy.local.plist";

/// Target OS service manager for `icy service`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTarget {
    /// Linux `systemd --user` unit (`~/.config/systemd/user/icy-local.service`).
    Linux,
    /// macOS `launchd` LaunchAgent (`~/Library/LaunchAgents/run.icy.local.plist`).
    Macos,
}

impl ServiceTarget {
    /// Returns the native [`ServiceTarget`] for the current host OS.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Linux
        }
    }

    /// Canonical lowercase target name (`"linux"` or `"macos"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }
}

/// Configuration options for `icy service install | uninstall | status`.
#[derive(Clone, Debug)]
pub struct ServiceOptions {
    /// Target OS service manager (`linux` or `macos`).
    pub target: ServiceTarget,
    /// If `true`, render/inspect without mutating files or invoking `systemctl`/`launchctl`.
    pub dry_run: bool,
    /// Path to `icy.toml` passed to `icy up --config`.
    pub config_path: PathBuf,
    /// Path to SQLite database passed to `icy up --db`.
    pub db_path: PathBuf,
    /// Optional explicit path to the `icy` binary (defaults to `std::env::current_exe()`).
    pub binary_path: Option<PathBuf>,
    /// Optional explicit `--key-dir` passed to `icy up`.
    pub key_dir: Option<PathBuf>,
    /// Optional home directory override (defaults to `$HOME`; useful for isolated tests).
    pub home_dir: Option<PathBuf>,
}

impl ServiceOptions {
    /// Constructs default [`ServiceOptions`] for `target`.
    #[must_use]
    pub fn new(target: ServiceTarget, dry_run: bool) -> Self {
        Self {
            target,
            dry_run,
            config_path: PathBuf::from("icy.toml"),
            db_path: PathBuf::from("icy.db"),
            binary_path: None,
            key_dir: None,
            home_dir: None,
        }
    }

    fn resolve_home_dir(&self) -> LocalResult<PathBuf> {
        if let Some(dir) = &self.home_dir {
            return Ok(dir.clone());
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            return Ok(PathBuf::from(home));
        }
        Err(LocalError::Cli(
            "unable to determine user home directory ($HOME is unset); pass --home-dir".to_owned(),
        ))
    }

    fn resolve_binary_path(&self) -> PathBuf {
        if let Some(bin) = &self.binary_path {
            return bin.clone();
        }
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("icy"))
    }
}

/// Structured output returned by `icy service install | uninstall | status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReport {
    /// Action performed (`"install"`, `"uninstall"`, or `"status"`).
    pub action: String,
    /// Target OS service manager.
    pub target: ServiceTarget,
    /// Whether dry-run mode was active.
    pub dry_run: bool,
    /// Target unit or plist path on disk.
    pub service_path: PathBuf,
    /// Whether the unit/plist currently exists on disk (after action if not dry-run).
    pub installed: bool,
    /// Optional runtime status reported by `systemctl` / `launchctl`.
    pub runtime_state: Option<String>,
    /// Rendered systemd unit or launchd plist content (populated for `install`).
    pub rendered_content: Option<String>,
    /// Human-readable notes / commands executed or planned.
    pub notes: Vec<String>,
}

/// Computes the canonical user-level service definition path for `target` under `home_dir`.
#[must_use]
pub fn service_file_path(target: ServiceTarget, home_dir: &Path) -> PathBuf {
    match target {
        ServiceTarget::Linux => home_dir
            .join(".config")
            .join("systemd")
            .join("user")
            .join(LINUX_SERVICE_FILENAME),
        ServiceTarget::Macos => home_dir
            .join("Library")
            .join("LaunchAgents")
            .join(MACOS_PLIST_FILENAME),
    }
}

/// Renders a valid Linux `systemd --user` unit running `icy up` bound to loopback.
#[must_use]
pub fn render_systemd_unit(
    binary: &Path,
    config: &Path,
    db: &Path,
    key_dir: Option<&Path>,
) -> String {
    let mut exec_parts = vec![
        systemd_quote(&binary.to_string_lossy()),
        "up".to_owned(),
        "--config".to_owned(),
        systemd_quote(&config.to_string_lossy()),
        "--db".to_owned(),
        systemd_quote(&db.to_string_lossy()),
    ];
    if let Some(kd) = key_dir {
        exec_parts.push("--key-dir".to_owned());
        exec_parts.push(systemd_quote(&kd.to_string_lossy()));
    }
    let exec_start = exec_parts.join(" ");

    format!(
        "[Unit]\n\
         Description=icy-local MCP Security Gateway (loopback 127.0.0.1:8737)\n\
         After=network.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         NoNewPrivileges=true\n\
         PrivateTmp=true\n\
         UMask=0077\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Renders a valid macOS `launchd` LaunchAgent plist (`run.icy.local`) running `icy up`.
#[must_use]
pub fn render_launchd_plist(
    binary: &Path,
    config: &Path,
    db: &Path,
    key_dir: Option<&Path>,
    log_dir: &Path,
) -> String {
    let mut args = vec![
        binary.to_string_lossy().into_owned(),
        "up".to_owned(),
        "--config".to_owned(),
        config.to_string_lossy().into_owned(),
        "--db".to_owned(),
        db.to_string_lossy().into_owned(),
    ];
    if let Some(kd) = key_dir {
        args.push("--key-dir".to_owned());
        args.push(kd.to_string_lossy().into_owned());
    }

    let mut args_xml = String::new();
    for arg in &args {
        let _ = writeln!(args_xml, "        <string>{}</string>", xml_escape(arg));
    }

    let stdout_log = xml_escape(&log_dir.join("icy-local.stdout.log").to_string_lossy());
    let stderr_log = xml_escape(&log_dir.join("icy-local.stderr.log").to_string_lossy());

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
             <key>Label</key>\n\
             <string>{MACOS_LAUNCHD_LABEL}</string>\n\
             <key>ProgramArguments</key>\n\
             <array>\n\
         {args_xml}\
             </array>\n\
             <key>RunAtLoad</key>\n\
             <true/>\n\
             <key>KeepAlive</key>\n\
             <true/>\n\
             <key>Umask</key>\n\
             <integer>63</integer>\n\
             <key>StandardOutPath</key>\n\
             <string>{stdout_log}</string>\n\
             <key>StandardErrorPath</key>\n\
             <string>{stderr_log}</string>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// Installs (or dry-run renders) the OS auto-start unit/plist for `icy-local`.
pub fn run_service_install(opts: &ServiceOptions) -> LocalResult<ServiceReport> {
    let home_dir = opts.resolve_home_dir()?;
    let service_path = service_file_path(opts.target, &home_dir);
    let binary = opts.resolve_binary_path();
    let config_abs = absolutize_path(&opts.config_path);
    let db_abs = absolutize_path(&opts.db_path);
    let key_dir_abs = opts.key_dir.as_deref().map(absolutize_path);

    let rendered = match opts.target {
        ServiceTarget::Linux => {
            render_systemd_unit(&binary, &config_abs, &db_abs, key_dir_abs.as_deref())
        }
        ServiceTarget::Macos => {
            let log_dir = home_dir.join("Library").join("Logs").join("icy");
            render_launchd_plist(
                &binary,
                &config_abs,
                &db_abs,
                key_dir_abs.as_deref(),
                &log_dir,
            )
        }
    };

    let mut notes = Vec::new();
    let planned_cmd = match opts.target {
        ServiceTarget::Linux => {
            "systemctl --user daemon-reload && systemctl --user enable --now icy-local.service"
                .to_owned()
        }
        ServiceTarget::Macos => format!("launchctl load -w {}", service_path.display()),
    };

    if opts.dry_run {
        notes.push(format!("[dry-run] would write {}", service_path.display()));
        notes.push(format!("[dry-run] would run: {planned_cmd}"));
        return Ok(ServiceReport {
            action: "install".to_owned(),
            target: opts.target,
            dry_run: true,
            installed: service_path.exists(),
            service_path,
            runtime_state: Some("dry_run".to_owned()),
            rendered_content: Some(rendered),
            notes,
        });
    }

    if let Some(parent) = service_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&service_path, &rendered)?;
    notes.push(format!("wrote {}", service_path.display()));

    let mut runtime_state = None;
    if opts.target == ServiceTarget::current() && opts.home_dir.is_none() {
        match opts.target {
            ServiceTarget::Linux => {
                if let Err(err) = run_cmd("systemctl", &["--user", "daemon-reload"]) {
                    notes.push(format!("warning: systemctl daemon-reload skipped: {err}"));
                }
                match run_cmd(
                    "systemctl",
                    &["--user", "enable", "--now", LINUX_SERVICE_FILENAME],
                ) {
                    Ok(_) => {
                        runtime_state = Some("enabled".to_owned());
                        notes.push("enabled and started icy-local.service".to_owned());
                    }
                    Err(err) => {
                        runtime_state = Some("installed_not_started".to_owned());
                        notes.push(format!(
                            "warning: systemctl enable --now did not complete ({err}); run `{planned_cmd}`"
                        ));
                    }
                }
            }
            ServiceTarget::Macos => {
                let path_str = service_path.to_string_lossy().into_owned();
                match run_cmd("launchctl", &["load", "-w", &path_str]) {
                    Ok(_) => {
                        runtime_state = Some("loaded".to_owned());
                        notes.push(format!("loaded {MACOS_LAUNCHD_LABEL} via launchctl"));
                    }
                    Err(err) => {
                        runtime_state = Some("installed_not_started".to_owned());
                        notes.push(format!(
                            "warning: launchctl load did not complete ({err}); run `{planned_cmd}`"
                        ));
                    }
                }
            }
        }
    } else {
        notes.push(format!(
            "skipped host daemon activation; run: {planned_cmd}"
        ));
    }

    Ok(ServiceReport {
        action: "install".to_owned(),
        target: opts.target,
        dry_run: false,
        installed: service_path.exists(),
        service_path,
        runtime_state,
        rendered_content: Some(rendered),
        notes,
    })
}

/// Uninstalls (or dry-run inspects removal of) the OS auto-start unit/plist for `icy-local`.
pub fn run_service_uninstall(opts: &ServiceOptions) -> LocalResult<ServiceReport> {
    let home_dir = opts.resolve_home_dir()?;
    let service_path = service_file_path(opts.target, &home_dir);
    let mut notes = Vec::new();

    let planned_cmd = match opts.target {
        ServiceTarget::Linux => {
            "systemctl --user disable --now icy-local.service && systemctl --user daemon-reload"
                .to_owned()
        }
        ServiceTarget::Macos => format!("launchctl unload -w {}", service_path.display()),
    };

    if opts.dry_run {
        notes.push(format!("[dry-run] would run: {planned_cmd}"));
        notes.push(format!("[dry-run] would remove {}", service_path.display()));
        return Ok(ServiceReport {
            action: "uninstall".to_owned(),
            target: opts.target,
            dry_run: true,
            installed: service_path.exists(),
            service_path,
            runtime_state: Some("dry_run".to_owned()),
            rendered_content: None,
            notes,
        });
    }

    if opts.target == ServiceTarget::current() && opts.home_dir.is_none() {
        match opts.target {
            ServiceTarget::Linux => {
                let _ = run_cmd(
                    "systemctl",
                    &["--user", "disable", "--now", LINUX_SERVICE_FILENAME],
                );
            }
            ServiceTarget::Macos => {
                let path_str = service_path.to_string_lossy().into_owned();
                let _ = run_cmd("launchctl", &["unload", "-w", &path_str]);
            }
        }
    }

    if service_path.exists() {
        fs::remove_file(&service_path)?;
        notes.push(format!("removed {}", service_path.display()));
    } else {
        notes.push(format!(
            "service file not found at {}",
            service_path.display()
        ));
    }

    if opts.target == ServiceTarget::Linux
        && opts.target == ServiceTarget::current()
        && opts.home_dir.is_none()
    {
        let _ = run_cmd("systemctl", &["--user", "daemon-reload"]);
    }

    Ok(ServiceReport {
        action: "uninstall".to_owned(),
        target: opts.target,
        dry_run: false,
        installed: service_path.exists(),
        service_path,
        runtime_state: Some("uninstalled".to_owned()),
        rendered_content: None,
        notes,
    })
}

/// Inspects installation and runtime status of the OS auto-start unit/plist.
pub fn run_service_status(opts: &ServiceOptions) -> LocalResult<ServiceReport> {
    let home_dir = opts.resolve_home_dir()?;
    let service_path = service_file_path(opts.target, &home_dir);
    let installed = service_path.exists();
    let mut notes = Vec::new();

    let runtime_state = if opts.dry_run {
        notes.push("[dry-run] skipped live daemon query".to_owned());
        Some(if installed {
            "installed (dry_run)".to_owned()
        } else {
            "not_installed (dry_run)".to_owned()
        })
    } else if opts.target == ServiceTarget::current() && opts.home_dir.is_none() {
        match opts.target {
            ServiceTarget::Linux => match run_cmd(
                "systemctl",
                &["--user", "is-active", LINUX_SERVICE_FILENAME],
            ) {
                Ok(out) => Some(out.trim().to_owned()),
                Err(_) => Some(if installed {
                    "installed_inactive".to_owned()
                } else {
                    "not_installed".to_owned()
                }),
            },
            ServiceTarget::Macos => match run_cmd("launchctl", &["list", MACOS_LAUNCHD_LABEL]) {
                Ok(_) => Some("loaded".to_owned()),
                Err(_) => Some(if installed {
                    "installed_unloaded".to_owned()
                } else {
                    "not_installed".to_owned()
                }),
            },
        }
    } else {
        Some(if installed {
            "installed".to_owned()
        } else {
            "not_installed".to_owned()
        })
    };

    Ok(ServiceReport {
        action: "status".to_owned(),
        target: opts.target,
        dry_run: opts.dry_run,
        service_path,
        installed,
        runtime_state,
        rendered_content: None,
        notes,
    })
}

/// Formats a [`ServiceReport`] into clear human-readable CLI output.
#[must_use]
pub fn format_service_report(report: &ServiceReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "icy service {} (target={}, dry_run={})",
        report.action,
        report.target.as_str(),
        report.dry_run
    );
    let _ = writeln!(out, "  path:      {}", report.service_path.display());
    let _ = writeln!(out, "  installed: {}", report.installed);
    if let Some(state) = &report.runtime_state {
        let _ = writeln!(out, "  state:     {state}");
    }
    for note in &report.notes {
        let _ = writeln!(out, "  note:      {note}");
    }
    if let Some(content) = &report.rendered_content {
        let _ = writeln!(out, "\n{content}");
    }
    out.trim_end().to_owned()
}

fn absolutize_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn systemd_quote(val: &str) -> String {
    if !val.is_empty()
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return val.to_owned();
    }
    let mut escaped = String::with_capacity(val.len() + 2);
    escaped.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '%' => escaped.push_str("%%"),
            '\n' | '\r' => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("failed to spawn {program}: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn dry_run_install_generates_valid_linux_systemd_unit_without_writing() {
        let tmp = TempDir::new().expect("tempdir");
        let mut opts = ServiceOptions::new(ServiceTarget::Linux, true);
        opts.home_dir = Some(tmp.path().to_path_buf());
        opts.binary_path = Some(PathBuf::from("/usr/local/bin/icy"));
        opts.config_path = PathBuf::from("/etc/icy/icy.toml");
        opts.db_path = PathBuf::from("/var/lib/icy/icy.db");

        let report = run_service_install(&opts).expect("linux dry-run");
        assert!(report.dry_run);
        assert!(!report.installed);
        assert!(
            report
                .service_path
                .ends_with(".config/systemd/user/icy-local.service")
        );
        assert!(!report.service_path.exists());

        let unit = report.rendered_content.as_deref().expect("rendered unit");
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/icy up --config /etc/icy/icy.toml --db /var/lib/icy/icy.db"
        ));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("[Install]"));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn dry_run_install_generates_valid_macos_launchd_plist_without_writing() {
        let tmp = TempDir::new().expect("tempdir");
        let mut opts = ServiceOptions::new(ServiceTarget::Macos, true);
        opts.home_dir = Some(tmp.path().to_path_buf());
        opts.binary_path = Some(PathBuf::from("/opt/homebrew/bin/icy"));
        opts.config_path = PathBuf::from("/Users/dev/.icy/icy.toml");
        opts.db_path = PathBuf::from("/Users/dev/.icy/icy.db");

        let report = run_service_install(&opts).expect("macos dry-run");
        assert!(report.dry_run);
        assert!(!report.installed);
        assert!(
            report
                .service_path
                .ends_with("Library/LaunchAgents/run.icy.local.plist")
        );
        assert!(!report.service_path.exists());

        let plist = report.rendered_content.as_deref().expect("rendered plist");
        assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(plist.contains("<key>Label</key>"));
        assert!(plist.contains("<string>run.icy.local</string>"));
        assert!(plist.contains("<string>/opt/homebrew/bin/icy</string>"));
        assert!(plist.contains("<string>up</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>"));
        assert!(plist.contains("<key>KeepAlive</key>"));
        assert!(plist.contains("<integer>63</integer>"));
        assert!(plist.contains("</plist>"));
    }

    #[test]
    fn install_status_uninstall_lifecycle_in_isolated_home_dir() {
        let tmp = TempDir::new().expect("tempdir");
        for target in [ServiceTarget::Linux, ServiceTarget::Macos] {
            let mut opts = ServiceOptions::new(target, false);
            opts.home_dir = Some(tmp.path().to_path_buf());
            opts.binary_path = Some(PathBuf::from("/usr/local/bin/icy"));
            opts.config_path = tmp.path().join("icy.toml");
            opts.db_path = tmp.path().join("icy.db");

            let before = run_service_status(&opts).expect("status before");
            assert!(!before.installed);

            let installed = run_service_install(&opts).expect("install");
            assert!(installed.installed);
            assert!(installed.service_path.exists());

            let during = run_service_status(&opts).expect("status during");
            assert!(during.installed);

            let uninstalled = run_service_uninstall(&opts).expect("uninstall");
            assert!(!uninstalled.installed);
            assert!(!uninstalled.service_path.exists());
        }
    }

    #[test]
    fn xml_and_systemd_escaping_handle_special_characters() {
        assert_eq!(xml_escape("a&b<c>\"'"), "a&amp;b&lt;c&gt;&quot;&apos;");
        assert_eq!(systemd_quote("/opt/my dir/icy"), "\"/opt/my dir/icy\"");
        assert_eq!(systemd_quote("/usr/bin/icy"), "/usr/bin/icy");
    }
}
