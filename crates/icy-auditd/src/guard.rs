//! Fail-closed resource-safety gate checking `AC_power && idle_secs > 60 && MemAvailable > 600 MB`.
//!
//! All missing, unreadable, or errored probe metrics fail closed so `icy-auditd`
//! never triggers blindly on battery power, under memory pressure, or while the
//! workstation is active.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Default minimum available RAM threshold in MiB (strictly greater than 600 MB).
pub const DEFAULT_MIN_MEM_AVAILABLE_MB: u64 = 600;
/// Default minimum workstation idle threshold in seconds (strictly greater than 60s).
pub const DEFAULT_MIN_IDLE_SECS: u64 = 60;

/// Threshold configuration for [`ResourceGate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceGateConfig {
    /// Available memory must be strictly greater than this value in MB (`> 600`).
    pub min_mem_available_mb: u64,
    /// Workstation idle time must be strictly greater than this value in seconds (`> 60`).
    pub min_idle_secs: u64,
    /// When `true`, AC mains power must be explicitly confirmed (`Some(true)`).
    pub require_ac_power: bool,
}

impl Default for ResourceGateConfig {
    fn default() -> Self {
        Self {
            min_mem_available_mb: DEFAULT_MIN_MEM_AVAILABLE_MB,
            min_idle_secs: DEFAULT_MIN_IDLE_SECS,
            require_ac_power: true,
        }
    }
}

/// Raw system metrics captured by a [`SystemProbe`].
///
/// Any `None` field represents an unreadable or unavailable metric and is treated
/// conservatively (fail-closed) by [`ResourceGate`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub on_ac_power: Option<bool>,
    pub mem_available_mb: Option<u64>,
    pub idle_secs: Option<u64>,
}

/// Verified metrics captured when the resource gate permits execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSystemMetrics {
    pub on_ac_power: bool,
    pub mem_available_mb: u64,
    pub idle_secs: u64,
}

/// Specific reason why [`ResourceGate`] refused an idle-burst run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardSkipReason {
    /// Device is confirmed on battery / AC offline.
    OnBattery,
    /// Power supply state could not be read (fail-closed).
    PowerStateUnknown,
    /// Available memory is at or below the safety threshold (`<= 600 MB`).
    LowMemory {
        available_mb: u64,
        required_gt_mb: u64,
    },
    /// Available memory could not be read (fail-closed).
    MemoryUnknown,
    /// Workstation is not idle long enough (`<= 60s`).
    SystemBusy {
        idle_secs: u64,
        required_gt_secs: u64,
    },
    /// Idle duration could not be read (fail-closed).
    IdleTimeUnknown,
    /// Underlying probe returned an I/O or OS error (fail-closed).
    ProbeError { detail: String },
}

/// Outcome of evaluating [`ResourceGate`] against a [`SystemProbe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum GuardDecision {
    /// All safety predicates passed (`AC && idle_secs > 60 && MemAvailable > 600 MB`).
    Allow { metrics: VerifiedSystemMetrics },
    /// One or more safety predicates failed or were unreadable (fail-closed).
    Skip {
        reasons: Vec<GuardSkipReason>,
        snapshot: SystemSnapshot,
    },
}

impl GuardDecision {
    /// Returns `true` iff all resource-safety checks passed.
    #[inline]
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// Returns the list of skip reasons (empty when allowed).
    #[inline]
    pub fn skip_reasons(&self) -> &[GuardSkipReason] {
        match self {
            Self::Allow { .. } => &[],
            Self::Skip { reasons, .. } => reasons,
        }
    }
}

/// Read-only probe trait supplying power, memory, and idle telemetry to [`ResourceGate`].
pub trait SystemProbe: Send + Sync {
    /// Captures a point-in-time system resource snapshot.
    ///
    /// Returning `Err(...)` or leaving any required [`SystemSnapshot`] field as `None`
    /// causes [`ResourceGate`] to fail closed and skip execution.
    fn probe(&self) -> Result<SystemSnapshot, String>;
}

/// Fail-closed evaluator for idle-burst resource safety predicates.
#[derive(Clone, Debug, Default)]
pub struct ResourceGate {
    config: ResourceGateConfig,
}

impl ResourceGate {
    /// Creates a gate with the supplied threshold configuration.
    pub fn new(config: ResourceGateConfig) -> Self {
        Self { config }
    }

    /// Returns the active threshold configuration.
    pub fn config(&self) -> &ResourceGateConfig {
        &self.config
    }

    /// Evaluates the probe fail-closed.
    ///
    /// Never panics and never allows execution when any required metric is missing,
    /// unreadable, or at/below threshold.
    pub fn evaluate(&self, probe: &dyn SystemProbe) -> GuardDecision {
        let snapshot = match probe.probe() {
            Ok(snap) => snap,
            Err(detail) => {
                return GuardDecision::Skip {
                    reasons: vec![GuardSkipReason::ProbeError { detail }],
                    snapshot: SystemSnapshot::default(),
                };
            }
        };

        let mut reasons = Vec::new();

        // 1. Power check
        let verified_ac = if self.config.require_ac_power {
            match snapshot.on_ac_power {
                Some(true) => Some(true),
                Some(false) => {
                    reasons.push(GuardSkipReason::OnBattery);
                    None
                }
                None => {
                    reasons.push(GuardSkipReason::PowerStateUnknown);
                    None
                }
            }
        } else {
            Some(snapshot.on_ac_power.unwrap_or(false))
        };

        // 2. Memory check (strictly > min_mem_available_mb, default > 600 MB)
        let verified_mem = match snapshot.mem_available_mb {
            Some(avail) if avail > self.config.min_mem_available_mb => Some(avail),
            Some(avail) => {
                reasons.push(GuardSkipReason::LowMemory {
                    available_mb: avail,
                    required_gt_mb: self.config.min_mem_available_mb,
                });
                None
            }
            None => {
                reasons.push(GuardSkipReason::MemoryUnknown);
                None
            }
        };

        // 3. Idle check (strictly > min_idle_secs, default > 60s)
        let verified_idle = match snapshot.idle_secs {
            Some(idle) if idle > self.config.min_idle_secs => Some(idle),
            Some(idle) => {
                reasons.push(GuardSkipReason::SystemBusy {
                    idle_secs: idle,
                    required_gt_secs: self.config.min_idle_secs,
                });
                None
            }
            None => {
                reasons.push(GuardSkipReason::IdleTimeUnknown);
                None
            }
        };

        if reasons.is_empty()
            && let (Some(on_ac_power), Some(mem_available_mb), Some(idle_secs)) =
                (verified_ac, verified_mem, verified_idle)
        {
            return GuardDecision::Allow {
                metrics: VerifiedSystemMetrics {
                    on_ac_power,
                    mem_available_mb,
                    idle_secs,
                },
            };
        }

        GuardDecision::Skip { reasons, snapshot }
    }
}

/// Conservative fail-closed default probe returning `None` for all metrics.
///
/// Used as a safe fallback on unsupported platforms or unconfigured environments
/// so the daemon never triggers blindly.
#[derive(Clone, Copy, Debug, Default)]
pub struct ConservativeDefaultProbe;

impl SystemProbe for ConservativeDefaultProbe {
    fn probe(&self) -> Result<SystemSnapshot, String> {
        Ok(SystemSnapshot::default())
    }
}

/// Linux procfs/sysfs implementation of [`SystemProbe`].
///
/// Reads:
/// - `MemAvailable` from `/proc/meminfo` (converted conservatively via integer floor to MiB)
/// - AC mains online state from `/sys/class/power_supply/*/online`
/// - Idle duration from an activity marker file or caller-provided last-activity timestamp
///
/// Any unreadable file or missing sysfs entry yields `None` (fail-closed).
#[derive(Clone, Debug)]
pub struct LinuxSystemProbe {
    meminfo_path: PathBuf,
    power_supply_dir: PathBuf,
    idle_activity_path: Option<PathBuf>,
    last_activity_epoch_secs: Option<u64>,
    now_epoch_secs_override: Option<u64>,
}

impl Default for LinuxSystemProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSystemProbe {
    /// Creates a probe pointing at standard Linux `/proc/meminfo` and `/sys/class/power_supply`.
    pub fn new() -> Self {
        Self {
            meminfo_path: PathBuf::from("/proc/meminfo"),
            power_supply_dir: PathBuf::from("/sys/class/power_supply"),
            idle_activity_path: None,
            last_activity_epoch_secs: None,
            now_epoch_secs_override: None,
        }
    }

    /// Creates a probe with custom filesystem paths (for deterministic sysfs/procfs tests).
    pub fn with_paths(
        meminfo_path: impl Into<PathBuf>,
        power_supply_dir: impl Into<PathBuf>,
        idle_activity_path: Option<PathBuf>,
    ) -> Self {
        Self {
            meminfo_path: meminfo_path.into(),
            power_supply_dir: power_supply_dir.into(),
            idle_activity_path,
            last_activity_epoch_secs: None,
            now_epoch_secs_override: None,
        }
    }

    /// Supplies the UNIX epoch timestamp (seconds) of the last observed workstation/agent activity.
    pub fn with_last_activity_epoch_secs(mut self, epoch_secs: u64) -> Self {
        self.last_activity_epoch_secs = Some(epoch_secs);
        self
    }

    /// Supplies a path to an idle/activity marker file (contents: `idle_secs:<u64>` or `<epoch_secs>`,
    /// falling back to file modification time).
    pub fn with_idle_activity_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.idle_activity_path = Some(path.into());
        self
    }

    /// Overrides the current wall-clock time in UNIX epoch seconds (for deterministic tests).
    pub fn with_now_epoch_secs(mut self, now_epoch_secs: u64) -> Self {
        self.now_epoch_secs_override = Some(now_epoch_secs);
        self
    }

    /// Parses `MemAvailable` from `/proc/meminfo` content into MiB (floor division, conservative).
    pub fn parse_mem_available_mb(content: &str) -> Option<u64> {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                let mut parts = rest.split_whitespace();
                let value_kb: u64 = parts.next()?.parse().ok()?;
                let unit = parts.next().unwrap_or("kB");
                let mb = match unit {
                    "kB" | "KB" | "KiB" => value_kb / 1024,
                    "mB" | "MB" | "MiB" => value_kb,
                    "B" => value_kb / (1024 * 1024),
                    _ => return None,
                };
                return Some(mb);
            }
        }
        None
    }

    /// Reads AC power state from a Linux `power_supply` directory (`/sys/class/power_supply`).
    ///
    /// Returns:
    /// - `Some(true)` if any non-battery power supply reports `online == "1"`
    /// - `Some(false)` if an AC supply reports `online == "0"` or a battery reports `Discharging`
    /// - `None` if no power supply status can be read (conservative fail-closed)
    pub fn read_ac_power_from_dir(dir: &Path) -> Option<bool> {
        let entries = fs::read_dir(dir).ok()?;
        let mut any_ac_online = false;
        let mut saw_ac_offline = false;
        let mut saw_battery_discharging = false;

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let supply_type = fs::read_to_string(path.join("type"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase());

            if supply_type.as_deref() == Some("battery") {
                if let Ok(status) = fs::read_to_string(path.join("status"))
                    && status.trim().eq_ignore_ascii_case("discharging")
                {
                    saw_battery_discharging = true;
                }
                continue;
            }

            let online_path = path.join("online");
            if let Ok(online_raw) = fs::read_to_string(online_path) {
                match online_raw.trim() {
                    "1" => any_ac_online = true,
                    "0" => saw_ac_offline = true,
                    _ => {}
                }
            }
        }

        if any_ac_online {
            Some(true)
        } else if saw_ac_offline || saw_battery_discharging {
            Some(false)
        } else {
            None
        }
    }

    fn current_epoch_secs(&self) -> Option<u64> {
        if let Some(now) = self.now_epoch_secs_override {
            return Some(now);
        }
        u64::try_from(chrono::Utc::now().timestamp()).ok()
    }

    fn read_idle_secs(&self) -> Option<u64> {
        let now_secs = self.current_epoch_secs()?;

        if let Some(last_activity) = self.last_activity_epoch_secs {
            return Some(now_secs.saturating_sub(last_activity));
        }

        let path = self.idle_activity_path.as_deref()?;
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if let Some(idle_str) = trimmed.strip_prefix("idle_secs:") {
                if let Ok(idle) = idle_str.trim().parse::<u64>() {
                    return Some(idle);
                }
                return None;
            }
            if let Ok(last_epoch) = trimmed.parse::<u64>() {
                return Some(now_secs.saturating_sub(last_epoch));
            }
        }

        let meta = fs::metadata(path).ok()?;
        let modified = meta.modified().ok()?;
        let mtime_secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some(now_secs.saturating_sub(mtime_secs))
    }
}

impl SystemProbe for LinuxSystemProbe {
    fn probe(&self) -> Result<SystemSnapshot, String> {
        let mem_available_mb = fs::read_to_string(&self.meminfo_path)
            .ok()
            .and_then(|raw| Self::parse_mem_available_mb(&raw));
        let on_ac_power = Self::read_ac_power_from_dir(&self.power_supply_dir);
        let idle_secs = self.read_idle_secs();

        Ok(SystemSnapshot {
            on_ac_power,
            mem_available_mb,
            idle_secs,
        })
    }
}

/// Deterministic mock probe for unit and integration tests.
#[derive(Clone, Debug)]
pub struct MockSystemProbe {
    result: Result<SystemSnapshot, String>,
}

impl MockSystemProbe {
    /// Creates a mock probe where all default gate predicates pass (`AC=true, 2048 MB, 300s`).
    pub fn ready() -> Self {
        Self {
            result: Ok(SystemSnapshot {
                on_ac_power: Some(true),
                mem_available_mb: Some(2048),
                idle_secs: Some(300),
            }),
        }
    }

    /// Creates a mock probe returning the exact [`SystemSnapshot`].
    pub fn from_snapshot(snapshot: SystemSnapshot) -> Self {
        Self {
            result: Ok(snapshot),
        }
    }

    /// Creates a mock probe that fails with an unreadable-probe error.
    pub fn unreadable(reason: impl Into<String>) -> Self {
        Self {
            result: Err(reason.into()),
        }
    }

    /// Overrides the `on_ac_power` field if this probe holds a snapshot.
    pub fn with_ac_power(mut self, on_ac_power: Option<bool>) -> Self {
        if let Ok(ref mut snap) = self.result {
            snap.on_ac_power = on_ac_power;
        }
        self
    }

    /// Overrides the `mem_available_mb` field if this probe holds a snapshot.
    pub fn with_mem_available_mb(mut self, mem_available_mb: Option<u64>) -> Self {
        if let Ok(ref mut snap) = self.result {
            snap.mem_available_mb = mem_available_mb;
        }
        self
    }

    /// Overrides the `idle_secs` field if this probe holds a snapshot.
    pub fn with_idle_secs(mut self, idle_secs: Option<u64>) -> Self {
        if let Ok(ref mut snap) = self.result {
            snap.idle_secs = idle_secs;
        }
        self
    }
}

impl SystemProbe for MockSystemProbe {
    fn probe(&self) -> Result<SystemSnapshot, String> {
        self.result.clone()
    }
}
