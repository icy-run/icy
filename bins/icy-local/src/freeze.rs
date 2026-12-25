//! In-memory and locally persisted fail-closed Freeze Latch.
//!
//! Checked as Step 1 of the hot-path pipeline (before canonicalization or upstream forwarding):
//! any matching active freeze scope (`Global`, `Device`, `Agent`, or `Session`) immediately
//! transitions the call to `Verdict::Deny`.
//!
//! Supports instant updates from:
//! - Local CLI / admin control endpoint (`icy freeze` / `icy unfreeze`), and
//! - Cloud-pushed `CloudToDevice::FreezeCommand` frames AFTER strict Ed25519 signature verification.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use chrono::{DateTime, Utc};
use icy_types::FreezeScope;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::error::{LocalError, LocalResult};

/// Default filename for persisted local freeze latch state.
pub const FREEZE_STATE_FILENAME: &str = "freeze_state.json";

const FREEZE_STATE_VERSION: u32 = 1;
const BROADCAST_CAPACITY: usize = 64;

/// Origin of a freeze or thaw command.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeSource {
    /// Applied locally via the `icy freeze` / `icy unfreeze` CLI.
    LocalCli,
    /// Applied via the loopback `/admin/freeze` or `/admin/unfreeze` HTTP route.
    LocalAdminApi,
    /// Pushed over the outbound WSS relay after Ed25519 signature verification.
    CloudRelay,
    /// The service hasn't been heard from for `[cloud] max_offline_secs`. Never saved: it ends by
    /// itself when the service answers.
    Offline,
    /// The log says this freeze never ended, but the saved freezes don't have it.
    Log,
}

/// Recorded active freeze entry for a specific scope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeEntry {
    /// Target scope frozen by this entry.
    pub scope: FreezeScope,
    /// Timestamp when the freeze was issued.
    pub issued_at: DateTime<Utc>,
    /// Authority that issued this freeze.
    pub source: FreezeSource,
}

/// Active freeze match returned by [`FreezeLatch::check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeMatch {
    /// Matched freeze scope.
    pub scope: FreezeScope,
    /// Timestamp when the matched freeze was issued.
    pub issued_at: DateTime<Utc>,
    /// Authority that issued the matched freeze.
    pub source: FreezeSource,
}

impl FreezeMatch {
    /// Returns a concise, audit-safe description of why the call was frozen.
    #[must_use]
    pub fn reason(&self) -> String {
        if self.source == FreezeSource::Offline {
            return "blocked: this computer is offline, so a stop couldn't reach it".to_owned();
        }
        let mut reason = match &self.scope {
            FreezeScope::Global => "blocked by active global FREEZE".to_owned(),
            FreezeScope::Device { device_id } => {
                format!("blocked by active device FREEZE ({device_id})")
            }
            FreezeScope::Agent { agent_id } => {
                format!("blocked by active agent FREEZE ({agent_id})")
            }
            FreezeScope::Session { session_id } => {
                format!("blocked by active session FREEZE ({session_id})")
            }
        };
        if self.source == FreezeSource::Log {
            reason.push_str(
                ", which the log says never ended, though the saved freezes don't have it",
            );
        }
        reason
    }
}

/// Event emitted on [`FreezeLatch::subscribe`] whenever freeze state changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeNotification {
    /// Target scope updated.
    pub scope: FreezeScope,
    /// `true` when frozen, `false` when thawed.
    pub active: bool,
    /// Timestamp of the command.
    pub issued_at: DateTime<Utc>,
    /// Authority that issued the command.
    pub source: FreezeSource,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedFreezeState {
    version: u32,
    global: Option<FreezeEntry>,
    devices: BTreeMap<String, FreezeEntry>,
    agents: BTreeMap<String, FreezeEntry>,
    sessions: BTreeMap<String, FreezeEntry>,
    /// Latest cloud `issued_at` per scope, so an old signed thaw stays refused after a restart.
    /// Absent in files written before this field existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    last_cloud_ts: BTreeMap<String, DateTime<Utc>>,
    /// When each scope's latest freeze started or, if it has, ended. An owner's yes from before
    /// then doesn't count. Absent in files written before this field existed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    last_change: BTreeMap<String, DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct FreezeStateInner {
    global: Option<FreezeEntry>,
    devices: BTreeMap<String, FreezeEntry>,
    agents: BTreeMap<String, FreezeEntry>,
    sessions: BTreeMap<String, FreezeEntry>,
    /// Tracks the latest cloud `issued_at` per canonical scope key to reject stale replays.
    last_cloud_ts: BTreeMap<String, DateTime<Utc>>,
    /// See [`PersistedFreezeState::last_change`].
    last_change: BTreeMap<String, DateTime<Utc>>,
}

impl FreezeStateInner {
    fn to_persisted(&self) -> PersistedFreezeState {
        PersistedFreezeState {
            version: FREEZE_STATE_VERSION,
            global: self.global.clone(),
            devices: self.devices.clone(),
            agents: self.agents.clone(),
            sessions: self.sessions.clone(),
            last_cloud_ts: self.last_cloud_ts.clone(),
            last_change: self.last_change.clone(),
        }
    }

    fn from_persisted(state: PersistedFreezeState) -> LocalResult<Self> {
        if state.version != FREEZE_STATE_VERSION {
            return Err(LocalError::Gateway(format!(
                "unsupported freeze state version {}",
                state.version
            )));
        }
        let mut inner = Self {
            global: state.global,
            devices: state.devices,
            agents: state.agents,
            sessions: state.sessions,
            last_cloud_ts: state.last_cloud_ts,
            last_change: state.last_change,
        };
        let entries = inner.global.iter().chain(inner.devices.values());
        let entries = entries.chain(inner.agents.values());
        for entry in entries.chain(inner.sessions.values()) {
            let key = canonical_scope_key(&entry.scope);
            inner.last_change.entry(key).or_insert(entry.issued_at);
        }
        Ok(inner)
    }

    fn entry(&self, scope: &FreezeScope) -> Option<&FreezeEntry> {
        match scope {
            FreezeScope::Global => self.global.as_ref(),
            FreezeScope::Device { device_id } => self.devices.get(device_id),
            FreezeScope::Agent { agent_id } => self.agents.get(agent_id),
            FreezeScope::Session { session_id } => self.sessions.get(session_id),
        }
    }

    fn insert(&mut self, entry: FreezeEntry) {
        match &entry.scope {
            FreezeScope::Global => self.global = Some(entry),
            FreezeScope::Device { device_id } => {
                self.devices.insert(device_id.clone(), entry);
            }
            FreezeScope::Agent { agent_id } => {
                self.agents.insert(agent_id.clone(), entry);
            }
            FreezeScope::Session { session_id } => {
                self.sessions.insert(session_id.clone(), entry);
            }
        }
    }

    /// Notes that a freeze started or ended at `at`. Commands can arrive late, so the later time
    /// counts, unless it's still to come: then the clock was ahead, and `now` counts instead.
    fn note_change(&mut self, scope_key: String, at: DateTime<Utc>, now: DateTime<Utc>) {
        let last = self.last_change.entry(scope_key).or_insert(at);
        *last = at.max(if *last > now { now } else { *last });
    }

    fn has_scoped_freezes(&self) -> bool {
        !self.devices.is_empty() || !self.agents.is_empty() || !self.sessions.is_empty()
    }
}

/// Fail-closed atomic + `RwLock` freeze latch checked as Step 1 of every hot-path call.
///
/// If the internal `RwLock` is ever poisoned, [`Self::check`] fails closed by returning a
/// [`FreezeScope::Global`] match rather than allowing execution.
#[derive(Debug)]
pub struct FreezeLatch {
    global_active: AtomicBool,
    scoped_active: AtomicBool,
    inner: RwLock<FreezeStateInner>,
    state_file: Option<PathBuf>,
    tx: broadcast::Sender<FreezeNotification>,
}

impl Default for FreezeLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl FreezeLatch {
    /// Creates a new in-memory [`FreezeLatch`] with no active freezes.
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            global_active: AtomicBool::new(false),
            scoped_active: AtomicBool::new(false),
            inner: RwLock::new(FreezeStateInner::default()),
            state_file: None,
            tx,
        }
    }

    /// Creates a [`FreezeLatch`] backed by a persisted JSON state file on disk.
    ///
    /// If `path` already exists, its active freezes are loaded immediately before serving any
    /// requests (fail-closed across restarts).
    pub fn with_state_file(path: impl Into<PathBuf>) -> LocalResult<Self> {
        let path = path.into();
        let inner = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            let persisted: PersistedFreezeState = serde_json::from_str(&raw).map_err(|e| {
                LocalError::Gateway(format!(
                    "failed to parse freeze state file {}: {e}",
                    path.display()
                ))
            })?;
            FreezeStateInner::from_persisted(persisted)?
        } else {
            FreezeStateInner::default()
        };

        let global_active = inner.global.is_some();
        let scoped_active = inner.has_scoped_freezes();
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Ok(Self {
            global_active: AtomicBool::new(global_active),
            scoped_active: AtomicBool::new(scoped_active),
            inner: RwLock::new(inner),
            state_file: Some(path),
            tx,
        })
    }

    /// Returns the persisted state file path, if configured.
    #[must_use]
    pub fn state_file(&self) -> Option<&Path> {
        self.state_file.as_deref()
    }

    /// Subscribes to live freeze/thaw notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<FreezeNotification> {
        self.tx.subscribe()
    }

    /// Fast hot-path Step 1 freeze check.
    ///
    /// Returns `Some(FreezeMatch)` if `Global`, `Device(device_id)`, `Agent(agent_id)`, or
    /// `Session(session_id)` is currently frozen. Fails closed to a global freeze if the lock is
    /// ever poisoned.
    #[must_use]
    pub fn check(&self, device_id: &str, agent_id: &str, session_id: &str) -> Option<FreezeMatch> {
        let global_flag = self.global_active.load(Ordering::Acquire);
        let scoped_flag = self.scoped_active.load(Ordering::Acquire);
        if !global_flag && !scoped_flag {
            return None;
        }

        let Ok(guard) = self.inner.read() else {
            return Some(FreezeMatch {
                scope: FreezeScope::Global,
                issued_at: Utc::now(),
                source: FreezeSource::LocalAdminApi,
            });
        };

        if let Some(entry) = &guard.global {
            return Some(FreezeMatch {
                scope: entry.scope.clone(),
                issued_at: entry.issued_at,
                source: entry.source,
            });
        }
        if let Some(entry) = guard.devices.get(device_id) {
            return Some(FreezeMatch {
                scope: entry.scope.clone(),
                issued_at: entry.issued_at,
                source: entry.source,
            });
        }
        if let Some(entry) = guard.agents.get(agent_id) {
            return Some(FreezeMatch {
                scope: entry.scope.clone(),
                issued_at: entry.issued_at,
                source: entry.source,
            });
        }
        if let Some(entry) = guard.sessions.get(session_id) {
            return Some(FreezeMatch {
                scope: entry.scope.clone(),
                issued_at: entry.issued_at,
                source: entry.source,
            });
        }
        None
    }

    /// The latest freeze that covers this, and when it started or, if it has, ended. `None` if
    /// there never was one.
    #[must_use]
    pub fn last_change(
        &self,
        device_id: &str,
        agent_id: &str,
        session_id: &str,
    ) -> Option<(FreezeScope, DateTime<Utc>)> {
        let Ok(guard) = self.inner.read() else {
            return Some((FreezeScope::Global, DateTime::<Utc>::MAX_UTC));
        };
        [
            FreezeScope::Global,
            FreezeScope::Device {
                device_id: device_id.to_owned(),
            },
            FreezeScope::Agent {
                agent_id: agent_id.to_owned(),
            },
            FreezeScope::Session {
                session_id: session_id.to_owned(),
            },
        ]
        .into_iter()
        .filter_map(|scope| {
            let at = *guard.last_change.get(&canonical_scope_key(&scope))?;
            Some((scope, at))
        })
        .max_by_key(|(_, at)| *at)
    }

    /// When the latest freeze of exactly `scope` started or, if it has, ended.
    pub(crate) fn scope_change(&self, scope: &FreezeScope) -> Option<DateTime<Utc>> {
        let guard = self.inner.read().ok()?;
        guard.last_change.get(&canonical_scope_key(scope)).copied()
    }

    /// Returns `true` if a global freeze is active.
    #[must_use]
    pub fn is_global_frozen(&self) -> bool {
        self.global_active.load(Ordering::Acquire)
    }

    /// Returns `true` if any global or scoped freeze is currently active.
    #[must_use]
    pub fn is_any_frozen(&self) -> bool {
        self.global_active.load(Ordering::Acquire) || self.scoped_active.load(Ordering::Acquire)
    }

    /// Lists all currently active freeze entries in deterministic order.
    #[must_use]
    pub fn active_entries(&self) -> Vec<FreezeEntry> {
        let Ok(guard) = self.inner.read() else {
            return vec![FreezeEntry {
                scope: FreezeScope::Global,
                issued_at: Utc::now(),
                source: FreezeSource::LocalAdminApi,
            }];
        };
        let mut entries = Vec::new();
        if let Some(g) = &guard.global {
            entries.push(g.clone());
        }
        entries.extend(guard.devices.values().cloned());
        entries.extend(guard.agents.values().cloned());
        entries.extend(guard.sessions.values().cloned());
        entries
    }

    /// Applies a local CLI or admin-endpoint freeze/thaw update and syncs the local state file.
    pub fn apply_local(
        &self,
        scope: FreezeScope,
        active: bool,
        source: FreezeSource,
        now: DateTime<Utc>,
    ) -> LocalResult<FreezeNotification> {
        self.apply_inner(scope, active, source, now, false)
    }

    /// Applies a cloud-pushed freeze/thaw command whose Ed25519 signature has ALREADY been
    /// verified against the configured cloud `VerifyingKey`.
    ///
    /// Rejects stale replays with `issued_at` strictly earlier than the last verified cloud
    /// command for the same scope. A thaw must also be newer than that command and newer than the
    /// freeze it lifts. If this machine's clock runs ahead, a cloud thaw of a local freeze can be
    /// refused; the owner can still thaw locally.
    pub fn apply_verified_cloud_command(
        &self,
        scope: FreezeScope,
        active: bool,
        issued_at: DateTime<Utc>,
    ) -> LocalResult<FreezeNotification> {
        self.apply_inner(scope, active, FreezeSource::CloudRelay, issued_at, true)
    }

    /// Starts every freeze that `log` says never ended, unless the saved state knows of a later
    /// change. That is the case when the state file is missing or an older one was put back. Returns
    /// the freezes it started.
    ///
    /// `log` holds the latest change of each scope and whether it started a freeze. A missing file
    /// often means a missing device key too, so an unknown device in the log counts as this one.
    pub fn restore(
        &self,
        log: &[(FreezeScope, bool, DateTime<Utc>)],
        device_id: &str,
    ) -> LocalResult<Vec<FreezeEntry>> {
        let mut restored = Vec::new();
        let snapshot = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| LocalError::Gateway("freeze latch lock poisoned".to_owned()))?;
            for (scope, frozen, at) in log {
                let key = canonical_scope_key(scope);
                if guard.last_change.get(&key).is_some_and(|last| last >= at) {
                    continue;
                }
                guard.last_change.insert(key, *at);
                if !frozen || guard.entry(scope).is_some() {
                    continue;
                }
                let scope = match scope {
                    FreezeScope::Device { .. } => FreezeScope::Device {
                        device_id: device_id.to_owned(),
                    },
                    other => other.clone(),
                };
                guard.note_change(canonical_scope_key(&scope), *at, Utc::now());
                let entry = FreezeEntry {
                    scope,
                    issued_at: *at,
                    source: FreezeSource::Log,
                };
                guard.insert(entry.clone());
                restored.push(entry);
            }
            self.global_active
                .store(guard.global.is_some(), Ordering::Release);
            self.scoped_active
                .store(guard.has_scoped_freezes(), Ordering::Release);
            guard.to_persisted()
        };
        if let (Some(path), false) = (&self.state_file, restored.is_empty()) {
            write_private_json(path, &snapshot)?;
        }
        Ok(restored)
    }

    /// Reloads persisted freeze state from disk if a state file is configured.
    pub fn reload_from_disk(&self) -> LocalResult<()> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        if !path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(path)?;
        let persisted: PersistedFreezeState = serde_json::from_str(&raw)?;
        let loaded = FreezeStateInner::from_persisted(persisted)?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| LocalError::Gateway("freeze latch lock poisoned".to_owned()))?;
        // Keep the later time per scope, so a reload can never make an old command acceptable.
        let in_memory = std::mem::replace(&mut *guard, loaded);
        for (scope_key, seen) in in_memory.last_cloud_ts {
            let latest = guard.last_cloud_ts.entry(scope_key).or_insert(seen);
            *latest = (*latest).max(seen);
        }
        for (scope_key, seen) in in_memory.last_change {
            let latest = guard.last_change.entry(scope_key).or_insert(seen);
            *latest = (*latest).max(seen);
        }
        self.global_active
            .store(guard.global.is_some(), Ordering::Release);
        self.scoped_active
            .store(guard.has_scoped_freezes(), Ordering::Release);
        Ok(())
    }

    fn apply_inner(
        &self,
        scope: FreezeScope,
        active: bool,
        source: FreezeSource,
        issued_at: DateTime<Utc>,
        enforce_monotonic_cloud_ts: bool,
    ) -> LocalResult<FreezeNotification> {
        validate_scope(&scope)?;
        let scope_key = canonical_scope_key(&scope);

        let persisted_snapshot = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| LocalError::Gateway("freeze latch lock poisoned".to_owned()))?;

            if enforce_monotonic_cloud_ts {
                if let Some(&prev) = guard.last_cloud_ts.get(&scope_key)
                    && issued_at < prev
                {
                    return Err(LocalError::Relay(format!(
                        "rejecting stale cloud FreezeCommand for {scope_key}: issued_at {issued_at} < previous {prev}"
                    )));
                }
                // A thaw lifts protection, so it must be newer than the last cloud command (a thaw
                // works once) and newer than the freeze it lifts, including one set locally.
                if !active {
                    let used = guard.last_cloud_ts.get(&scope_key) == Some(&issued_at);
                    let frozen_since = guard.entry(&scope).map(|entry| entry.issued_at);
                    if used || frozen_since.is_some_and(|since| issued_at <= since) {
                        return Err(LocalError::Relay(format!(
                            "rejecting old cloud thaw for {scope_key}: issued_at {issued_at} was already used or is not newer than the active freeze"
                        )));
                    }
                }
                guard.last_cloud_ts.insert(scope_key.clone(), issued_at);
            }
            // Ending a freeze that isn't there changes nothing, unless `icy unfreeze` ends one that
            // only the log knows about. See `restore`.
            let only_in_log =
                source == FreezeSource::LocalCli && !guard.last_change.contains_key(&scope_key);
            if active || guard.entry(&scope).is_some() || only_in_log {
                guard.note_change(scope_key, issued_at, Utc::now());
            }

            let entry = FreezeEntry {
                scope: scope.clone(),
                issued_at,
                source,
            };

            match &scope {
                _ if active => guard.insert(entry),
                FreezeScope::Global => guard.global = None,
                FreezeScope::Device { device_id } => {
                    guard.devices.remove(device_id);
                }
                FreezeScope::Agent { agent_id } => {
                    guard.agents.remove(agent_id);
                }
                FreezeScope::Session { session_id } => {
                    guard.sessions.remove(session_id);
                }
            }

            self.global_active
                .store(guard.global.is_some(), Ordering::Release);
            self.scoped_active
                .store(guard.has_scoped_freezes(), Ordering::Release);

            if self.state_file.is_some() {
                Some(guard.to_persisted())
            } else {
                None
            }
        };

        if let (Some(path), Some(snapshot)) = (&self.state_file, persisted_snapshot) {
            write_private_json(path, &snapshot)?;
        }

        let notification = FreezeNotification {
            scope,
            active,
            issued_at,
            source,
        };
        let _ = self.tx.send(notification.clone());
        tracing::info!(
            scope = ?notification.scope,
            active = notification.active,
            source = ?notification.source,
            "freeze latch state updated"
        );
        Ok(notification)
    }
}

/// Returns `true` when `scope` covers the given `(device_id, agent_id, session_id)` tuple.
#[must_use]
pub fn scope_matches(
    scope: &FreezeScope,
    device_id: &str,
    agent_id: &str,
    session_id: &str,
) -> bool {
    match scope {
        FreezeScope::Global => true,
        FreezeScope::Device { device_id: target } => target == device_id,
        FreezeScope::Agent { agent_id: target } => target == agent_id,
        FreezeScope::Session { session_id: target } => target == session_id,
    }
}

fn validate_scope(scope: &FreezeScope) -> LocalResult<()> {
    match scope {
        FreezeScope::Global => Ok(()),
        FreezeScope::Device { device_id } if !device_id.trim().is_empty() => Ok(()),
        FreezeScope::Agent { agent_id } if !agent_id.trim().is_empty() => Ok(()),
        FreezeScope::Session { session_id } if !session_id.trim().is_empty() => Ok(()),
        other => Err(LocalError::Gateway(format!(
            "freeze scope target must be non-empty: {other:?}"
        ))),
    }
}

fn canonical_scope_key(scope: &FreezeScope) -> String {
    match scope {
        FreezeScope::Global => "global".to_owned(),
        FreezeScope::Device { device_id } => format!("device:{device_id}"),
        FreezeScope::Agent { agent_id } => format!("agent:{agent_id}"),
        FreezeScope::Session { session_id } => format!("session:{session_id}"),
    }
}

/// Replaces `path` in one step with a file that only this user can read.
pub(crate) fn write_private_json(path: &Path, value: &impl Serialize) -> LocalResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let tmp_path = parent.join(format!(".icy-state.{}.tmp", uuid::Uuid::now_v7()));
    let json = serde_json::to_string_pretty(value)?;

    let mut file = crate::keys::create_private_file(&tmp_path)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    // Windows does not rename a file that is still open here.
    drop(file);

    #[cfg(unix)]
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;

    fs::rename(&tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use tempfile::tempdir;

    #[test]
    fn freeze_scopes_and_persistence_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let state_path = dir.path().join(FREEZE_STATE_FILENAME);
        let latch = FreezeLatch::with_state_file(&state_path).expect("init latch");

        assert!(latch.check("dev-1", "agent-a", "sess-1").is_none());

        let t1 = Utc::now();
        latch
            .apply_local(
                FreezeScope::Agent {
                    agent_id: "agent-a".to_owned(),
                },
                true,
                FreezeSource::LocalCli,
                t1,
            )
            .expect("freeze agent-a");

        assert!(latch.check("dev-1", "agent-a", "sess-1").is_some());
        assert!(latch.check("dev-1", "agent-b", "sess-1").is_none());

        // Reload from disk preserves active freeze state fail-closed.
        let reloaded = FreezeLatch::with_state_file(&state_path).expect("reload latch");
        assert!(reloaded.check("dev-1", "agent-a", "sess-1").is_some());

        // Global freeze overrides everything, thaw restores cleanly.
        reloaded
            .apply_verified_cloud_command(FreezeScope::Global, true, t1 + Duration::seconds(1))
            .expect("global freeze");
        assert!(reloaded.check("dev-2", "agent-b", "sess-9").is_some());

        // Stale replay rejected.
        let stale = reloaded.apply_verified_cloud_command(FreezeScope::Global, false, t1);
        assert!(stale.is_err(), "stale cloud thaw must be rejected");
        assert!(reloaded.is_global_frozen());

        reloaded
            .apply_verified_cloud_command(FreezeScope::Global, false, t1 + Duration::seconds(2))
            .expect("global thaw");
        assert!(!reloaded.is_global_frozen());
        assert!(reloaded.check("dev-2", "agent-b", "sess-9").is_none());
    }

    #[test]
    fn old_cloud_thaw_is_still_refused_after_a_restart() {
        let dir = tempdir().expect("tempdir");
        let state_path = dir.path().join(FREEZE_STATE_FILENAME);
        let thawed_at = Utc::now();
        let frozen_at = thawed_at + Duration::seconds(60);

        let before = FreezeLatch::with_state_file(&state_path).expect("init latch");
        before
            .apply_verified_cloud_command(FreezeScope::Global, true, frozen_at)
            .expect("freeze");
        drop(before);

        let after = FreezeLatch::with_state_file(&state_path).expect("restart");
        assert!(
            after
                .apply_verified_cloud_command(FreezeScope::Global, false, thawed_at)
                .is_err(),
            "a thaw older than the freeze must stay refused after a restart"
        );
        assert!(after.is_global_frozen());

        after.reload_from_disk().expect("reload");
        assert!(
            after
                .apply_verified_cloud_command(FreezeScope::Global, false, thawed_at)
                .is_err()
        );
        after
            .apply_verified_cloud_command(
                FreezeScope::Global,
                false,
                frozen_at + Duration::seconds(1),
            )
            .expect("a newer thaw still works");
        assert!(!after.is_global_frozen());
    }

    #[test]
    fn state_file_from_before_cloud_times_were_saved_still_loads() {
        let dir = tempdir().expect("tempdir");
        let state_path = dir.path().join(FREEZE_STATE_FILENAME);
        fs::write(
            &state_path,
            format!(
                r#"{{"version":{FREEZE_STATE_VERSION},"global":null,"devices":{{}},"agents":{{}},"sessions":{{}}}}"#
            ),
        )
        .expect("write old state");
        let latch = FreezeLatch::with_state_file(&state_path).expect("old file loads");
        assert!(!latch.is_any_frozen());
    }

    #[test]
    fn old_cloud_thaw_never_lifts_a_later_local_freeze() {
        let scopes = [
            FreezeScope::Global,
            FreezeScope::Device {
                device_id: "dev-1".to_owned(),
            },
            FreezeScope::Agent {
                agent_id: "agent-a".to_owned(),
            },
            FreezeScope::Session {
                session_id: "sess-1".to_owned(),
            },
        ];
        for scope in scopes {
            let now = Utc::now();
            let old = now - Duration::hours(1);
            let frozen = |latch: &FreezeLatch| latch.check("dev-1", "agent-a", "sess-1").is_some();

            // No cloud command seen before the local freeze.
            let latch = FreezeLatch::new();
            latch
                .apply_local(scope.clone(), true, FreezeSource::LocalCli, now)
                .expect("local freeze");
            assert!(
                latch
                    .apply_verified_cloud_command(scope.clone(), false, old)
                    .is_err()
            );
            assert!(frozen(&latch));

            // A thaw that was already used can't be used again, even against a freeze whose
            // local clock runs behind.
            let latch = FreezeLatch::new();
            latch
                .apply_verified_cloud_command(scope.clone(), false, now)
                .expect("first use");
            latch
                .apply_local(scope.clone(), true, FreezeSource::LocalCli, old)
                .expect("local freeze");
            assert!(
                latch
                    .apply_verified_cloud_command(scope.clone(), false, now)
                    .is_err()
            );
            assert!(frozen(&latch));

            // A newer thaw still works.
            latch
                .apply_verified_cloud_command(scope, false, now + Duration::seconds(1))
                .expect("newer thaw");
            assert!(!frozen(&latch));
        }
    }

    #[test]
    fn a_late_cloud_command_does_not_hide_a_newer_change() {
        let latch = FreezeLatch::new();
        let now = Utc::now();
        let ago = |minutes| now - Duration::minutes(minutes);
        let last = || {
            latch
                .last_change("dev", "agent", "session")
                .map(|(_, at)| at)
        };
        for (active, at) in [(true, ago(3)), (false, ago(2))] {
            latch
                .apply_local(FreezeScope::Global, active, FreezeSource::LocalAdminApi, at)
                .expect("local");
        }
        for (active, at) in [(true, ago(9)), (false, ago(8))] {
            latch
                .apply_verified_cloud_command(FreezeScope::Global, active, at)
                .expect("late");
            assert_eq!(last(), Some(ago(2)));
        }

        // Dated ahead by a wrong clock. The next change puts it right.
        for (active, at) in [(true, now + Duration::days(9)), (false, now)] {
            latch
                .apply_local(FreezeScope::Global, active, FreezeSource::LocalAdminApi, at)
                .expect("local");
        }
        assert!(last().is_some_and(|at| at >= now && at <= Utc::now()));
    }
}
