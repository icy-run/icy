//! The SQLite file (`~/.icy/icy.db`): agent keys (hashed), freeze flags and the audit log.
//!
//! The CLI and the daemon both open this file. The daemon reads keys and freeze flags from it on
//! every call, so `icy agent revoke` and `icy freeze` take effect on the next call even if the
//! daemon can't be reached.

use std::{
    path::Path,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::keys;

pub struct Store {
    conn: Mutex<Connection>,
    /// The audit chain's head (`<id> <entry_hash>`), written next to the database after every
    /// audit row so that cutting rows off the end of the log is detectable.
    head_path: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRow {
    pub name: String,
    pub created_at: i64,
    pub frozen: bool,
    pub calls_24h: i64,
    pub last_call: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuditRow {
    pub ts: i64,
    pub agent: String,
    pub tool: String,
    pub args_preview: String,
    pub args_hash: String,
    /// allow, approved, denied, timeout, frozen, no-channel
    pub decision: String,
    /// ok, error, blocked
    pub outcome: String,
    pub by: Option<String>,
    pub duration_ms: i64,
    /// Reason codes from the checks that asked for `ask` or `deny`, comma-separated.
    #[serde(default)]
    pub reasons: String,
    /// The start of the tool's answer, with credentials redacted.
    #[serde(default)]
    pub result_preview: String,
    /// `call` (one per tool call), `failure` (an upstream, channel or list failure) or `drift`
    /// (a tool definition changed). Empty means `call`.
    #[serde(default)]
    pub kind: String,
    /// The rule pattern that matched (`files__*`), or `default` when none did.
    #[serde(default)]
    pub rule: String,
    /// SHA-256 of the agent's rules (sorted-key JSON) when the call was decided.
    #[serde(default)]
    pub rules_hash: String,
    /// What decided: `rules`, `rules+checks`, with `+owner` when the owner answered.
    #[serde(default)]
    pub evaluator: String,
    /// The previous row's `entry_hash` ("" for the first chained row). Set by `write_audit`.
    #[serde(default)]
    pub prev_hash: String,
    /// SHA-256 over this row's canonical JSON followed by the previous hash's bytes.
    #[serde(default)]
    pub entry_hash: String,
}

impl AuditRow {
    /// The hashed content of a row: every field but the two hashes, as sorted-key compact
    /// JSON (RFC 8785 form for the strings and integers used here).
    fn canonical(&self, id: i64) -> String {
        serde_json::json!({
            "agent": self.agent,
            "args_hash": self.args_hash,
            "args_preview": self.args_preview,
            "by": self.by,
            "decision": self.decision,
            "duration_ms": self.duration_ms,
            "evaluator": self.evaluator,
            "id": id,
            "kind": self.kind,
            "outcome": self.outcome,
            "reasons": self.reasons,
            "result_preview": self.result_preview,
            "rule": self.rule,
            "rules_hash": self.rules_hash,
            "tool": self.tool,
            "ts": self.ts,
        })
        .to_string()
    }
}

/// `SHA-256(canonical || prev)`, where `prev` is the previous entry hash as 32 raw bytes (none
/// for the first entry).
pub fn entry_hash(canonical: &str, prev_hex: &str) -> String {
    let mut bytes = canonical.as_bytes().to_vec();
    if !prev_hex.is_empty() {
        let prev: Vec<u8> = (0..prev_hex.len() / 2)
            .filter_map(|i| u8::from_str_radix(prev_hex.get(i * 2..i * 2 + 2)?, 16).ok())
            .collect();
        bytes.extend_from_slice(&prev);
    }
    keys::sha256_hex(&bytes)
}

/// What `icy audit verify` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// Rows written before this version of icy, which carry no hash.
    pub unchained: usize,
    /// Rows checked.
    pub chained: usize,
    /// The first problem found, if any.
    pub problem: Option<String>,
}

/// What icy knows about one tool's definition compared with its pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// First time icy saw this tool; the definition is now pinned.
    New,
    /// Same definition as the pin.
    Same,
    /// Different from the pin. `first` is true the first time this new definition is seen.
    Changed { first: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinRow {
    pub tool: String,
    pub pinned_hash: String,
    pub seen_hash: String,
    pub first_seen: i64,
    pub changed_at: Option<i64>,
}

/// One call remembered for the budgets.
#[derive(Debug, Clone)]
pub struct BudgetCall {
    pub ts: i64,
    pub tool: String,
    pub args_hash: String,
}

/// One blocked call remembered for the repeat-after-deny check.
#[derive(Debug, Clone)]
pub struct BudgetBlocked {
    pub ts: i64,
    pub keys: std::collections::BTreeSet<String>,
    pub targets: std::collections::BTreeSet<String>,
}

/// Why an agent is frozen, if it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frozen {
    No,
    Agent,
    All,
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Add a column to a table made by an older icy, if it isn't there yet.
fn add_column(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<()> {
    let exists: bool = conn.query_row(
        &format!("SELECT COUNT(*) > 0 FROM pragma_table_info('{table}') WHERE name = ?1"),
        [column],
        |r| r.get(0),
    )?;
    if !exists {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(())
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        let mut s = Self::init(conn)?;
        s.head_path = Some(path.with_extension("head"));
        Ok(s)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS agents (
                name       TEXT PRIMARY KEY,
                key_hash   TEXT NOT NULL UNIQUE,
                created_at INTEGER NOT NULL,
                frozen     INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit (
                id           INTEGER PRIMARY KEY,
                ts           INTEGER NOT NULL,
                agent        TEXT NOT NULL,
                tool         TEXT NOT NULL,
                args_preview TEXT NOT NULL,
                args_hash    TEXT NOT NULL,
                decision     TEXT NOT NULL,
                outcome      TEXT NOT NULL,
                by           TEXT,
                duration_ms  INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS audit_agent_ts ON audit (agent, ts);
             CREATE TABLE IF NOT EXISTS approvals (
                id         TEXT PRIMARY KEY,
                digest     TEXT NOT NULL,
                agent      TEXT NOT NULL,
                tool       TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                decided_at INTEGER,
                outcome    TEXT
             );
             CREATE TABLE IF NOT EXISTS budget_calls (
                agent     TEXT NOT NULL,
                ts        INTEGER NOT NULL,
                tool      TEXT NOT NULL,
                args_hash TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS budget_calls_agent_ts ON budget_calls (agent, ts);
             CREATE TABLE IF NOT EXISTS budget_blocked (
                agent   TEXT NOT NULL,
                ts      INTEGER NOT NULL,
                tool    TEXT NOT NULL,
                keys    TEXT NOT NULL,
                targets TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS budget_blocked_agent_ts ON budget_blocked (agent, ts);
             CREATE TABLE IF NOT EXISTS upstream_answers (
                upstream    TEXT PRIMARY KEY,
                outbound    INTEGER NOT NULL,
                answered_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_anchors (
                target      TEXT NOT NULL,
                id          INTEGER NOT NULL,
                hash        TEXT NOT NULL,
                anchored_at INTEGER NOT NULL,
                PRIMARY KEY (target, id)
             );
             CREATE TABLE IF NOT EXISTS tool_pins (
                tool        TEXT PRIMARY KEY,
                pinned_hash TEXT NOT NULL,
                seen_hash   TEXT NOT NULL,
                first_seen  INTEGER NOT NULL,
                changed_at  INTEGER
             );",
        )?;
        add_column(&conn, "audit", "reasons", "TEXT NOT NULL DEFAULT ''")?;
        add_column(&conn, "audit", "result_preview", "TEXT NOT NULL DEFAULT ''")?;
        for col in ["kind", "rule", "rules_hash", "evaluator", "prev_hash"] {
            add_column(&conn, "audit", col, "TEXT NOT NULL DEFAULT ''")?;
        }
        add_column(&conn, "audit", "entry_hash", "TEXT")?;
        add_column(
            &conn,
            "upstream_answers",
            "fingerprint",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            head_path: None,
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Create an agent and return its key. The key is not stored, only its hash.
    pub fn add_agent(&self, name: &str) -> Result<String> {
        if !crate::config::valid_name(name) {
            bail!("agent name {name:?}: use lowercase letters, digits, '-' and '_'");
        }
        let key = keys::new_agent_key();
        let changed = self.conn().execute(
            "INSERT OR IGNORE INTO agents (name, key_hash, created_at) VALUES (?1, ?2, ?3)",
            params![name, keys::sha256_hex(key.as_bytes()), now_ms()],
        )?;
        if changed == 0 {
            bail!("agent {name} already exists (revoke it first to issue a new key)");
        }
        Ok(key)
    }

    /// Permanently delete an agent's key. Its audit rows are kept.
    pub fn revoke_agent(&self, name: &str) -> Result<bool> {
        Ok(self
            .conn()
            .execute("DELETE FROM agents WHERE name = ?1", [name])?
            > 0)
    }

    /// Return the agent a key belongs to.
    pub fn authenticate(&self, key: &str) -> Result<Option<String>> {
        let presented = keys::sha256_hex(key.as_bytes());
        let conn = self.conn();
        let mut stmt = conn.prepare_cached("SELECT name, key_hash FROM agents")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut found = None;
        // Compare against every hash so timing doesn't depend on which agent matched.
        for row in rows {
            let (name, hash) = row?;
            if keys::ct_eq(hash.as_bytes(), presented.as_bytes()) {
                found = Some(name);
            }
        }
        Ok(found)
    }

    pub fn agent_exists(&self, name: &str) -> Result<bool> {
        Ok(self
            .conn()
            .query_row("SELECT 1 FROM agents WHERE name = ?1", [name], |_| Ok(()))
            .optional()?
            .is_some())
    }

    pub fn agents(&self) -> Result<Vec<AgentRow>> {
        let since = now_ms() - 24 * 3600 * 1000;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT a.name, a.created_at, a.frozen,
                    (SELECT COUNT(*) FROM audit u WHERE u.agent = a.name AND u.ts >= ?1),
                    (SELECT MAX(ts) FROM audit u WHERE u.agent = a.name)
             FROM agents a ORDER BY a.name",
        )?;
        let rows = stmt.query_map([since], |r| {
            Ok(AgentRow {
                name: r.get(0)?,
                created_at: r.get(1)?,
                frozen: r.get::<_, i64>(2)? != 0,
                calls_24h: r.get(3)?,
                last_call: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn set_global_frozen(&self, frozen: bool) -> Result<()> {
        self.conn().execute(
            "INSERT INTO settings (key, value) VALUES ('global_frozen', ?1)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            [if frozen { "1" } else { "0" }],
        )?;
        Ok(())
    }

    pub fn global_frozen(&self) -> Result<bool> {
        let v: Option<String> = self
            .conn()
            .query_row(
                "SELECT value FROM settings WHERE key = 'global_frozen'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.as_deref() == Some("1"))
    }

    /// Set one agent's freeze flag. Returns false if there is no such agent.
    pub fn set_agent_frozen(&self, name: &str, frozen: bool) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE agents SET frozen = ?2 WHERE name = ?1",
            params![name, frozen],
        )? > 0)
    }

    pub fn thaw_all(&self) -> Result<()> {
        self.set_global_frozen(false)?;
        self.conn().execute("UPDATE agents SET frozen = 0", [])?;
        Ok(())
    }

    pub fn frozen(&self, agent: &str) -> Result<Frozen> {
        if self.global_frozen()? {
            return Ok(Frozen::All);
        }
        let v: Option<bool> = self
            .conn()
            .query_row("SELECT frozen FROM agents WHERE name = ?1", [agent], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(if v == Some(true) {
            Frozen::Agent
        } else {
            Frozen::No
        })
    }

    /// Record a new approval request. Its id can be decided once, ever.
    pub fn approval_open(&self, id: &str, digest: &str, agent: &str, tool: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO approvals (id, digest, agent, tool, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, digest, agent, tool, now_ms()],
        )?;
        Ok(())
    }

    /// Mark an approval decided. Returns false if it was unknown or already decided, so a
    /// replayed or second answer can be refused.
    pub fn approval_close(&self, id: &str, outcome: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE approvals SET decided_at = ?2, outcome = ?3 WHERE id = ?1 AND decided_at IS NULL",
            params![id, now_ms(), outcome],
        )? == 1)
    }

    /// Close every approval left open by an earlier daemon run, so none can be answered after
    /// a restart. Returns how many there were.
    pub fn approvals_expire_open(&self) -> Result<usize> {
        Ok(self.conn().execute(
            "UPDATE approvals SET decided_at = ?1, outcome = 'expired' WHERE decided_at IS NULL",
            [now_ms()],
        )?)
    }

    /// Compare a tool's definition hash with its pin, pinning it on first sight.
    pub fn observe_tool(&self, tool: &str, hash: &str) -> Result<Pin> {
        let conn = self.conn();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT pinned_hash, seen_hash FROM tool_pins WHERE tool = ?1",
                [tool],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            None => {
                conn.execute(
                    "INSERT INTO tool_pins (tool, pinned_hash, seen_hash, first_seen)
                     VALUES (?1, ?2, ?2, ?3)",
                    params![tool, hash, now_ms()],
                )?;
                Pin::New
            }
            Some((pinned, seen)) => {
                if seen != hash {
                    conn.execute(
                        "UPDATE tool_pins SET seen_hash = ?2,
                             changed_at = CASE WHEN ?2 = pinned_hash THEN NULL ELSE ?3 END
                         WHERE tool = ?1",
                        params![tool, hash, now_ms()],
                    )?;
                }
                if pinned == hash {
                    Pin::Same
                } else {
                    Pin::Changed {
                        first: seen != hash,
                    }
                }
            }
        })
    }

    /// Accept the latest definition of one tool (or of every changed tool, with `None`) as its
    /// new pin. With `seen`, only a definition whose hash starts with it is accepted, so a
    /// definition that changed again after the owner looked at it is not. Returns how many pins
    /// changed.
    pub fn accept_pins(&self, tool: Option<&str>, seen: Option<&str>) -> Result<usize> {
        let seen = seen.map(str::to_ascii_lowercase);
        Ok(self.conn().execute(
            "UPDATE tool_pins SET pinned_hash = seen_hash, changed_at = NULL
             WHERE pinned_hash != seen_hash AND (?1 IS NULL OR tool = ?1)
               AND (?2 IS NULL OR substr(seen_hash, 1, length(?2)) = ?2)",
            params![tool, seen],
        )?)
    }

    pub fn pins(&self) -> Result<Vec<PinRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT tool, pinned_hash, seen_hash, first_seen, changed_at FROM tool_pins ORDER BY tool",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(PinRow {
                tool: r.get(0)?,
                pinned_hash: r.get(1)?,
                seen_hash: r.get(2)?,
                first_seen: r.get(3)?,
                changed_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Record a call for the budgets and return the agent's calls from `since` to `now` (this
    /// one included), oldest first. Rows older than `since` are pruned for every agent; rows
    /// after `now` (the clock was set back) are kept but not returned. At most
    /// [`crate::budget::MAX_KEPT`] are kept per agent.
    pub fn budget_record_call(
        &self,
        agent: &str,
        tool: &str,
        args_hash: &str,
        now: i64,
        since: i64,
    ) -> Result<Vec<BudgetCall>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Rows older than the longest window go. Rows from the future (the clock was set
        // back) are not deleted here (a concurrent call with an earlier timestamp would erase
        // them); reads ignore them with `ts <= now`.
        tx.execute("DELETE FROM budget_calls WHERE ts < ?1", [since])?;
        tx.execute("DELETE FROM budget_blocked WHERE ts < ?1", [since])?;
        tx.execute(
            "INSERT INTO budget_calls (agent, ts, tool, args_hash) VALUES (?1, ?2, ?3, ?4)",
            params![agent, now, tool, args_hash],
        )?;
        tx.execute(
            "DELETE FROM budget_calls WHERE agent = ?1 AND rowid NOT IN
                (SELECT rowid FROM budget_calls WHERE agent = ?1 ORDER BY ts DESC, rowid DESC
                 LIMIT ?2)",
            params![agent, crate::budget::MAX_KEPT as i64],
        )?;
        let out = {
            let mut stmt = tx.prepare(
                "SELECT ts, tool, args_hash FROM budget_calls
                 WHERE agent = ?1 AND ts >= ?2 AND ts <= ?3 ORDER BY ts, rowid",
            )?;
            stmt.query_map(params![agent, since, now], |r| {
                Ok(BudgetCall {
                    ts: r.get(0)?,
                    tool: r.get(1)?,
                    args_hash: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        Ok(out)
    }

    /// Record a blocked call for the repeat-after-deny check.
    pub fn budget_record_blocked(
        &self,
        agent: &str,
        tool: &str,
        keys: &std::collections::BTreeSet<String>,
        targets: &std::collections::BTreeSet<String>,
        now: i64,
    ) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO budget_blocked (agent, ts, tool, keys, targets) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                agent,
                now,
                tool,
                serde_json::to_string(keys)?,
                serde_json::to_string(targets)?
            ],
        )?;
        conn.execute(
            "DELETE FROM budget_blocked WHERE agent = ?1 AND rowid NOT IN
                (SELECT rowid FROM budget_blocked WHERE agent = ?1 ORDER BY ts DESC, rowid DESC
                 LIMIT ?2)",
            params![agent, crate::budget::MAX_KEPT as i64],
        )?;
        Ok(())
    }

    /// The agent's blocked calls to `tool` from `since` to `now`.
    pub fn budget_blocked(
        &self,
        agent: &str,
        tool: &str,
        since: i64,
        now: i64,
    ) -> Result<Vec<BudgetBlocked>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT ts, keys, targets FROM budget_blocked
             WHERE agent = ?1 AND tool = ?2 AND ts >= ?3 AND ts <= ?4 ORDER BY ts",
        )?;
        let rows = stmt.query_map(params![agent, tool, since, now], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (ts, keys, targets) = row?;
            out.push(BudgetBlocked {
                ts,
                keys: serde_json::from_str(&keys)?,
                targets: serde_json::from_str(&targets)?,
            });
        }
        Ok(out)
    }

    /// The owner's answer to "can this server's tools send data off the machine?", used for
    /// tools that carry no `openWorldHint` and no config override.
    /// The answer counts only for the same `fingerprint` (see `outbound::fingerprint`): if the
    /// upstream's command, arguments or URL changed, there is no answer.
    pub fn upstream_answer(&self, upstream: &str, fingerprint: &str) -> Result<Option<bool>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT outbound FROM upstream_answers WHERE upstream = ?1 AND fingerprint = ?2",
                [upstream, fingerprint],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_upstream_answer(
        &self,
        upstream: &str,
        fingerprint: &str,
        outbound: bool,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT INTO upstream_answers (upstream, outbound, answered_at, fingerprint)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (upstream) DO UPDATE SET outbound = ?2, answered_at = ?3, fingerprint = ?4",
            params![upstream, outbound, now_ms(), fingerprint],
        )?;
        Ok(())
    }

    /// Run raw SQL (tests only: to simulate damage or failures).
    #[cfg(test)]
    pub(crate) fn exec_for_test(&self, sql: &str) {
        self.conn().execute_batch(sql).unwrap();
    }

    /// Append one row to the hash-chained audit log.
    ///
    /// Before appending, the last row is checked against the head file. If they disagree (rows
    /// were cut off the end, or the last row was replaced), a `tamper` row recording what the
    /// head said goes in first, so the next append can't quietly build a clean chain over the
    /// gap: `icy audit verify` reports that row.
    pub fn write_audit(&self, row: &AuditRow) -> Result<()> {
        let mut row = row.clone();
        if row.kind.is_empty() {
            row.kind = "call".into();
        }
        // The connection lock is held until the head file is written, so two appends in this
        // process can't write the head in the wrong order.
        let mut conn = self.conn();
        // IMMEDIATE: take the write lock before reading the chain head, so two processes can't
        // both append after the same row.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(p) = &self.head_path
            && let Some(problem) = head_mismatch(&tx, read_head(p))?
        {
            append(
                &tx,
                AuditRow {
                    ts: row.ts,
                    agent: "icy".into(),
                    decision: "tamper".into(),
                    outcome: "error".into(),
                    reasons: "audit.head_mismatch".into(),
                    result_preview: problem,
                    kind: "tamper".into(),
                    evaluator: "icy".into(),
                    ..Default::default()
                },
            )?;
        }
        let (id, hash) = append(&tx, row)?;
        tx.commit()?;
        if let Some(p) = &self.head_path {
            write_head(p, id, &hash)?;
        }
        drop(conn);
        Ok(())
    }

    /// The current chain head (`id`, `entry_hash`), or `None` when the log has no chained rows.
    pub fn audit_head(&self) -> Result<Option<(i64, String)>> {
        let conn = self.conn();
        let row: Option<(i64, Option<String>)> = conn
            .query_row(
                "SELECT id, entry_hash FROM audit ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.and_then(|(id, h)| h.filter(|h| !h.is_empty()).map(|h| (id, h))))
    }

    /// The entry hash recorded for one row id.
    pub fn audit_entry_hash(&self, id: i64) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row("SELECT entry_hash FROM audit WHERE id = ?1", [id], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()?
            .flatten())
    }

    /// Record that the head was anchored at a target. Immutable: a second, different hash for
    /// the same target and row id is ignored (the first one stays).
    pub fn record_anchor(&self, target: &str, id: i64, hash: &str, at: i64) -> Result<()> {
        self.conn().execute(
            "INSERT INTO audit_anchors (target, id, hash, anchored_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (target, id) DO NOTHING",
            params![target, id, hash, at],
        )?;
        Ok(())
    }

    pub fn anchors(&self) -> Result<Vec<crate::anchor::Anchor>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT id, hash, target, anchored_at FROM audit_anchors ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(crate::anchor::Anchor {
                id: r.get(0)?,
                hash: r.get(1)?,
                target: r.get(2)?,
                anchored_at: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Check the whole audit chain: every hash, every link, no gaps in ids, and the last row
    /// against the head file. Finds edits, deletions, reordering and truncation by anyone who
    /// didn't also rewrite every later hash and the head file.
    pub fn verify_audit(&self) -> Result<ChainReport> {
        // Read the head before the rows: a daemon appending meanwhile only makes the log run
        // past the head, which is allowed as long as the head matches its row.
        let head = self.head_path.as_deref().map(read_head);
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT id, {ROW_COLS} FROM audit ORDER BY id"))?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, read_row(r, 1)?)))?;
        let mut report = ChainReport {
            unchained: 0,
            chained: 0,
            problem: None,
        };
        let mut prev: Option<(i64, String)> = None;
        for item in rows {
            let (id, row) = item?;
            if row.entry_hash.is_empty() {
                if prev.is_some() {
                    report.problem = Some(format!("row {id} has no hash after the chain began"));
                    return Ok(report);
                }
                report.unchained += 1;
                continue;
            }
            if let Some((pid, phash)) = &prev {
                if id != pid + 1 {
                    report.problem = Some(format!("rows {} to {} are missing", pid + 1, id - 1));
                    return Ok(report);
                }
                if row.prev_hash != *phash {
                    report.problem = Some(format!(
                        "row {id} does not follow row {pid} (a row was removed or replaced)"
                    ));
                    return Ok(report);
                }
            } else if !row.prev_hash.is_empty() {
                report.problem = Some(format!(
                    "the chain's first row ({id}) points at a missing row"
                ));
                return Ok(report);
            }
            if entry_hash(&row.canonical(id), &row.prev_hash) != row.entry_hash {
                report.problem = Some(format!("row {id} was changed after it was written"));
                return Ok(report);
            }
            if row.kind == "tamper" {
                report.problem = Some(format!(
                    "row {id} records that the log did not match its head when icy next wrote \
                     to it: {}",
                    row.result_preview
                ));
                return Ok(report);
            }
            report.chained += 1;
            prev = Some((id, row.entry_hash));
        }
        drop(stmt);
        if let Some(head) = head {
            report.problem = head_mismatch(&conn, head)?;
        }
        Ok(report)
    }

    /// The most recent `limit` audit rows, oldest first.
    pub fn recent_audit(&self, limit: usize, agent: Option<&str>) -> Result<Vec<AuditRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {ROW_COLS} FROM audit WHERE (?1 IS NULL OR agent = ?1) ORDER BY id DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![agent, limit as i64], |r| read_row(r, 0))?;
        let mut out: Vec<AuditRow> = rows.collect::<Result<_, _>>()?;
        out.reverse();
        Ok(out)
    }
}

const ROW_COLS: &str =
    "ts, agent, tool, args_preview, args_hash, decision, outcome, by, duration_ms,
    reasons, result_preview, kind, rule, rules_hash, evaluator, prev_hash, entry_hash";

fn read_row(r: &rusqlite::Row, at: usize) -> rusqlite::Result<AuditRow> {
    Ok(AuditRow {
        ts: r.get(at)?,
        agent: r.get(at + 1)?,
        tool: r.get(at + 2)?,
        args_preview: r.get(at + 3)?,
        args_hash: r.get(at + 4)?,
        decision: r.get(at + 5)?,
        outcome: r.get(at + 6)?,
        by: r.get(at + 7)?,
        duration_ms: r.get(at + 8)?,
        reasons: r.get(at + 9)?,
        result_preview: r.get(at + 10)?,
        kind: r.get(at + 11)?,
        rule: r.get(at + 12)?,
        rules_hash: r.get(at + 13)?,
        evaluator: r.get(at + 14)?,
        prev_hash: r.get(at + 15)?,
        entry_hash: r.get::<_, Option<String>>(at + 16)?.unwrap_or_default(),
    })
}

/// Insert one row after the current last row. Returns its id and hash.
fn append(conn: &Connection, mut row: AuditRow) -> Result<(i64, String)> {
    let last: Option<(i64, Option<String>)> = conn
        .query_row(
            "SELECT id, entry_hash FROM audit ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let id = last.as_ref().map(|(id, _)| id + 1).unwrap_or(1);
    row.prev_hash = last.and_then(|(_, h)| h).unwrap_or_default();
    row.entry_hash = entry_hash(&row.canonical(id), &row.prev_hash);
    conn.execute(
        "INSERT INTO audit (id, ts, agent, tool, args_preview, args_hash, decision, outcome, by,
             duration_ms, reasons, result_preview, kind, rule, rules_hash, evaluator,
             prev_hash, entry_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        params![
            id,
            row.ts,
            row.agent,
            row.tool,
            row.args_preview,
            row.args_hash,
            row.decision,
            row.outcome,
            row.by,
            row.duration_ms,
            row.reasons,
            row.result_preview,
            row.kind,
            row.rule,
            row.rules_hash,
            row.evaluator,
            row.prev_hash,
            row.entry_hash
        ],
    )?;
    Ok((id, row.entry_hash))
}

/// What the head file says: `None` if it doesn't exist, `Some(None)` if it can't be read as
/// `<id> <hash>`.
type Head = Option<Option<(i64, String)>>;

fn read_head(path: &Path) -> Head {
    let text = std::fs::read_to_string(path).ok()?;
    let mut parts = text.split_whitespace();
    let id = parts.next().and_then(|i| i.parse().ok());
    let hash = parts.next().map(str::to_string);
    Some(id.zip(hash))
}

/// Why the log does not match its head file, if it doesn't. The head may lag the log (another
/// process appended after the head was read, or icy stopped between a commit and the head
/// write) as long as the row it names is still there with the same hash.
fn head_mismatch(conn: &Connection, head: Head) -> Result<Option<String>> {
    let last: Option<i64> = conn.query_row(
        "SELECT MAX(id) FROM audit WHERE entry_hash IS NOT NULL AND entry_hash != ''",
        [],
        |r| r.get(0),
    )?;
    let Some(head) = head else {
        return Ok(last.map(|_| "the head file is missing".to_string()));
    };
    let Some((id, hash)) = head else {
        return Ok(Some("the head file can't be read".into()));
    };
    if last.is_none_or(|l| l < id) {
        return Ok(Some(format!(
            "the log ends before the recorded head ({id}); rows were cut off the end"
        )));
    }
    let at: Option<String> = conn
        .query_row("SELECT entry_hash FROM audit WHERE id = ?1", [id], |r| {
            r.get(0)
        })
        .optional()?;
    Ok((at.as_deref() != Some(hash.as_str())).then(|| {
        format!("row {id} is not the row the head recorded; rows were removed or replaced")
    }))
}

/// Replace the head file atomically: write a temporary file, then rename it over the old one.
/// The temporary name is unique per process, so two writers can't rename each other's file.
fn write_head(path: &Path, id: i64, hash: &str) -> Result<()> {
    let tmp = path.with_extension(format!("head.{}.tmp", std::process::id()));
    std::fs::write(&tmp, format!("{id} {hash}\n"))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_hashed_and_authenticate() {
        let s = Store::open_in_memory().unwrap();
        let key = s.add_agent("claude-code").unwrap();
        assert_eq!(
            s.authenticate(&key).unwrap().as_deref(),
            Some("claude-code")
        );
        assert_eq!(s.authenticate("icy_wrong").unwrap(), None);
        let stored: String = s
            .conn()
            .query_row("SELECT key_hash FROM agents", [], |r| r.get(0))
            .unwrap();
        assert!(!stored.contains(&key[4..]));
        assert!(s.add_agent("claude-code").is_err());
        assert!(s.add_agent("Bad Name").is_err());
    }

    #[test]
    fn revoke_is_permanent() {
        let s = Store::open_in_memory().unwrap();
        let key = s.add_agent("a").unwrap();
        assert!(s.revoke_agent("a").unwrap());
        assert_eq!(s.authenticate(&key).unwrap(), None);
        assert!(!s.revoke_agent("a").unwrap());
    }

    #[test]
    fn freeze_flags() {
        let s = Store::open_in_memory().unwrap();
        s.add_agent("a").unwrap();
        s.add_agent("b").unwrap();
        assert_eq!(s.frozen("a").unwrap(), Frozen::No);
        s.set_agent_frozen("a", true).unwrap();
        assert_eq!(s.frozen("a").unwrap(), Frozen::Agent);
        assert_eq!(s.frozen("b").unwrap(), Frozen::No);
        s.set_global_frozen(true).unwrap();
        assert_eq!(s.frozen("b").unwrap(), Frozen::All);
        s.thaw_all().unwrap();
        assert_eq!(s.frozen("a").unwrap(), Frozen::No);
        assert_eq!(s.frozen("b").unwrap(), Frozen::No);
    }

    #[test]
    fn old_database_gains_new_columns() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, agent TEXT NOT NULL,
             tool TEXT NOT NULL, args_preview TEXT NOT NULL, args_hash TEXT NOT NULL,
             decision TEXT NOT NULL, outcome TEXT NOT NULL, by TEXT, duration_ms INTEGER NOT NULL);
             INSERT INTO audit VALUES (1, 5, 'a', 't', '{}', 'h', 'allow', 'ok', NULL, 1);",
        )
        .unwrap();
        let s = Store::init(conn).unwrap();
        let rows = s.recent_audit(10, None).unwrap();
        assert_eq!(rows[0].reasons, "");
        s.write_audit(&AuditRow {
            reasons: "path.unc".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.recent_audit(10, None).unwrap()[1].reasons, "path.unc");
    }

    #[test]
    fn approval_ids_are_single_use_and_expire_on_restart() {
        let s = Store::open_in_memory().unwrap();
        s.approval_open("a1", "d", "bot", "t__x").unwrap();
        assert!(s.approval_close("a1", "approved").unwrap());
        assert!(
            !s.approval_close("a1", "approved").unwrap(),
            "second answer"
        );
        assert!(!s.approval_close("nope", "approved").unwrap(), "unknown id");
        assert!(
            s.approval_open("a1", "d", "bot", "t__x").is_err(),
            "ids never reused"
        );
        s.approval_open("a2", "d", "bot", "t__x").unwrap();
        assert_eq!(s.approvals_expire_open().unwrap(), 1);
        assert!(!s.approval_close("a2", "approved").unwrap());
    }

    #[test]
    fn upstream_answers() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.upstream_answer("files", "f1").unwrap(), None);
        s.set_upstream_answer("files", "f1", false).unwrap();
        assert_eq!(s.upstream_answer("files", "f1").unwrap(), Some(false));
        // A changed upstream (different fingerprint) has no answer.
        assert_eq!(s.upstream_answer("files", "f2").unwrap(), None);
        s.set_upstream_answer("files", "f1", true).unwrap();
        assert_eq!(s.upstream_answer("files", "f1").unwrap(), Some(true));
    }

    #[test]
    fn tool_pins() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.observe_tool("t__a", "h1").unwrap(), Pin::New);
        assert_eq!(s.observe_tool("t__a", "h1").unwrap(), Pin::Same);
        assert_eq!(
            s.observe_tool("t__a", "h2").unwrap(),
            Pin::Changed { first: true }
        );
        assert_eq!(
            s.observe_tool("t__a", "h2").unwrap(),
            Pin::Changed { first: false }
        );
        assert!(s.pins().unwrap()[0].changed_at.is_some());
        // Changing back to the pinned definition clears the change.
        assert_eq!(s.observe_tool("t__a", "h1").unwrap(), Pin::Same);
        assert_eq!(s.pins().unwrap()[0].changed_at, None);
        s.observe_tool("t__a", "h3").unwrap();
        s.observe_tool("t__b", "x").unwrap();
        assert_eq!(s.accept_pins(Some("t__b"), None).unwrap(), 0);
        // A hash the owner didn't see (the definition changed again) is not accepted.
        assert_eq!(s.accept_pins(Some("t__a"), Some("h2")).unwrap(), 0);
        assert_eq!(s.accept_pins(None, None).unwrap(), 1);
        s.observe_tool("t__a", "h4").unwrap();
        assert_eq!(s.accept_pins(Some("t__a"), Some("H4")).unwrap(), 1);
        assert_eq!(s.observe_tool("t__a", "h4").unwrap(), Pin::Same);
        s.observe_tool("t__a", "h3").unwrap();
        s.accept_pins(None, None).unwrap();
        assert_eq!(s.observe_tool("t__a", "h3").unwrap(), Pin::Same);
    }

    fn chained_store(n: i64) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("icy.db")).unwrap();
        for i in 0..n {
            s.write_audit(&AuditRow {
                ts: i,
                agent: "a".into(),
                tool: format!("t{i}"),
                decision: "allow".into(),
                ..Default::default()
            })
            .unwrap();
        }
        (dir, s)
    }

    fn problem(s: &Store) -> Option<String> {
        s.verify_audit().unwrap().problem
    }

    #[test]
    fn chain_verifies_and_links_rows() {
        let (_d, s) = chained_store(4);
        let r = s.verify_audit().unwrap();
        assert_eq!((r.chained, r.unchained, r.problem), (4, 0, None));
        let rows = s.recent_audit(10, None).unwrap();
        assert_eq!(rows[0].prev_hash, "");
        assert_eq!(rows[1].prev_hash, rows[0].entry_hash);
        assert_eq!(rows[0].kind, "call");
    }

    #[test]
    fn chain_detects_an_edit() {
        let (_d, s) = chained_store(4);
        s.conn()
            .execute("UPDATE audit SET decision = 'deny' WHERE id = 2", [])
            .unwrap();
        assert!(problem(&s).unwrap().contains("row 2 was changed"));
    }

    #[test]
    fn chain_detects_a_deleted_row() {
        let (_d, s) = chained_store(4);
        s.conn()
            .execute("DELETE FROM audit WHERE id = 2", [])
            .unwrap();
        assert!(problem(&s).unwrap().contains("missing"));
    }

    #[test]
    fn chain_detects_a_replaced_row() {
        let (_d, s) = chained_store(4);
        // Rewrite row 2 with a self-consistent hash; row 3 no longer follows it.
        let conn = s.conn();
        let mut row = AuditRow {
            ts: 1,
            agent: "a".into(),
            tool: "forged".into(),
            kind: "call".into(),
            ..Default::default()
        };
        row.prev_hash = conn
            .query_row("SELECT entry_hash FROM audit WHERE id = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let h = entry_hash(&row.canonical(2), &row.prev_hash);
        conn.execute(
            "UPDATE audit SET tool = 'forged', decision = '', entry_hash = ?1 WHERE id = 2",
            [h],
        )
        .unwrap();
        drop(conn);
        assert!(problem(&s).unwrap().contains("row 3 does not follow row 2"));
    }

    #[test]
    fn chain_detects_truncation() {
        let (_d, s) = chained_store(4);
        s.conn()
            .execute("DELETE FROM audit WHERE id = 4", [])
            .unwrap();
        assert!(problem(&s).unwrap().contains("cut off the end"));
        // Emptying the whole log is caught too.
        s.conn().execute("DELETE FROM audit", []).unwrap();
        assert!(problem(&s).unwrap().contains("cut off the end"));
    }

    #[test]
    fn truncation_stays_visible_after_the_next_append() {
        let (_d, s) = chained_store(10);
        s.conn()
            .execute("DELETE FROM audit WHERE id > 7", [])
            .unwrap();
        // The next call appends. Without the head check this would chain cleanly onto row 7.
        s.write_audit(&AuditRow {
            agent: "a".into(),
            ..Default::default()
        })
        .unwrap();
        let p = problem(&s).unwrap();
        assert!(p.contains("row 8 records"), "{p}");
        assert!(p.contains("cut off the end"), "{p}");
        let rows = s.recent_audit(2, None).unwrap();
        assert_eq!(rows[0].kind, "tamper");
        assert_eq!(rows[1].kind, "call");
    }

    #[test]
    fn replacing_the_last_row_is_caught_at_the_next_append() {
        let (dir, s) = chained_store(3);
        // Rewrite row 3 consistently (hash included), but the head still names the old hash.
        let conn = s.conn();
        let prev: String = conn
            .query_row("SELECT entry_hash FROM audit WHERE id = 2", [], |r| {
                r.get(0)
            })
            .unwrap();
        let mut row = AuditRow {
            ts: 2,
            agent: "a".into(),
            tool: "forged".into(),
            decision: "allow".into(),
            kind: "call".into(),
            ..Default::default()
        };
        row.prev_hash = prev;
        let h = entry_hash(&row.canonical(3), &row.prev_hash);
        conn.execute(
            "UPDATE audit SET tool = 'forged', entry_hash = ?1 WHERE id = 3",
            [h],
        )
        .unwrap();
        drop(conn);
        assert!(
            problem(&s)
                .unwrap()
                .contains("not the row the head recorded")
        );
        s.write_audit(&AuditRow::default()).unwrap();
        assert!(problem(&s).unwrap().contains("row 4 records"));
        drop(dir);
    }

    #[test]
    fn a_head_that_lags_the_log_is_fine() {
        let (dir, s) = chained_store(4);
        // Another process appended row 4 after this head was written.
        let h3: String = s
            .conn()
            .query_row("SELECT entry_hash FROM audit WHERE id = 3", [], |r| {
                r.get(0)
            })
            .unwrap();
        write_head(&dir.path().join("icy.head"), 3, &h3).unwrap();
        assert_eq!(problem(&s), None);
        s.write_audit(&AuditRow::default()).unwrap();
        assert_eq!(problem(&s), None);
        assert_eq!(s.recent_audit(10, None).unwrap().len(), 5);
    }

    #[test]
    fn concurrent_appends_keep_the_head_current() {
        let (_d, s) = chained_store(1);
        let s = std::sync::Arc::new(s);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for _ in 0..25 {
                        s.write_audit(&AuditRow::default()).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let r = s.verify_audit().unwrap();
        assert_eq!((r.chained, r.problem), (201, None));
    }

    #[test]
    fn rows_from_before_the_chain_are_counted_not_failed() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, agent TEXT NOT NULL,
             tool TEXT NOT NULL, args_preview TEXT NOT NULL, args_hash TEXT NOT NULL,
             decision TEXT NOT NULL, outcome TEXT NOT NULL, by TEXT, duration_ms INTEGER NOT NULL);
             INSERT INTO audit VALUES (1, 5, 'a', 't', '{}', 'h', 'allow', 'ok', NULL, 1);
             INSERT INTO audit VALUES (2, 6, 'a', 't', '{}', 'h', 'allow', 'ok', NULL, 1);",
        )
        .unwrap();
        let s = Store::init(conn).unwrap();
        s.write_audit(&AuditRow::default()).unwrap();
        let r = s.verify_audit().unwrap();
        assert_eq!((r.unchained, r.chained, r.problem), (2, 1, None));
    }

    #[test]
    fn audit_roundtrip() {
        let s = Store::open_in_memory().unwrap();
        for i in 0..3 {
            s.write_audit(&AuditRow {
                ts: i,
                agent: "a".into(),
                tool: format!("t{i}"),
                ..Default::default()
            })
            .unwrap();
        }
        s.write_audit(&AuditRow {
            agent: "b".into(),
            ..Default::default()
        })
        .unwrap();
        let rows = s.recent_audit(2, Some("a")).unwrap();
        assert_eq!(
            rows.iter().map(|r| r.tool.as_str()).collect::<Vec<_>>(),
            ["t1", "t2"]
        );
        assert_eq!(s.recent_audit(10, None).unwrap().len(), 4);
    }
}
