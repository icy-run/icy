#![forbid(unsafe_code)]

//! Embedded SQLite (WAL mode) storage layer for `icy-local`.
//!
//! Manages migrations and typed queries for:
//! - `events` (sliding-window temporal queries + read-only parameterized SQL evaluator)
//! - `taint_ledger` and `artifact_taint` (strictly monotonic session & persistent file/memory taint)
//! - `spend_ledger` (exact `rust_decimal::Decimal` aggregation + fail-closed idempotency)
//! - `tool_schema_pins` (MCP tool SHA-256 pinning & rug-pull detection)
//! - `audit_log` (append-only via SQLite triggers + fail-closed verdict monotonicity)
//! - `receipts` (signed and linked: one for each `audit_log` and `call_outcomes` entry, answer and
//!   freeze, checked by `icy audit verify`. The other tables have none)
//! - `canary_tokens` (planted decoy token SHA-256 digests and trip timestamps; zero plaintext)

mod audit;
mod canary;
mod codec;
mod error;
mod events;
mod hardening;
mod held;
mod open_calls;
mod outcomes;
mod pins;
mod receipts;
mod requests;
mod shape;
mod spend;
mod taint;
mod telemetry;

use std::path::Path;
use std::time::Duration;

pub use icy_types::{
    AgentIdentity, ApprovalGrant, AuditRow, AuthStrength, CanaryEvent, CanonicalCall,
    DecisionStatus, MoneyAmount, SensitivityLevel, StagedAction, StagedActionStatus,
    StatePrecondition, StatePreconditionKind, TaintState, TrustLevel, Verdict,
};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};

pub use crate::audit::{DryRunHit, DryRunImpactRow, RecentRunSummary};
pub use crate::canary::{CanaryTokenRecord, VALID_CANARY_KINDS};
pub use crate::error::StoreError;
pub use crate::events::{EventRecord, TemporalBind, validate_readonly_temporal_sql};
pub use crate::hardening::AgentTokenRecord;
pub use crate::held::{HeldActionRecord, OpenHeldAction};
pub use crate::outcomes::{CallOutcome, CallOutcomeRecord};
pub use crate::pins::{PinStatus, ToolSchemaPin};
pub use crate::receipts::{ErasableReceipt, Followed, ReceiptReport};
pub use crate::requests::CallRequest;
pub use crate::spend::{SpendOutcome, SpendRecord};
pub use crate::taint::ArtifactKind;
pub use crate::telemetry::IndexedAuditRow;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const FILE_POOL_MAX_CONNECTIONS: u32 = 8;

/// Settings SQLite recommends for a file someone else may have written: definitions in it can't call
/// functions with side effects, and damaged pages are noticed earlier.
fn distrust_file(options: SqliteConnectOptions) -> SqliteConnectOptions {
    options
        .pragma("trusted_schema", "OFF")
        .pragma("cell_size_check", "ON")
}

/// Handle to the embedded SQLite (WAL) database pool.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    receipts: Option<receipts::ReceiptLog>,
    answers: held::Answers,
}

impl SqliteStore {
    /// Opens (or creates) a file-backed SQLite database in WAL mode with
    /// `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = FULL`, and `PRAGMA foreign_keys = ON`,
    /// then runs all embedded migrations.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            // Each write reaches the disk before the call it is about goes out. With `Normal`, a
            // power cut could undo it, and the call could be sent again.
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(DEFAULT_BUSY_TIMEOUT);
        let options = distrust_file(options);

        let pool = SqlitePoolOptions::new()
            .max_connections(FILE_POOL_MAX_CONNECTIONS)
            .connect_with(options)
            .await?;

        MIGRATOR.run(&pool).await?;
        tracing::debug!(path = %path.display(), "opened SQLite WAL store");
        Ok(Self {
            pool,
            receipts: None,
            answers: held::Answers::default(),
        })
    }

    /// Opens an ephemeral in-memory SQLite database on a single pinned connection with
    /// `PRAGMA journal_mode = WAL`, `PRAGMA synchronous = NORMAL`, and `PRAGMA foreign_keys = ON`,
    /// then runs all embedded migrations.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(DEFAULT_BUSY_TIMEOUT);

        // Pin a single connection with no idle/lifetime eviction so `:memory:` state never resets.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await?;

        MIGRATOR.run(&pool).await?;
        tracing::debug!("opened in-memory SQLite store");
        Ok(Self {
            pool,
            receipts: None,
            answers: held::Answers::default(),
        })
    }

    /// Opens an existing SQLite database strictly read-only without creating files or running
    /// migrations (used by `icy doctor` to audit host state without mutating disk).
    pub async fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .create_if_missing(false)
            .read_only(true)
            .busy_timeout(DEFAULT_BUSY_TIMEOUT);
        let options = distrust_file(options);

        let pool = SqlitePoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await?;

        Ok(Self {
            pool,
            receipts: None,
            answers: held::Answers::default(),
        })
    }

    /// Runs read-only `PRAGMA journal_mode` and `PRAGMA integrity_check` diagnostics.
    pub async fn check_wal_integrity(&self) -> Result<(String, bool), StoreError> {
        let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&self.pool)
            .await?;
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&self.pool)
            .await?;
        Ok((
            journal_mode.to_ascii_lowercase(),
            integrity.eq_ignore_ascii_case("ok"),
        ))
    }

    /// Returns sorted distinct `agent_id` values recorded in `audit_log` (or empty if the
    /// `audit_log` table has not been initialized yet).
    pub async fn distinct_audit_agents(&self) -> Result<Vec<String>, StoreError> {
        let has_table: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_log'",
        )
        .fetch_one(&self.pool)
        .await?;
        if has_table == 0 {
            return Ok(Vec::new());
        }
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT agent_id FROM audit_log ORDER BY agent_id ASC")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows)
    }

    /// Wraps an already-initialized [`SqlitePool`].
    #[must_use]
    pub fn from_pool(pool: SqlitePool) -> Self {
        Self {
            pool,
            receipts: None,
            answers: held::Answers::default(),
        }
    }

    /// Returns a reference to the underlying [`SqlitePool`].
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Gracefully closes all connections in the pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
