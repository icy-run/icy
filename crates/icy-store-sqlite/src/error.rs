//! Error types for the embedded SQLite store.

use std::path::PathBuf;

use icy_types::Verdict;
use uuid::Uuid;

/// Errors produced by [`crate::SqliteStore`].
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Underlying `sqlx` database error.
    #[error("sqlite error: {0}")]
    Sqlx(#[from] sqlx::Error),

    /// Migration execution error.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    /// The file is a database that this icy didn't make. Nothing was added to it.
    #[error("{} {}", .path.display(), if *.old_icy {
        "was made by an icy from before 0.1.0. This version can't read its agents, freezes or log, \
         so it stopped without adding anything to the file. Keep that file, and give this version a new one \
         with --db. Agents that were frozen there aren't frozen here"
    } else {
        "is a database that icy didn't make, so icy added nothing to it. Choose another file with --db"
    })]
    NotIcys {
        /// The file.
        path: PathBuf,
        /// Whether it has the tables of an icy from before 0.1.0.
        old_icy: bool,
    },

    /// Filesystem I/O error while creating or accessing the database directory.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("json codec error: {0}")]
    Json(#[from] serde_json::Error),

    /// Caller supplied invalid input (e.g., empty required identifier, negative spend, non-finite float).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Rejected non-read-only or unsafe SQL passed to [`crate::SqliteStore::execute_temporal_i64`].
    #[error("unsafe temporal SQL rejected: {0}")]
    UnsafeTemporalSql(String),

    /// Spend idempotency key was reused with a conflicting payload.
    #[error("spend idempotency conflict for key `{idempotency_key}`")]
    IdempotencyConflict { idempotency_key: String },

    /// Attempted to append an [`icy_types::AuditRow`] whose `final_verdict` downgrades an earlier stage.
    #[error(
        "audit row for call `{call_id}` violates verdict monotonicity \
         (ring0={ring0:?}, pdp={pdp:?}, second_judge={second_judge:?}, final={final_verdict:?})"
    )]
    NonMonotoneAuditRow {
        call_id: Uuid,
        ring0: Verdict,
        pdp: Verdict,
        second_judge: Option<Verdict>,
        final_verdict: Verdict,
    },

    /// Arithmetic overflow during exact `Decimal` spend aggregation.
    #[error("decimal arithmetic overflow: {0}")]
    ArithmeticOverflow(String),

    /// Persisted database row failed strict decoding (fail-closed).
    #[error("corrupt persisted data: {0}")]
    CorruptData(String),
}
