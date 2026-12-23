//! Error types for the `icy-local` MCP security gateway.
//!
//! Large upstream error enums (`ConfigError`, `PdpError`, `tungstenite::Error`, `reqwest::Error`)
//! are boxed to keep `Result<T, LocalError>` stack frames compact and clippy-clean.

use icy_approve::ApprovalError;
use icy_canon::CanonError;
use icy_config::ConfigError;
use icy_decider::DeciderError;
use icy_intent::IntentError;
use icy_pdp::PdpError;
use icy_store_sqlite::StoreError;
use icy_vault::VaultError;

/// Convenience result alias for `icy-local`.
pub type LocalResult<T> = Result<T, LocalError>;

/// Errors produced by the local MCP security gateway (`icy-local`).
#[derive(Debug, thiserror::Error)]
pub enum LocalError {
    /// Approval controller or cryptographic signature error.
    #[error("approval error: {0}")]
    Approval(#[from] Box<ApprovalError>),
    /// Ring-0 canonicalization or JSON-RPC frame validation error.
    #[error("canonicalization error: {0}")]
    Canon(#[from] CanonError),
    /// Configuration parsing, validation, or SymCC compilation error.
    #[error("config error: {0}")]
    Config(#[from] Box<ConfigError>),
    /// Semantic decider (`icy-decider`) configuration or evaluation error.
    #[error("decider error: {0}")]
    Decider(#[from] Box<DeciderError>),
    /// Trusted intent compiler (`icy-intent`) validation or SymCC containment error.
    #[error("intent error: {0}")]
    Intent(#[from] Box<IntentError>),
    /// PDP evaluation error.
    #[error("pdp error: {0}")]
    Pdp(#[from] Box<PdpError>),
    /// Embedded SQLite store error.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    /// Secret vault or canary engine error.
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    /// Outbound WSS relay transport error.
    #[error("relay websocket error: {0}")]
    WebSocket(#[from] Box<tokio_tungstenite::tungstenite::Error>),
    /// HTTP client error (outbound HTTP MCP upstream or local admin client).
    #[error("http client error: {0}")]
    Http(#[from] Box<reqwest::Error>),
    /// Local filesystem or process I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// URL parsing error.
    #[error("url error: {0}")]
    Url(#[from] url::ParseError),
    /// Device key generation, persistence, or cryptographic verification error.
    #[error("key error: {0}")]
    Key(String),
    /// MCP upstream process or HTTP endpoint error.
    #[error("upstream '{upstream}' error: {message}")]
    Upstream {
        /// Configured upstream name.
        upstream: String,
        /// Failure detail.
        message: String,
    },
    /// The tool server definitely did not carry out the call: it answered with an error, or the
    /// call was never sent.
    #[error("upstream '{upstream}' error: {message}")]
    UpstreamRejected {
        /// Configured upstream name.
        upstream: String,
        /// Failure detail.
        message: String,
    },
    /// Outbound WSS relay protocol or state error.
    #[error("relay error: {0}")]
    Relay(String),
    /// Gateway runtime, listener, or admin endpoint error.
    #[error("gateway error: {0}")]
    Gateway(String),
    /// CLI invocation or argument error.
    #[error("cli error: {0}")]
    Cli(String),
    /// Call blocked by an active freeze latch.
    #[error("frozen: {0}")]
    Frozen(String),
    /// Call denied fail-closed by policy or security invariant.
    #[error("denied: {0}")]
    Denied(String),
    /// Operation timed out and failed closed.
    #[error("timeout: {0}")]
    Timeout(String),
    /// Structured CLI exit with explicit process exit code and exact stderr message.
    #[error("{stderr}")]
    Exit {
        /// Process exit code (e.g. `2` for fail-closed hook denial/unreachable).
        code: i32,
        /// Exact stderr message to print without additional prefixes.
        stderr: String,
    },
}

impl From<ApprovalError> for LocalError {
    fn from(err: ApprovalError) -> Self {
        Self::Approval(Box::new(err))
    }
}

impl From<ConfigError> for LocalError {
    fn from(err: ConfigError) -> Self {
        Self::Config(Box::new(err))
    }
}

impl From<DeciderError> for LocalError {
    fn from(err: DeciderError) -> Self {
        Self::Decider(Box::new(err))
    }
}

impl From<IntentError> for LocalError {
    fn from(err: IntentError) -> Self {
        Self::Intent(Box::new(err))
    }
}

impl From<PdpError> for LocalError {
    fn from(err: PdpError) -> Self {
        Self::Pdp(Box::new(err))
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for LocalError {
    fn from(err: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(err))
    }
}

impl From<reqwest::Error> for LocalError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(Box::new(err))
    }
}
