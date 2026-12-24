//! Strictly read-only / draft-only local management MCP server (`icy mcp-admin`).
//!
//! Speaks JSON-RPC 2.0 MCP over stdio (`icy mcp-admin --config icy.toml --db icy.db --draft icy.draft.toml`)
//! and exposes EXACTLY four fail-closed tools:
//! 1. `explain_decision(call_id)` — read-only inspection of `audit_log`, `events`, Cedar rule matches, and taint provenance.
//! 2. `list_recent_runs(limit)` — read-only run summaries grouped by `task_id` / `session_id` (`task_epoch_id`).
//! 3. `get_dry_run_impact(hours)` — read-only dry-run impact summary grouped by `(agent_id, namespaced_tool, rule_id)`.
//! 4. `propose_dry_run_rule(toml_snippet)` — strictly validates `dry_run = true` (`ask`/`deny` only),
//!    proves `A(P) ⊆ A(π_0)` via live `cedar-policy-symcc` + `cvc5`, and writes ONLY to `icy.draft.toml`
//!    (NEVER mutating live `icy.toml` or promoting any rule to `LIVE`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use icy_canon::validate_jsonrpc_frame;
use icy_config::{
    CedarEvalContext, IcyConfig, PolicyRule, classify_tool, compile_and_verify,
    compile_without_symcc, parse_config,
};
pub use icy_store_sqlite::DryRunImpactRow;
use icy_store_sqlite::{SqliteStore, TemporalBind};
use icy_types::{AuditRow, DecisionStatus, SensitivityLevel, TaintState, TrustLevel, Verdict};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};

/// MCP protocol version advertised by `icy mcp-admin`.
pub const MCP_ADMIN_PROTOCOL_VERSION: &str = "2024-11-05";

/// Server name advertised in MCP `initialize`.
pub const MCP_ADMIN_SERVER_NAME: &str = "icy-mcp-admin";

/// Default number of recent runs returned by `list_recent_runs`.
pub const DEFAULT_RECENT_RUNS_LIMIT: usize = 20;

/// Maximum number of recent runs returned by `list_recent_runs`.
pub const MAX_RECENT_RUNS_LIMIT: usize = 100;

/// Default lookback window in hours for `get_dry_run_impact`.
pub const DEFAULT_DRY_RUN_WINDOW_HOURS: u64 = 24;

/// Maximum permitted lookback window in hours for `get_dry_run_impact` (365 days).
pub const MAX_DRY_RUN_WINDOW_HOURS: u64 = 24 * 365;

/// Bounded upper limit of audit rows scanned per read-only query.
const MAX_AUDIT_SCAN_ROWS: usize = 10_000;

/// Maximum incoming stdio JSON-RPC line size (1 MiB) before failing closed.
const MAX_STDIO_LINE_BYTES: usize = 1024 * 1024;

/// Maximum accepted `toml_snippet` payload size in `propose_dry_run_rule` (64 KiB).
const MAX_TOML_SNIPPET_BYTES: usize = 64 * 1024;

/// Exact set of four tools exposed by `icy mcp-admin`.
pub const ALLOWED_ADMIN_TOOLS: [&str; 4] = [
    "explain_decision",
    "list_recent_runs",
    "get_dry_run_impact",
    "propose_dry_run_rule",
];

/// Pluggable read-only provider for `get_dry_run_impact(hours)`.
///
/// The default [`SqliteDryRunImpactProvider`] queries [`SqliteStore::dry_run_impact_summary`]
/// directly and falls back to read-only replay of configured `icy.toml` `dry_run = true` rules
/// against recent `audit_log` rows when no persisted `dry_run_hits` exist yet.
pub trait DryRunImpactProvider: Send + Sync {
    /// Returns grouped dry-run impact rows over the last `window_hours` hours.
    fn dry_run_impact_summary(
        &self,
        window_hours: u64,
    ) -> Pin<Box<dyn Future<Output = LocalResult<Vec<DryRunImpactRow>>> + Send + '_>>;
}

/// Default read-only SQLite dry-run impact provider backed by [`SqliteStore::dry_run_impact_summary`].
#[derive(Clone, Debug)]
pub struct SqliteDryRunImpactProvider {
    store: SqliteStore,
    config_path: PathBuf,
}

impl SqliteDryRunImpactProvider {
    /// Creates a read-only SQLite dry-run impact provider.
    #[must_use]
    pub fn new(store: SqliteStore, config_path: impl Into<PathBuf>) -> Self {
        Self {
            store,
            config_path: config_path.into(),
        }
    }

    async fn query_summary(&self, window_hours: u64) -> LocalResult<Vec<DryRunImpactRow>> {
        // Primary path: query persisted `dry_run_hits` directly via `SqliteStore::dry_run_impact_summary`.
        let mut persisted = self.store.dry_run_impact_summary(window_hours).await?;
        if !persisted.is_empty() {
            sort_dry_run_rows(&mut persisted);
            return Ok(persisted);
        }

        // Fallback path: retroactively evaluate configured `dry_run = true` rules against
        // historical `audit_log` rows in the window when no `dry_run_hits` have been recorded yet.
        let cutoff = Utc::now() - Duration::hours(i64::try_from(window_hours).unwrap_or(i64::MAX));
        let recent_rows = self.store.list_audit_recent(MAX_AUDIT_SCAN_ROWS).await?;
        let bundle = load_readonly_policy_bundle(&self.config_path).ok();

        let mut grouped: BTreeMap<(String, String, String), (i64, i64)> = BTreeMap::new();

        for row in recent_rows {
            if row.created_at < cutoff {
                continue;
            }

            let mut recorded_from_bundle = false;
            if let Some(ref policy_bundle) = bundle
                && (row.final_verdict == Verdict::Allow
                    || matches!(
                        row.decision_status,
                        DecisionStatus::DryRunWouldDeny | DecisionStatus::DryRunWouldAsk
                    ))
            {
                let ctx = build_cedar_context_from_audit(&row);
                if let Ok(dry_outcome) =
                    policy_bundle.evaluate_dry_run(&row.agent_id, &row.namespaced_tool, &ctx)
                    && let Some(would_verdict) = dry_outcome.would_verdict
                {
                    let rule_ids = if dry_outcome.matched_rule_ids.is_empty() {
                        vec!["icy_dry_run_unlabeled".to_owned()]
                    } else {
                        dry_outcome.matched_rule_ids
                    };
                    for rule_id in rule_ids {
                        let entry = grouped
                            .entry((row.agent_id.clone(), row.namespaced_tool.clone(), rule_id))
                            .or_insert((0, 0));
                        match would_verdict {
                            Verdict::Deny => entry.0 += 1,
                            Verdict::Ask => entry.1 += 1,
                            Verdict::Allow => {}
                        }
                    }
                    recorded_from_bundle = true;
                }
            }

            if !recorded_from_bundle {
                match row.decision_status {
                    DecisionStatus::DryRunWouldDeny => {
                        let entry = grouped
                            .entry((
                                row.agent_id.clone(),
                                row.namespaced_tool.clone(),
                                "persisted_dry_run".to_owned(),
                            ))
                            .or_insert((0, 0));
                        entry.0 += 1;
                    }
                    DecisionStatus::DryRunWouldAsk => {
                        let entry = grouped
                            .entry((
                                row.agent_id.clone(),
                                row.namespaced_tool.clone(),
                                "persisted_dry_run".to_owned(),
                            ))
                            .or_insert((0, 0));
                        entry.1 += 1;
                    }
                    _ => {}
                }
            }
        }

        let mut rows: Vec<DryRunImpactRow> = grouped
            .into_iter()
            .map(
                |((agent_id, namespaced_tool, rule_id), (would_deny_count, would_ask_count))| {
                    DryRunImpactRow {
                        agent_id,
                        namespaced_tool,
                        rule_id,
                        would_deny_count,
                        would_ask_count,
                    }
                },
            )
            .collect();

        sort_dry_run_rows(&mut rows);
        Ok(rows)
    }
}

impl DryRunImpactProvider for SqliteDryRunImpactProvider {
    fn dry_run_impact_summary(
        &self,
        window_hours: u64,
    ) -> Pin<Box<dyn Future<Output = LocalResult<Vec<DryRunImpactRow>>> + Send + '_>> {
        Box::pin(self.query_summary(window_hours))
    }
}

/// In-memory injected [`DryRunImpactProvider`] for deterministic tests or custom adapters.
#[derive(Clone, Debug, Default)]
pub struct StaticDryRunImpactProvider {
    rows: Vec<DryRunImpactRow>,
}

impl StaticDryRunImpactProvider {
    /// Creates a provider returning `rows`.
    #[must_use]
    pub fn new(rows: Vec<DryRunImpactRow>) -> Self {
        Self { rows }
    }
}

impl DryRunImpactProvider for StaticDryRunImpactProvider {
    fn dry_run_impact_summary(
        &self,
        _window_hours: u64,
    ) -> Pin<Box<dyn Future<Output = LocalResult<Vec<DryRunImpactRow>>> + Send + '_>> {
        let mut out = self.rows.clone();
        sort_dry_run_rows(&mut out);
        Box::pin(async move { Ok(out) })
    }
}

/// Strictly read-only / draft-only local management MCP server (`icy mcp-admin`).
///
/// Guarantees:
/// - Exposes ONLY `explain_decision`, `list_recent_runs`, `get_dry_run_impact`, and
///   `propose_dry_run_rule`.
/// - Rejects any unknown tool, mutating method, batch JSON-RPC array, duplicate JSON key,
///   or unknown parameter field fail-closed.
/// - NEVER mutates live `icy.toml`, NEVER promotes a rule to `LIVE`, and NEVER writes to SQLite.
pub struct McpAdminServer {
    config_path: PathBuf,
    store: SqliteStore,
    draft_path: PathBuf,
    dry_run_provider: Arc<dyn DryRunImpactProvider>,
}

impl McpAdminServer {
    /// Constructs a new [`McpAdminServer`] backed by an already-open [`SqliteStore`].
    ///
    /// Note: `propose_dry_run_rule` enforces `draft_path != config_path` fail-closed before every
    /// draft write (and [`ensure_distinct_draft_path`] can also be checked eagerly at CLI startup).
    #[must_use]
    pub fn new(
        config_path: impl Into<PathBuf>,
        store: SqliteStore,
        draft_path: impl Into<PathBuf>,
    ) -> Self {
        let config_path = config_path.into();
        let draft_path = draft_path.into();
        let dry_run_provider = Arc::new(SqliteDryRunImpactProvider::new(
            store.clone(),
            config_path.clone(),
        ));
        Self {
            config_path,
            store,
            draft_path,
            dry_run_provider,
        }
    }

    /// Opens the local SQLite database at `db_path` and constructs an [`McpAdminServer`].
    pub async fn open(
        config_path: impl Into<PathBuf>,
        db_path: impl AsRef<Path>,
        draft_path: impl Into<PathBuf>,
    ) -> LocalResult<Self> {
        let config_path = config_path.into();
        let draft_path = draft_path.into();
        ensure_distinct_draft_path(&config_path, &draft_path)?;
        let store = SqliteStore::open(db_path).await?;
        Ok(Self::new(config_path, store, draft_path))
    }

    /// Overrides the [`DryRunImpactProvider`] used by `get_dry_run_impact`.
    #[must_use]
    pub fn with_dry_run_provider(mut self, provider: Arc<dyn DryRunImpactProvider>) -> Self {
        self.dry_run_provider = provider;
        self
    }

    /// Convenience builder injecting static [`DryRunImpactRow`] summaries for testing.
    #[must_use]
    pub fn with_static_dry_run_rows(self, rows: Vec<DryRunImpactRow>) -> Self {
        self.with_dry_run_provider(Arc::new(StaticDryRunImpactProvider::new(rows)))
    }

    /// Returns the read-only live configuration path.
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Returns the draft policy output path.
    #[must_use]
    pub fn draft_path(&self) -> &Path {
        &self.draft_path
    }

    /// Runs the JSON-RPC 2.0 MCP server over standard input and standard output until EOF.
    pub async fn serve_stdio(&self) -> LocalResult<()> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(16);

        let reader_handle = tokio::task::spawn_blocking(move || {
            use std::io::BufRead as _;

            let stdin = std::io::stdin();
            let mut locked = stdin.lock();
            loop {
                let mut line = String::new();
                match locked.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.blocking_send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        });

        while let Some(item) = rx.recv().await {
            let line = item?;
            if line.len() > MAX_STDIO_LINE_BYTES {
                let err_resp = jsonrpc_error(
                    None,
                    -32600,
                    "JSON-RPC frame exceeds maximum allowed line size",
                    json!({ "verdict": "deny", "stage": "stdio_frame_limit" }),
                );
                write_stdout_json_line(&err_resp)?;
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(response) = self.handle_jsonrpc_frame(trimmed).await {
                write_stdout_json_line(&response)?;
            }
        }

        let _ = reader_handle.await;
        Ok(())
    }

    /// Runs the line-delimited JSON-RPC 2.0 MCP loop over arbitrary async reader/writer streams.
    pub async fn serve_io<R, W>(&self, mut reader: R, mut writer: W) -> LocalResult<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = reader.read_line(&mut line).await?;
            if bytes_read == 0 {
                break;
            }
            if bytes_read > MAX_STDIO_LINE_BYTES {
                let err_resp = jsonrpc_error(
                    None,
                    -32600,
                    "JSON-RPC frame exceeds maximum allowed line size",
                    json!({ "verdict": "deny", "stage": "stdio_frame_limit" }),
                );
                write_json_line(&mut writer, &err_resp).await?;
                continue;
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(response) = self.handle_jsonrpc_frame(trimmed).await {
                write_json_line(&mut writer, &response).await?;
            }
        }
        Ok(())
    }

    /// Processes a single raw JSON-RPC 2.0 MCP request and returns the JSON-RPC response object.
    ///
    /// Intended for both programmatic callers and comprehensive unit/integration tests.
    pub async fn handle_jsonrpc_request(&self, raw_json: &str) -> Value {
        match self.handle_jsonrpc_frame(raw_json).await {
            Some(resp) => resp,
            None => json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "result": { "acknowledged": true }
            }),
        }
    }

    async fn handle_jsonrpc_frame(&self, raw_json: &str) -> Option<Value> {
        let validated = match validate_jsonrpc_frame(raw_json) {
            Ok(frame) => frame,
            Err(err) => {
                return Some(jsonrpc_error(
                    None,
                    -32600,
                    &format!("invalid JSON-RPC frame: {err}"),
                    json!({ "verdict": "deny", "stage": "jsonrpc_gate" }),
                ));
            }
        };

        let req_id = validated
            .envelope
            .id
            .as_ref()
            .map(|id| serde_json::to_value(id).unwrap_or(Value::Null));

        match validated.envelope.method.as_str() {
            "initialize" => Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": MCP_ADMIN_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": MCP_ADMIN_SERVER_NAME,
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                    "instructions": "Strictly read-only / draft-only icy-local management server. Never mutates live icy.toml or promotes rules to LIVE."
                }),
            )),
            "notifications/initialized" => {
                if req_id.is_none() {
                    None
                } else {
                    Some(jsonrpc_ok(req_id, json!({})))
                }
            }
            "ping" => Some(jsonrpc_ok(req_id, json!({}))),
            "tools/list" => Some(jsonrpc_ok(req_id, json!({ "tools": tool_definitions() }))),
            "tools/call" => {
                let Some(tool_call) = validated.tool_call else {
                    return Some(jsonrpc_error(
                        req_id,
                        -32602,
                        "missing tools/call parameters",
                        json!({ "verdict": "deny", "stage": "tools_call_params" }),
                    ));
                };
                Some(
                    self.dispatch_tool_call(req_id, &tool_call.name, tool_call.arguments)
                        .await,
                )
            }
            other => Some(jsonrpc_error(
                req_id,
                -32601,
                &format!("method '{other}' is not permitted on read-only icy mcp-admin"),
                json!({
                    "verdict": "deny",
                    "stage": "method_router",
                    "read_only_admin": true,
                }),
            )),
        }
    }

    async fn dispatch_tool_call(
        &self,
        req_id: Option<Value>,
        tool_name: &str,
        arguments: Map<String, Value>,
    ) -> Value {
        match tool_name {
            "explain_decision" => self.tool_explain_decision(req_id, arguments).await,
            "list_recent_runs" => self.tool_list_recent_runs(req_id, arguments).await,
            "get_dry_run_impact" => self.tool_get_dry_run_impact(req_id, arguments).await,
            "propose_dry_run_rule" => self.tool_propose_dry_run_rule(req_id, arguments).await,
            unknown => jsonrpc_error(
                req_id,
                -32601,
                &format!(
                    "unknown or forbidden tool '{unknown}' on read-only icy mcp-admin; allowed tools: {}",
                    ALLOWED_ADMIN_TOOLS.join(", ")
                ),
                json!({
                    "verdict": "deny",
                    "stage": "tool_allowlist",
                    "read_only_admin": true,
                    "allowed_tools": ALLOWED_ADMIN_TOOLS,
                }),
            ),
        }
    }

    async fn tool_explain_decision(
        &self,
        req_id: Option<Value>,
        arguments: Map<String, Value>,
    ) -> Value {
        let args: ExplainDecisionArgs = match parse_strict_tool_args(arguments) {
            Ok(a) => a,
            Err(msg) => {
                return jsonrpc_error(
                    req_id,
                    -32602,
                    &msg,
                    json!({ "verdict": "deny", "tool": "explain_decision" }),
                );
            }
        };

        let call_id = match Uuid::parse_str(args.call_id.trim()) {
            Ok(id) => id,
            Err(err) => {
                return jsonrpc_error(
                    req_id,
                    -32602,
                    &format!("invalid call_id UUID '{}': {err}", args.call_id),
                    json!({ "verdict": "deny", "tool": "explain_decision" }),
                );
            }
        };

        let audit_row = match self.store.get_audit_by_call_id(call_id).await {
            Ok(Some(row)) => row,
            Ok(None) => {
                return jsonrpc_error(
                    req_id,
                    -32004,
                    &format!("no audit record found for call_id '{call_id}'"),
                    json!({
                        "found": false,
                        "call_id": call_id.to_string(),
                        "tool": "explain_decision",
                    }),
                );
            }
            Err(err) => {
                return jsonrpc_error(
                    req_id,
                    -32000,
                    &format!("failed to read audit_log: {err}"),
                    json!({ "tool": "explain_decision" }),
                );
            }
        };

        let events_count = self
            .store
            .execute_temporal_i64(
                "SELECT COUNT(*) FROM events WHERE call_id = ?1",
                &[TemporalBind::Text(call_id.to_string())],
            )
            .await
            .unwrap_or(0);

        let session_taint_current = self
            .store
            .get_session_taint(&audit_row.session_id)
            .await
            .ok();

        let pinned_schema_sha256 = self
            .store
            .get_tool_pin(&audit_row.namespaced_tool)
            .await
            .ok()
            .flatten()
            .map(|pin| pin.schema_sha256);

        let (upstream, tool) = split_namespaced_tool(&audit_row.namespaced_tool);
        let cedar_ctx = build_cedar_context_from_audit(&audit_row);

        let (matched_cedar_rule_ids, matched_dry_run_rule_ids, dry_run_would_verdict, tool_meta) =
            match load_readonly_policy_bundle(&self.config_path) {
                Ok(bundle) => {
                    let meta = classify_tool(&bundle.config, &audit_row.namespaced_tool);
                    let eval_ids = bundle
                        .evaluate(&audit_row.agent_id, &audit_row.namespaced_tool, &cedar_ctx)
                        .map(|o| o.matched_policy_ids)
                        .unwrap_or_default();
                    let (dry_ids, dry_verdict) = bundle
                        .evaluate_dry_run(
                            &audit_row.agent_id,
                            &audit_row.namespaced_tool,
                            &cedar_ctx,
                        )
                        .map(|o| (o.matched_rule_ids, o.would_verdict))
                        .unwrap_or_default();
                    (eval_ids, dry_ids, dry_verdict, Some(meta))
                }
                Err(_) => (Vec::new(), Vec::new(), None, None),
            };

        let task_epoch_id = audit_row
            .task_id
            .clone()
            .unwrap_or_else(|| audit_row.session_id.clone());

        let payload = json!({
            "call_id": audit_row.call_id.to_string(),
            "session_id": audit_row.session_id,
            "task_id": audit_row.task_id,
            "task_epoch_id": task_epoch_id,
            "agent_id": audit_row.agent_id,
            "canonical_call": {
                "namespaced_tool": audit_row.namespaced_tool,
                "upstream": upstream,
                "tool": tool,
                "canonical_args_sha256": encode_hex32(&audit_row.canonical_args_sha256),
                "pinned_schema_sha256": pinned_schema_sha256,
                "is_egress": tool_meta.as_ref().map(|m| m.is_egress),
                "is_mutating": tool_meta.as_ref().map(|m| m.is_mutating),
                "events_recorded": events_count,
                "sealed_handles_count": audit_row.sealed_handles_count,
                "canary_tripped": audit_row.canary_tripped,
            },
            "verdicts": {
                "ring0_verdict": verdict_str(audit_row.ring0_verdict),
                "pdp_verdict": verdict_str(audit_row.pdp_verdict),
                "second_judge_verdict": audit_row.second_judge_verdict.map(verdict_str),
                "final_verdict": verdict_str(audit_row.final_verdict),
                "monotone_verified": audit_row.verify_monotonicity(),
                "approved_by": audit_row.approved_by,
                "jev_probs": audit_row.jev_probs,
            },
            "decision_status": audit_row.decision_status.as_str(),
            "matched_cedar_rule_ids": matched_cedar_rule_ids,
            "dry_run": {
                "matched_rule_ids": matched_dry_run_rule_ids,
                "would_verdict": dry_run_would_verdict.map(verdict_str),
            },
            "taint_provenance": {
                "at_call": format_taint_json(&audit_row.taint_state),
                "session_current": session_taint_current.as_ref().map(format_taint_json),
                "rule_of_two_active": cedar_ctx.rule_of_two,
            },
            "latency_ms": audit_row.latency_ms,
            "created_at": audit_row.created_at.to_rfc3339(),
        });

        mcp_tool_ok(req_id, payload)
    }

    async fn tool_list_recent_runs(
        &self,
        req_id: Option<Value>,
        arguments: Map<String, Value>,
    ) -> Value {
        let args: ListRecentRunsArgs = match parse_strict_tool_args(arguments) {
            Ok(a) => a,
            Err(msg) => {
                return jsonrpc_error(
                    req_id,
                    -32602,
                    &msg,
                    json!({ "verdict": "deny", "tool": "list_recent_runs" }),
                );
            }
        };

        let requested_limit = args.limit.unwrap_or(DEFAULT_RECENT_RUNS_LIMIT);
        let applied_limit = requested_limit.min(MAX_RECENT_RUNS_LIMIT);

        if applied_limit == 0 {
            return mcp_tool_ok(
                req_id,
                json!({
                    "limit": 0,
                    "max_limit": MAX_RECENT_RUNS_LIMIT,
                    "run_count": 0,
                    "runs": [],
                }),
            );
        }

        let rows = match self.store.list_audit_recent(MAX_AUDIT_SCAN_ROWS).await {
            Ok(rows) => rows,
            Err(err) => {
                return jsonrpc_error(
                    req_id,
                    -32000,
                    &format!("failed to read audit_log: {err}"),
                    json!({ "tool": "list_recent_runs" }),
                );
            }
        };

        let mut groups: BTreeMap<String, RunAccumulator> = BTreeMap::new();
        for row in rows {
            let run_id = row
                .task_id
                .clone()
                .unwrap_or_else(|| row.session_id.clone());
            let acc = groups
                .entry(run_id.clone())
                .or_insert_with(|| RunAccumulator::new(run_id, &row));
            acc.ingest(&row);
        }

        let mut runs: Vec<RunAccumulator> = groups.into_values().collect();
        runs.sort_by(|a, b| {
            b.last_at
                .cmp(&a.last_at)
                .then_with(|| a.task_epoch_id.cmp(&b.task_epoch_id))
        });
        runs.truncate(applied_limit);

        let mut summaries = Vec::with_capacity(runs.len());
        for run in runs {
            let event_count = self
                .store
                .execute_temporal_i64(
                    "SELECT COUNT(*) FROM events WHERE session_id = ?1",
                    &[TemporalBind::Text(run.session_id.clone())],
                )
                .await
                .unwrap_or(0);
            summaries.push(run.into_json(event_count));
        }

        mcp_tool_ok(
            req_id,
            json!({
                "limit": applied_limit,
                "max_limit": MAX_RECENT_RUNS_LIMIT,
                "run_count": summaries.len(),
                "runs": summaries,
            }),
        )
    }

    async fn tool_get_dry_run_impact(
        &self,
        req_id: Option<Value>,
        arguments: Map<String, Value>,
    ) -> Value {
        let args: GetDryRunImpactArgs = match parse_strict_tool_args(arguments) {
            Ok(a) => a,
            Err(msg) => {
                return jsonrpc_error(
                    req_id,
                    -32602,
                    &msg,
                    json!({ "verdict": "deny", "tool": "get_dry_run_impact" }),
                );
            }
        };

        let window_hours = args.hours.unwrap_or(DEFAULT_DRY_RUN_WINDOW_HOURS);
        if window_hours == 0 || window_hours > MAX_DRY_RUN_WINDOW_HOURS {
            return jsonrpc_error(
                req_id,
                -32602,
                &format!("hours must be within 1..={MAX_DRY_RUN_WINDOW_HOURS}, got {window_hours}"),
                json!({ "verdict": "deny", "tool": "get_dry_run_impact" }),
            );
        }

        let rows = match self
            .dry_run_provider
            .dry_run_impact_summary(window_hours)
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                return jsonrpc_error(
                    req_id,
                    -32000,
                    &format!("failed to compute dry-run impact summary: {err}"),
                    json!({ "tool": "get_dry_run_impact" }),
                );
            }
        };

        let total_would_deny: i64 = rows.iter().map(|r| r.would_deny_count).sum();
        let total_would_ask: i64 = rows.iter().map(|r| r.would_ask_count).sum();

        mcp_tool_ok(
            req_id,
            json!({
                "window_hours": window_hours,
                "total_would_deny": total_would_deny,
                "total_would_ask": total_would_ask,
                "row_count": rows.len(),
                "rows": rows,
            }),
        )
    }

    async fn tool_propose_dry_run_rule(
        &self,
        req_id: Option<Value>,
        arguments: Map<String, Value>,
    ) -> Value {
        let args: ProposeDryRunRuleArgs = match parse_strict_tool_args(arguments) {
            Ok(a) => a,
            Err(msg) => {
                return jsonrpc_error(
                    req_id,
                    -32602,
                    &msg,
                    json!({ "verdict": "deny", "tool": "propose_dry_run_rule" }),
                );
            }
        };

        match self.propose_dry_run_rule_impl(&args.toml_snippet).await {
            Ok(result) => mcp_tool_ok(req_id, result),
            Err(err) => jsonrpc_error(
                req_id,
                -32001,
                &err.to_string(),
                json!({
                    "verdict": "deny",
                    "tool": "propose_dry_run_rule",
                    "live_config_mutated": false,
                    "promoted_to_live": false,
                }),
            ),
        }
    }

    async fn propose_dry_run_rule_impl(&self, toml_snippet: &str) -> LocalResult<Value> {
        // 1. Fail-closed path separation check BEFORE reading or parsing anything.
        ensure_distinct_draft_path(&self.config_path, &self.draft_path)?;

        // 2. Strictly parse and validate proposed dry-run rule(s) rejecting unknown fields,
        //    non-dry-run rules, verdict="allow", and reserved `icy_floor_*` overrides.
        let proposed_rules = parse_and_validate_dry_run_snippet(toml_snippet)?;

        // 3. Load live `icy.toml` strictly read-only.
        let live_toml = fs::read_to_string(&self.config_path).map_err(|err| {
            LocalError::Denied(format!(
                "failed to read live config '{}': {err}",
                self.config_path.display()
            ))
        })?;
        let live_config = parse_config(&live_toml)?;

        // 4. Build candidate merged config in memory: live config + any existing draft dry-run
        //    rules + newly proposed dry-run rules.
        let mut candidate_config = live_config.clone();
        let existing_draft_rules =
            load_existing_draft_dry_run_rules(&self.draft_path, &live_config)?;
        candidate_config.rules.extend(existing_draft_rules);

        let start_idx = candidate_config.rules.len();
        let mut proposed_rule_ids = Vec::with_capacity(proposed_rules.len());
        for (offset, rule) in proposed_rules.iter().enumerate() {
            let idx = start_idx + offset;
            let rule_id = match &rule.name {
                Some(name) => format!("icy_dry_run_{name}"),
                None => format!("icy_dry_run_rule_{idx}"),
            };
            proposed_rule_ids.push(rule_id);
        }
        candidate_config.rules.extend(proposed_rules.clone());

        // Validate semantic invariants before serializing.
        candidate_config.validate()?;

        // 5. Serialize candidate config and formally prove `A(P) ⊆ A(π_0)` via live
        //    `cedar-policy-symcc` + `cvc5`.
        let serialized_body = toml::to_string_pretty(&candidate_config).map_err(|err| {
            LocalError::Denied(format!("failed to serialize candidate draft TOML: {err}"))
        })?;

        let verified_bundle =
            compile_and_verify(&serialized_body, self.config_path.parent()).await?;
        if !verified_bundle.is_floor_verified() {
            return Err(LocalError::Denied(
                "candidate draft policy did not produce a verified SymCC floor proof".to_owned(),
            ));
        }
        let proof = verified_bundle.symcc_proof.as_ref().ok_or_else(|| {
            LocalError::Denied("missing SymCC proof report after compile_and_verify".to_owned())
        })?;

        // 6. Re-verify path separation immediately before writing ONLY to `draft_path`.
        ensure_distinct_draft_path(&self.config_path, &self.draft_path)?;

        let draft_document = format!(
            "# icy.draft.toml — DRAFT ONLY (NOT LIVE)\n\
             # Generated by `icy mcp-admin` (`propose_dry_run_rule`).\n\
             # SymCC floor containment verified (`A(P) ⊆ A(π_0)` across {} RequestEnv(s)).\n\
             # Review with `diff -u {} {}` before manually promoting.\n\n\
             {serialized_body}",
            proof.checked_request_envs,
            self.config_path.display(),
            self.draft_path.display(),
        );

        write_file_atomically(&self.draft_path, draft_document.as_bytes())?;

        Ok(json!({
            "status": "draft_written",
            "live_config_mutated": false,
            "promoted_to_live": false,
            "live_config_path": self.config_path.display().to_string(),
            "draft_path": self.draft_path.display().to_string(),
            "proposed_rules_count": proposed_rules.len(),
            "proposed_rule_ids": proposed_rule_ids,
            "symcc_verified": true,
            "symcc_checked_request_envs": proof.checked_request_envs,
        }))
    }
}

/// Verifies fail-closed that `draft_path` cannot resolve to or overwrite `live_config_path`.
pub fn ensure_distinct_draft_path(live_config_path: &Path, draft_path: &Path) -> LocalResult<()> {
    let live_raw = live_config_path.to_string_lossy();
    let draft_raw = draft_path.to_string_lossy();

    if live_raw.trim().is_empty() || live_raw.contains('\0') {
        return Err(LocalError::Denied(
            "live_config_path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    if draft_raw.trim().is_empty() || draft_raw.contains('\0') {
        return Err(LocalError::Denied(
            "draft_path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    if draft_path.is_dir() {
        return Err(LocalError::Denied(format!(
            "draft_path '{}' must be a file path, not a directory",
            draft_path.display()
        )));
    }

    let live_lexical = normalize_absolute_path(live_config_path)?;
    let draft_lexical = normalize_absolute_path(draft_path)?;
    if live_lexical == draft_lexical {
        return Err(LocalError::Denied(format!(
            "refusing to write draft policy to live_config_path '{}' (draft_path must differ from live_config_path)",
            live_config_path.display()
        )));
    }

    let live_resolved = resolve_best_effort_canonical(&live_lexical);
    let draft_resolved = resolve_best_effort_canonical(&draft_lexical);
    if live_resolved == draft_resolved {
        return Err(LocalError::Denied(format!(
            "refusing to write draft policy: draft_path '{}' resolves to live_config_path '{}'",
            draft_path.display(),
            live_config_path.display()
        )));
    }

    Ok(())
}

fn normalize_absolute_path(path: &Path) -> LocalResult<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    Ok(normalized)
}

fn resolve_best_effort_canonical(abs_path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(abs_path) {
        return canon;
    }
    if let (Some(parent), Some(file_name)) = (abs_path.parent(), abs_path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(file_name);
    }
    abs_path.to_path_buf()
}

fn write_file_atomically(target: &Path, bytes: &[u8]) -> LocalResult<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| LocalError::Denied("draft_path has no valid UTF-8 filename".to_owned()))?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    fs::write(&tmp_path, bytes)?;
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(LocalError::Io(err));
    }
    Ok(())
}

/// Strict rule input rejecting unknown fields and requiring explicit `dry_run = true`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictProposedRule {
    agent: String,
    tools: Vec<String>,
    verdict: Verdict,
    #[serde(default)]
    name: Option<String>,
    /// Intentionally `Option<bool>` without default `true` so omitting `dry_run` fails closed.
    #[serde(default)]
    dry_run: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesArraySnippet {
    rules: Vec<StrictProposedRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SingleRuleWrapperSnippet {
    rule: StrictProposedRule,
}

fn parse_and_validate_dry_run_snippet(toml_snippet: &str) -> LocalResult<Vec<PolicyRule>> {
    if toml_snippet.len() > MAX_TOML_SNIPPET_BYTES {
        return Err(LocalError::Denied(format!(
            "toml_snippet exceeds maximum allowed size of {MAX_TOML_SNIPPET_BYTES} bytes"
        )));
    }
    if toml_snippet.contains('\0') {
        return Err(LocalError::Denied(
            "toml_snippet must not contain NUL bytes".to_owned(),
        ));
    }
    if toml_snippet.trim().is_empty() {
        return Err(LocalError::Denied(
            "toml_snippet must not be empty".to_owned(),
        ));
    }

    let raw_table: toml::Table = toml::from_str(toml_snippet)
        .map_err(|err| LocalError::Denied(format!("invalid TOML in toml_snippet: {err}")))?;

    let raw_rules: Vec<StrictProposedRule> = if raw_table.contains_key("rules") {
        let parsed: RulesArraySnippet = toml::from_str(toml_snippet).map_err(|err| {
            LocalError::Denied(format!(
                "invalid [[rules]] snippet (unknown fields are forbidden): {err}"
            ))
        })?;
        if parsed.rules.is_empty() {
            return Err(LocalError::Denied(
                "[[rules]] snippet must contain at least one rule".to_owned(),
            ));
        }
        parsed.rules
    } else if raw_table.contains_key("rule") {
        let parsed: SingleRuleWrapperSnippet = toml::from_str(toml_snippet).map_err(|err| {
            LocalError::Denied(format!(
                "invalid [rule] snippet (unknown fields are forbidden): {err}"
            ))
        })?;
        vec![parsed.rule]
    } else {
        let parsed: StrictProposedRule = toml::from_str(toml_snippet).map_err(|err| {
            LocalError::Denied(format!(
                "invalid bare rule snippet (unknown fields are forbidden): {err}"
            ))
        })?;
        vec![parsed]
    };

    let mut validated = Vec::with_capacity(raw_rules.len());
    for (idx, rule) in raw_rules.into_iter().enumerate() {
        match rule.dry_run {
            Some(true) => {}
            Some(false) => {
                return Err(LocalError::Denied(format!(
                    "proposed rule[{idx}] sets dry_run = false; propose_dry_run_rule ONLY accepts dry_run = true"
                )));
            }
            None => {
                return Err(LocalError::Denied(format!(
                    "proposed rule[{idx}] omits dry_run = true; explicit dry_run = true is mandatory"
                )));
            }
        }

        if rule.verdict == Verdict::Allow {
            return Err(LocalError::Denied(format!(
                "proposed rule[{idx}] uses verdict = 'allow'; propose_dry_run_rule forbids relaxing or overriding offline floor π_0"
            )));
        }

        if let Some(ref name) = rule.name
            && name.to_ascii_lowercase().starts_with("icy_floor_")
        {
            return Err(LocalError::Denied(format!(
                "proposed rule[{idx}] name '{name}' uses reserved offline floor π_0 prefix 'icy_floor_'"
            )));
        }

        if rule.tools.is_empty() {
            return Err(LocalError::Denied(format!(
                "proposed rule[{idx}] has empty tools list (fail-closed)"
            )));
        }

        validated.push(PolicyRule {
            agent: rule.agent,
            tools: rule.tools,
            verdict: rule.verdict,
            name: rule.name,
            dry_run: true,
        });
    }

    Ok(validated)
}

fn load_existing_draft_dry_run_rules(
    draft_path: &Path,
    live_config: &IcyConfig,
) -> LocalResult<Vec<PolicyRule>> {
    if !draft_path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(draft_path)?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let existing_cfg = parse_config(&raw)?;
    let mut extras = Vec::new();
    for rule in existing_cfg.rules {
        if live_config.rules.contains(&rule) {
            continue;
        }
        if !rule.dry_run || rule.verdict == Verdict::Allow {
            return Err(LocalError::Denied(format!(
                "existing draft '{}' contains non-dry-run or allow rule not in live config; refusing to merge",
                draft_path.display()
            )));
        }
        extras.push(rule);
    }
    Ok(extras)
}

fn load_readonly_policy_bundle(
    config_path: &Path,
) -> LocalResult<icy_config::CompiledPolicyBundle> {
    let raw = fs::read_to_string(config_path)?;
    Ok(compile_without_symcc(&raw, config_path.parent())?)
}

fn build_cedar_context_from_audit(row: &AuditRow) -> CedarEvalContext {
    let taint_untrusted = row.taint_state.trust >= TrustLevel::Untrusted;
    let taint_sensitive = row.taint_state.sens >= SensitivityLevel::Sensitive;
    let rule_of_two = row.taint_state.violates_rule_of_two();
    CedarEvalContext {
        scope_verified: true,
        taint_untrusted,
        taint_sensitive,
        rule_of_two,
        spend_exceeded: false,
        new_payee: false,
        temporal_triggered: false,
        undeclared_text: false,
        agent_id: row.agent_id.clone(),
    }
}

fn split_namespaced_tool(namespaced_tool: &str) -> (&str, &str) {
    namespaced_tool
        .split_once("__")
        .unwrap_or(("", namespaced_tool))
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

fn trust_str(t: TrustLevel) -> &'static str {
    match t {
        TrustLevel::Trusted => "trusted",
        TrustLevel::Sanitized => "sanitized",
        TrustLevel::Derived => "derived",
        TrustLevel::Untrusted => "untrusted",
    }
}

fn sens_str(s: SensitivityLevel) -> &'static str {
    match s {
        SensitivityLevel::Public => "public",
        SensitivityLevel::Sensitive => "sensitive",
    }
}

fn format_taint_json(taint: &TaintState) -> Value {
    json!({
        "trust": trust_str(taint.trust),
        "sens": sens_str(taint.sens),
        "tainted_sources": taint.tainted_sources,
    })
}

fn sort_dry_run_rows(rows: &mut [DryRunImpactRow]) {
    rows.sort_by(|a, b| {
        b.would_deny_count
            .cmp(&a.would_deny_count)
            .then_with(|| b.would_ask_count.cmp(&a.would_ask_count))
            .then_with(|| a.agent_id.cmp(&b.agent_id))
            .then_with(|| a.namespaced_tool.cmp(&b.namespaced_tool))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}

struct RunAccumulator {
    task_epoch_id: String,
    task_id: Option<String>,
    session_id: String,
    agent_ids: BTreeSet<String>,
    total_calls: usize,
    allowed_count: usize,
    ask_count: usize,
    deny_count: usize,
    dry_run_would_deny_count: usize,
    dry_run_would_ask_count: usize,
    canary_tripped_count: usize,
    sealed_handles_total: u64,
    first_at: DateTime<Utc>,
    last_at: DateTime<Utc>,
    recent_call_ids: Vec<String>,
}

impl RunAccumulator {
    fn new(task_epoch_id: String, first: &AuditRow) -> Self {
        Self {
            task_epoch_id,
            task_id: first.task_id.clone(),
            session_id: first.session_id.clone(),
            agent_ids: BTreeSet::new(),
            total_calls: 0,
            allowed_count: 0,
            ask_count: 0,
            deny_count: 0,
            dry_run_would_deny_count: 0,
            dry_run_would_ask_count: 0,
            canary_tripped_count: 0,
            sealed_handles_total: 0,
            first_at: first.created_at,
            last_at: first.created_at,
            recent_call_ids: Vec::new(),
        }
    }

    fn ingest(&mut self, row: &AuditRow) {
        self.agent_ids.insert(row.agent_id.clone());
        self.total_calls += 1;
        match row.final_verdict {
            Verdict::Allow => self.allowed_count += 1,
            Verdict::Ask => self.ask_count += 1,
            Verdict::Deny => self.deny_count += 1,
        }
        match row.decision_status {
            DecisionStatus::DryRunWouldDeny => self.dry_run_would_deny_count += 1,
            DecisionStatus::DryRunWouldAsk => self.dry_run_would_ask_count += 1,
            _ => {}
        }
        if row.canary_tripped.is_some() {
            self.canary_tripped_count += 1;
        }
        self.sealed_handles_total = self
            .sealed_handles_total
            .saturating_add(u64::from(row.sealed_handles_count));

        if row.created_at < self.first_at {
            self.first_at = row.created_at;
        }
        if row.created_at > self.last_at {
            self.last_at = row.created_at;
        }
        if self.recent_call_ids.len() < 10 {
            self.recent_call_ids.push(row.call_id.to_string());
        }
    }

    fn into_json(self, event_count: i64) -> Value {
        json!({
            "task_epoch_id": self.task_epoch_id,
            "task_id": self.task_id,
            "session_id": self.session_id,
            "agent_ids": self.agent_ids.into_iter().collect::<Vec<_>>(),
            "total_calls": self.total_calls,
            "event_count": event_count,
            "verdict_counts": {
                "allow": self.allowed_count,
                "ask": self.ask_count,
                "deny": self.deny_count,
            },
            "dry_run_counts": {
                "would_deny": self.dry_run_would_deny_count,
                "would_ask": self.dry_run_would_ask_count,
            },
            "canary_tripped_count": self.canary_tripped_count,
            "sealed_handles_total": self.sealed_handles_total,
            "first_at": self.first_at.to_rfc3339(),
            "last_at": self.last_at.to_rfc3339(),
            "recent_call_ids": self.recent_call_ids,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainDecisionArgs {
    call_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListRecentRunsArgs {
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetDryRunImpactArgs {
    #[serde(default)]
    hours: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeDryRunRuleArgs {
    toml_snippet: String,
}

fn parse_strict_tool_args<T>(arguments: Map<String, Value>) -> Result<T, String>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_value(Value::Object(arguments))
        .map_err(|err| format!("invalid tool arguments: {err}"))
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "explain_decision",
            "description": "Read-only explanation of a single recorded MCP tool decision from local SQLite audit_log and events, including canonical call metadata, verdicts, decision_status, matched Cedar rule IDs, and taint provenance.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["call_id"],
                "properties": {
                    "call_id": {
                        "type": "string",
                        "format": "uuid",
                        "description": "UUID of the recorded tool call in audit_log."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        },
        {
            "name": "list_recent_runs",
            "description": "Read-only summary of recent agent runs grouped by task_id / session_id (task_epoch_id) from local SQLite audit_log and events.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": MAX_RECENT_RUNS_LIMIT,
                        "default": DEFAULT_RECENT_RUNS_LIMIT,
                        "description": "Maximum number of recent runs to return (bounded to 100)."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        },
        {
            "name": "get_dry_run_impact",
            "description": "Read-only summary of dry-run shadow rule impact over the requested lookback window in hours, grouped by (agent_id, namespaced_tool, rule_id).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_DRY_RUN_WINDOW_HOURS,
                        "default": DEFAULT_DRY_RUN_WINDOW_HOURS,
                        "description": "Lookback window in hours."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true
            }
        },
        {
            "name": "propose_dry_run_rule",
            "description": "Validates a proposed dry_run = true (ask/deny only) TOML policy rule snippet, formally proves A(P) ⊆ A(π_0) with cedar-policy-symcc + cvc5, and writes ONLY to the configured draft policy file (icy.draft.toml). Never mutates live icy.toml or promotes rules to LIVE.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["toml_snippet"],
                "properties": {
                    "toml_snippet": {
                        "type": "string",
                        "description": "TOML snippet containing [[rules]], [rule], or a single bare rule table with explicit dry_run = true and verdict = 'ask' or 'deny'."
                    }
                }
            },
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false
            }
        }
    ])
}

fn jsonrpc_ok(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    })
}

fn jsonrpc_error(id: Option<Value>, code: i64, message: &str, data: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": {
            "code": code,
            "message": message,
            "data": data,
        }
    })
}

fn mcp_tool_ok(id: Option<Value>, structured: Value) -> Value {
    let text = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".to_owned());
    jsonrpc_ok(
        id,
        json!({
            "content": [
                {
                    "type": "text",
                    "text": text,
                }
            ],
            "structuredContent": structured,
            "isError": false,
        }),
    )
}

async fn write_json_line<W>(writer: &mut W, value: &Value) -> LocalResult<()>
where
    W: AsyncWrite + Unpin,
{
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

fn write_stdout_json_line(value: &Value) -> LocalResult<()> {
    use std::io::Write as _;

    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    let stdout = std::io::stdout();
    let mut locked = stdout.lock();
    locked.write_all(line.as_bytes())?;
    locked.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use icy_store_sqlite::EventRecord;
    use tempfile::TempDir;

    const SAMPLE_LIVE_TOML: &str = r#"version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
approval_timeout_secs = 120
fatigue_cap_15m = 10

[spend_caps]
currency = "USD"
per_session_max = "100.00"
per_agent_daily_max = "250.00"
new_payee_requires_ask = true

[[rules]]
name = "allow_read_files"
agent = "*"
tools = ["files__read_file"]
verdict = "allow"

[[rules]]
name = "deny_shell"
agent = "*"
tools = ["shell__exec"]
verdict = "deny"

[[rules]]
name = "shadow_audit_read"
agent = "claude-code"
tools = ["files__read_file"]
verdict = "ask"
dry_run = true
"#;

    async fn setup_test_env() -> (TempDir, PathBuf, PathBuf, SqliteStore) {
        let dir = TempDir::new().expect("create tempdir");
        let live_path = dir.path().join("icy.toml");
        let draft_path = dir.path().join("icy.draft.toml");
        fs::write(&live_path, SAMPLE_LIVE_TOML).expect("write live icy.toml");
        let store = SqliteStore::open_in_memory()
            .await
            .expect("open in-memory sqlite");
        (dir, live_path, draft_path, store)
    }

    fn call_tool_req(id: u64, name: &str, arguments: Value) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments,
            }
        })
        .to_string()
    }

    #[tokio::test]
    async fn tools_list_exposes_exact_four_admin_tools_and_rejects_unknown_methods_and_tools() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let server = McpAdminServer::new(&live_path, store, &draft_path);

        // initialize
        let init_resp = server
            .handle_jsonrpc_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {}
                })
                .to_string(),
            )
            .await;
        assert_eq!(
            init_resp["result"]["protocolVersion"],
            MCP_ADMIN_PROTOCOL_VERSION
        );
        assert_eq!(
            init_resp["result"]["serverInfo"]["name"],
            MCP_ADMIN_SERVER_NAME
        );

        // tools/list exposes EXACTLY 4 tools.
        let list_resp = server
            .handle_jsonrpc_request(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                })
                .to_string(),
            )
            .await;
        let tools = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(names, ALLOWED_ADMIN_TOOLS.to_vec());

        // Reject unknown / mutating tool names fail-closed.
        for forbidden_tool in [
            "promote_rule",
            "apply_policy",
            "write_config",
            "unfreeze",
            "delete_audit",
        ] {
            let resp = server
                .handle_jsonrpc_request(&call_tool_req(3, forbidden_tool, json!({})))
                .await;
            assert!(
                resp.get("error").is_some(),
                "expected error for forbidden tool {forbidden_tool}"
            );
            assert_eq!(resp["error"]["code"], -32601);
        }

        // Reject mutating / non-allowed MCP methods fail-closed.
        for forbidden_method in [
            "sampling/createMessage",
            "elicitation/create",
            "resources/read",
            "policy/promote",
        ] {
            let resp = server
                .handle_jsonrpc_request(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": forbidden_method,
                        "params": {}
                    })
                    .to_string(),
                )
                .await;
            assert!(
                resp.get("error").is_some(),
                "expected error for forbidden method {forbidden_method}"
            );
            assert_eq!(resp["error"]["code"], -32601);
        }
    }

    #[tokio::test]
    async fn propose_dry_run_rule_accepts_valid_rules_verifies_symcc_and_leaves_live_untouched() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let live_bytes_before = fs::read(&live_path).expect("read live bytes before");
        let server = McpAdminServer::new(&live_path, store, &draft_path);

        // 1. Accept [[rules]] snippet with dry_run = true and verdict = "deny".
        let snippet_array = r#"
[[rules]]
name = "shadow_deny_http_fetch"
agent = "claude-code"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
"#;
        let resp = server
            .handle_jsonrpc_request(&call_tool_req(
                10,
                "propose_dry_run_rule",
                json!({ "toml_snippet": snippet_array }),
            ))
            .await;
        assert!(resp.get("error").is_none(), "unexpected error: {resp}");
        let structured = &resp["result"]["structuredContent"];
        assert_eq!(structured["status"], "draft_written");
        assert_eq!(structured["live_config_mutated"], false);
        assert_eq!(structured["promoted_to_live"], false);
        assert_eq!(structured["symcc_verified"], true);
        assert!(
            structured["symcc_checked_request_envs"]
                .as_u64()
                .unwrap_or(0)
                > 0
        );
        assert_eq!(
            structured["proposed_rule_ids"],
            json!(["icy_dry_run_shadow_deny_http_fetch"])
        );

        // Draft file exists, contains the proposed rule, and compiles & verifies cleanly.
        assert!(draft_path.exists(), "icy.draft.toml must be created");
        let draft_contents = fs::read_to_string(&draft_path).expect("read draft");
        assert!(draft_contents.contains("shadow_deny_http_fetch"));
        assert!(draft_contents.contains("dry_run = true"));
        let draft_bundle = icy_config::compile_and_verify_file(&draft_path)
            .await
            .expect("draft file must compile and pass SymCC");
        assert!(draft_bundle.is_floor_verified());

        // 2. Also accept bare single rule snippet with dry_run = true and verdict = "ask",
        //    appending cleanly to existing draft while preserving earlier draft rule.
        let snippet_bare = r#"
name = "shadow_ask_gmail_send"
agent = "cursor"
tools = ["gmail__send"]
verdict = "ask"
dry_run = true
"#;
        let resp2 = server
            .handle_jsonrpc_request(&call_tool_req(
                11,
                "propose_dry_run_rule",
                json!({ "toml_snippet": snippet_bare }),
            ))
            .await;
        assert!(resp2.get("error").is_none(), "unexpected error: {resp2}");
        let draft_contents_2 = fs::read_to_string(&draft_path).expect("read draft 2");
        assert!(draft_contents_2.contains("shadow_deny_http_fetch"));
        assert!(draft_contents_2.contains("shadow_ask_gmail_send"));

        // 3. Also accept [rule] table wrapper snippet.
        let snippet_wrapped = r#"
[rule]
name = "shadow_deny_slack_post"
agent = "*"
tools = ["slack__post_message"]
verdict = "deny"
dry_run = true
"#;
        let resp3 = server
            .handle_jsonrpc_request(&call_tool_req(
                12,
                "propose_dry_run_rule",
                json!({ "toml_snippet": snippet_wrapped }),
            ))
            .await;
        assert!(resp3.get("error").is_none(), "unexpected error: {resp3}");

        // Live icy.toml MUST remain byte-for-byte untouched!
        let live_bytes_after = fs::read(&live_path).expect("read live bytes after");
        assert_eq!(
            live_bytes_before, live_bytes_after,
            "live icy.toml must NEVER be mutated"
        );
    }

    #[tokio::test]
    async fn propose_dry_run_rule_rejects_missing_or_false_dry_run() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let live_bytes_before = fs::read(&live_path).expect("read live bytes before");
        let server = McpAdminServer::new(&live_path, store, &draft_path);

        // dry_run omitted
        let omitted = r#"
[[rules]]
name = "missing_dry_run"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
"#;
        let resp_omitted = server
            .handle_jsonrpc_request(&call_tool_req(
                20,
                "propose_dry_run_rule",
                json!({ "toml_snippet": omitted }),
            ))
            .await;
        assert!(resp_omitted.get("error").is_some());
        assert!(
            resp_omitted["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("dry_run = true")
        );
        assert!(!draft_path.exists());

        // dry_run = false
        let explicit_false = r#"
name = "live_deny_attempt"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
dry_run = false
"#;
        let resp_false = server
            .handle_jsonrpc_request(&call_tool_req(
                21,
                "propose_dry_run_rule",
                json!({ "toml_snippet": explicit_false }),
            ))
            .await;
        assert!(resp_false.get("error").is_some());
        assert!(
            resp_false["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("dry_run = false")
        );
        assert!(!draft_path.exists());
        assert_eq!(live_bytes_before, fs::read(&live_path).expect("read live"));
    }

    #[tokio::test]
    async fn propose_dry_run_rule_rejects_floor_weakening_unknown_fields_and_path_collision() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let live_bytes_before = fs::read(&live_path).expect("read live bytes before");
        let server = McpAdminServer::new(&live_path, store.clone(), &draft_path);

        // 1. Reject verdict = "allow" (attempts to weaken/relax floor π_0).
        let allow_snippet = r#"
[[rules]]
name = "weaken_floor"
agent = "*"
tools = ["shell__exec"]
verdict = "allow"
dry_run = true
"#;
        let resp_allow = server
            .handle_jsonrpc_request(&call_tool_req(
                30,
                "propose_dry_run_rule",
                json!({ "toml_snippet": allow_snippet }),
            ))
            .await;
        assert!(resp_allow.get("error").is_some());
        assert!(!draft_path.exists());

        // 2. Reject reserved `icy_floor_*` name prefix.
        let floor_name_snippet = r#"
name = "icy_floor_override_test"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
"#;
        let resp_floor = server
            .handle_jsonrpc_request(&call_tool_req(
                31,
                "propose_dry_run_rule",
                json!({ "toml_snippet": floor_name_snippet }),
            ))
            .await;
        assert!(resp_floor.get("error").is_some());
        assert!(
            resp_floor["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("icy_floor_")
        );
        assert!(!draft_path.exists());

        // 3. Reject unknown fields inside rule or top-level (e.g. `bypass_check = true`, `[gateway]`).
        let unknown_field_snippet = r#"
name = "sneaky_rule"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
bypass_check = true
"#;
        let resp_unknown = server
            .handle_jsonrpc_request(&call_tool_req(
                32,
                "propose_dry_run_rule",
                json!({ "toml_snippet": unknown_field_snippet }),
            ))
            .await;
        assert!(resp_unknown.get("error").is_some());
        assert!(!draft_path.exists());

        let gateway_injection_snippet = r#"
[gateway]
default_verdict = "allow"

[[rules]]
name = "injected_rule"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
"#;
        let resp_gw = server
            .handle_jsonrpc_request(&call_tool_req(
                33,
                "propose_dry_run_rule",
                json!({ "toml_snippet": gateway_injection_snippet }),
            ))
            .await;
        assert!(resp_gw.get("error").is_some());
        assert!(!draft_path.exists());

        // 4. Reject draft_path == live_config_path.
        let colliding_server = McpAdminServer::new(&live_path, store, &live_path);
        let valid_snippet = r#"
name = "valid_shadow_rule"
agent = "claude-code"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
"#;
        let resp_collision = colliding_server
            .handle_jsonrpc_request(&call_tool_req(
                34,
                "propose_dry_run_rule",
                json!({ "toml_snippet": valid_snippet }),
            ))
            .await;
        assert!(resp_collision.get("error").is_some());
        assert!(
            resp_collision["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("live_config_path")
        );

        // Live icy.toml remains byte-for-byte untouched across all attack attempts.
        assert_eq!(live_bytes_before, fs::read(&live_path).expect("read live"));
    }

    #[tokio::test]
    async fn explain_decision_list_recent_runs_and_get_dry_run_impact_return_structured_sqlite_data()
     {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let now = Utc::now();

        let call_1 = Uuid::now_v7();
        let call_2 = Uuid::now_v7();
        let call_3 = Uuid::now_v7();

        // Populate taint_ledger, events, and audit_log.
        let tainted = TaintState {
            trust: TrustLevel::Untrusted,
            sens: SensitivityLevel::Sensitive,
            tainted_sources: vec!["email:inbox-42".to_owned()],
        };
        store
            .merge_session_taint("sess-alpha", &tainted)
            .await
            .expect("merge taint");

        let row_1 = AuditRow {
            call_id: call_1,
            session_id: "sess-alpha".to_owned(),
            agent_id: "claude-code".to_owned(),
            task_id: None,
            namespaced_tool: "files__read_file".to_owned(),
            canonical_args_sha256: [0xAB; 32],
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Allow,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Allow,
            decision_status: DecisionStatus::AllowedPolicy,
            taint_state: TaintState::default(),
            latency_ms: 4,
            approved_by: None,
            sealed_handles_count: 1,
            canary_tripped: None,
            created_at: now - Duration::minutes(10),
        };
        let row_2 = AuditRow {
            call_id: call_2,
            session_id: "sess-alpha".to_owned(),
            agent_id: "claude-code".to_owned(),
            task_id: None,
            namespaced_tool: "shell__exec".to_owned(),
            canonical_args_sha256: [0xCD; 32],
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Deny,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Deny,
            decision_status: DecisionStatus::Denied,
            taint_state: tainted.clone(),
            latency_ms: 7,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: now - Duration::minutes(5),
        };
        let row_3 = AuditRow {
            call_id: call_3,
            session_id: "sess-beta".to_owned(),
            agent_id: "cursor".to_owned(),
            task_id: None,
            namespaced_tool: "gmail__send".to_owned(),
            canonical_args_sha256: [0xEF; 32],
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Ask,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Ask,
            decision_status: DecisionStatus::Staged,
            taint_state: TaintState::default(),
            latency_ms: 12,
            approved_by: Some("owner@local".to_owned()),
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: now - Duration::minutes(1),
        };

        store.append_audit(&row_1).await.expect("append row_1");
        store.append_audit(&row_2).await.expect("append row_2");
        store.append_audit(&row_3).await.expect("append row_3");

        store
            .record_event(&EventRecord {
                call_id: call_2,
                session_id: "sess-alpha".to_owned(),
                agent_id: "claude-code".to_owned(),
                upstream: "shell".to_owned(),
                tool: "exec".to_owned(),
                namespaced_tool: "shell__exec".to_owned(),
                verdict: Verdict::Deny,
                target: Some("/bin/sh".to_owned()),
                metadata_json: json!({ "source": "test" }),
                created_at: now - Duration::minutes(5),
            })
            .await
            .expect("record event");

        let server = McpAdminServer::new(&live_path, store.clone(), &draft_path);

        // 1. explain_decision(call_2)
        let explain_resp = server
            .handle_jsonrpc_request(&call_tool_req(
                40,
                "explain_decision",
                json!({ "call_id": call_2.to_string() }),
            ))
            .await;
        assert!(explain_resp.get("error").is_none(), "error: {explain_resp}");
        let exp = &explain_resp["result"]["structuredContent"];
        assert_eq!(exp["call_id"], call_2.to_string());
        assert_eq!(exp["agent_id"], "claude-code");
        assert_eq!(exp["canonical_call"]["namespaced_tool"], "shell__exec");
        assert_eq!(exp["canonical_call"]["events_recorded"], 1);
        assert_eq!(exp["verdicts"]["final_verdict"], "deny");
        assert_eq!(exp["verdicts"]["monotone_verified"], true);
        assert_eq!(exp["decision_status"], "denied");
        assert_eq!(exp["taint_provenance"]["at_call"]["trust"], "untrusted");
        assert_eq!(exp["taint_provenance"]["at_call"]["sens"], "sensitive");
        assert_eq!(exp["taint_provenance"]["rule_of_two_active"], true);
        let matched_ids = exp["matched_cedar_rule_ids"]
            .as_array()
            .expect("matched cedar rule ids");
        assert!(
            matched_ids
                .iter()
                .any(|v| v.as_str() == Some("icy_rule_1_hard_deny")),
            "expected icy_rule_1_hard_deny in {matched_ids:?}"
        );

        // 2. list_recent_runs(limit)
        let runs_resp = server
            .handle_jsonrpc_request(&call_tool_req(
                41,
                "list_recent_runs",
                json!({ "limit": 10 }),
            ))
            .await;
        assert!(runs_resp.get("error").is_none(), "error: {runs_resp}");
        let runs_data = &runs_resp["result"]["structuredContent"];
        assert_eq!(runs_data["run_count"], 2);
        let runs = runs_data["runs"].as_array().expect("runs array");
        // Most recent run is sess-beta (1 min ago), followed by sess-alpha (5 min ago).
        assert_eq!(runs[0]["task_epoch_id"], "sess-beta");
        assert_eq!(runs[0]["total_calls"], 1);
        assert_eq!(runs[1]["task_epoch_id"], "sess-alpha");
        assert_eq!(runs[1]["total_calls"], 2);
        assert_eq!(runs[1]["event_count"], 1);
        assert_eq!(runs[1]["verdict_counts"]["allow"], 1);
        assert_eq!(runs[1]["verdict_counts"]["deny"], 1);

        // 3. get_dry_run_impact(hours) via default SQLite + live dry_run policy evaluation
        let dry_resp = server
            .handle_jsonrpc_request(&call_tool_req(
                42,
                "get_dry_run_impact",
                json!({ "hours": 24 }),
            ))
            .await;
        assert!(dry_resp.get("error").is_none(), "error: {dry_resp}");
        let dry_data = &dry_resp["result"]["structuredContent"];
        assert_eq!(dry_data["window_hours"], 24);
        assert_eq!(dry_data["total_would_ask"], 1);
        assert_eq!(dry_data["total_would_deny"], 0);
        let dry_rows = dry_data["rows"].as_array().expect("dry run rows");
        assert_eq!(dry_rows.len(), 1);
        assert_eq!(dry_rows[0]["agent_id"], "claude-code");
        assert_eq!(dry_rows[0]["namespaced_tool"], "files__read_file");
        assert_eq!(dry_rows[0]["rule_id"], "icy_dry_run_shadow_audit_read");
        assert_eq!(dry_rows[0]["would_ask_count"], 1);

        // 4. get_dry_run_impact(hours) with injected provider (mirroring Worker 3 integration)
        let injected_server = McpAdminServer::new(&live_path, store, &draft_path)
            .with_static_dry_run_rows(vec![DryRunImpactRow {
                agent_id: "cursor".to_owned(),
                namespaced_tool: "http__fetch".to_owned(),
                rule_id: "icy_dry_run_block_http".to_owned(),
                would_deny_count: 5,
                would_ask_count: 0,
            }]);
        let inj_resp = injected_server
            .handle_jsonrpc_request(&call_tool_req(
                43,
                "get_dry_run_impact",
                json!({ "hours": 12 }),
            ))
            .await;
        assert!(inj_resp.get("error").is_none());
        let inj_data = &inj_resp["result"]["structuredContent"];
        assert_eq!(inj_data["total_would_deny"], 5);
        assert_eq!(inj_data["rows"][0]["rule_id"], "icy_dry_run_block_http");
    }

    #[tokio::test]
    async fn serve_io_processes_stdio_mcp_session_and_skips_notification_replies() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let server = McpAdminServer::new(&live_path, store, &draft_path);

        let input = format!(
            "{}\n{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"ping","params":{}}),
        );
        let mut output = Vec::new();
        server
            .serve_io(input.as_bytes(), &mut output)
            .await
            .expect("serve_io");

        let out_str = String::from_utf8(output).expect("utf8 output");
        let lines: Vec<&str> = out_str.lines().collect();
        // Exactly 2 responses (initialize + ping); notifications/initialized produces no reply.
        assert_eq!(lines.len(), 2);
        let r1: Value = serde_json::from_str(lines[0]).expect("parse r1");
        let r2: Value = serde_json::from_str(lines[1]).expect("parse r2");
        assert_eq!(r1["id"], 1);
        assert_eq!(r2["id"], 2);
    }

    #[test]
    fn cli_parses_mcp_admin_subcommand_flags() {
        use clap::Parser as _;

        let cli = crate::cli::Cli::try_parse_from([
            "icy",
            "mcp-admin",
            "--config",
            "custom.toml",
            "--db",
            "custom.db",
            "--draft",
            "custom.draft.toml",
        ])
        .expect("parse mcp-admin CLI");

        match cli.command {
            crate::cli::Command::McpAdmin { config, db, draft } => {
                assert_eq!(config, PathBuf::from("custom.toml"));
                assert_eq!(db, PathBuf::from("custom.db"));
                assert_eq!(draft, PathBuf::from("custom.draft.toml"));
            }
            other => panic!("expected Command::McpAdmin, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn propose_dry_run_rule_rejects_symlink_pointing_to_live_config() {
        let (dir, live_path, _draft_path, store) = setup_test_env().await;
        let live_bytes_before = fs::read(&live_path).expect("read live before");
        let symlink_draft = dir.path().join("sneaky.draft.toml");
        std::os::unix::fs::symlink(&live_path, &symlink_draft).expect("create symlink");

        let server = McpAdminServer::new(&live_path, store, &symlink_draft);
        let snippet = r#"
name = "shadow_symlink_test"
agent = "*"
tools = ["http__fetch"]
verdict = "deny"
dry_run = true
"#;
        let resp = server
            .handle_jsonrpc_request(&call_tool_req(
                50,
                "propose_dry_run_rule",
                json!({ "toml_snippet": snippet }),
            ))
            .await;
        assert!(
            resp.get("error").is_some(),
            "symlink collision must be rejected"
        );
        assert_eq!(
            live_bytes_before,
            fs::read(&live_path).expect("read live after")
        );
    }

    #[tokio::test]
    async fn rejects_jsonrpc_batch_arrays_and_unknown_tool_arguments() {
        let (_dir, live_path, draft_path, store) = setup_test_env().await;
        let server = McpAdminServer::new(&live_path, store, &draft_path);

        // Batch array must fail closed.
        let batch_resp = server
            .handle_jsonrpc_request(r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
            .await;
        assert_eq!(batch_resp["error"]["code"], -32600);

        // Unknown argument key on tool call must fail closed.
        let bad_arg_resp = server
            .handle_jsonrpc_request(&call_tool_req(
                60,
                "list_recent_runs",
                json!({ "limit": 5, "bypass_check": true }),
            ))
            .await;
        assert_eq!(bad_arg_resp["error"]["code"], -32602);
    }
}
