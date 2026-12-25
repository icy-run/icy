//! MCP upstream manager supporting both `stdio` child processes and remote `http` servers.
//!
//! Security invariants:
//! - Every discovered tool is namespaced as `{upstream}__{tool}`.
//! - Every tool's canonical sorted-key schema SHA-256 hash is pinned into BOTH
//!   [`icy_canon::ToolPinRegistry`] (via [`Ring0Canonicalizer`]) and
//!   [`icy_store_sqlite::SqliteStore::verify_or_register_tool_pin`] on connect and verification.
//! - Any v1→v2 schema/description mutation (rug pull) NEVER overwrites an existing pin and
//!   causes fail-closed `Verdict::Deny` until an operator explicitly authorizes a pin refresh.
//! - Every `stdio` child server is confined before `execve` via [`icy_sandbox::apply_pre_exec`]
//!   with a deny-by-default [`icy_sandbox::SandboxProfile`] derived from `allowed_roots`.
//! - External `http` upstreams ALWAYS route through [`icy_canon::build_safe_http_client`] with
//!   full SSRF/PSL/IP-pinning checks and never follow a redirect. Only explicit
//!   loopback literals (`127.0.0.1` / `[::1]`)
//!   declared in `icy.toml` (e.g. local MCP sidecars) use a redirect-disabled loopback client.

mod stdio;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use icy_canon::{
    CanonError, FsConfinement, Ring0Canonicalizer, ToolDefinition, UrlGuard,
    build_safe_http_client, hex_encode_32,
};
use icy_config::{IcyConfig, UpstreamConfig, UpstreamTransport};
use icy_store_sqlite::{PinStatus, SqliteStore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock as AsyncRwLock;
use url::{Host, Url};

use crate::error::{LocalError, LocalResult};
use crate::upstream::stdio::StdioUpstreamClient;

/// Default per-request timeout when communicating with upstream MCP servers.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// A redirect would send the call again to an address the owner never set up, with any secret
/// filled into its arguments. The owner puts the final address in `icy.toml` instead.
const MAX_EXTERNAL_REDIRECTS: usize = 0;
/// Most bytes buffered from one upstream reply. `[loop_brake].max_response_bytes` is the tighter,
/// configurable ceiling on what an agent receives.
pub(crate) const MAX_RESPONSE_BYTES: usize = icy_config::MAX_UPSTREAM_RESPONSE_BYTES as usize;

/// Recorded v1→v2 MCP tool schema rug pull detected against a persisted/registered pin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RugPullRecord {
    /// Namespaced tool identifier (`upstream__tool`).
    pub namespaced_tool: String,
    /// Expected pinned SHA-256 digest (v1).
    pub expected_sha256: [u8; 32],
    /// Mutated digest observed from upstream (v2).
    pub actual_sha256: [u8; 32],
    /// UTC timestamp when the mismatch was observed.
    pub detected_at: DateTime<Utc>,
}

/// Discovered tool entry tracked by [`UpstreamManager`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredTool {
    /// Latest tool definition observed from the upstream server.
    pub definition: ToolDefinition,
    /// Currently pinned SHA-256 digest (v1 — never overwritten on rug pull).
    pub pinned_sha256: [u8; 32],
    /// Present if a v1→v2 rug pull has been detected for this tool.
    pub rug_pull: Option<RugPullRecord>,
}

impl DiscoveredTool {
    /// Returns the canonical namespaced identifier `{upstream}__{tool}`.
    #[must_use]
    pub fn namespaced_tool(&self) -> String {
        self.definition.namespaced_tool()
    }
}

/// MCP `tools/list` entry returned by `icy-local` to downstream MCP clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpListedTool {
    /// Namespaced tool name (`{upstream}__{tool}`).
    pub name: String,
    /// Tool description from the pinned schema.
    pub description: String,
    /// JSON Schema describing expected tool arguments.
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Summary returned by [`UpstreamManager::verify_all_pins`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinSyncReport {
    /// Number of newly pinned tools.
    pub newly_pinned: usize,
    /// Number of tools matching existing pins.
    pub matched: usize,
    /// Rug pulls detected during verification (never overwritten).
    pub rug_pulls: Vec<RugPullRecord>,
}

/// Summary returned by [`UpstreamManager::refresh_all_pins`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinRefreshReport {
    /// Number of tool pins explicitly refreshed/rotated.
    pub refreshed: usize,
    /// Namespaced tool -> lowercase hex SHA-256 digest after refresh.
    pub digests: BTreeMap<String, String>,
}

#[derive(Debug)]
struct HttpUpstreamClient {
    upstream: String,
    endpoint_url: String,
    client: reqwest::Client,
    session_id: AsyncRwLock<Option<String>>,
    next_id: AtomicI64,
    timeout: Duration,
}

impl HttpUpstreamClient {
    async fn connect(
        upstream: &str,
        raw_url: &str,
        url_guard: &Arc<UrlGuard>,
        timeout: Duration,
    ) -> LocalResult<Self> {
        let client = build_upstream_http_client(upstream, raw_url, url_guard, timeout).await?;
        let http_client = Self {
            upstream: upstream.to_owned(),
            endpoint_url: raw_url.to_owned(),
            client,
            session_id: AsyncRwLock::new(None),
            next_id: AtomicI64::new(1),
            timeout,
        };
        http_client.initialize().await?;
        Ok(http_client)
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
        let mut req = self
            .client
            .post(&self.endpoint_url)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ACCEPT, "application/json, text/event-stream")
            .timeout(self.timeout)
            .json(&payload);

        if let Some(sid) = self.session_id.read().await.as_deref() {
            req = req.header("Mcp-Session-Id", sid);
        }

        let resp = req.send().await.map_err(|e| LocalError::Upstream {
            upstream: self.upstream.clone(),
            message: format!("HTTP notification '{method}' failed: {e}"),
        })?;
        if !resp.status().is_success() {
            return Err(LocalError::Upstream {
                upstream: self.upstream.clone(),
                message: format!(
                    "HTTP notification '{method}' returned status {}",
                    resp.status()
                ),
            });
        }
        Ok(())
    }

    async fn send_request(&self, method: &str, params: Value) -> LocalResult<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let mut req = self
            .client
            .post(&self.endpoint_url)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::ACCEPT, "application/json, text/event-stream")
            .timeout(self.timeout)
            .json(&payload);

        if let Some(sid) = self.session_id.read().await.as_deref() {
            req = req.header("Mcp-Session-Id", sid);
        }

        let mut resp = req.send().await.map_err(|e| {
            let upstream = self.upstream.clone();
            let message = format!("HTTP request '{method}' failed: {e}");
            // No connection means nothing was sent.
            if e.is_connect() {
                LocalError::UpstreamRejected { upstream, message }
            } else {
                LocalError::Upstream { upstream, message }
            }
        })?;

        if let Some(sid_hdr) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            && !sid_hdr.trim().is_empty()
        {
            *self.session_id.write().await = Some(sid_hdr.to_owned());
        }

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Read in chunks and stop at the ceiling, whatever Content-Length claims.
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| LocalError::Upstream {
            upstream: self.upstream.clone(),
            message: format!("failed to read HTTP response body for '{method}': {e}"),
        })? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(LocalError::Upstream {
                    upstream: self.upstream.clone(),
                    message: format!("response to '{method}' is over {MAX_RESPONSE_BYTES} bytes"),
                });
            }
            body.extend_from_slice(&chunk);
        }
        let body_text = String::from_utf8_lossy(&body).into_owned();

        if !status.is_success() {
            return Err(LocalError::Upstream {
                upstream: self.upstream.clone(),
                message: format!("HTTP upstream returned {status} for '{method}': {body_text}"),
            });
        }

        let parsed: Value = if content_type.contains("text/event-stream") {
            parse_sse_jsonrpc_response(&self.upstream, &body_text, id)?
        } else {
            serde_json::from_str(&body_text).map_err(|e| LocalError::Upstream {
                upstream: self.upstream.clone(),
                message: format!("invalid JSON-RPC response from HTTP upstream: {e}"),
            })?
        };

        if parsed.get("id").and_then(Value::as_i64) != Some(id) {
            return Err(LocalError::Upstream {
                upstream: self.upstream.clone(),
                message: format!("mismatched JSON-RPC response id for '{method}'"),
            });
        }

        extract_jsonrpc_result(&self.upstream, method, parsed)
    }
}

/// Returns `true` ONLY when `raw_url` explicitly addresses a canonical literal loopback host
/// (`127.0.0.1` or `[::1]`) in the raw authority with no userinfo, backslashes, or obfuscated
/// IP representations (`127.1`, `2130706433`, `0x7f000001`, etc.).
pub(crate) fn is_explicit_loopback_upstream_url(raw_url: &str) -> LocalResult<bool> {
    if raw_url.is_empty()
        || raw_url.contains('\\')
        || raw_url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(LocalError::Gateway(format!(
            "upstream URL contains illegal characters: '{raw_url}'"
        )));
    }
    let Some((_, rest)) = raw_url.split_once("://") else {
        return Err(LocalError::Gateway(format!(
            "upstream URL missing scheme: '{raw_url}'"
        )));
    };
    let raw_authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if raw_authority.is_empty() || raw_authority.contains('@') {
        return Err(LocalError::Gateway(
            "upstream URL has empty authority or forbidden userinfo".to_owned(),
        ));
    }

    let parsed = Url::parse(raw_url)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(LocalError::Gateway(format!(
            "upstream URL must use http:// or https://, got '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(LocalError::Gateway(
            "upstream URL must not contain userinfo".to_owned(),
        ));
    }

    let raw_host = if raw_authority.starts_with('[') {
        raw_authority
            .find(']')
            .map(|end| &raw_authority[..=end])
            .unwrap_or("")
    } else {
        raw_authority
            .split_once(':')
            .map_or(raw_authority, |(h, _)| h)
    };

    Ok(match parsed.host() {
        Some(Host::Ipv4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST && raw_host == "127.0.0.1",
        Some(Host::Ipv6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST && raw_host == "[::1]",
        _ => false,
    })
}

async fn build_upstream_http_client(
    upstream: &str,
    raw_url: &str,
    url_guard: &Arc<UrlGuard>,
    timeout: Duration,
) -> LocalResult<reqwest::Client> {
    if is_explicit_loopback_upstream_url(raw_url)? {
        tracing::debug!(
            upstream,
            url = raw_url,
            "configuring redirect-disabled loopback HTTP client for local MCP upstream"
        );
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()?;
        return Ok(client);
    }

    // External HTTP MCP upstream: strictly enforce Ring-0 URL normalization, Mozilla PSL,
    // connect-time IP/CIDR filtering and IP pinning. Redirects are refused.
    let _canonical = url_guard.validate_and_resolve(raw_url).await?;
    let client = build_safe_http_client(Arc::clone(url_guard), MAX_EXTERNAL_REDIRECTS)?;
    Ok(client)
}

#[derive(Debug)]
enum UpstreamClient {
    Stdio(Box<StdioUpstreamClient>),
    Http(HttpUpstreamClient),
}

impl UpstreamClient {
    async fn list_tools(&self, upstream: &str) -> LocalResult<Vec<ToolDefinition>> {
        let result = match self {
            Self::Stdio(c) => c.send_request("tools/list", json!({})).await?,
            Self::Http(c) => c.send_request("tools/list", json!({})).await?,
        };
        parse_tools_list(upstream, &result)
    }

    async fn call_tool(&self, tool: &str, arguments: Value) -> LocalResult<Value> {
        let params = json!({
            "name": tool,
            "arguments": arguments,
        });
        match self {
            Self::Stdio(c) => c.send_request("tools/call", params).await,
            Self::Http(c) => c.send_request("tools/call", params).await,
        }
    }
}

#[derive(Debug)]
struct UpstreamEndpoint {
    transport: UpstreamTransport,
    client: UpstreamClient,
    fs_confinement: Option<FsConfinement>,
}

/// Manages all configured `stdio` and `http` MCP upstreams, tool namespacing (`{upstream}__{tool}`),
/// and dual SHA-256 schema pinning (`ToolPinRegistry` + `SqliteStore`).
#[derive(Debug)]
pub struct UpstreamManager {
    endpoints: BTreeMap<String, Arc<UpstreamEndpoint>>,
    tools: RwLock<BTreeMap<String, DiscoveredTool>>,
}

impl UpstreamManager {
    /// Connects to every configured upstream in `config`, performs the MCP `initialize` handshake,
    /// discovers tools via `tools/list`, and pins every tool's canonical schema SHA-256 into BOTH
    /// `store` and `canon`.
    ///
    /// If any tool mismatches an existing SQLite pin (v1→v2 rug pull), it is marked rug-pulled
    /// rather than overwriting the pin so subsequent `tools/call` requests fail closed to `Deny`.
    pub async fn connect_all(
        config: &IcyConfig,
        url_guard: Arc<UrlGuard>,
        store: &SqliteStore,
        canon: &Ring0Canonicalizer,
        timeout: Duration,
    ) -> LocalResult<(Self, PinSyncReport)> {
        let mut endpoints = BTreeMap::new();

        for (name, upstream_cfg) in &config.upstreams {
            let endpoint = connect_single_upstream(name, upstream_cfg, &url_guard, timeout).await?;
            endpoints.insert(name.clone(), Arc::new(endpoint));
        }

        let manager = Self {
            endpoints,
            tools: RwLock::new(BTreeMap::new()),
        };

        let report = manager.verify_all_pins(store, canon).await?;
        Ok((manager, report))
    }

    /// Creates an empty [`UpstreamManager`] (useful when no upstreams are configured).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            endpoints: BTreeMap::new(),
            tools: RwLock::new(BTreeMap::new()),
        }
    }

    /// Returns the number of connected MCP upstreams.
    #[must_use]
    pub fn upstream_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Returns the transport type of a configured upstream, if present.
    #[must_use]
    pub fn upstream_transport(&self, upstream: &str) -> Option<UpstreamTransport> {
        self.endpoints.get(upstream).map(|e| e.transport)
    }

    /// Returns the per-upstream [`FsConfinement`] built from `allowed_roots`, if configured.
    #[must_use]
    pub fn upstream_fs_confinement(&self, upstream: &str) -> Option<&FsConfinement> {
        self.endpoints
            .get(upstream)
            .and_then(|e| e.fs_confinement.as_ref())
    }

    /// Returns the currently discovered metadata for `namespaced_tool` (`{upstream}__{tool}`).
    #[must_use]
    pub fn get_tool(&self, namespaced_tool: &str) -> Option<DiscoveredTool> {
        self.tools
            .read()
            .ok()
            .and_then(|guard| guard.get(namespaced_tool).cloned())
    }

    /// Returns all currently known non-rug-pulled tools formatted for MCP `tools/list`.
    #[must_use]
    pub fn list_pinned_tools(&self) -> Vec<McpListedTool> {
        let Ok(guard) = self.tools.read() else {
            return Vec::new();
        };
        guard
            .values()
            .filter(|entry| entry.rug_pull.is_none())
            .map(|entry| McpListedTool {
                name: entry.namespaced_tool(),
                description: entry.definition.description.clone(),
                input_schema: entry.definition.input_schema.clone(),
            })
            .collect()
    }

    /// Re-queries `tools/list` on every connected upstream and verifies every tool's canonical
    /// schema SHA-256 against BOTH `store` (`verify_or_register_tool_pin`) and `canon`
    /// (`ToolPinRegistry`), NEVER overwriting existing pins on mismatch.
    pub async fn verify_all_pins(
        &self,
        store: &SqliteStore,
        canon: &Ring0Canonicalizer,
    ) -> LocalResult<PinSyncReport> {
        let mut report = PinSyncReport::default();
        let now = Utc::now();

        for (upstream_name, endpoint) in &self.endpoints {
            let discovered_defs = endpoint.client.list_tools(upstream_name).await?;
            for def in discovered_defs {
                let namespaced = def.namespaced_tool();
                let (canonical_json, actual_sha256) = def.canonical_pin_digest()?;

                let store_status = store
                    .verify_or_register_tool_pin(
                        &def.upstream,
                        &def.name,
                        &namespaced,
                        actual_sha256,
                        &canonical_json,
                    )
                    .await?;

                match store_status {
                    PinStatus::NewlyPinned => match canon.register_tool_pin(def.clone(), now) {
                        Ok(_) => {
                            report.newly_pinned += 1;
                            self.upsert_tool(DiscoveredTool {
                                definition: def,
                                pinned_sha256: actual_sha256,
                                rug_pull: None,
                            })?;
                        }
                        Err(CanonError::ToolSchemaRugPull { .. }) => {
                            let prev_sha = self
                                .get_tool(&namespaced)
                                .map(|t| t.pinned_sha256)
                                .unwrap_or([0u8; 32]);
                            let rp = RugPullRecord {
                                namespaced_tool: namespaced.clone(),
                                expected_sha256: prev_sha,
                                actual_sha256,
                                detected_at: now,
                            };
                            report.rug_pulls.push(rp.clone());
                            self.upsert_tool(DiscoveredTool {
                                definition: def,
                                pinned_sha256: prev_sha,
                                rug_pull: Some(rp),
                            })?;
                        }
                        Err(err) => return Err(LocalError::Canon(err)),
                    },
                    PinStatus::Matched => match canon.register_tool_pin(def.clone(), now) {
                        Ok(_) => {
                            report.matched += 1;
                            self.upsert_tool(DiscoveredTool {
                                definition: def,
                                pinned_sha256: actual_sha256,
                                rug_pull: None,
                            })?;
                        }
                        Err(CanonError::ToolSchemaRugPull { .. }) => {
                            let prev_sha = self
                                .get_tool(&namespaced)
                                .map(|t| t.pinned_sha256)
                                .unwrap_or([0u8; 32]);
                            let rp = RugPullRecord {
                                namespaced_tool: namespaced.clone(),
                                expected_sha256: prev_sha,
                                actual_sha256,
                                detected_at: now,
                            };
                            report.rug_pulls.push(rp.clone());
                            self.upsert_tool(DiscoveredTool {
                                definition: def,
                                pinned_sha256: prev_sha,
                                rug_pull: Some(rp),
                            })?;
                        }
                        Err(err) => return Err(LocalError::Canon(err)),
                    },
                    PinStatus::Mismatch { expected, actual } => {
                        // Ensure Ring-0 registry still holds the original pinned v1 schema when
                        // available from SQLite so canonicalize_call emits PinVerification::RugPull.
                        if let Some(stored_pin) = store.get_tool_pin(&namespaced).await?
                            && let Ok(v1_def) = parse_stored_pin_definition(&stored_pin.schema_json)
                        {
                            let _ = canon.register_tool_pin(v1_def, stored_pin.pinned_at);
                        }
                        let rp = RugPullRecord {
                            namespaced_tool: namespaced.clone(),
                            expected_sha256: expected,
                            actual_sha256: actual,
                            detected_at: now,
                        };
                        tracing::warn!(
                            tool = %namespaced,
                            expected = %hex_encode_32(&expected),
                            actual = %hex_encode_32(&actual),
                            "MCP tool schema v1->v2 rug pull detected; failing closed to Deny"
                        );
                        report.rug_pulls.push(rp.clone());
                        self.upsert_tool(DiscoveredTool {
                            definition: def,
                            pinned_sha256: expected,
                            rug_pull: Some(rp),
                        })?;
                    }
                }
            }
        }

        Ok(report)
    }

    /// Operator-authorized pin rotation (`icy pin refresh` / `POST /admin/pins/refresh`).
    ///
    /// Re-queries `tools/list` on every upstream and explicitly refreshes pins in BOTH
    /// `SqliteStore::refresh_tool_pin` and `Ring0Canonicalizer::refresh_tool_pin`.
    pub async fn refresh_all_pins(
        &self,
        store: &SqliteStore,
        canon: &Ring0Canonicalizer,
    ) -> LocalResult<PinRefreshReport> {
        let mut report = PinRefreshReport::default();
        let now = Utc::now();

        for (upstream_name, endpoint) in &self.endpoints {
            let discovered_defs = endpoint.client.list_tools(upstream_name).await?;
            for def in discovered_defs {
                let namespaced = def.namespaced_tool();
                let (canonical_json, sha256) = def.canonical_pin_digest()?;

                store
                    .refresh_tool_pin(
                        &def.upstream,
                        &def.name,
                        &namespaced,
                        sha256,
                        &canonical_json,
                    )
                    .await?;
                let pin = canon.refresh_tool_pin(def.clone(), now)?;
                self.upsert_tool(DiscoveredTool {
                    definition: def,
                    pinned_sha256: sha256,
                    rug_pull: None,
                })?;

                report.refreshed += 1;
                report.digests.insert(namespaced, pin.sha256_hex());
            }
        }

        Ok(report)
    }

    /// Ends every local (stdio) tool server and what it started. Remote (HTTP) servers run
    /// elsewhere, so icy can only stop sending them calls. Returns the names it stopped.
    pub async fn stop_local_servers(&self) -> LocalResult<Vec<String>> {
        let mut stopped = Vec::new();
        let mut first_error = None;
        for (name, endpoint) in &self.endpoints {
            if let UpstreamClient::Stdio(client) = &endpoint.client {
                match client.stop().await {
                    Ok(true) => stopped.push(name.clone()),
                    Ok(false) => {}
                    // Keep going: one server that won't stop must not save the rest.
                    Err(err) => first_error = first_error.or(Some(err)),
                }
            }
        }
        first_error.map_or(Ok(stopped), Err)
    }

    /// Starts every local tool server that [`Self::stop_local_servers`] ended.
    pub async fn restart_local_servers(&self) -> LocalResult<usize> {
        let mut restarted = 0;
        for endpoint in self.endpoints.values() {
            if let UpstreamClient::Stdio(client) = &endpoint.client
                && client.restart().await?
            {
                restarted += 1;
            }
        }
        Ok(restarted)
    }

    /// Forwards an already-authorized `tools/call` invocation to `upstream`.
    pub async fn call_tool(
        &self,
        upstream: &str,
        tool: &str,
        arguments: Value,
    ) -> LocalResult<Value> {
        let endpoint =
            self.endpoints
                .get(upstream)
                .ok_or_else(|| LocalError::UpstreamRejected {
                    upstream: upstream.to_owned(),
                    message: format!("unknown upstream '{upstream}'"),
                })?;
        endpoint.client.call_tool(tool, arguments).await
    }

    /// Returns all currently observed [`ToolDefinition`]s for `upstream` (including tools
    /// currently flagged with a rug-pull mismatch so a canonical `PinDiffRequest` can be built).
    #[must_use]
    pub fn discovered_tools_for_upstream(&self, upstream: &str) -> Vec<ToolDefinition> {
        let Ok(guard) = self.tools.read() else {
            return Vec::new();
        };
        guard
            .values()
            .filter(|entry| entry.definition.upstream == upstream)
            .map(|entry| entry.definition.clone())
            .collect()
    }

    /// Updates an upstream tool's in-memory pin after a verified remote `PinApprovalDecision`
    /// (`approved == true`), clearing any rug-pull block immediately without requiring local
    /// `icy pin refresh`.
    pub fn apply_approved_tool_pin(
        &self,
        def: ToolDefinition,
        sha256: [u8; 32],
    ) -> LocalResult<()> {
        self.upsert_tool(DiscoveredTool {
            definition: def,
            pinned_sha256: sha256,
            rug_pull: None,
        })
    }

    fn upsert_tool(&self, entry: DiscoveredTool) -> LocalResult<()> {
        let mut guard = self
            .tools
            .write()
            .map_err(|_| LocalError::Gateway("upstream tools lock poisoned".to_owned()))?;
        guard.insert(entry.namespaced_tool(), entry);
        Ok(())
    }
}

async fn connect_single_upstream(
    name: &str,
    cfg: &UpstreamConfig,
    url_guard: &Arc<UrlGuard>,
    timeout: Duration,
) -> LocalResult<UpstreamEndpoint> {
    let fs_confinement = if cfg.allowed_roots.is_empty() {
        None
    } else {
        Some(FsConfinement::new(&cfg.allowed_roots)?)
    };

    let client = match cfg.transport {
        UpstreamTransport::Stdio => {
            let cmd = cfg.command.as_deref().ok_or_else(|| LocalError::Upstream {
                upstream: name.to_owned(),
                message: "stdio upstream missing command".to_owned(),
            })?;
            UpstreamClient::Stdio(Box::new(
                StdioUpstreamClient::spawn(
                    name,
                    cmd,
                    &cfg.args,
                    &cfg.allowed_roots,
                    &cfg.env_allow,
                    timeout,
                )
                .await?,
            ))
        }
        UpstreamTransport::Http => {
            let url = cfg.url.as_deref().ok_or_else(|| LocalError::Upstream {
                upstream: name.to_owned(),
                message: "http upstream missing url".to_owned(),
            })?;
            UpstreamClient::Http(HttpUpstreamClient::connect(name, url, url_guard, timeout).await?)
        }
    };

    Ok(UpstreamEndpoint {
        transport: cfg.transport,
        client,
        fs_confinement,
    })
}

pub(crate) fn extract_jsonrpc_result(
    upstream: &str,
    method: &str,
    payload: Value,
) -> LocalResult<Value> {
    if let Some(err) = payload.get("error") {
        let upstream = upstream.to_owned();
        let message = format!("upstream JSON-RPC error for '{method}': {err}");
        // These codes mean the request was refused before it ran. Any other error, such as the
        // server's own timeout, leaves the outcome unknown.
        return Err(match err.get("code").and_then(Value::as_i64) {
            Some(-32700 | -32602..=-32600) => LocalError::UpstreamRejected { upstream, message },
            _ => LocalError::Upstream { upstream, message },
        });
    }
    payload
        .get("result")
        .cloned()
        .ok_or_else(|| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: format!("upstream JSON-RPC response for '{method}' missing 'result'"),
        })
}

fn parse_sse_jsonrpc_response(upstream: &str, body: &str, expected_id: i64) -> LocalResult<Value> {
    let mut data_buf = String::new();
    let mut last_parsed: Option<Value> = None;

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(rest.trim_start());
        } else if line.is_empty() && !data_buf.is_empty() {
            if let Ok(val) = serde_json::from_str::<Value>(&data_buf) {
                if val.get("id").and_then(Value::as_i64) == Some(expected_id) {
                    return Ok(val);
                }
                last_parsed = Some(val);
            }
            data_buf.clear();
        }
    }

    if !data_buf.is_empty()
        && let Ok(val) = serde_json::from_str::<Value>(&data_buf)
    {
        if val.get("id").and_then(Value::as_i64) == Some(expected_id) {
            return Ok(val);
        }
        last_parsed = Some(val);
    }

    last_parsed.ok_or_else(|| LocalError::Upstream {
        upstream: upstream.to_owned(),
        message: "SSE response contained no JSON-RPC payload".to_owned(),
    })
}

fn parse_tools_list(upstream: &str, result: &Value) -> LocalResult<Vec<ToolDefinition>> {
    let tools_arr = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| LocalError::Upstream {
            upstream: upstream.to_owned(),
            message: "tools/list result missing 'tools' array".to_owned(),
        })?;

    let mut defs = Vec::with_capacity(tools_arr.len());
    for entry in tools_arr {
        let name =
            entry
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| LocalError::Upstream {
                    upstream: upstream.to_owned(),
                    message: "tools/list entry missing string 'name'".to_owned(),
                })?;
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let input_schema = entry
            .get("inputSchema")
            .or_else(|| entry.get("input_schema"))
            .cloned()
            .unwrap_or_else(|| json!({ "type": "object" }));

        defs.push(ToolDefinition {
            upstream: upstream.to_owned(),
            name: name.to_owned(),
            description,
            input_schema,
        });
    }

    Ok(defs)
}

fn parse_stored_pin_definition(schema_json: &str) -> LocalResult<ToolDefinition> {
    let val: Value = serde_json::from_str(schema_json)?;
    let def: ToolDefinition = serde_json::from_value(val)?;
    Ok(def)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_loopback_check_rejects_ssrf_and_non_loopback() {
        assert!(is_explicit_loopback_upstream_url("http://127.0.0.1:9101/mcp").unwrap());
        assert!(is_explicit_loopback_upstream_url("http://[::1]:9101/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("https://mcp.example.com/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://169.254.169.254/latest").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://10.0.0.1:8080/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://localhost:9101/mcp").unwrap());
        // Obfuscated loopback IPs must NOT bypass Ring-0 UrlGuard.
        assert!(!is_explicit_loopback_upstream_url("http://127.1:9101/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://2130706433:9101/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://0x7f000001:9101/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://0177.0.0.1:9101/mcp").unwrap());
        assert!(!is_explicit_loopback_upstream_url("http://127.0.0.2:9101/mcp").unwrap());
        assert!(is_explicit_loopback_upstream_url("http://user:pass@127.0.0.1:9101/mcp").is_err());
        assert!(is_explicit_loopback_upstream_url("http://127.0.0.1\\@evil.example/mcp").is_err());
    }
}
