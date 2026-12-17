//! Connections to the real MCP servers: local child processes (stdio) and remote HTTP servers.
//!
//! Connections open lazily and reopen after a failure or a hard freeze. Child processes run in
//! a Windows Job Object or a Unix process group, so stopping one also stops anything it spawned.

use std::{collections::BTreeMap, process::Stdio, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use process_wrap::tokio::CommandWrap;
use rmcp::{
    RoleClient, ServiceExt,
    model::{CallToolRequestParams, CallToolResult, Tool},
    service::{Peer, RunningService},
    transport::{
        TokioChildProcess,
        streamable_http_client::{
            StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
        },
    },
};
use tokio::sync::Mutex;

use crate::config::UpstreamConfig;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const LIST_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_CALL_TIMEOUT: u64 = 300;

/// Environment variables every child gets: enough to find programs and a temp dir, no secrets.
#[cfg(windows)]
const BASE_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramData",
    "NUMBER_OF_PROCESSORS",
];
#[cfg(not(windows))]
const BASE_ENV: &[&str] = &["PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "TERM"];

pub struct Upstream {
    pub name: String,
    cfg: UpstreamConfig,
    conn: Mutex<Option<RunningService<RoleClient, ()>>>,
    /// The tool list from the last successful `tools/list`.
    tools: std::sync::Mutex<Option<Vec<Tool>>>,
}

impl Upstream {
    pub fn new(name: &str, cfg: UpstreamConfig) -> Self {
        Self {
            name: name.into(),
            cfg,
            conn: Mutex::new(None),
            tools: std::sync::Mutex::new(None),
        }
    }

    pub fn cfg(&self) -> &UpstreamConfig {
        &self.cfg
    }

    pub fn is_local(&self) -> bool {
        self.cfg.command.is_some()
    }

    async fn connect(&self) -> Result<RunningService<RoleClient, ()>> {
        let fut = async {
            if let Some(command) = &self.cfg.command {
                let mut cmd = tokio::process::Command::new(command);
                cmd.args(&self.cfg.args).env_clear();
                for key in BASE_ENV
                    .iter()
                    .copied()
                    .chain(self.cfg.env_allow.iter().map(String::as_str))
                {
                    if let Some(v) = std::env::var_os(key) {
                        cmd.env(key, v);
                    }
                }
                let mut wrap = CommandWrap::from(cmd);
                #[cfg(windows)]
                wrap.wrap(process_wrap::tokio::JobObject);
                #[cfg(unix)]
                wrap.wrap(process_wrap::tokio::ProcessGroup::leader());
                let (child, _) = TokioChildProcess::builder(wrap)
                    .stderr(Stdio::inherit())
                    .spawn()?;
                Ok::<_, anyhow::Error>(().serve(child).await?)
            } else {
                let url = self.cfg.url.as_deref().expect("validated: url or command");
                let mut tcfg = StreamableHttpClientTransportConfig::with_uri(url);
                if let Some(var) = &self.cfg.token_env {
                    let token = std::env::var(var)
                        .with_context(|| format!("set {var} for upstream {}", self.name))?;
                    tcfg = tcfg.auth_header(token);
                }
                Ok(
                    ().serve(StreamableHttpClientTransport::from_config(tcfg))
                        .await?,
                )
            }
        };
        tokio::time::timeout(CONNECT_TIMEOUT, fut)
            .await
            .map_err(|_| anyhow!("timed out connecting"))?
            .with_context(|| format!("can't start upstream {}", self.name))
    }

    async fn peer(&self) -> Result<Peer<RoleClient>> {
        let mut conn = self.conn.lock().await;
        if let Some(s) = conn.as_ref()
            && !s.is_closed()
        {
            return Ok(s.peer().clone());
        }
        // A new connection may be a new server (a restarted process, a newer package): forget
        // the old tool list so definitions are read again before they are trusted.
        self.forget_tools();
        let s = self.connect().await?;
        let peer = s.peer().clone();
        *conn = Some(s);
        Ok(peer)
    }

    pub async fn connected(&self) -> bool {
        self.conn
            .lock()
            .await
            .as_ref()
            .is_some_and(|s| !s.is_closed())
    }

    /// Stop the connection. For a local server this ends the process and its children.
    pub async fn stop(&self) -> bool {
        let taken = self.conn.lock().await.take();
        self.forget_tools();
        match taken {
            Some(s) => {
                let _ = s.cancel().await;
                true
            }
            None => false,
        }
    }

    fn forget_tools(&self) {
        *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub async fn list_tools(&self) -> Result<Vec<Tool>> {
        let peer = self.peer().await?;
        match tokio::time::timeout(LIST_TIMEOUT, peer.list_all_tools()).await {
            Ok(Ok(tools)) => {
                *self.tools.lock().unwrap_or_else(|e| e.into_inner()) = Some(tools.clone());
                Ok(tools)
            }
            Ok(Err(e)) => {
                self.stop().await;
                Err(e.into())
            }
            Err(_) => Err(anyhow!("timed out listing tools")),
        }
    }

    /// One tool's definition, from the last tool list (listing again if there is none yet, or
    /// if the tool isn't in it). `None` if the upstream doesn't list the tool.
    pub async fn tool(&self, name: &str) -> Result<Option<Tool>> {
        let cached = self
            .tools
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|ts| ts.iter().find(|t| t.name == name).cloned());
        if cached.is_some() {
            return Ok(cached);
        }
        Ok(self
            .list_tools()
            .await?
            .into_iter()
            .find(|t| t.name == name))
    }

    pub async fn call_tool(&self, params: CallToolRequestParams) -> Result<CallToolResult> {
        let peer = self.peer().await?;
        let limit = Duration::from_secs(self.cfg.timeout_seconds.unwrap_or(DEFAULT_CALL_TIMEOUT));
        match tokio::time::timeout(limit, peer.call_tool(params)).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(anyhow!("timed out after {}s", limit.as_secs())),
        }
    }
}

/// All upstreams, by name.
pub struct Upstreams(pub BTreeMap<String, Arc<Upstream>>);

impl Upstreams {
    pub fn from_config(cfg: &BTreeMap<String, UpstreamConfig>) -> Self {
        Self(
            cfg.iter()
                .map(|(n, c)| (n.clone(), Arc::new(Upstream::new(n, c.clone()))))
                .collect(),
        )
    }

    pub fn get(&self, name: &str) -> Option<&Arc<Upstream>> {
        self.0.get(name)
    }

    /// Start every upstream now so problems show up at startup, not on the first call.
    pub async fn warm_up(&self) {
        for u in self.0.values() {
            match u.list_tools().await {
                Ok(tools) => {
                    tracing::info!("upstream {}: {} tools", u.name, tools.len());
                    let unhinted = tools
                        .iter()
                        .filter(|t| crate::outbound::needs_answer(&u.cfg, t))
                        .count();
                    if unhinted > 0 {
                        tracing::warn!(
                            "upstream {}: {unhinted} tools don't say whether they send data out \
                             (no openWorldHint); they count as outbound unless you answer with \
                             `icy upstream review` or set `outbound` in the config",
                            u.name
                        );
                    }
                }
                Err(e) => tracing::warn!("upstream {}: {e:#}", u.name),
            }
        }
    }

    /// Stop every upstream (hard freeze). Returns how many were running.
    pub async fn stop_all(&self) -> usize {
        let mut n = 0;
        for u in self.0.values() {
            if u.stop().await {
                n += 1;
            }
        }
        n
    }
}
