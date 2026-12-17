//! The daemon: one loopback HTTP server for agents (`/mcp`) and for the CLI (`/admin/*`).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tower_http::limit::RequestBodyLimitLayer;

use crate::{
    adapters::{self, Adapter},
    approvals::{Approvals, PendingInfo},
    budget::Budgets,
    config::{Config, Paths},
    keys,
    killswitch::{self, FreezeReport, Target},
    mcp::{
        server::{AgentName, Gateway},
        upstream::Upstreams,
    },
    redact,
    store::{AuditRow, Frozen, Store, now_ms},
};

const BODY_LIMIT: usize = 1 << 20;

#[derive(Clone)]
struct AppState {
    gw: Gateway,
    admin_token: Arc<String>,
    /// Host header values we accept: the bound address under its loopback names.
    hosts: Arc<Vec<String>>,
}

/// Run the daemon from the files in `paths` until Ctrl-C.
pub async fn run(paths: &Paths) -> Result<()> {
    let cfg = Config::load(&paths.config())?;
    let store = Store::open(&paths.db())?;
    let admin_token = read_admin_token(paths)?;
    let adapters = adapters::from_config(&cfg)?;
    if adapters.is_empty() {
        tracing::warn!("no approval adapter configured: calls that need approval will be denied");
    }
    let listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("can't listen on {}", cfg.listen))?;
    let shutdown = CancellationToken::new();
    let s = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down");
        s.cancel();
    });
    serve(
        cfg,
        Arc::new(store),
        adapters,
        admin_token,
        listener,
        shutdown,
    )
    .await
}

pub fn read_admin_token(paths: &Paths) -> Result<String> {
    let t = std::fs::read_to_string(paths.admin_token()).with_context(|| {
        format!(
            "can't read {} (run `icy init`)",
            paths.admin_token().display()
        )
    })?;
    Ok(t.trim().to_string())
}

/// Serve on an already-bound loopback listener. Used by `run` and by the tests.
pub async fn serve(
    cfg: Config,
    store: Arc<Store>,
    adapters: Vec<Arc<dyn Adapter>>,
    admin_token: String,
    listener: TcpListener,
    shutdown: CancellationToken,
) -> Result<()> {
    serve_with_net(
        cfg,
        store,
        adapters,
        admin_token,
        listener,
        shutdown,
        Arc::new(crate::netcheck::SystemNet),
    )
    .await
}

/// [`serve`] with a chosen network (tests use a fake resolver and redirect map).
pub async fn serve_with_net(
    mut cfg: Config,
    store: Arc<Store>,
    adapters: Vec<Arc<dyn Adapter>>,
    admin_token: String,
    listener: TcpListener,
    shutdown: CancellationToken,
    net: Arc<dyn crate::netcheck::Net>,
) -> Result<()> {
    let addr = listener.local_addr()?;
    anyhow::ensure!(
        addr.ip().is_loopback(),
        "refusing to listen on non-loopback address {addr}"
    );
    // The address actually bound, so checks that refer to icy's own port use the real one.
    cfg.listen = addr;
    // Audit head anchoring: publish once at startup (refuse to serve if required and it
    // fails), then periodically.
    if cfg.audit.anchor != crate::config::AnchorMode::Off {
        if let Err(e) = crate::anchor::publish(&store, &cfg.audit).await {
            if cfg.audit.anchor == crate::config::AnchorMode::Required {
                return Err(e.context("audit anchoring is required but failed; refusing to serve"));
            }
            tracing::warn!("audit anchoring failed: {e:#}");
        }
        let st = store.clone();
        let acfg = cfg.audit.clone();
        let sd = shutdown.clone();
        let every = Duration::from_secs(acfg.anchor_interval_seconds.max(5));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = sd.cancelled() => break,
                    _ = tick.tick() => {
                        if let Err(e) = crate::anchor::publish(&st, &acfg).await {
                            tracing::error!("audit anchoring failed: {e:#}");
                            if acfg.anchor == crate::config::AnchorMode::Required {
                                tracing::error!("audit anchoring is required: stopping the daemon");
                                sd.cancel();
                                break;
                            }
                        }
                    }
                }
            }
        });
    }
    let approvals = Approvals::with_store(
        adapters,
        Duration::from_secs(cfg.approvals.timeout_seconds),
        Some(store.clone()),
    );
    approvals.spawn_listeners();
    let upstreams = Arc::new(Upstreams::from_config(&cfg.upstreams));
    let budgets = Arc::new(Budgets::new(store.clone()));
    let gw = Gateway {
        cfg: Arc::new(cfg),
        store,
        approvals,
        upstreams: upstreams.clone(),
        budgets,
        net,
        shutdown: Some(shutdown.clone()),
    };

    let app = router(gw, admin_token, addr, shutdown.clone());
    tracing::info!("icy {} listening on http://{addr}/mcp", crate::VERSION);
    tokio::spawn(async move { upstreams.warm_up().await });
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await?;
    Ok(())
}

fn router(
    gw: Gateway,
    admin_token: String,
    addr: SocketAddr,
    shutdown: CancellationToken,
) -> Router {
    let port = addr.port();
    let hosts = vec![
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    let state = AppState {
        gw: gw.clone(),
        admin_token: Arc::new(admin_token),
        hosts: Arc::new(hosts),
    };

    let mut mcp_cfg = StreamableHttpServerConfig::default();
    mcp_cfg.cancellation_token = shutdown.child_token();
    mcp_cfg.allowed_hosts = state.hosts.iter().cloned().collect();
    let mcp = StreamableHttpService::new(
        move || Ok(gw.clone()),
        Arc::new(LocalSessionManager::default()),
        mcp_cfg,
    );
    let mcp = Router::new()
        .fallback_service(mcp)
        .layer(middleware::from_fn(reject_duplicate_keys))
        .layer(middleware::from_fn_with_state(state.clone(), agent_auth));

    let admin = Router::new()
        .route("/freeze", post(admin_freeze))
        .route("/thaw", post(admin_thaw))
        .route("/status", get(admin_status))
        .route("/ask", post(admin_ask))
        .route("/observe", post(admin_observe))
        .layer(middleware::from_fn_with_state(state.clone(), admin_auth))
        .with_state(state.clone());

    Router::new()
        .nest("/mcp", mcp)
        .nest("/admin", admin)
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT))
        .layer(middleware::from_fn_with_state(state, host_check))
}

/// Parse each `/mcp` body once for repeated JSON keys and refuse it if any object has one, so
/// icy and the tool can never read different values from the same arguments.
async fn reject_duplicate_keys(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, BODY_LIMIT).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "body too large").into_response(),
    };
    if crate::canon::has_duplicate_keys(&bytes) {
        return (
            StatusCode::BAD_REQUEST,
            "icy: duplicate JSON key in request; refused",
        )
            .into_response();
    }
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
}

/// DNS-rebinding and cross-site defense: only loopback Host values, and no foreign Origin.
async fn host_check(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| st.hosts.iter().any(|a| a.eq_ignore_ascii_case(h)));
    let origin_ok = match headers.get(header::ORIGIN).and_then(|o| o.to_str().ok()) {
        None => true,
        Some(o) => st
            .hosts
            .iter()
            .any(|a| o.eq_ignore_ascii_case(&format!("http://{a}"))),
    };
    if !host_ok || !origin_ok {
        return (StatusCode::FORBIDDEN, "icy: forbidden host or origin").into_response();
    }
    next.run(req).await
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        "icy: missing or unknown key",
    )
        .into_response()
}

async fn agent_auth(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(key) = bearer(req.headers()) else {
        return unauthorized();
    };
    match st.gw.store.authenticate(key) {
        Ok(Some(agent)) => {
            req.extensions_mut().insert(AgentName(agent));
            next.run(req).await
        }
        Ok(None) => unauthorized(),
        Err(e) => {
            tracing::error!("store error: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn admin_auth(State(st): State<AppState>, req: Request, next: Next) -> Response {
    match bearer(req.headers()) {
        Some(t) if keys::ct_eq(t.as_bytes(), st.admin_token.as_bytes()) => next.run(req).await,
        _ => unauthorized(),
    }
}

type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

fn bad(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FreezeBody {
    pub target: Target,
    #[serde(default)]
    pub hard: bool,
}

async fn admin_freeze(
    State(st): State<AppState>,
    Json(b): Json<FreezeBody>,
) -> ApiResult<FreezeReport> {
    killswitch::set(&st.gw.store, &b.target, true).map_err(bad)?;
    let report = killswitch::apply(&st.gw.approvals, &st.gw.upstreams, &b.target, b.hard).await;
    tracing::warn!("FROZEN {:?} (hard: {}): {:?}", b.target, b.hard, report);
    Ok(Json(report))
}

async fn admin_thaw(State(st): State<AppState>, Json(b): Json<FreezeBody>) -> ApiResult<()> {
    killswitch::set(&st.gw.store, &b.target, false).map_err(bad)?;
    tracing::info!("thawed {:?}", b.target);
    Ok(Json(()))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UpstreamStatus {
    pub name: String,
    pub local: bool,
    pub connected: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StatusBody {
    pub version: String,
    pub adapters: usize,
    pub pending: Vec<PendingInfo>,
    pub upstreams: Vec<UpstreamStatus>,
}

async fn admin_status(State(st): State<AppState>) -> ApiResult<StatusBody> {
    let mut upstreams = Vec::new();
    for (name, u) in &st.gw.upstreams.0 {
        upstreams.push(UpstreamStatus {
            name: name.clone(),
            local: u.is_local(),
            connected: u.connected().await,
        });
    }
    Ok(Json(StatusBody {
        version: crate::VERSION.into(),
        adapters: st.gw.cfg.approvals.adapters.len(),
        pending: st.gw.approvals.pending(),
        upstreams,
    }))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AskBody {
    pub agent: String,
    pub summary: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AskAnswer {
    pub approved: bool,
    pub decision: String,
    pub message: String,
}

/// One hook event for `icy observe`: a Claude Code tool call before it runs, or its result after.
#[derive(Debug, Serialize, Deserialize)]
pub struct ObserveBody {
    pub agent: String,
    /// `PreToolUse` or `PostToolUse` (anything else is recorded as given).
    pub event: String,
    pub tool: String,
    #[serde(default)]
    pub input: serde_json::Value,
    #[serde(default)]
    pub result: Option<serde_json::Value>,
}

/// `icy observe`: record an agent's own (non-MCP) tool call or its result. Never asks, never
/// blocks: the row's decision is `observed`. Previews are redacted like MCP calls.
async fn admin_observe(
    State(st): State<AppState>,
    Json(b): Json<ObserveBody>,
) -> ApiResult<serde_json::Value> {
    let store = &st.gw.store;
    if !store.agent_exists(&b.agent).map_err(bad)? {
        return Err(bad(format!("no agent named {}", b.agent)));
    }
    let args = b.input.as_object();
    let (args_preview, args_hash) = match args {
        Some(a) => (redact::preview(Some(a)), redact::hash(Some(a))),
        None => {
            let t = b
                .input
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| b.input.to_string());
            (redact::text(&t), keys::sha256_hex(t.as_bytes()))
        }
    };
    let post = b.event == "PostToolUse";
    let result_preview = b
        .result
        .as_ref()
        .map(redact::value_text)
        .unwrap_or_default();
    let row = AuditRow {
        ts: now_ms(),
        agent: b.agent.clone(),
        tool: format!("hook:{}", b.tool),
        args_preview,
        args_hash,
        decision: "observed".into(),
        outcome: if post { "result".into() } else { "seen".into() },
        result_preview,
        kind: "observe".into(),
        evaluator: "observe".into(),
        ..Default::default()
    };
    store.write_audit(&row).map_err(bad)?;
    Ok(Json(serde_json::json!({ "recorded": true })))
}

/// `icy ask`: a blocking approval for an agent's own (non-MCP) tools, such as a Claude Code hook.
async fn admin_ask(State(st): State<AppState>, Json(b): Json<AskBody>) -> ApiResult<AskAnswer> {
    let store = &st.gw.store;
    if !store.agent_exists(&b.agent).map_err(bad)? {
        return Err(bad(format!("no agent named {}", b.agent)));
    }
    let summary = redact::text(&b.summary);
    // The approval message carries the current audit head, as for MCP tool approvals.
    let head = store
        .audit_head()
        .ok()
        .flatten()
        .map(|(id, hash)| format!("\naudit head: {id} {hash}"))
        .unwrap_or_default();
    let started = now_ms();
    let outcome = match store.frozen(&b.agent).map_err(bad)? {
        Frozen::No => {
            st.gw
                .approvals
                .request(
                    &b.agent,
                    "hook",
                    &format!("{}: {summary}{head}", b.agent),
                    &summary,
                    &crate::approvals::digest(
                        "hook",
                        serde_json::json!({ "summary": b.summary }).as_object(),
                    ),
                )
                .await
        }
        _ => crate::approvals::Outcome::Frozen,
    };
    let approved = outcome.approved() && store.frozen(&b.agent).map_err(bad)? == Frozen::No;
    let row = AuditRow {
        ts: started,
        agent: b.agent.clone(),
        tool: "hook".into(),
        args_preview: summary,
        args_hash: keys::sha256_hex(b.summary.as_bytes()),
        decision: if approved {
            outcome.decision().into()
        } else if outcome.approved() {
            "frozen".into()
        } else {
            outcome.decision().into()
        },
        outcome: if approved {
            "ok".into()
        } else {
            "blocked".into()
        },
        by: outcome.by(),
        duration_ms: now_ms() - started,
        ..Default::default()
    };
    store.write_audit(&row).map_err(bad)?;
    if approved {
        st.gw.anchor_after_approval();
    }
    Ok(Json(AskAnswer {
        approved,
        decision: row.decision.clone(),
        message: outcome.refusal().into(),
    }))
}
