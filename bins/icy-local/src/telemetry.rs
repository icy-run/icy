//! Async out-of-band OpenTelemetry (OTLP/HTTP JSON) and HMAC-SHA256 SIEM webhook exporter.
//!
//! Security & Reliability Invariants:
//! - Runs completely out-of-band in background `tokio::spawn` tasks reading append-only
//!   `audit_log` rows via `SqliteStore::read_audit_rows_after` — zero hot-path blocking or
//!   dropped local `audit_log` rows even if remote sinks are down or slow.
//! - **Strict Redaction Invariant:** Exports ONLY the 12 fields of
//!   [`icy_types::RedactedAuditEvent`] (`call_id`, `session_id`, `agent_id`, `namespaced_tool`,
//!   `canonical_args_sha256`, `ring0_verdict`, `pdp_verdict`, `final_verdict`, `taint_state`,
//!   `latency_ms`, `approved_by`, `created_at`). ZERO raw tool arguments, secrets, canary
//!   plaintext, or bearer tokens are ever serialized or transmitted.
//! - Advances `telemetry_cursors.last_audit_rowid` ONLY after a `2xx` HTTP response.
//! - Applies bounded exponential backoff with jitter on sink failure; resumes cleanly from
//!   durable SQLite `telemetry_cursors` across restarts.

use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit, Mac};
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use icy_config::{OtlpConfig, TelemetryConfig, WebhookConfig};
use icy_store_sqlite::{IndexedAuditRow, SqliteStore};
use icy_types::{RedactedAuditEvent, Verdict};
use rand::RngExt;
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::error::{LocalError, LocalResult};
use crate::keys::ArgsHashKey;

/// Durable cursor sink name for the OTLP/HTTP logs exporter.
pub const TELEMETRY_SINK_OTLP: &str = "otlp";

/// Durable cursor sink name for the HMAC-SHA256 SIEM webhook exporter.
pub const TELEMETRY_SINK_WEBHOOK: &str = "webhook";

/// HTTP signature header emitted on HMAC-signed SIEM webhook requests.
pub const HEADER_ICY_SIGNATURE_256: &str = "x-icy-signature-256";

const DEFAULT_SINK_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_BASE_BACKOFF_MS: u64 = 250;
const DEFAULT_MAX_BACKOFF_MS: u64 = 30_000;

/// Environment lookup callback allowing deterministic isolated unit/integration tests
/// without mutating process-wide environment variables across parallel test threads.
pub type EnvLookupFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Optional tuning overrides for [`TelemetryExporter::spawn_with_options`].
#[derive(Clone)]
pub struct TelemetryExporterOptions {
    /// Override polling interval (defaults to `Duration::from_secs(cfg.flush_interval_secs)`).
    pub flush_interval_override: Option<Duration>,
    /// Per-HTTP-request timeout for OTLP / webhook delivery.
    pub http_timeout: Duration,
    /// Initial failure backoff duration in milliseconds.
    pub base_backoff_ms: u64,
    /// Maximum failure backoff cap in milliseconds.
    pub max_backoff_ms: u64,
    /// Environment variable resolver (defaults to `std::env::var`).
    pub env_lookup: EnvLookupFn,
}

impl std::fmt::Debug for TelemetryExporterOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryExporterOptions")
            .field("flush_interval_override", &self.flush_interval_override)
            .field("http_timeout", &self.http_timeout)
            .field("base_backoff_ms", &self.base_backoff_ms)
            .field("max_backoff_ms", &self.max_backoff_ms)
            .finish()
    }
}

impl Default for TelemetryExporterOptions {
    fn default() -> Self {
        Self {
            flush_interval_override: None,
            http_timeout: DEFAULT_SINK_HTTP_TIMEOUT,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            env_lookup: Arc::new(|var_name| std::env::var(var_name).ok()),
        }
    }
}

/// Lifecycle handle for spawned background OTLP / SIEM telemetry exporter tasks.
#[derive(Debug)]
pub struct TelemetryTaskHandle {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl TelemetryTaskHandle {
    /// Signals all background telemetry sink loops to exit and awaits their completion.
    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

/// Async out-of-band OTLP/HTTP and SIEM webhook exporter manager.
pub struct TelemetryExporter;

impl TelemetryExporter {
    /// Spawns background sink exporter tasks when `config.enabled == true`.
    ///
    /// Returns `Ok(None)` when telemetry is disabled or no sinks are configured.
    pub fn spawn(
        config: &TelemetryConfig,
        store: SqliteStore,
        args_hash_key: ArgsHashKey,
    ) -> LocalResult<Option<TelemetryTaskHandle>> {
        Self::spawn_with_options(
            config,
            store,
            args_hash_key,
            TelemetryExporterOptions::default(),
        )
    }

    /// Spawns background sink exporter tasks with custom [`TelemetryExporterOptions`].
    pub fn spawn_with_options(
        config: &TelemetryConfig,
        store: SqliteStore,
        args_hash_key: ArgsHashKey,
        options: TelemetryExporterOptions,
    ) -> LocalResult<Option<TelemetryTaskHandle>> {
        if !config.enabled {
            return Ok(None);
        }
        if config.otlp.is_none() && config.webhook.is_none() {
            tracing::warn!(
                "telemetry.enabled = true but neither [telemetry.otlp] nor [telemetry.webhook] is configured"
            );
            return Ok(None);
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(options.http_timeout)
            .build()?;

        let batch_size = config.batch_size.max(1);
        let flush_interval = options
            .flush_interval_override
            .unwrap_or_else(|| Duration::from_secs(config.flush_interval_secs.max(1)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        if let Some(otlp_cfg) = config.otlp.clone() {
            let rx = shutdown_rx.clone();
            let store_clone = store.clone();
            let hash_key = args_hash_key.clone();
            let client_clone = client.clone();
            let env_lookup = Arc::clone(&options.env_lookup);
            let base_ms = options.base_backoff_ms;
            let max_ms = options.max_backoff_ms;

            tasks.push(tokio::spawn(async move {
                run_sink_loop(
                    TELEMETRY_SINK_OTLP,
                    store_clone,
                    hash_key,
                    batch_size,
                    flush_interval,
                    base_ms,
                    max_ms,
                    rx,
                    move |batch| {
                        let cfg = otlp_cfg.clone();
                        let http = client_clone.clone();
                        let env = Arc::clone(&env_lookup);
                        async move { send_otlp_batch(&http, &cfg, &batch, &*env).await }
                    },
                )
                .await;
            }));
        }

        if let Some(webhook_cfg) = config.webhook.clone() {
            let rx = shutdown_rx.clone();
            let store_clone = store;
            let hash_key = args_hash_key;
            let client_clone = client;
            let env_lookup = Arc::clone(&options.env_lookup);
            let base_ms = options.base_backoff_ms;
            let max_ms = options.max_backoff_ms;

            tasks.push(tokio::spawn(async move {
                run_sink_loop(
                    TELEMETRY_SINK_WEBHOOK,
                    store_clone,
                    hash_key,
                    batch_size,
                    flush_interval,
                    base_ms,
                    max_ms,
                    rx,
                    move |batch| {
                        let cfg = webhook_cfg.clone();
                        let http = client_clone.clone();
                        let env = Arc::clone(&env_lookup);
                        async move { send_webhook_batch(&http, &cfg, &batch, &*env).await }
                    },
                )
                .await;
            }));
        }

        Ok(Some(TelemetryTaskHandle { shutdown_tx, tasks }))
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sink_loop<F, Fut>(
    sink_name: &'static str,
    store: SqliteStore,
    args_hash_key: ArgsHashKey,
    batch_size: usize,
    flush_interval: Duration,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    mut shutdown_rx: watch::Receiver<bool>,
    send_fn: F,
) where
    F: Fn(Vec<RedactedAuditEvent>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = LocalResult<()>> + Send,
{
    let mut consecutive_failures: u32 = 0;

    tracing::info!(
        sink = sink_name,
        batch_size,
        "started async telemetry exporter task"
    );

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let last_cursor = match store.get_telemetry_cursor(sink_name).await {
            Ok(cursor) => cursor,
            Err(err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                tracing::warn!(
                    sink = sink_name,
                    error = %err,
                    "failed to read telemetry cursor from SQLite; backing off"
                );
                let delay = telemetry_backoff_duration(
                    consecutive_failures,
                    base_backoff_ms,
                    max_backoff_ms,
                );
                if sleep_or_shutdown(&mut shutdown_rx, delay).await {
                    break;
                }
                continue;
            }
        };

        let indexed_rows: Vec<IndexedAuditRow> =
            match store.read_audit_rows_after(last_cursor, batch_size).await {
                Ok(rows) => rows,
                Err(err) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    tracing::warn!(
                        sink = sink_name,
                        error = %err,
                        "failed to read audit_log batch from SQLite; backing off"
                    );
                    let delay = telemetry_backoff_duration(
                        consecutive_failures,
                        base_backoff_ms,
                        max_backoff_ms,
                    );
                    if sleep_or_shutdown(&mut shutdown_rx, delay).await {
                        break;
                    }
                    continue;
                }
            };

        if indexed_rows.is_empty() {
            if sleep_or_shutdown(&mut shutdown_rx, flush_interval).await {
                break;
            }
            continue;
        }

        let max_rowid = indexed_rows.last().map(|r| r.rowid).unwrap_or(last_cursor);
        let batch_len = indexed_rows.len();
        let redacted: Vec<RedactedAuditEvent> = indexed_rows
            .iter()
            .map(|item| {
                let mut event = RedactedAuditEvent::from(&item.row);
                event.canonical_args_sha256 = args_hash_key.hide(&event.canonical_args_sha256);
                event
            })
            .collect();

        match send_fn(redacted).await {
            Ok(()) => {
                consecutive_failures = 0;
                if let Err(err) = store.advance_telemetry_cursor(sink_name, max_rowid).await {
                    tracing::warn!(
                        sink = sink_name,
                        max_rowid,
                        error = %err,
                        "failed to persist telemetry cursor advance after 2xx export"
                    );
                } else {
                    tracing::debug!(
                        sink = sink_name,
                        exported = batch_len,
                        cursor = max_rowid,
                        "exported redacted audit batch and advanced telemetry cursor"
                    );
                }

                // If we got a full batch, drain the next batch immediately without sleeping.
                if batch_len < batch_size
                    && sleep_or_shutdown(&mut shutdown_rx, flush_interval).await
                {
                    break;
                }
            }
            Err(err) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = telemetry_backoff_duration(
                    consecutive_failures,
                    base_backoff_ms,
                    max_backoff_ms,
                );
                tracing::warn!(
                    sink = sink_name,
                    failures = consecutive_failures,
                    backoff_ms = delay.as_millis() as u64,
                    error = %err,
                    "telemetry sink delivery failed; cursor unchanged, backing off with jitter"
                );
                if sleep_or_shutdown(&mut shutdown_rx, delay).await {
                    break;
                }
            }
        }
    }

    tracing::info!(sink = sink_name, "stopped async telemetry exporter task");
}

async fn sleep_or_shutdown(shutdown_rx: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    if *shutdown_rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => *shutdown_rx.borrow(),
        changed = shutdown_rx.changed() => changed.is_err() || *shutdown_rx.borrow(),
    }
}

/// Computes bounded exponential backoff with random jitter (`+0..=25%`).
#[must_use]
pub fn telemetry_backoff_duration(
    consecutive_failures: u32,
    base_ms: u64,
    max_ms: u64,
) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(16);
    let exp = base_ms.saturating_mul(1u64 << shift);
    let capped = exp.min(max_ms.max(base_ms).max(1));
    let jitter_max = (capped / 4).max(1);
    let jitter = rand::rng().random_range(0..=jitter_max);
    Duration::from_millis(capped.saturating_add(jitter))
}

/// Serializes a batch of [`RedactedAuditEvent`]s into standard OTLP/HTTP JSON (`/v1/logs`).
#[must_use]
pub fn build_otlp_logs_payload(events: &[RedactedAuditEvent]) -> Value {
    let log_records: Vec<Value> = events.iter().map(redacted_event_to_otlp_record).collect();

    json!({
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": { "stringValue": "icy-local" }
                        },
                        {
                            "key": "service.version",
                            "value": { "stringValue": env!("CARGO_PKG_VERSION") }
                        }
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {
                            "name": "icy.audit",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "logRecords": log_records
                    }
                ]
            }
        ]
    })
}

fn redacted_event_to_otlp_record(ev: &RedactedAuditEvent) -> Value {
    let (severity_number, severity_text) = match ev.final_verdict {
        Verdict::Allow => (9u32, "INFO"),
        Verdict::Ask => (13u32, "WARN"),
        Verdict::Deny => (17u32, "ERROR"),
    };

    let time_unix_nano = ev
        .created_at
        .timestamp_nanos_opt()
        .unwrap_or_else(|| ev.created_at.timestamp_millis().saturating_mul(1_000_000))
        .to_string();

    let args_sha_hex = hex::encode(ev.canonical_args_sha256);
    let tainted_values: Vec<Value> = ev
        .taint_state
        .tainted_sources
        .iter()
        .map(|src| json!({ "stringValue": src }))
        .collect();

    let mut attributes = vec![
        otlp_str_attr("call_id", &ev.call_id.to_string()),
        otlp_str_attr("session_id", &ev.session_id),
        otlp_str_attr("agent_id", &ev.agent_id),
        otlp_str_attr("namespaced_tool", &ev.namespaced_tool),
        otlp_str_attr("canonical_args_sha256", &args_sha_hex),
        otlp_str_attr("ring0_verdict", verdict_str(ev.ring0_verdict)),
        otlp_str_attr("pdp_verdict", verdict_str(ev.pdp_verdict)),
        otlp_str_attr("final_verdict", verdict_str(ev.final_verdict)),
        otlp_str_attr(
            "taint_state.trust",
            &format!("{:?}", ev.taint_state.trust).to_ascii_lowercase(),
        ),
        otlp_str_attr(
            "taint_state.sens",
            &format!("{:?}", ev.taint_state.sens).to_ascii_lowercase(),
        ),
        json!({
            "key": "taint_state.tainted_sources",
            "value": { "arrayValue": { "values": tainted_values } }
        }),
        json!({
            "key": "latency_ms",
            "value": { "intValue": ev.latency_ms.to_string() }
        }),
        otlp_str_attr("created_at", &ev.created_at.to_rfc3339()),
    ];

    if let Some(approved_by) = &ev.approved_by {
        attributes.push(otlp_str_attr("approved_by", approved_by));
    }

    json!({
        "timeUnixNano": time_unix_nano,
        "severityNumber": severity_number,
        "severityText": severity_text,
        "body": {
            "stringValue": format!("{}:{}", ev.namespaced_tool, verdict_str(ev.final_verdict))
        },
        "attributes": attributes
    })
}

fn otlp_str_attr(key: &str, value: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": value }
    })
}

fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

/// Serializes a batch of [`RedactedAuditEvent`]s as newline-delimited JSON (NDJSON).
pub fn encode_webhook_ndjson(events: &[RedactedAuditEvent]) -> LocalResult<Vec<u8>> {
    let mut out = Vec::new();
    for ev in events {
        let line = serde_json::to_vec(ev)?;
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    Ok(out)
}

/// Computes `"sha256:<64-hex>"` HMAC-SHA256 signature over `payload` using `secret`.
pub fn compute_webhook_hmac_signature(secret: &[u8], payload: &[u8]) -> LocalResult<String> {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| LocalError::Gateway(format!("invalid HMAC-SHA256 key: {e}")))?;
    mac.update(payload);
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", hex::encode(tag)))
}

async fn send_otlp_batch(
    client: &reqwest::Client,
    cfg: &OtlpConfig,
    events: &[RedactedAuditEvent],
    env_lookup: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> LocalResult<()> {
    let payload = build_otlp_logs_payload(events);
    let body = serde_json::to_vec(&payload)?;

    let mut req = client
        .post(&cfg.endpoint)
        .header(CONTENT_TYPE, "application/json")
        .body(body);

    for (header_name, env_var) in &cfg.headers_env {
        let Some(raw_val) = env_lookup(env_var).filter(|v| !v.is_empty()) else {
            return Err(LocalError::Gateway(format!(
                "OTLP header environment variable '{env_var}' is unset or empty"
            )));
        };
        let secret_val = Zeroizing::new(raw_val);
        let name = HeaderName::from_bytes(header_name.as_bytes()).map_err(|e| {
            LocalError::Gateway(format!("invalid OTLP header name '{header_name}': {e}"))
        })?;
        let val = HeaderValue::from_str(secret_val.as_str()).map_err(|_| {
            LocalError::Gateway(format!(
                "OTLP header value from environment variable '{env_var}' contains invalid HTTP header bytes"
            ))
        })?;
        req = req.header(name, val);
    }

    let resp = req.send().await?;
    if !resp.status().is_success() {
        return Err(LocalError::Gateway(format!(
            "OTLP endpoint returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

async fn send_webhook_batch(
    client: &reqwest::Client,
    cfg: &WebhookConfig,
    events: &[RedactedAuditEvent],
    env_lookup: &(dyn Fn(&str) -> Option<String> + Send + Sync),
) -> LocalResult<()> {
    let body = encode_webhook_ndjson(events)?;
    let mut req = client
        .post(&cfg.url)
        .header(CONTENT_TYPE, "application/x-ndjson");

    if let Some(secret_env) = &cfg.secret_env {
        let Some(raw_secret) = env_lookup(secret_env).filter(|v| !v.is_empty()) else {
            return Err(LocalError::Gateway(format!(
                "SIEM webhook HMAC secret environment variable '{secret_env}' is unset or empty"
            )));
        };
        let secret = Zeroizing::new(raw_secret);
        let signature = compute_webhook_hmac_signature(secret.as_bytes(), &body)?;
        req = req.header(HEADER_ICY_SIGNATURE_256, signature);
    }

    let resp = req.body(body).send().await?;
    if !resp.status().is_success() {
        return Err(LocalError::Gateway(format!(
            "SIEM webhook endpoint returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::DeviceKeyPair;
    use icy_types::{AuditRow, DecisionStatus, TaintState};

    #[tokio::test]
    async fn exported_rows_hide_the_args_hash() {
        let (body_tx, mut body_rx) = tokio::sync::mpsc::channel::<String>(1);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |body: String| async move {
                let _ = body_tx.send(body).await;
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let plain = [0xAB; 32];
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let row = AuditRow {
            call_id: uuid::Uuid::now_v7(),
            session_id: "s".to_owned(),
            agent_id: "a".to_owned(),
            task_id: None,
            namespaced_tool: "mail__send".to_owned(),
            canonical_args_sha256: plain,
            ring0_verdict: Verdict::Allow,
            pdp_verdict: Verdict::Allow,
            jev_probs: None,
            second_judge_verdict: None,
            final_verdict: Verdict::Allow,
            decision_status: DecisionStatus::AllowedPolicy,
            taint_state: TaintState::default(),
            latency_ms: 1,
            approved_by: None,
            sealed_handles_count: 0,
            canary_tripped: None,
            created_at: chrono::Utc::now(),
        };
        store.append_audit(&row).await.expect("append");

        let key = DeviceKeyPair::generate("dev-telemetry").args_hash_key();
        let config = TelemetryConfig {
            enabled: true,
            webhook: Some(WebhookConfig {
                url,
                secret_env: None,
            }),
            ..TelemetryConfig::default()
        };
        let mut task = TelemetryExporter::spawn(&config, store.clone(), key.clone())
            .expect("spawn")
            .expect("enabled");
        let body = tokio::time::timeout(Duration::from_secs(10), body_rx.recv())
            .await
            .expect("sent in time")
            .expect("body");
        assert!(!body.contains(&hex::encode(plain)), "{body}");
        assert!(body.contains(&hex::encode(key.hide(&plain))), "{body}");

        // The device's own log keeps the plain hash.
        let kept = store.list_audit_recent(1).await.expect("rows");
        assert_eq!(kept[0].canonical_args_sha256, plain);
        task.shutdown().await;
        server.abort();
    }
}
