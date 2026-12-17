//! The MCP server agents connect to. Every `tools/call` goes through [`Gateway::check_and_call`]:
//! frozen? then policy (allow / ask / deny), then the upstream call, then one audit row.

use std::{sync::Arc, time::Instant};

use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, model::*, service::RequestContext};

use super::SEP;
use crate::{
    approvals::{self, Approvals, Outcome},
    budget::Budgets,
    canon,
    config::Config,
    mcp::upstream::Upstreams,
    policy::{self, Rule, Verdict},
    redact,
    store::{AuditRow, Frozen, Pin, Store, now_ms},
    target,
};

/// The authenticated agent, put into the request by the HTTP auth layer.
#[derive(Debug, Clone)]
pub struct AgentName(pub String);

#[derive(Clone)]
pub struct Gateway {
    pub cfg: Arc<Config>,
    pub store: Arc<Store>,
    pub approvals: Arc<Approvals>,
    pub upstreams: Arc<Upstreams>,
    /// Per-agent rate, loop and repeat-after-deny state.
    pub budgets: Arc<Budgets>,
    /// Network lookups and HEAD requests for the URL guard.
    pub net: Arc<dyn crate::netcheck::Net>,
    /// Cancel to stop the daemon (used when required audit anchoring fails).
    pub shutdown: Option<tokio_util::sync::CancellationToken>,
}

fn agent_of(ctx: &RequestContext<RoleServer>) -> Result<String, McpError> {
    ctx.extensions
        .get::<axum::http::request::Parts>()
        .and_then(|p| p.extensions.get::<AgentName>())
        .map(|a| a.0.clone())
        .ok_or_else(|| McpError::invalid_request("not authenticated", None))
}

/// The text of a tool result: its text blocks, then its structured content, if any.
fn result_text(r: &CallToolResult) -> String {
    let mut parts: Vec<String> = r
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect();
    if let Some(v) = &r.structured_content {
        parts.push(v.to_string());
    }
    parts.join(" ")
}

fn refuse(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!("icy: {}", msg.into()))])
}

impl Gateway {
    /// The decision path for one call. Kept free of transport details so it can be tested directly.
    pub async fn check_and_call(
        &self,
        agent: &str,
        full_name: &str,
        arguments: Option<JsonObject>,
        ctx: Option<&RequestContext<RoleServer>>,
    ) -> CallToolResult {
        let started = Instant::now();
        let mut row = AuditRow {
            ts: now_ms(),
            agent: agent.into(),
            tool: full_name.into(),
            args_preview: redact::preview(arguments.as_ref()),
            args_hash: redact::hash(arguments.as_ref()),
            ..Default::default()
        };
        let args_kept = arguments.clone();
        let result = self
            .decide_and_call(agent, full_name, arguments, &mut row, ctx)
            .await;
        if row.outcome == "blocked"
            && matches!(
                row.decision.as_str(),
                "deny" | "denied" | "timeout" | "no-channel"
            )
        {
            self.budgets
                .on_blocked(agent, full_name, args_kept.as_ref(), now_ms());
        }
        row.outcome = if row.outcome.is_empty() {
            if result.is_error == Some(true) {
                "error".into()
            } else {
                "ok".into()
            }
        } else {
            row.outcome
        };
        row.duration_ms = started.elapsed().as_millis() as i64;
        // The answer goes back to the agent unchanged; only the audit preview is redacted.
        row.result_preview = redact::text(&result_text(&result));
        if let Err(e) = self.store.write_audit(&row) {
            tracing::error!("couldn't write audit row: {e}");
        } else if row.decision == "approved" {
            // Anchor the head on every approval, now that the approved call's row is in.
            self.anchor_after_approval();
        }
        tracing::info!(
            "{} {} -> {} ({})",
            row.agent,
            row.tool,
            row.decision,
            row.outcome
        );
        result
    }

    async fn decide_and_call(
        &self,
        agent: &str,
        full_name: &str,
        mut arguments: Option<JsonObject>,
        row: &mut AuditRow,
        ctx: Option<&RequestContext<RoleServer>>,
    ) -> CallToolResult {
        let blocked = |row: &mut AuditRow, decision: &str, msg: &str| {
            row.decision = decision.into();
            row.outcome = "blocked".into();
            refuse(msg)
        };

        // 1. Frozen? (Read from the database on every call, so a freeze from any process counts.)
        match self.store.frozen(agent) {
            Ok(Frozen::No) => {}
            Ok(_) => return blocked(row, "frozen", "frozen by owner"),
            Err(e) => {
                tracing::error!("store error: {e}");
                return blocked(row, "error", "internal error; failing closed");
            }
        }

        // 2. Route.
        let Some((up_name, tool)) = super::split_name(full_name) else {
            return blocked(row, "unknown", "unknown tool");
        };
        let Some(upstream) = self.upstreams.get(up_name) else {
            return blocked(row, "unknown", "unknown tool");
        };

        // 3. Policy, on canonical names and argument values. Every source goes through one
        //    `Verdict`, which only ever keeps or tightens the rule.
        let rules = self.cfg.rules_for(agent);
        row.rule = policy::matched_pattern(&rules, full_name)
            .unwrap_or("default")
            .into();
        row.rules_hash = policy::rules_hash_with(&rules, self.cfg.when_for(agent));
        row.evaluator = "rules".into();
        let (rule, name_reason) = canon::decide(&rules, full_name);
        let mut verdict = Verdict::new(rule);
        if let Some(code) = name_reason {
            verdict.add(rule, code);
        }
        let canonical = canon::args(arguments.as_ref());
        for (code, r) in &canonical.findings {
            verdict.add(*r, code);
        }
        // Conditional rules on argument values: each matching one can only tighten.
        for (r, code) in
            crate::when::evaluate(self.cfg.when_for(agent), full_name, arguments.as_ref())
        {
            verdict.add(r, code);
        }
        // Tool-definition pinning: a tool whose name, description or schema changed since icy
        // first saw it needs approval until the owner accepts the change (`icy pins accept`).
        let mut def = None;
        if verdict.rule < Rule::Deny {
            match upstream.tool(tool).await {
                Ok(Some(d)) => {
                    if let Some(code) = self.check_pin(full_name, &d) {
                        verdict.add(Rule::Ask, code);
                    }
                    def = Some(d);
                }
                Ok(None) => verdict.add(Rule::Ask, "tool.unlisted"),
                Err(e) => {
                    tracing::warn!("upstream {up_name}: can't read tool definition: {e:#}");
                    self.failure(agent, full_name, "upstream.list_failed", &format!("{e:#}"));
                    verdict.add(Rule::Ask, "tool.definition_unknown");
                }
            }
        }
        // Session budgets: rate, loops of identical calls, and retargeted retries after a deny.
        for (r, code) in self.budgets.on_call(
            &self.cfg.checks,
            agent,
            full_name,
            arguments.as_ref(),
            &row.args_hash,
            now_ms(),
        ) {
            verdict.add(r, code);
        }
        // URL arguments must not point at this machine, the local network, a metadata service
        // or icy itself; then resolve host names and follow redirects.
        if let Some(r) = self.cfg.checks.url_guard.rule() {
            for code in target::check_args(arguments.as_ref(), self.cfg.listen) {
                verdict.add(r, code);
            }
            if verdict.rule < Rule::Deny {
                let report = crate::netcheck::check(
                    arguments.as_ref(),
                    self.cfg.listen,
                    r,
                    self.net.as_ref(),
                )
                .await;
                for (rule, code) in report.verdicts {
                    verdict.add(rule, code);
                }
                // Pinning: rewrite the checked URL's host to the address icy checked.
                if verdict.rule < Rule::Deny
                    && crate::netcheck::pin_requested(&self.cfg.checks.pin_resolved_ip, full_name)
                    && let Some(pinned) = crate::netcheck::pin(arguments.as_ref(), &report.resolved)
                {
                    // What runs, what the owner is shown and what the audit records are the
                    // pinned arguments.
                    row.args_preview = redact::preview(Some(&pinned));
                    row.args_hash = redact::hash(Some(&pinned));
                    arguments = Some(pinned);
                }
            }
        }
        // Credentials in the arguments of a tool that can send data out need approval. Whether
        // it can: config, then the tool's openWorldHint, then the owner's answer, else yes.
        let fp = crate::outbound::fingerprint(upstream.cfg());
        let answer = self
            .store
            .upstream_answer(up_name, &fp)
            .unwrap_or_else(|e| {
                tracing::error!("can't read the outbound answer for {up_name}: {e:#}");
                None
            });
        let (outbound, _) = crate::outbound::decide(upstream.cfg(), tool, def.as_ref(), answer);
        if verdict.rule < Rule::Deny && outbound {
            for kind in redact::scan_args(arguments.as_ref()) {
                if kind.secret {
                    verdict.add(Rule::Ask, &format!("args.secret.{}", kind.name));
                }
            }
        }
        row.reasons = verdict.reasons_text();
        if !verdict.reasons.is_empty() {
            row.evaluator = "rules+checks".into();
        }
        // The digest of the call being decided; an approval is bound to it.
        let asked = approvals::digest(full_name, arguments.as_ref());
        match verdict.rule {
            Rule::Deny => {
                let msg = match verdict.reasons.first() {
                    Some(code) => format!("denied ({code})"),
                    None => "denied by policy".into(),
                };
                return blocked(row, "deny", &msg);
            }
            Rule::Allow => row.decision = "allow".into(),
            Rule::Ask => {
                // The approval message carries the current audit head, so the owner has a
                // record of it outside the database the agent might later tamper with.
                let head = self
                    .store
                    .audit_head()
                    .ok()
                    .flatten()
                    .map(|(id, hash)| format!("\naudit head: {id} {hash}"))
                    .unwrap_or_default();
                let summary = format!("{agent} wants to run {full_name}{head}");
                let keepalive = ctx.and_then(spawn_progress_keepalive);
                let outcome = self
                    .approvals
                    .request(agent, full_name, &summary, &row.args_preview, &asked)
                    .await;
                if let Some(k) = keepalive {
                    k.abort();
                }
                row.by = outcome.by();
                if row.by.is_some() {
                    row.evaluator.push_str("+owner");
                }
                if outcome == Outcome::NoChannel {
                    self.failure(agent, full_name, "approval.no_channel", outcome.refusal());
                }
                if !outcome.approved() {
                    return blocked(row, outcome.decision(), outcome.refusal());
                }
                row.decision = outcome.decision().into();
                // The owner may have frozen while we waited.
                if !matches!(self.store.frozen(agent), Ok(Frozen::No)) {
                    return blocked(row, "frozen", Outcome::Frozen.refusal());
                }
            }
        }

        // 4. Call upstream and return its answer unchanged. What runs must be the exact call the
        //    owner approved (or the rules allowed): same tool, same canonical arguments.
        if approvals::digest(full_name, arguments.as_ref()) != asked {
            row.reasons = format!("{},approval.digest_mismatch", row.reasons)
                .trim_start_matches(',')
                .to_string();
            return blocked(row, "deny", "the call changed after it was approved");
        }
        let mut params = CallToolRequestParams::new(tool.to_string());
        params.arguments = arguments;
        match upstream.call_tool(params).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("upstream {up_name}: {e:#}");
                self.failure(agent, full_name, "upstream.call_failed", &format!("{e:#}"));
                row.outcome = "error".into();
                refuse(format!("upstream {up_name} failed: {e}"))
            }
        }
    }

    /// Publish an audit anchor after an approval, in the background so the approved call's
    /// answer is not held up by the anchor endpoint. In `required` mode a failure stops the
    /// daemon (it stops serving), like a failed periodic anchor.
    pub fn anchor_after_approval(&self) {
        if self.cfg.audit.anchor == crate::config::AnchorMode::Off {
            return;
        }
        let store = self.store.clone();
        let audit = self.cfg.audit.clone();
        let shutdown = self.shutdown.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::anchor::publish(&store, &audit).await {
                tracing::error!("audit anchoring after an approval failed: {e:#}");
                if audit.anchor == crate::config::AnchorMode::Required
                    && let Some(sd) = &shutdown
                {
                    sd.cancel();
                }
            }
        });
    }

    /// Write a failure event (its own audit row, `kind = failure`) beside the call's row.
    fn failure(&self, agent: &str, tool: &str, code: &str, detail: &str) {
        let row = AuditRow {
            ts: now_ms(),
            agent: agent.into(),
            tool: tool.into(),
            args_preview: redact::text(detail),
            decision: "failure".into(),
            outcome: "recorded".into(),
            reasons: code.into(),
            kind: "failure".into(),
            evaluator: "icy".into(),
            ..Default::default()
        };
        if let Err(e) = self.store.write_audit(&row) {
            tracing::error!("couldn't write failure event: {e}");
        }
    }

    /// Compare one tool's definition with its pin. Returns a reason code if it needs approval.
    /// The first time a changed definition is seen, an audit row records the drift.
    fn check_pin(&self, full_name: &str, def: &Tool) -> Option<&'static str> {
        let digest = super::tool_digest(def);
        match self.store.observe_tool(full_name, &digest) {
            Ok(Pin::New | Pin::Same) => None,
            Ok(Pin::Changed { first }) => {
                if first {
                    tracing::warn!("{full_name}: tool definition changed since it was pinned");
                    let row = AuditRow {
                        ts: now_ms(),
                        agent: "-".into(),
                        tool: full_name.into(),
                        args_preview: format!("definition now {}", &digest[..16]),
                        args_hash: digest,
                        decision: "drift".into(),
                        outcome: "recorded".into(),
                        reasons: "tool.definition_changed".into(),
                        kind: "drift".into(),
                        evaluator: "pins".into(),
                        ..Default::default()
                    };
                    if let Err(e) = self.store.write_audit(&row) {
                        tracing::error!("couldn't write audit row: {e}");
                    }
                }
                Some("tool.definition_changed")
            }
            Err(e) => {
                tracing::error!("store error reading tool pins: {e}");
                Some("tool.pin_unavailable")
            }
        }
    }

    /// Every upstream's tools, renamed `upstream__tool`, minus the ones this agent may never use.
    pub async fn tools_for(&self, agent: &str) -> Vec<Tool> {
        let rules = self.cfg.rules_for(agent);
        let mut out = Vec::new();
        for (name, up) in &self.upstreams.0 {
            match up.list_tools().await {
                Ok(tools) => {
                    for mut t in tools {
                        let full = format!("{name}{SEP}{}", t.name);
                        self.check_pin(&full, &t);
                        t.name = full.into();
                        if canon::decide(&rules, &t.name).0 != Rule::Deny {
                            out.push(t);
                        }
                    }
                }
                Err(e) => tracing::warn!("upstream {name}: can't list tools: {e:#}"),
            }
        }
        out
    }
}

/// While a call waits for approval, tell the agent it is still alive (if it asked for progress).
fn spawn_progress_keepalive(
    ctx: &RequestContext<RoleServer>,
) -> Option<tokio::task::JoinHandle<()>> {
    let token = ctx.meta.get_progress_token()?;
    let peer = ctx.peer.clone();
    Some(tokio::spawn(async move {
        let mut n = 0.0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            n += 1.0;
            let mut p = ProgressNotificationParam::new(token.clone(), n);
            p.message = Some("waiting for the owner's approval".into());
            if peer.notify_progress(p).await.is_err() {
                return;
            }
        }
    }))
}

impl ServerHandler for Gateway {
    fn get_info(&self) -> ServerConfig {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("icy", crate::VERSION))
            .with_instructions(
                "icy checks every tool call. Some calls wait for the owner's approval; \
                 a refusal starting with 'icy:' is final for that call.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let agent = agent_of(&ctx)?;
        Ok(ListToolsResult {
            tools: self.tools_for(&agent).await,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let agent = agent_of(&ctx)?;
        let result = self
            .check_and_call(&agent, &request.name, request.arguments, Some(&ctx))
            .await;
        Ok(CallToolResponse::Complete(result))
    }
}
