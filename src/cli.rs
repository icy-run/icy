//! Command-line interface. Commands that change state write to the database directly (so they
//! work while the daemon is down) and then tell the daemon, if it is running.

use std::{io::IsTerminal, process::ExitCode, time::Duration};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    config::{Config, Paths, TEMPLATE},
    daemon::{AskAnswer, AskBody, FreezeBody, StatusBody},
    keys,
    killswitch::{self, FreezeReport, Target},
    redact,
    store::{Store, now_ms},
};

#[derive(Parser)]
#[command(
    name = "icy",
    version,
    about = "I check, you run. A local gateway for your agents' MCP tools."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create ~/.icy with a config template, an admin token and the database
    Init,
    /// Run the gateway in the foreground
    Daemon,
    /// Add, revoke or list agents
    #[command(subcommand)]
    Agent(AgentCmd),
    /// Check the audit log's hash chain
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Pinned tool definitions: list them, or accept a changed one
    #[command(subcommand)]
    Pins(PinsCmd),
    /// Whether each upstream's tools can send data off this machine
    #[command(subcommand)]
    Upstream(UpstreamCmd),
    /// Stop an agent (or every agent) from making calls, starting with the next one
    Freeze {
        agent: Option<String>,
        #[arg(long, conflicts_with = "agent")]
        all: bool,
        /// Also stop the upstream tool processes
        #[arg(long)]
        hard: bool,
    },
    /// Undo a freeze
    Thaw {
        agent: Option<String>,
        #[arg(long, conflicts_with = "agent")]
        all: bool,
    },
    /// Agents, freeze state, upstreams and pending approvals
    Status,
    /// Recent calls and decisions
    Log {
        #[arg(short = 'n', default_value_t = 50)]
        n: usize,
        #[arg(long)]
        agent: Option<String>,
    },
    /// Record a Claude Code hook event (stdin) in the audit log. Never asks, always exits 0
    Observe {
        #[arg(long)]
        agent: String,
    },
    /// Ask the owner and wait. Exit 0 = approved, 2 = denied, timed out or unreachable
    Ask {
        #[arg(long)]
        agent: String,
        /// What the agent wants to do. `-` reads stdin: plain text, or a Claude Code hook's JSON
        #[arg(long)]
        summary: String,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Recompute every hash and link. Exit 0 = intact, 1 = edited, missing or cut-off rows
    Verify {
        /// Also check every recorded anchor (and the anchor file) against the log
        #[arg(long)]
        anchor: bool,
    },
}

#[derive(Subcommand)]
enum PinsCmd {
    /// Every tool icy has seen, and whether its definition changed since it was pinned
    List,
    /// Accept a tool's current definition as its new pin, so calls stop needing approval
    Accept {
        /// The tool, as agents see it (`upstream__tool`)
        tool: Option<String>,
        /// Accept every changed tool
        #[arg(long, conflicts_with = "tool")]
        all: bool,
        /// Only accept the definition whose hash starts with this (as `icy pins list` shows it),
        /// so a definition that changed again since you looked is not accepted
        #[arg(long, requires = "tool")]
        hash: Option<String>,
    },
}

#[derive(Subcommand)]
enum UpstreamCmd {
    /// Each upstream and how its outbound status is decided
    List,
    /// Ask, once per upstream, whether its tools can send data off this machine. Upstreams that
    /// set `outbound` in the config, or were already answered, are skipped
    Review,
    /// Answer for one upstream without being asked
    Set {
        name: String,
        #[arg(value_parser = ["yes", "no"])]
        outbound: String,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Create an agent and print its key (shown once)
    Add { name: String },
    /// Permanently delete an agent's key
    Revoke { name: String },
    /// List agents
    List,
}

pub fn main() -> ExitCode {
    // `icy observe` is a Claude Code hook: exit code 2 would block the tool call it observes.
    // It must exit 0 whatever happens, including a usage error or a build without `observe`.
    let observe = std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("observe"));
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if observe {
                if std::env::var_os("ICY_OBSERVE_DEBUG").is_some() {
                    eprintln!("icy observe: {e}");
                }
                return ExitCode::SUCCESS;
            }
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            if observe {
                return ExitCode::SUCCESS;
            }
            eprintln!("icy: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(cli.cmd)) {
        Ok(code) => code,
        Err(e) => {
            if observe {
                if std::env::var_os("ICY_OBSERVE_DEBUG").is_some() {
                    eprintln!("icy observe: {e:#}");
                }
                return ExitCode::SUCCESS;
            }
            eprintln!("icy: {e:#}");
            // `icy ask` fails closed: any error means "no".
            ExitCode::from(2)
        }
    }
}

async fn run(cmd: Cmd) -> Result<ExitCode> {
    let paths = Paths::discover()?;
    match cmd {
        Cmd::Init => init(&paths)?,
        Cmd::Daemon => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "icy=info,warn".into()),
                )
                .with_target(false)
                .init();
            crate::daemon::run(&paths).await?;
        }
        Cmd::Upstream(cmd) => upstream_cmd(&paths, cmd)?,
        Cmd::Agent(AgentCmd::Add { name }) => {
            let key = store(&paths)?.add_agent(&name)?;
            let listen = Config::load(&paths.config())
                .map(|c| c.listen.to_string())
                .unwrap_or_else(|_| crate::config::DEFAULT_LISTEN.into());
            println!("Agent {name} added. Its key, shown only this once:\n\n  {key}\n");
            println!("Connect it, for example with Claude Code:\n");
            println!(
                "  claude mcp add --transport http icy http://{listen}/mcp --header \"Authorization: Bearer {key}\"\n"
            );
            println!(
                "Rules for it go under [agents.{name}.tools] in {}.",
                paths.config().display()
            );
        }
        Cmd::Agent(AgentCmd::Revoke { name }) => {
            if !store(&paths)?.revoke_agent(&name)? {
                bail!("no agent named {name}");
            }
            println!("Agent {name} revoked. Its key no longer works.");
        }
        Cmd::Agent(AgentCmd::List) => {
            for a in store(&paths)?.agents()? {
                println!("{}{}", a.name, if a.frozen { "  (frozen)" } else { "" });
            }
        }
        Cmd::Audit(AuditCmd::Verify { anchor }) => {
            let st = store(&paths)?;
            let r = st.verify_audit()?;
            let older = if r.unchained > 0 {
                format!(", plus {} older rows from before the chain", r.unchained)
            } else {
                String::new()
            };
            match r.problem {
                None => println!("Audit log intact: {} chained rows{older}.", r.chained),
                Some(p) => {
                    println!("Audit log NOT intact: {p}.");
                    println!("Checked {} rows before the problem{older}.", r.chained);
                    return Ok(ExitCode::FAILURE);
                }
            }
            if anchor {
                let cfg = Config::load(&paths.config())?;
                let n = st.anchors()?.len()
                    + cfg
                        .audit
                        .anchor_file
                        .as_deref()
                        .map(|p| crate::anchor::read_file(p).map(|v| v.len()).unwrap_or(0))
                        .unwrap_or(0);
                match crate::anchor::verify(&st, &cfg.audit)? {
                    // Nothing chained yet means nothing to anchor yet (a fresh install, or
                    // anchoring enabled before the first call): not a mismatch.
                    None if n == 0 && st.audit_head()?.is_none() => {
                        println!("The log has no chained rows yet: nothing to compare.")
                    }
                    None if n == 0 && cfg.audit.anchor != crate::config::AnchorMode::Off => {
                        println!(
                            "Anchoring is configured but no anchors are recorded locally; \
                             the log can't be compared against them."
                        );
                        return Ok(ExitCode::FAILURE);
                    }
                    None if n == 0 => {
                        println!(
                            "No anchors recorded: run with [audit] anchor set to compare against."
                        )
                    }
                    None => println!("Anchors match the log ({n} anchor(s) checked)."),
                    Some(p) => {
                        println!("Audit log does NOT match its anchors: {p}.");
                        return Ok(ExitCode::FAILURE);
                    }
                }
            }
        }
        Cmd::Pins(PinsCmd::List) => {
            let pins = store(&paths)?.pins()?;
            if pins.is_empty() {
                println!(
                    "No tools seen yet. Pins are recorded when an agent lists or calls tools."
                );
            }
            for p in pins {
                if p.pinned_hash == p.seen_hash {
                    println!("{}  pinned {}", p.tool, &p.pinned_hash[..12]);
                } else {
                    println!(
                        "{}  CHANGED {}  (pinned {}, now {}; calls need approval until accepted: \
                         icy pins accept {} --hash {})",
                        p.tool,
                        p.changed_at.map(fmt_time).unwrap_or_default(),
                        &p.pinned_hash[..12],
                        &p.seen_hash[..12],
                        p.tool,
                        &p.seen_hash[..12]
                    );
                }
            }
        }
        Cmd::Pins(PinsCmd::Accept { tool, all, hash }) => {
            let tool = match (tool, all) {
                (Some(t), false) => Some(t),
                (None, true) => None,
                _ => bail!("name a tool or pass --all"),
            };
            let n = store(&paths)?.accept_pins(tool.as_deref(), hash.as_deref())?;
            match (n, tool) {
                (0, Some(t)) if hash.is_some() => println!(
                    "{t} has no changed definition with that hash. Run `icy pins list` again."
                ),
                (0, Some(t)) => println!("{t} has no changed definition to accept."),
                (0, None) => println!("No changed definitions to accept."),
                (n, _) => println!("Accepted {n} changed definition(s)."),
            }
        }
        Cmd::Freeze { agent, all, hard } => {
            let target = target(agent, all)?;
            killswitch::set(&store(&paths)?, &target, true)?;
            println!("{} {}.", paint("FROZEN", Color::Blue), describe(&target));
            match admin::<_, FreezeReport>(&paths, "freeze", &FreezeBody { target, hard }).await {
                Ok(r) => {
                    if r.denied_pending > 0 {
                        println!("Denied {} pending approval(s).", r.denied_pending);
                    }
                    if hard {
                        println!("Stopped {} upstream connection(s).", r.stopped_upstreams);
                    }
                }
                Err(_) if hard => {
                    println!("Daemon not reachable, so no processes to stop. The freeze is saved.")
                }
                Err(_) => println!(
                    "Daemon not reachable. The freeze is saved and applies when it starts."
                ),
            }
        }
        Cmd::Thaw { agent, all } => {
            let target = target(agent, all)?;
            let s = store(&paths)?;
            killswitch::set(&s, &target, false)?;
            let _ = admin::<_, ()>(
                &paths,
                "thaw",
                &FreezeBody {
                    target: target.clone(),
                    hard: false,
                },
            )
            .await;
            println!("Thawed {}.", describe(&target));
            if matches!(target, Target::Agent(_)) && s.global_frozen()? {
                println!(
                    "Note: everything is still frozen by `icy freeze --all`. Use `icy thaw --all`."
                );
            }
        }
        Cmd::Status => status(&paths).await?,
        Cmd::Log { n, agent } => log(&paths, n, agent.as_deref())?,
        Cmd::Observe { agent } => {
            // Recording must never get in the agent's way: any failure is silent and exits 0.
            let (bytes, truncated) = read_stdin_bytes(OBSERVE_STDIN_MAX).unwrap_or_default();
            let input = String::from_utf8_lossy(&bytes).into_owned();
            let body = if truncated {
                // Too large to keep whole: record that, redacted, instead of silently dropping.
                Some(crate::daemon::ObserveBody {
                    agent: agent.clone(),
                    event: "Unknown".into(),
                    tool: "(payload over limit)".into(),
                    input: serde_json::Value::String(redact::text(&input)),
                    result: None,
                })
            } else {
                observe_body(&agent, &input).or_else(|| {
                    // Not hook JSON at all: still recorded, marked as such, so the call
                    // doesn't vanish. Valid JSON without a tool_name is simply not an event.
                    let not_json = serde_json::from_str::<serde_json::Value>(&input).is_err();
                    (not_json && !input.trim().is_empty()).then(|| crate::daemon::ObserveBody {
                        agent: agent.clone(),
                        event: "Unknown".into(),
                        tool: "(unreadable hook payload)".into(),
                        input: serde_json::Value::String(redact::text(&input)),
                        result: None,
                    })
                })
            };
            if let Some(body) = body {
                let r: Result<serde_json::Value> = admin(&paths, "observe", &body).await;
                if let Err(e) = r
                    && std::env::var_os("ICY_OBSERVE_DEBUG").is_some()
                {
                    eprintln!("icy observe: {e:#}");
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        Cmd::Ask { agent, summary } => {
            let summary = if summary == "-" {
                hook_summary(&read_stdin()?)
            } else {
                summary
            };
            let body = AskBody { agent, summary };
            let a: AskAnswer = admin(&paths, "ask", &body)
                .await
                .context("can't reach the icy daemon; treating as deny")?;
            if a.approved {
                eprintln!("{}", paint("APPROVED", Color::Green));
                return Ok(ExitCode::SUCCESS);
            }
            eprintln!("{}: {}", paint("DENIED", Color::Red), a.message);
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn upstream_cmd(paths: &Paths, cmd: UpstreamCmd) -> Result<()> {
    let cfg = Config::load(&paths.config())?;
    let st = store(paths)?;
    match cmd {
        UpstreamCmd::List => {
            if cfg.upstreams.is_empty() {
                println!("No upstreams in {}.", paths.config().display());
            }
            for (name, u) in &cfg.upstreams {
                let fp = crate::outbound::fingerprint(u);
                let what = match (u.outbound, &u.url, st.upstream_answer(name, &fp)?) {
                    (Some(o), _, _) => format!("outbound = {o} (config)"),
                    (None, Some(_), _) => {
                        "remote: outbound (set `outbound = false` in the config to change)".into()
                    }
                    (None, None, Some(o)) => format!(
                        "local; your answer: outbound = {o} (a tool's openWorldHint = true still \
                         makes it outbound)"
                    ),
                    (None, None, None) => "local; per tool from openWorldHint, tools without \
                                           one count as outbound (not answered: `icy upstream \
                                           review`)"
                        .into(),
                };
                println!("{name}  {what}");
                for (tool, o) in &u.outbound_tools {
                    println!("  {tool}  outbound = {o} (config)");
                }
            }
        }
        UpstreamCmd::Review => {
            let mut asked = 0;
            for (name, u) in &cfg.upstreams {
                let fp = crate::outbound::fingerprint(u);
                if !crate::outbound::askable(u) || st.upstream_answer(name, &fp)?.is_some() {
                    continue;
                }
                asked += 1;
                let what = u.url.as_deref().or(u.command.as_deref()).unwrap_or("");
                println!(
                    "{name} ({what}): can its tools send data off this machine (post, upload, \
                     email, call other services)?\nA tool that says it does (openWorldHint) \
                     counts as outbound whatever you answer. If the command or its arguments \
                     change, you will be asked again."
                );
                let o = loop {
                    print!("Outbound? [Y/n] ");
                    use std::io::Write;
                    std::io::stdout().flush()?;
                    let mut line = String::new();
                    if std::io::stdin().read_line(&mut line)? == 0 {
                        bail!("no answer; nothing stored for {name}");
                    }
                    match line.trim().to_ascii_lowercase().as_str() {
                        "" | "y" | "yes" => break true,
                        "n" | "no" => break false,
                        _ => println!("Answer y or n."),
                    }
                };
                st.set_upstream_answer(name, &fp, o)?;
                println!("Stored: {name} outbound = {o}.\n");
            }
            if asked == 0 {
                println!(
                    "Nothing to ask: every local upstream is decided (config or an earlier \
                     answer), and remote ones always count as outbound."
                );
            }
        }
        UpstreamCmd::Set { name, outbound } => {
            let Some(u) = cfg.upstreams.get(&name) else {
                bail!("no upstream named {name} in {}", paths.config().display());
            };
            if u.url.is_some() {
                bail!(
                    "{name} is a remote server: its tools always count as outbound. Set \
                     `outbound = false` in the config if you are sure."
                );
            }
            let o = outbound == "yes";
            st.set_upstream_answer(&name, &crate::outbound::fingerprint(u), o)?;
            println!("Stored: {name} outbound = {o}.");
            if cfg.upstreams[&name].outbound.is_some() {
                println!("Note: `outbound` in the config overrides this answer.");
            }
        }
    }
    Ok(())
}

fn read_stdin() -> Result<String> {
    let (bytes, _) = read_stdin_bytes(64 * 1024)?;
    Ok(String::from_utf8(bytes)?)
}

/// Upper bound for an `icy observe` hook payload: enough for large file reads and writes.
const OBSERVE_STDIN_MAX: usize = 4 * 1024 * 1024;

/// Read stdin up to `max` bytes. Returns the bytes and whether more input was there.
fn read_stdin_bytes(max: usize) -> Result<(Vec<u8>, bool)> {
    use std::io::Read;
    let mut buf = Vec::new();
    std::io::stdin()
        .take(max as u64 + 1)
        .read_to_end(&mut buf)?;
    let truncated = buf.len() > max;
    buf.truncate(max);
    Ok((buf, truncated))
}

/// Turn a Claude Code hook payload (`{"tool_name": "Bash", "tool_input": {"command": ...}}`)
/// into one plain line, such as `Bash: git push origin main`. Plain text passes through.
/// Turn a Claude Code hook's JSON into an observe event. `None` if it isn't hook JSON.
pub fn observe_body(agent: &str, input: &str) -> Option<crate::daemon::ObserveBody> {
    let v: serde_json::Value = serde_json::from_str(input).ok()?;
    let tool = v.get("tool_name")?.as_str()?.to_string();
    Some(crate::daemon::ObserveBody {
        agent: agent.to_string(),
        event: v
            .get("hook_event_name")
            .and_then(|e| e.as_str())
            .unwrap_or("PreToolUse")
            .to_string(),
        tool,
        input: v.get("tool_input").cloned().unwrap_or_default(),
        result: v.get("tool_response").cloned(),
    })
}

pub fn hook_summary(input: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(input) else {
        return input.trim().to_string();
    };
    let tool = v
        .get("tool_name")
        .and_then(|t| t.as_str())
        .unwrap_or("tool");
    let ti = v.get("tool_input");
    let detail = ["command", "file_path", "url", "description", "prompt"]
        .iter()
        .find_map(|k| ti.and_then(|t| t.get(*k)).and_then(|x| x.as_str()))
        .map(str::to_string)
        .unwrap_or_else(|| ti.map(|t| t.to_string()).unwrap_or_default());
    format!("{tool}: {detail}")
}

fn store(paths: &Paths) -> Result<Store> {
    if !paths.db().exists() {
        bail!("{} not found (run `icy init` first)", paths.db().display());
    }
    Store::open(&paths.db())
}

fn target(agent: Option<String>, all: bool) -> Result<Target> {
    match (agent, all) {
        (Some(a), false) => Ok(Target::Agent(a)),
        (None, true) => Ok(Target::All),
        _ => bail!("name an agent or pass --all"),
    }
}

fn describe(t: &Target) -> String {
    match t {
        Target::All => "every agent".into(),
        Target::Agent(a) => format!("agent {a}"),
    }
}

fn init(paths: &Paths) -> Result<()> {
    std::fs::create_dir_all(&paths.home)
        .with_context(|| format!("can't create {}", paths.home.display()))?;
    if paths.config().exists() {
        println!("Kept existing {}", paths.config().display());
    } else {
        std::fs::write(paths.config(), TEMPLATE)?;
        println!("Wrote {}", paths.config().display());
    }
    if paths.admin_token().exists() {
        println!("Kept existing {}", paths.admin_token().display());
    } else {
        write_private(&paths.admin_token(), &keys::hex(&keys::random_bytes()))?;
        println!(
            "Wrote {} (readable only by you)",
            paths.admin_token().display()
        );
    }
    Store::open(&paths.db())?;
    println!("Database at {}\n", paths.db().display());
    println!("Next: add an upstream to icy.toml, run `icy agent add <name>`, then `icy daemon`.");
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, text: &str) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, text: &str) -> Result<()> {
    // On Windows the file inherits the user profile's ACL, which only the user (and admins) can read.
    std::fs::write(path, text)?;
    Ok(())
}

/// Call the daemon's admin API on loopback.
async fn admin<B: Serialize, R: DeserializeOwned>(
    paths: &Paths,
    path: &str,
    body: &B,
) -> Result<R> {
    let cfg = Config::load(&paths.config())?;
    let token = crate::daemon::read_admin_token(paths)?;
    let url = format!("http://{}/admin/{path}", cfg.listen);
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .no_proxy();
    if path == "observe" {
        // A hook must not hold up the tool call: give up quickly on a slow daemon.
        builder = builder.timeout(Duration::from_millis(1500));
    }
    let client = builder.build()?;
    let req = if path == "status" {
        client.get(&url)
    } else {
        client
            .post(&url)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(body)?)
    };
    let resp = req.bearer_auth(token).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("daemon said {status}: {text}");
    }
    Ok(serde_json::from_str(&text)?)
}

async fn status(paths: &Paths) -> Result<()> {
    let s = store(paths)?;
    let daemon: Result<StatusBody> = admin(paths, "status", &()).await;
    match &daemon {
        Ok(d) => println!("icy {}  daemon: running", d.version),
        Err(_) => println!(
            "icy {}  daemon: {}",
            crate::VERSION,
            paint("not running", Color::Red)
        ),
    }
    if s.global_frozen()? {
        println!(
            "{} every agent (icy thaw --all to undo)",
            paint("FROZEN", Color::Blue)
        );
    }
    let agents = s.agents()?;
    println!();
    if agents.is_empty() {
        println!("No agents yet. Add one with `icy agent add <name>`.");
    } else {
        println!(
            "{:<20} {:<8} {:>9}  LAST CALL",
            "AGENT", "STATE", "CALLS 24H"
        );
        for a in agents {
            let state = if a.frozen {
                paint(&format!("{:<8}", "frozen"), Color::Blue)
            } else {
                format!("{:<8}", "active")
            };
            let last = a.last_call.map(ago).unwrap_or_else(|| "never".into());
            println!("{:<20} {state} {:>9}  {last}", a.name, a.calls_24h);
        }
    }
    if let Ok(d) = daemon {
        println!();
        for u in &d.upstreams {
            let kind = if u.local { "local" } else { "remote" };
            let state = if u.connected {
                "connected"
            } else {
                "not connected"
            };
            println!("upstream {:<14} {kind:<6}  {state}", u.name);
        }
        if d.adapters == 0 {
            println!("\nNo approval channel configured: calls that need approval are denied.");
        }
        if !d.pending.is_empty() {
            println!("\nWaiting for you:");
            for p in d.pending {
                println!(
                    "  {}  {} wants {} ({}s)",
                    p.id,
                    p.agent,
                    p.tool,
                    p.waiting_ms / 1000
                );
            }
        }
    }
    Ok(())
}

fn log(paths: &Paths, n: usize, agent: Option<&str>) -> Result<()> {
    let rows = store(paths)?.recent_audit(n, agent)?;
    if rows.is_empty() {
        println!("No calls yet.");
    }
    for r in rows {
        let color = match r.decision.as_str() {
            "allow" | "approved" => Color::Green,
            "frozen" => Color::Blue,
            "deny" | "denied" | "timeout" | "no-channel" | "error" | "unknown" => Color::Red,
            _ => Color::Yellow,
        };
        let by = r.by.map(|b| format!(" by {b}")).unwrap_or_default();
        let reasons = if r.reasons.is_empty() {
            String::new()
        } else {
            format!("  [{}]", r.reasons)
        };
        println!(
            "{}  {:<14} {:<28} {}{by}  {} {}ms  {}{reasons}",
            fmt_time(r.ts),
            r.agent,
            r.tool,
            paint(&format!("{:<9}", r.decision.to_uppercase()), color),
            r.outcome,
            r.duration_ms,
            r.args_preview
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Color {
    Green,
    Yellow,
    Red,
    Blue,
}

/// Decisions are the only thing icy colors, and always next to their word.
fn paint(text: &str, c: Color) -> String {
    if !std::io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some() {
        return text.to_string();
    }
    let code = match c {
        Color::Green => 32,
        Color::Yellow => 33,
        Color::Red => 31,
        Color::Blue => 34,
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

fn ago(ts: i64) -> String {
    let s = (now_ms() - ts).max(0) / 1000;
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

/// `YYYY-MM-DD HH:MM:SSZ` in UTC, without a date library.
pub fn fmt_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hook_summaries() {
        let j = r#"{"tool_name":"Bash","tool_input":{"command":"git push origin main","description":"Push"}}"#;
        assert_eq!(hook_summary(j), "Bash: git push origin main");
        let j = r#"{"tool_name":"Write","tool_input":{"file_path":"/etc/hosts","content":"x"}}"#;
        assert_eq!(hook_summary(j), "Write: /etc/hosts");
        assert_eq!(
            hook_summary(
                "  deploy to prod 
"
            ),
            "deploy to prod"
        );
    }

    #[test]
    fn formats_utc_times() {
        assert_eq!(fmt_time(0), "1970-01-01 00:00:00Z");
        assert_eq!(fmt_time(1_795_000_000_000), "2026-11-18 11:06:40Z");
        assert_eq!(fmt_time(951_782_400_000), "2000-02-29 00:00:00Z");
    }
}
