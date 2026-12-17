//! `~/.icy/icy.toml` and the files that live next to it.
//!
//! The config file holds no secrets. Anything secret (upstream tokens, the Discord bot token, the Bird API key) is named
//! here by an environment variable and read from the environment at run time.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::policy::Rule;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8737";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default)]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub agents: BTreeMap<String, AgentConfig>,
    #[serde(default)]
    pub approvals: ApprovalsConfig,
    #[serde(default)]
    pub adapters: AdaptersConfig,
    #[serde(default)]
    pub checks: ChecksConfig,
    #[serde(default)]
    pub audit: AuditConfig,
}

/// How strictly audit head anchoring is enforced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnchorMode {
    /// No anchoring.
    #[default]
    Off,
    /// Anchoring is attempted; failures are logged.
    Optional,
    /// icy refuses to serve if the first anchor fails, and stops if a later one fails.
    Required,
}

/// Audit log anchoring (`[audit]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default)]
    pub anchor: AnchorMode,
    /// A file outside the agent's reach: one `<id> <hash>` line is appended per anchor.
    pub anchor_file: Option<PathBuf>,
    /// An `https://` endpoint that receives `POST {"id","hash","ts"}` for each anchor.
    pub anchor_url: Option<String>,
    /// Environment variable holding the HMAC secret for `X-Icy-Signature` on anchor posts.
    pub anchor_secret_env: Option<String>,
    #[serde(default = "default_anchor_interval")]
    pub anchor_interval_seconds: u64,
}

fn default_anchor_interval() -> u64 {
    300
}

impl Default for AuditConfig {
    fn default() -> Self {
        toml::from_str("").expect("empty [audit] parses")
    }
}

/// What a deterministic check does when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckMode {
    Off,
    Ask,
    Deny,
}

impl CheckMode {
    /// The rule the check adds, if it is on.
    pub fn rule(self) -> Option<Rule> {
        match self {
            CheckMode::Off => None,
            CheckMode::Ask => Some(Rule::Ask),
            CheckMode::Deny => Some(Rule::Deny),
        }
    }
}

/// Settings for icy's own checks (`[checks]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksConfig {
    /// URL arguments pointing at loopback, link-local, private, CGNAT or metadata addresses,
    /// or at icy itself. Default `deny`.
    #[serde(default = "deny")]
    pub url_guard: CheckMode,
    /// Calls per agent per minute before `rate` applies. Default: no limit.
    pub rate_per_minute: Option<u32>,
    /// What happens over `rate_per_minute`. Default `ask`.
    #[serde(default = "ask")]
    pub rate: CheckMode,
    /// The same tool with identical arguments more than `loop_repeats` times in
    /// `loop_window_seconds`. Default `ask`.
    #[serde(default = "ask")]
    pub loop_guard: CheckMode,
    #[serde(default = "default_loop_repeats")]
    pub loop_repeats: u32,
    #[serde(default = "default_loop_window")]
    pub loop_window_seconds: u64,
    /// After a blocked call, the same tool with the same argument names aimed at a different
    /// target within `repeat_after_deny_seconds`. Default `ask`.
    #[serde(default = "ask")]
    pub repeat_after_deny: CheckMode,
    #[serde(default = "default_repeat_window")]
    pub repeat_after_deny_seconds: u64,
    /// Tools (full names `upstream__tool`, globs allowed) whose whole `http`/`https` URL
    /// argument is rewritten to the IP address icy resolved and checked, so the tool can't
    /// look the name up again to a different address (DNS rebinding). Default: none.
    #[serde(default)]
    pub pin_resolved_ip: Vec<String>,
}

impl Default for ChecksConfig {
    fn default() -> Self {
        toml::from_str("").expect("empty [checks] parses")
    }
}

fn deny() -> CheckMode {
    CheckMode::Deny
}
fn ask() -> CheckMode {
    CheckMode::Ask
}
fn default_loop_repeats() -> u32 {
    5
}
fn default_loop_window() -> u64 {
    60
}
fn default_repeat_window() -> u64 {
    120
}

impl Default for Config {
    fn default() -> Self {
        toml::from_str("").expect("empty config parses")
    }
}

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN.parse().expect("valid default address")
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Remote MCP server (streamable HTTP).
    pub url: Option<String>,
    /// Environment variable holding a bearer token for `url`.
    pub token_env: Option<String>,
    /// Local MCP server (stdio), spawned by icy.
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra environment variables passed to the child. Everything else is withheld.
    #[serde(default)]
    pub env_allow: Vec<String>,
    /// Seconds to wait for one tool call. Default 300.
    pub timeout_seconds: Option<u64>,
    /// Whether every tool on this upstream can send data off the machine. Unset: each tool's
    /// `openWorldHint` annotation decides, then the owner's answer (`icy upstream review`), and
    /// a tool with neither counts as outbound. A credential in the arguments of an outbound
    /// tool needs approval.
    pub outbound: Option<bool>,
    /// Per-tool override of `outbound`, by the tool's upstream name (`read_file = false`).
    /// Wins over everything else.
    #[serde(default)]
    pub outbound_tools: BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Tool rules: `"upstream__tool"`, glob patterns such as `"github__*"`, and `"*"`.
    #[serde(default)]
    pub tools: BTreeMap<String, Rule>,
    /// Conditions on argument values (`[[agents.<name>.when]]`); they can only tighten.
    #[serde(default)]
    pub when: Vec<crate::when::WhenRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalsConfig {
    #[serde(default)]
    pub adapters: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            adapters: Vec::new(),
            timeout_seconds: default_timeout(),
        }
    }
}

fn default_timeout() -> u64 {
    120
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdaptersConfig {
    pub discord: Option<DiscordConfig>,
    pub sms: Option<SmsConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmsConfig {
    /// Environment variable holding your Bird API key (`bk_us1_...` or `bk_eu1_...`).
    pub api_key_env: String,
    /// The number your Bird workspace sends from, as `+` and digits.
    pub from: String,
    /// Phone numbers allowed to answer.
    pub to: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscordConfig {
    /// Environment variable holding your bot's token.
    pub token_env: String,
    /// The channel the bot posts questions in.
    pub channel_id: String,
    /// Discord user IDs allowed to answer.
    pub approver_ids: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("can't read {} (run `icy init` first)", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid config in {}", path.display()))
    }

    pub fn validate(&self) -> Result<()> {
        if !self.listen.ip().is_loopback() {
            bail!(
                "listen must be a loopback address (127.0.0.1 or ::1), got {}",
                self.listen
            );
        }
        for (name, up) in &self.upstreams {
            if !valid_name(name) || name.contains("__") {
                bail!("upstream name {name:?}: use lowercase letters, digits, '-' and single '_'");
            }
            match (&up.url, &up.command) {
                (Some(url), None) => {
                    if !(url.starts_with("https://") || url.starts_with("http://")) {
                        bail!("upstream {name}: url must start with https:// or http://");
                    }
                }
                (None, Some(_)) => {
                    if up.token_env.is_some() {
                        bail!("upstream {name}: token_env only applies to url upstreams");
                    }
                }
                _ => bail!("upstream {name}: set exactly one of `url` or `command`"),
            }
        }
        for (name, agent) in &self.agents {
            if !valid_name(name) {
                bail!("agent name {name:?}: use lowercase letters, digits, '-' and '_'");
            }
            for w in &agent.when {
                w.validate()
                    .with_context(|| format!("agents.{name}.when"))?;
            }
        }
        for a in &self.approvals.adapters {
            match a.as_str() {
                "discord" => match &self.adapters.discord {
                    Some(d) => {
                        if !snowflake(&d.channel_id) {
                            bail!(
                                "adapters.discord.channel_id must be a Discord ID (digits, in quotes)"
                            );
                        }
                        if d.approver_ids.is_empty()
                            || !d.approver_ids.iter().all(|id| snowflake(id))
                        {
                            bail!(
                                "adapters.discord.approver_ids must list at least one Discord user ID"
                            );
                        }
                    }
                    None => {
                        bail!("approvals.adapters lists discord but [adapters.discord] is missing")
                    }
                },
                "sms" => match &self.adapters.sms {
                    Some(s) => {
                        if !phone_number(&s.from)
                            || s.to.is_empty()
                            || !s.to.iter().all(|n| phone_number(n))
                        {
                            bail!(
                                "adapters.sms: from and to must be numbers like +15550000001, with at least one in to"
                            );
                        }
                    }
                    None => bail!("approvals.adapters lists sms but [adapters.sms] is missing"),
                },
                other => {
                    bail!("unknown approval adapter {other:?} (supported: discord, sms)")
                }
            }
        }
        if self.approvals.timeout_seconds == 0 || self.approvals.timeout_seconds > 3600 {
            bail!("approvals.timeout_seconds must be between 1 and 3600");
        }
        if let Some(url) = &self.audit.anchor_url
            && !url.starts_with("https://")
        {
            bail!("audit.anchor_url must start with https://");
        }
        if self.audit.anchor != AnchorMode::Off
            && self.audit.anchor_file.is_none()
            && self.audit.anchor_url.is_none()
        {
            bail!("audit.anchor is set but neither anchor_file nor anchor_url is configured");
        }
        if self.audit.anchor != AnchorMode::Off && self.audit.anchor_interval_seconds < 5 {
            bail!("audit.anchor_interval_seconds must be at least 5");
        }
        Ok(())
    }

    pub fn when_for(&self, agent: &str) -> &[crate::when::WhenRule] {
        self.agents
            .get(agent)
            .map(|a| a.when.as_slice())
            .unwrap_or(&[])
    }

    pub fn rules_for(&self, agent: &str) -> BTreeMap<String, Rule> {
        self.agents
            .get(agent)
            .map(|a| a.tools.clone())
            .unwrap_or_default()
    }
}

/// E.164: `+`, then 8 to 15 digits.
fn phone_number(n: &str) -> bool {
    n.strip_prefix('+')
        .is_some_and(|d| (8..=15).contains(&d.len()) && d.bytes().all(|b| b.is_ascii_digit()))
}

/// A Discord ID: a 64-bit number written as a string.
fn snowflake(id: &str) -> bool {
    (15..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// Agent and upstream names: short, lowercase, safe to print and to use in tool names.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Where icy keeps its files: `$ICY_HOME`, or `~/.icy`.
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
}

impl Paths {
    pub fn new(home: PathBuf) -> Self {
        Self { home }
    }

    pub fn discover() -> Result<Self> {
        if let Some(h) = std::env::var_os("ICY_HOME") {
            return Ok(Self::new(PathBuf::from(h)));
        }
        let base = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .context("can't find your home directory; set ICY_HOME")?;
        Ok(Self::new(PathBuf::from(base).join(".icy")))
    }

    pub fn config(&self) -> PathBuf {
        self.home.join("icy.toml")
    }
    pub fn db(&self) -> PathBuf {
        self.home.join("icy.db")
    }
    pub fn admin_token(&self) -> PathBuf {
        self.home.join("admin.token")
    }
}

pub const TEMPLATE: &str = r#"# icy configuration. This file holds no secrets: anything secret is read
# from the environment variable named here.
listen = "127.0.0.1:8737"

# A local (stdio) MCP server, spawned by icy. Its tools appear as files__<tool>.
# On Windows, run npm-based servers through cmd: command = "cmd", args = ["/c", "npx", ...]
# [upstreams.files]
# command = "npx"
# args = ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/projects"]
# env_allow = []          # extra env vars for the child; everything else is withheld

# A remote (streamable HTTP) MCP server.
# [upstreams.github]
# url = "https://example-mcp.invalid/mcp"
# token_env = "ICY_UPSTREAM_GITHUB_TOKEN"

# Rules per agent. Most specific match wins; on a tie, deny beats ask beats allow.
# Anything unlisted is "ask".
# [agents.claude-code.tools]
# "files__read_file" = "allow"
# "files__write_file" = "ask"
# "files__*" = "ask"
# "*" = "deny"

[approvals]
adapters = []            # any of "discord", "sms"
timeout_seconds = 120    # no answer in time means deny

# [adapters.discord]             # your own bot; use a private channel
# token_env = "ICY_DISCORD_TOKEN"
# channel_id = "000000000000000000"
# approver_ids = ["000000000000000000"]   # only these users can answer

# [adapters.sms]
# api_key_env = "ICY_BIRD_API_KEY"
# from = "+15550000001"        # a number your Bird workspace owns
# to = ["+15550000002"]        # only these numbers can answer
"#;

#[cfg(test)]
mod tests {
    #[test]
    fn example_config_parses() {
        let cfg = Config::parse(include_str!("../examples/icy.toml")).unwrap();
        assert_eq!(cfg.checks.url_guard, CheckMode::Deny);
    }

    use super::*;

    #[test]
    fn template_parses() {
        let c = Config::parse(TEMPLATE).unwrap();
        assert_eq!(c.listen.to_string(), "127.0.0.1:8737");
        assert_eq!(c.approvals.timeout_seconds, 120);
    }

    #[test]
    fn rejects_public_listen() {
        assert!(Config::parse("listen = \"0.0.0.0:8737\"").is_err());
    }

    #[test]
    fn rejects_bad_upstreams() {
        assert!(Config::parse("[upstreams.a]\n").is_err());
        assert!(Config::parse("[upstreams.a]\nurl='https://x'\ncommand='y'").is_err());
        assert!(Config::parse("[upstreams.a__b]\ncommand='y'").is_err());
        assert!(Config::parse("[upstreams.a]\ncommand='y'\ntoken_env='T'").is_err());
        assert!(Config::parse("[upstreams.ok]\ncommand='y'").is_ok());
    }

    #[test]
    fn rejects_unknown_fields_and_adapters() {
        assert!(Config::parse("lisen = '127.0.0.1:1'").is_err());
        assert!(Config::parse("[approvals]\nadapters=['ntfy']").is_err()); // removed adapter
        assert!(Config::parse("[approvals]\nadapters=['discord']").is_err()); // no [adapters.discord]
        assert!(Config::parse("[approvals]\nadapters=['sms']").is_err());
    }

    #[test]
    fn sms_needs_real_numbers() {
        let with = |from: &str, to: &str| {
            Config::parse(&format!(
                "[approvals]\nadapters=['sms']\n[adapters.sms]\napi_key_env='K'\nfrom='{from}'\nto={to}"
            ))
        };
        assert!(with("+15550000001", "['+15550000002']").is_ok());
        assert!(with("+15550000001", "[]").is_err());
        assert!(with("5550000001", "['+15550000002']").is_err());
        assert!(with("+15550000001", "['+1 555 000 0002']").is_err());
    }

    #[test]
    fn discord_needs_a_channel_and_approvers() {
        let with = |channel: &str, approvers: &str| {
            Config::parse(&format!(
                "[approvals]\nadapters=['discord']\n[adapters.discord]\ntoken_env='T'\nchannel_id='{channel}'\napprover_ids={approvers}"
            ))
        };
        let id = "123456789012345678";
        assert!(with(id, &format!("['{id}']")).is_ok());
        assert!(with(id, "[]").is_err());
        assert!(with(id, "['dan']").is_err());
        assert!(with("general", &format!("['{id}']")).is_err());
        assert!(Config::parse("[approvals]\nadapters=['discord']").is_err());
    }
}
