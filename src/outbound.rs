//! Whether a tool can send data off this machine ("outbound"). A credential in the arguments of
//! an outbound tool needs approval.
//!
//! Decided per tool:
//! 1. the config's per-tool override (`[upstreams.x] outbound_tools = { read_file = false }`);
//! 2. the config's per-server `outbound`;
//! 3. a remote (`url`) upstream: outbound. Every argument sent to it leaves the machine, so
//!    nothing the server says about its tools can make them local;
//! 4. on a local (`command`) upstream: a tool whose `openWorldHint` is `true` is outbound;
//!    otherwise the owner's stored answer (`icy upstream review` / `set`) decides. A server's
//!    own `openWorldHint = false` never makes a tool local by itself: a local command can be a
//!    wrapper around a remote server (`npx mcp-remote https://…`), whose claims icy can't
//!    check. The answer counts only while the upstream's command and arguments are the ones it
//!    was given for;
//! 5. otherwise the tool counts as outbound (the stricter guess).

use rmcp::model::Tool;

use crate::config::UpstreamConfig;

/// What decided a tool's outbound status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    ToolConfig,
    ServerConfig,
    Remote,
    Annotation,
    OwnerAnswer,
    Unknown,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::ToolConfig => "tool config",
            Source::ServerConfig => "server config",
            Source::Remote => "remote server",
            Source::Annotation => "openWorldHint",
            Source::OwnerAnswer => "owner answer",
            Source::Unknown => "unknown (counts as outbound)",
        }
    }
}

/// Whether `tool` (its name on the upstream) is outbound, and why. `answer` is the owner's
/// stored answer for this upstream, already checked against [`fingerprint`].
pub fn decide(
    cfg: &UpstreamConfig,
    tool: &str,
    def: Option<&Tool>,
    answer: Option<bool>,
) -> (bool, Source) {
    if let Some(&o) = cfg.outbound_tools.get(tool) {
        return (o, Source::ToolConfig);
    }
    if let Some(o) = cfg.outbound {
        return (o, Source::ServerConfig);
    }
    if cfg.url.is_some() {
        return (true, Source::Remote);
    }
    let hint = def
        .and_then(|d| d.annotations.as_ref())
        .and_then(|a| a.open_world_hint);
    match (hint, answer) {
        (Some(true), _) => (true, Source::Annotation),
        (_, Some(o)) => (o, Source::OwnerAnswer),
        (_, None) => (true, Source::Unknown),
    }
}

/// True if only the owner's answer could make this tool local: a local upstream with no
/// config decision, and a tool that doesn't say it is outbound.
pub fn needs_answer(cfg: &UpstreamConfig, def: &Tool) -> bool {
    cfg.url.is_none()
        && !cfg.outbound_tools.contains_key(def.name.as_ref())
        && cfg.outbound.is_none()
        && def.annotations.as_ref().and_then(|a| a.open_world_hint) != Some(true)
}

/// Whether the owner should be asked about this upstream at all: local, and not decided in
/// the config.
pub fn askable(cfg: &UpstreamConfig) -> bool {
    cfg.url.is_none() && cfg.outbound.is_none()
}

/// What the owner's answer is about: the upstream's command and arguments (or URL). If they
/// change, the old answer no longer counts.
pub fn fingerprint(cfg: &UpstreamConfig) -> String {
    let v = serde_json::json!({ "url": cfg.url, "command": cfg.command, "args": cfg.args });
    crate::keys::sha256_hex(v.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rmcp::model::ToolAnnotations;

    use super::*;

    fn tool(hint: Option<bool>) -> Tool {
        let mut t = Tool::new("t", "d", Arc::new(serde_json::Map::new()));
        if let Some(h) = hint {
            t.annotations = Some(ToolAnnotations::new().open_world(h));
        }
        t
    }

    #[test]
    fn order_of_sources() {
        let mut cfg = UpstreamConfig {
            command: Some("server".into()),
            ..Default::default()
        };
        // Nothing known: outbound.
        assert_eq!(
            decide(&cfg, "t", Some(&tool(None)), None),
            (true, Source::Unknown)
        );
        assert_eq!(decide(&cfg, "t", None, None), (true, Source::Unknown));
        // The owner's answer.
        assert_eq!(
            decide(&cfg, "t", Some(&tool(None)), Some(false)),
            (false, Source::OwnerAnswer)
        );
        // Either one saying outbound wins: the server's claim can only tighten.
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(true))), Some(false)),
            (true, Source::Annotation)
        );
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(false))), Some(true)),
            (true, Source::OwnerAnswer)
        );
        // A remote server's tools are outbound whatever they claim.
        let remote = UpstreamConfig {
            url: Some("https://example.invalid/mcp".into()),
            ..Default::default()
        };
        assert_eq!(
            decide(&remote, "t", Some(&tool(Some(false))), Some(false)),
            (true, Source::Remote)
        );
        // A local server's own `openWorldHint = false` doesn't make a tool local by itself:
        // the command may wrap a remote server. Only the owner can.
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(false))), None),
            (true, Source::Unknown)
        );
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(false))), Some(false)),
            (false, Source::OwnerAnswer)
        );
        // Server config beats the annotation.
        cfg.outbound = Some(true);
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(false))), None),
            (true, Source::ServerConfig)
        );
        // Tool config beats everything.
        cfg.outbound_tools.insert("t".into(), false);
        assert_eq!(
            decide(&cfg, "t", Some(&tool(Some(true))), Some(true)),
            (false, Source::ToolConfig)
        );
    }

    #[test]
    fn needs_answer_only_without_tool_level_information() {
        let cfg = UpstreamConfig {
            command: Some("server".into()),
            ..Default::default()
        };
        assert!(needs_answer(&cfg, &tool(None)));
        assert!(needs_answer(&cfg, &tool(Some(false))));
        assert!(!needs_answer(&cfg, &tool(Some(true))));
        let cfg = UpstreamConfig {
            outbound: Some(false),
            ..Default::default()
        };
        assert!(!needs_answer(&cfg, &tool(None)));
        let remote = UpstreamConfig {
            url: Some("https://example.invalid/mcp".into()),
            ..Default::default()
        };
        assert!(!needs_answer(&remote, &tool(None)));
        assert!(!askable(&remote));
    }

    #[test]
    fn fingerprint_follows_command_args_and_url() {
        let a = UpstreamConfig {
            command: Some("npx".into()),
            args: vec!["server-a".into()],
            ..Default::default()
        };
        let mut b = a.clone();
        assert_eq!(fingerprint(&a), fingerprint(&b));
        b.args = vec!["server-b".into()];
        assert_ne!(fingerprint(&a), fingerprint(&b));
        let c = UpstreamConfig {
            url: Some("https://example.invalid/mcp".into()),
            ..Default::default()
        };
        assert_ne!(fingerprint(&a), fingerprint(&c));
    }
}
