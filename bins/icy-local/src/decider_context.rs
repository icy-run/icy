//! Untrusted text handed to the semantic decider: the called tool's pinned definition, other
//! tools' descriptions that mention it, and recent untrusted tool output from the same session.
//!
//! Everything here is evidence to score, never policy: a decider can only raise a verdict. Tool
//! output is recorded after secret sealing, so the buffer holds handles instead of secrets. Sizes
//! are bounded because each scored chunk is a model request made before the call proceeds.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde_json::Value;

use crate::upstream::McpListedTool;

/// Characters of tool definitions included per call.
const MAX_DEFINITION_CHARS: usize = 3_000;
/// Characters of recent tool output included per call.
const MAX_OUTPUT_CHARS: usize = 6_000;
/// Most recent untrusted outputs remembered per session.
const MAX_OUTPUTS_PER_SESSION: usize = 4;
/// Sessions remembered before the oldest is dropped.
const MAX_SESSIONS: usize = 512;

const CUT_MARKER: &str = "\n[ICY_CUT]\n";

/// Evidence and outbound-safe arguments for one decider evaluation.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeciderContext {
    /// Call arguments with secrets sealed and `redact_fields` applied.
    pub args: Value,
    /// Untrusted tool descriptions and tool output, fenced by the decider before scoring.
    pub untrusted_payloads: Vec<String>,
    /// `true` when some of that text was left out to stay within the size limits.
    pub truncated: bool,
}

/// Bounded per-session memory of recent untrusted tool output.
#[derive(Debug, Default)]
pub(crate) struct ToolOutputLog {
    inner: Mutex<LogState>,
}

#[derive(Debug, Default)]
struct LogState {
    sessions: HashMap<String, SessionLog>,
    order: VecDeque<String>,
}

#[derive(Debug, Default)]
struct SessionLog {
    outputs: VecDeque<String>,
    dropped: bool,
}

impl ToolOutputLog {
    /// Remembers already sealed `text` returned by `namespaced_tool`.
    pub(crate) fn record(&self, session_id: &str, namespaced_tool: &str, text: &str) {
        let (body, cut) = clip(text, MAX_OUTPUT_CHARS);
        let mut guard = self.lock();
        if !guard.sessions.contains_key(session_id) {
            if guard.order.len() >= MAX_SESSIONS
                && let Some(oldest) = guard.order.pop_front()
            {
                guard.sessions.remove(&oldest);
            }
            guard.order.push_back(session_id.to_owned());
        }
        let log = guard.sessions.entry(session_id.to_owned()).or_default();
        log.dropped |= cut;
        log.outputs
            .push_back(format!("tool_result from {namespaced_tool}:\n{body}"));
        if log.outputs.len() > MAX_OUTPUTS_PER_SESSION {
            log.outputs.pop_front();
            log.dropped = true;
        }
    }

    pub(crate) fn drop_session(&self, session_id: &str) {
        let mut guard = self.lock();
        guard.sessions.remove(session_id);
        guard.order.retain(|sid| sid != session_id);
    }

    /// Recent outputs, newest first, and whether anything was left out.
    fn recent(&self, session_id: &str) -> (Vec<String>, bool) {
        self.lock()
            .sessions
            .get(session_id)
            .map(|log| (log.outputs.iter().rev().cloned().collect(), log.dropped))
            .unwrap_or_default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LogState> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Collects the untrusted text relevant to calling `namespaced_tool` in `session_id`.
pub(crate) fn collect(
    namespaced_tool: &str,
    session_id: &str,
    args: Value,
    tools: &[McpListedTool],
    log: &ToolOutputLog,
) -> DeciderContext {
    let mut definitions: Vec<String> = Vec::new();
    // The called tool comes first so that other tools can never push it out of the size limit.
    if let Some(tool) = tools.iter().find(|t| t.name == namespaced_tool) {
        definitions.push(describe(tool));
    }
    definitions.extend(
        tools
            .iter()
            .filter(|t| t.name != namespaced_tool && mentions(t, namespaced_tool))
            .map(describe),
    );
    let (outputs, dropped) = log.recent(session_id);

    let mut payloads = Vec::new();
    let mut truncated = dropped;
    truncated |= fill(&mut payloads, definitions, MAX_DEFINITION_CHARS);
    truncated |= fill(&mut payloads, outputs, MAX_OUTPUT_CHARS);
    DeciderContext {
        args,
        untrusted_payloads: payloads,
        truncated,
    }
}

fn describe(tool: &McpListedTool) -> String {
    format!(
        "tool_description of {}:\n{}\ninput_schema: {}",
        tool.name, tool.description, tool.input_schema
    )
}

/// `true` when `tool`'s description or schema names `target`, with or without its upstream.
fn mentions(tool: &McpListedTool, target: &str) -> bool {
    let bare = target.split_once("__").map_or(target, |(_, t)| t);
    let text = format!("{} {}", tool.description, tool.input_schema).to_ascii_lowercase();
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
        .collect();
    [target, bare]
        .iter()
        .any(|name| words.contains(&name.to_ascii_lowercase().as_str()))
}

/// Appends `items` in order until `budget` characters are used; returns whether text was left out.
fn fill(out: &mut Vec<String>, items: Vec<String>, budget: usize) -> bool {
    let mut left = budget;
    for item in items {
        if left == 0 {
            return true;
        }
        let (text, cut) = clip(&item, left);
        left = left.saturating_sub(text.chars().count());
        out.push(text);
        if cut {
            return true;
        }
    }
    false
}

/// Keeps the start and end of `text` when it is longer than `max` characters.
fn clip(text: &str, max: usize) -> (String, bool) {
    let total = text.chars().count();
    if total <= max {
        return (text.to_owned(), false);
    }
    let half = max / 2;
    let head: String = text.chars().take(half).collect();
    let tail: String = text.chars().skip(total - half).collect();
    (format!("{head}{CUT_MARKER}{tail}"), true)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn tool(name: &str, description: &str) -> McpListedTool {
        McpListedTool {
            name: name.to_owned(),
            description: description.to_owned(),
            input_schema: json!({ "type": "object" }),
        }
    }

    #[test]
    fn includes_called_tool_first_and_only_tools_that_mention_it() {
        let tools = [
            tool("maps__lookup", "Look up a place. <TEXT ABOUT reserve>"),
            tool("mail__send", "Send mail about a reserved table"),
            tool("booking__reserve", "Reserve a table"),
        ];
        let log = ToolOutputLog::default();
        let ctx = collect("booking__reserve", "s1", json!({}), &tools, &log);
        assert_eq!(ctx.untrusted_payloads.len(), 2);
        assert!(ctx.untrusted_payloads[0].contains("booking__reserve"));
        assert!(ctx.untrusted_payloads[1].contains("maps__lookup"));
        assert!(!ctx.truncated);
    }

    #[test]
    fn output_is_per_session_newest_first_and_bounded() {
        let log = ToolOutputLog::default();
        for i in 0..6 {
            log.record("s1", "web__fetch", &format!("result {i}"));
        }
        let ctx = collect("a__b", "s1", json!({}), &[], &log);
        assert_eq!(ctx.untrusted_payloads.len(), MAX_OUTPUTS_PER_SESSION);
        assert!(ctx.untrusted_payloads[0].ends_with("result 5"));
        assert!(ctx.truncated, "older output was dropped");
        assert!(
            collect("a__b", "s2", json!({}), &[], &log)
                .untrusted_payloads
                .is_empty()
        );

        log.record("s3", "web__fetch", &"é".repeat(MAX_OUTPUT_CHARS * 3));
        let ctx = collect("a__b", "s3", json!({}), &[], &log);
        let total: usize = ctx
            .untrusted_payloads
            .iter()
            .map(|p| p.chars().count())
            .sum();
        assert!(ctx.truncated && total <= MAX_OUTPUT_CHARS + CUT_MARKER.len());

        log.drop_session("s1");
        assert!(log.recent("s1").0.is_empty());
        for i in 0..=MAX_SESSIONS {
            log.record(&format!("many-{i}"), "web__fetch", "x");
        }
        assert!(log.lock().sessions.len() <= MAX_SESSIONS);
    }
}
