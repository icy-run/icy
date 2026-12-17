//! Runs the language-neutral cases in `conformance/` against this implementation.
//!
//! The same files are the contract for any other implementation of icy's rules, redaction and
//! tool names; see `conformance/README.md`.

use std::collections::BTreeMap;

use icy::{mcp, policy, redact};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/conformance/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(v["contract"], 1, "{name}: unexpected contract version");
    v
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("missing `{key}`"))
}

fn strs(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn check_hide_show(what: &str, out: &str, case: &Value, max: usize) {
    assert!(
        out.chars().count() <= max,
        "{what}: longer than {max} characters: {out}"
    );
    for s in strs(&case["must_hide"]) {
        assert!(!out.contains(s), "{what}: shows {s:?}: {out}");
    }
    for s in strs(&case["must_show"]) {
        assert!(out.contains(s), "{what}: hides {s:?}: {out}");
    }
}

#[test]
fn policy_cases() {
    let file = load("policy.json");
    for case in cases(&file, "cases") {
        let name = case["name"].as_str().unwrap();
        let rules: BTreeMap<String, policy::Rule> =
            serde_json::from_value(case["rules"].clone()).unwrap();
        let tool = case["tool"].as_str().unwrap();
        let got = policy::decide(&rules, tool);
        assert_eq!(got.as_str(), case["expect"], "policy: {name}");
    }
}

#[test]
fn name_cases() {
    let file = load("names.json");
    assert_eq!(file["separator"], mcp::SEP);
    for case in cases(&file, "cases") {
        let name = case["name"].as_str().unwrap();
        let got = mcp::split_name(name);
        let want = &case["expect"];
        match got {
            None => assert!(want.is_null(), "names: {name}: did not split"),
            Some((upstream, tool)) => {
                assert_eq!(want["upstream"], upstream, "names: {name}");
                assert_eq!(want["tool"], tool, "names: {name}");
            }
        }
    }
}

#[test]
fn redact_cases() {
    let file = load("redact.json");
    let max = file["preview_max"].as_u64().unwrap() as usize;
    assert_eq!(max, redact::PREVIEW_MAX);

    for case in cases(&file, "preview") {
        let name = case["name"].as_str().unwrap();
        let out = redact::preview(case["args"].as_object());
        if let Some(want) = case["equals"].as_str() {
            assert_eq!(out, want, "preview: {name}");
        }
        check_hide_show(&format!("preview: {name}"), &out, case, max);
    }

    for case in cases(&file, "hash") {
        let name = case["name"].as_str().unwrap();
        let out = redact::hash(case["args"].as_object());
        assert_eq!(out, case["sha256"], "hash: {name}");
    }

    for case in cases(&file, "text") {
        let name = case["name"].as_str().unwrap();
        let out = redact::text(case["input"].as_str().unwrap());
        check_hide_show(&format!("text: {name}"), &out, case, max);
    }
}

#[test]
fn canon_cases() {
    let file = load("canon.json");
    for case in cases(&file, "names") {
        let raw = case["raw"].as_str().unwrap();
        assert_eq!(
            icy::canon::name(raw),
            case["canonical"],
            "canon name: {raw}"
        );
    }
    for case in cases(&file, "decide") {
        let name = case["name"].as_str().unwrap();
        let rules: BTreeMap<String, policy::Rule> =
            serde_json::from_value(case["rules"].clone()).unwrap();
        let (rule, reason) = icy::canon::decide(&rules, case["tool"].as_str().unwrap());
        assert_eq!(rule.as_str(), case["expect"], "canon decide: {name}");
        assert_eq!(
            reason.map(Value::from).unwrap_or(Value::Null),
            case["reason"],
            "canon decide: {name}"
        );
    }
    for case in cases(&file, "paths") {
        let input = case["input"].as_str().unwrap();
        let got = icy::canon::path(input).err();
        let want = if case["os"] == "windows" && !cfg!(windows) {
            Value::Null
        } else {
            case["refused"].clone()
        };
        assert_eq!(
            got.map(Value::from).unwrap_or(Value::Null),
            want,
            "canon path: {input:?}"
        );
    }
}

#[test]
fn outbound_cases() {
    use icy::{config::UpstreamConfig, outbound};
    use rmcp::model::{Tool, ToolAnnotations};
    let file = load("outbound.json");
    for case in cases(&file, "cases") {
        let name = case["name"].as_str().unwrap();
        let remote = case["remote"].as_bool().unwrap_or(false);
        let mut cfg = UpstreamConfig {
            outbound: case["server"].as_bool(),
            url: remote.then(|| "https://example.invalid/mcp".to_string()),
            command: (!remote).then(|| "server".to_string()),
            ..Default::default()
        };
        if let Some(o) = case["tool"].as_bool() {
            cfg.outbound_tools.insert("t".into(), o);
        }
        let mut def = Tool::new("t", "d", std::sync::Arc::new(serde_json::Map::new()));
        if let Some(h) = case["annotation"].as_bool() {
            def.annotations = Some(ToolAnnotations::new().open_world(h));
        }
        let (got, source) = outbound::decide(&cfg, "t", Some(&def), case["answer"].as_bool());
        assert_eq!(got, case["expect"].as_bool().unwrap(), "outbound: {name}");
        let source = match source {
            outbound::Source::ToolConfig => "tool_config",
            outbound::Source::ServerConfig => "server_config",
            outbound::Source::Remote => "remote",
            outbound::Source::Annotation => "annotation",
            outbound::Source::OwnerAnswer => "owner_answer",
            outbound::Source::Unknown => "unknown",
        };
        assert_eq!(source, case["source"], "outbound source: {name}");
    }
}

#[test]
fn when_cases() {
    let file = load("when.json");
    for case in cases(&file, "cases") {
        let name = case["name"].as_str().unwrap();
        let rule: icy::when::WhenRule = serde_json::from_value(case["when"].clone())
            .unwrap_or_else(|e| panic!("when: {name}: {e}"));
        rule.validate()
            .unwrap_or_else(|e| panic!("when: {name}: {e}"));
        let got = policy::combine(
            std::iter::once(policy::Rule::Allow).chain(
                icy::when::evaluate(
                    &[rule],
                    case["tool"].as_str().unwrap(),
                    case["args"].as_object(),
                )
                .into_iter()
                .map(|(r, _)| r),
            ),
        );
        assert_eq!(got.as_str(), case["expect"], "when: {name}");
    }
}
