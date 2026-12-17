//! Argument previews for the audit log and approval messages.
//!
//! icy never stores full tool arguments. It keeps a short preview with likely secrets replaced by
//! `[redacted]`, plus a SHA-256 hash of the full arguments so identical calls can be matched.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::keys::sha256_hex;

pub const PREVIEW_MAX: usize = 240;
const STRING_MAX: usize = 80;
const REDACTED: &str = "[redacted]";

/// One kind of sensitive value the scanner knows. `secret` kinds are credentials: they are
/// redacted from previews and make an outbound call ask. The others are personal or internal
/// data (addresses, hostnames, home paths): they are detected and reported, not redacted, so an
/// approval message still shows who or what a call is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kind {
    pub name: &'static str,
    pub secret: bool,
}

struct Pattern {
    kind: Kind,
    re: Regex,
    /// Capture group holding the secret value, checked against placeholders (0 = whole match).
    value_group: usize,
}

const fn secret(name: &'static str) -> Kind {
    Kind { name, secret: true }
}
const fn pii(name: &'static str) -> Kind {
    Kind {
        name,
        secret: false,
    }
}

/// The OWASP GenAI Data Security agent-trace pattern list (`validate.py`), as regexes.
static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |kind, re: &str, value_group| Pattern {
        kind,
        re: Regex::new(re).expect("valid pattern"),
        value_group,
    };
    vec![
        p(secret("openai_key"), r"\bsk-[A-Za-z0-9_-]{16,}", 0),
        p(
            secret("aws_access_key"),
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
            0,
        ),
        p(
            secret("github_token"),
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
            0,
        ),
        p(secret("slack_token"), r"\bxox[abposr]-[A-Za-z0-9-]{10,}", 0),
        p(secret("google_api_key"), r"\bAIza[0-9A-Za-z_-]{35}", 0),
        p(
            secret("jwt"),
            r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}",
            0,
        ),
        p(
            secret("private_key"),
            // The header and everything up to the matching END line (or the end of the text,
            // when a preview was cut short), so the key body is covered too.
            r"(?s)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*-----|\z)",
            0,
        ),
        p(secret("bearer"), r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}", 0),
        p(
            secret("secret_assignment"),
            r#"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*["']?([^\s"',;}]{4,})"#,
            1,
        ),
        p(
            pii("email"),
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            0,
        ),
        p(
            pii("private_ip"),
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b",
            0,
        ),
        p(
            pii("internal_host"),
            r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|corp|lan|intra)\b",
            0,
        ),
        p(
            pii("home_path"),
            r"(?:^|[^A-Za-z0-9._/~-])((?:/Users/|/home/)[A-Za-z0-9._-]+)",
            1,
        ),
    ]
});

/// A value that is clearly a stand-in, not a credential.
fn placeholder(v: &str) -> bool {
    let l = v
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    l.starts_with('<')
        || l.starts_with("${")
        || l.starts_with("{{")
        || l.starts_with("$")
        || l.chars().all(|c| c == '*' || c == 'x' || c == '.')
        || [
            "redacted",
            "[redacted]",
            "changeme",
            "placeholder",
            "example",
            "none",
            "null",
        ]
        .contains(&l.as_str())
}

/// Every pattern match in `text`, as `(kind, byte range)`, skipping placeholders.
fn matches(text: &str) -> Vec<(Kind, std::ops::Range<usize>)> {
    let mut out = Vec::new();
    for p in PATTERNS.iter() {
        for c in p.re.captures_iter(text) {
            let (Some(whole), Some(value)) = (c.get(0), c.get(p.value_group)) else {
                continue;
            };
            if !placeholder(value.as_str()) {
                let range = if p.value_group == 0 {
                    whole.range()
                } else {
                    value.range()
                };
                out.push((p.kind, range));
            }
        }
    }
    out
}

/// The kinds of sensitive value found in `text`, each once, in pattern order.
pub fn scan(text: &str) -> Vec<Kind> {
    let mut kinds: Vec<Kind> = Vec::new();
    for (k, _) in matches(text) {
        if !kinds.contains(&k) {
            kinds.push(k);
        }
    }
    kinds
}

/// The kinds found in every string (keys and values) of some arguments.
pub fn scan_args(args: Option<&Map<String, Value>>) -> Vec<Kind> {
    fn walk(v: &Value, out: &mut Vec<Kind>, depth: usize) {
        if depth > 32 {
            return;
        }
        match v {
            Value::String(s) => {
                for k in scan(s) {
                    if !out.contains(&k) {
                        out.push(k);
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|i| walk(i, out, depth + 1)),
            Value::Object(map) => {
                for (k, i) in map {
                    walk(&Value::String(k.clone()), out, depth + 1);
                    // A value under a credential key (`password`, `api_key`, …) is a credential
                    // even when it matches no pattern.
                    if let Value::String(v) = i
                        && credential_key(k)
                        && v.trim().len() >= 4
                        && !placeholder(v.trim())
                        && !out.contains(&CREDENTIAL_KEY)
                    {
                        out.push(CREDENTIAL_KEY);
                    }
                    walk(i, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(a) = args {
        walk(&Value::Object(a.clone()), &mut out, 0);
    }
    out
}

/// Redact a JSON value the way [`text`] redacts free text: string leaves are joined with real
/// newlines (not JSON-escaped `\n`, which would hide a token at the start of a line from the
/// patterns), other scalars keep their JSON text. Used for hook results.
pub fn value_text(v: &Value) -> String {
    fn leaves(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(items) => items.iter().for_each(|i| leaves(i, out)),
            Value::Object(map) => {
                for (k, i) in map {
                    leaves(&Value::String(k.clone()), out);
                    leaves(i, out);
                }
            }
            other => out.push(other.to_string()),
        }
    }
    let mut parts = Vec::new();
    leaves(v, &mut parts);
    text(&parts.join("\n"))
}

/// Replace every secret-pattern match in `s` with `[redacted]`.
fn redact_spans(s: &str) -> String {
    let mut spans: Vec<std::ops::Range<usize>> = matches(s)
        .into_iter()
        .filter(|(k, _)| k.secret)
        .map(|(_, r)| r)
        .collect();
    if spans.is_empty() {
        return s.to_string();
    }
    spans.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(s.len());
    let mut at = 0;
    for r in spans {
        if r.start < at {
            at = at.max(r.end);
            continue;
        }
        out.push_str(&s[at..r.start]);
        out.push_str(REDACTED);
        at = r.end;
    }
    out.push_str(&s[at..]);
    out
}

pub fn preview(args: Option<&Map<String, Value>>) -> String {
    let Some(args) = args else { return "{}".into() };
    let mut v = Value::Object(args.clone());
    scrub(None, &mut v, 0);
    truncate(&v.to_string(), PREVIEW_MAX)
}

pub fn hash(args: Option<&Map<String, Value>>) -> String {
    let text = args
        .map(|a| Value::Object(a.clone()).to_string())
        .unwrap_or_default();
    sha256_hex(text.as_bytes())
}

/// Redact secrets inside free text (used for hook summaries).
pub fn text(s: &str) -> String {
    let s = &redact_spans(s);
    let words: Vec<String> = s
        .split(' ')
        .map(|w| {
            if looks_secret(w) {
                REDACTED.to_string()
            } else {
                w.to_string()
            }
        })
        .collect();
    truncate(&words.join(" "), PREVIEW_MAX)
}

fn scrub(key: Option<&str>, v: &mut Value, depth: usize) {
    if key.is_some_and(sensitive_key) {
        *v = Value::String(REDACTED.into());
        return;
    }
    if depth > 8 {
        *v = Value::String("[…]".into());
        return;
    }
    match v {
        Value::String(s) => {
            if looks_secret(s) {
                *s = REDACTED.into();
            } else {
                *s = redact_spans(s);
                if s.chars().count() > STRING_MAX {
                    *s = truncate(s, STRING_MAX);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| scrub(None, i, depth + 1)),
        Value::Object(map) => map
            .iter_mut()
            .for_each(|(k, i)| scrub(Some(k), i, depth + 1)),
        _ => {}
    }
}

const CREDENTIAL_KEY: Kind = secret("credential_key");

/// A key whose string value is a credential. Narrower than [`sensitive_key`] (which only
/// decides what previews hide): `key`, `pin` or `page_token` values are often not secrets, and
/// this list makes a call ask.
fn credential_key(key: &str) -> bool {
    let k: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    const CONTAINS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "clientsecret",
        "secretkey",
        "apikey",
        "accesskey",
        "privatekey",
        "authorization",
        "accesstoken",
        "refreshtoken",
        "authtoken",
        "apitoken",
        "bearer",
    ];
    // `secret` and `credential` alone also name secrets-manager entries (`secret_id`,
    // `credential_name`), so only the bare key counts.
    const EXACT: &[&str] = &[
        "token",
        "auth",
        "pwd",
        "secret",
        "credential",
        "credentials",
    ];
    CONTAINS.iter().any(|s| k.contains(s)) || EXACT.contains(&k.as_str())
}

fn sensitive_key(key: &str) -> bool {
    let k: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    const CONTAINS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "authorization",
        "cookie",
        "credential",
        "sessionid",
        "bearer",
        "signature",
    ];
    const EXACT: &[&str] = &["auth", "key", "pin", "otp", "ssn", "cvv", "pwd"];
    CONTAINS.iter().any(|s| k.contains(s)) || EXACT.contains(&k.as_str())
}

fn looks_secret(s: &str) -> bool {
    let t = s.trim();
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xapp-",
        "AKIA",
        "ASIA",
        "AIza",
        "eyJ",
        "icy_",
        "glpat-",
        "npm_",
        "Bearer ",
        "Basic ",
        "-----BEGIN",
    ];
    if PREFIXES.iter().any(|p| t.starts_with(p)) && t.len() >= 12 {
        return true;
    }
    // Long, unbroken runs of letters and digits look like keys.
    t.len() >= 32
        && !t.contains(char::is_whitespace)
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_+/=.".contains(c))
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_alphabetic())
        && !t.contains('/') // paths and URLs stay readable
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(v: Value) -> String {
        preview(v.as_object())
    }

    #[test]
    fn redacts_sensitive_keys() {
        let out = p(
            json!({"to": "a@b.c", "password": "hunter2", "api_key": "x", "nested": {"Authorization": "Bearer abc"}}),
        );
        assert!(out.contains("a@b.c"));
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("Bearer abc"));
        assert_eq!(out.matches(REDACTED).count(), 3);
    }

    #[test]
    fn redacts_secret_looking_values() {
        let out = p(
            json!({"note": "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "list": ["sk-live-1234567890abc"], "id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6"}),
        );
        assert!(!out.contains("ghp_"));
        assert!(!out.contains("sk-live"));
        assert!(!out.contains("a1b2c3"));
    }

    #[test]
    fn keeps_ordinary_values() {
        let out = p(
            json!({"path": "/home/me/projects/some/long/path/with/many/parts/file.txt", "count": 3, "author": "sam"}),
        );
        assert!(out.contains("file.txt"));
        assert!(out.contains("sam"));
        assert!(out.contains('3'));
    }

    #[test]
    fn truncates() {
        let long = "word ".repeat(200);
        let out = p(json!({"body": long}));
        assert!(out.chars().count() <= PREVIEW_MAX);
        assert!(out.contains('…'));
    }

    #[test]
    fn hash_is_stable_and_full() {
        let a = json!({"x": 1});
        assert_eq!(hash(a.as_object()), hash(a.as_object()));
        assert_ne!(hash(a.as_object()), hash(json!({"x": 2}).as_object()));
    }

    /// Fake credentials in each pattern's shape, assembled at run time so secret scanners
    /// reading this file find nothing.
    fn fakes() -> Vec<(&'static str, String)> {
        let rep = |c: &str, n: usize| c.repeat(n);
        vec![
            ("openai_key", format!("sk-{}", rep("a1", 10))),
            ("aws_access_key", format!("AK{}{}", "IA", rep("Q7", 8))),
            ("github_token", format!("gh{}_{}", "p", rep("b2", 18))),
            (
                "github_token",
                format!("github{}pat_{}", "_", rep("c3", 12)),
            ),
            ("slack_token", format!("xo{}b-{}", "x", rep("12-", 5))),
            ("google_api_key", format!("AI{}a{}", "z", rep("d", 35))),
            (
                "jwt",
                format!("ey{}hbGciOi.{}.{}", "J", rep("e5", 6), rep("f6", 6)),
            ),
            (
                "private_key",
                format!("-----BEGIN RSA {} KEY-----", "PRIVATE"),
            ),
            ("bearer", format!("Bea{}er {}", "r", rep("g7", 12))),
            ("secret_assignment", format!("pass{}=s3cr3tvalue", "word")),
            ("email", format!("alex{}example.org", "@")),
            ("private_ip", format!("10.{}.3.4", 2)),
            ("internal_host", "db1.prod.internal".to_string()),
            ("home_path", format!("/home/{}/x", "alex")),
        ]
    }

    #[test]
    fn scan_finds_each_pattern() {
        for (kind, value) in fakes() {
            let text = format!("before {value} after");
            let found = scan(&text);
            assert!(
                found.iter().any(|k| k.name == kind),
                "{kind}: {found:?} in {text}"
            );
        }
    }

    #[test]
    fn secrets_are_redacted_and_pii_is_kept() {
        for (kind, value) in fakes() {
            let out = text(&format!("note {value} end"));
            let is_secret = scan(&value).iter().any(|k| k.secret);
            if is_secret {
                assert!(out.contains(REDACTED), "{kind}: {out}");
                assert!(!out.contains(&value), "{kind}: {out}");
            } else {
                assert!(out.contains(&value), "{kind} should stay visible: {out}");
            }
        }
        // Inside argument previews too, wherever the string sits.
        let jwt = fakes().into_iter().find(|(k, _)| *k == "jwt").unwrap().1;
        let out = p(json!({"headers": [format!("x-auth: {jwt}")]}));
        assert!(!out.contains(&jwt) && out.contains(REDACTED), "{out}");
    }

    #[test]
    fn placeholders_and_near_misses_are_not_secrets() {
        for s in [
            "password=<redacted:bearer-token>",
            "api_key: ${API_KEY}",
            "secret = changeme",
            "password: ****",
            "the password is long",
            "sk-short",
            "Bearer token",
            "ping 8.8.8.8 and 172.32.0.1",
            "/usr/home/x",
        ] {
            assert!(scan(s).is_empty(), "{s}: {:?}", scan(s));
        }
    }

    #[test]
    fn scan_args_reads_keys_and_nested_values() {
        let aws = fakes()[1].1.clone();
        let args = json!({"files": [{"body": format!("key {aws}")}], "count": 3});
        let kinds = scan_args(args.as_object());
        assert_eq!(
            kinds.iter().map(|k| k.name).collect::<Vec<_>>(),
            ["aws_access_key"]
        );
        assert!(scan_args(json!({"to": "a@b.c"}).as_object()).is_empty());
    }

    #[test]
    fn value_text_redacts_across_lines() {
        let token = format!("gh{}_{}", "p", "Zq9".repeat(8));
        let v = serde_json::json!({"stdout": format!("FOO=1\n{token}\n")});
        let out = value_text(&v);
        assert!(out.contains("FOO=1"), "{out}");
        assert!(!out.contains(&token), "{out}");
        assert!(out.contains("[redacted]"), "{out}");
    }

    #[test]
    fn private_key_body_is_redacted() {
        // Assembled at run time so secret scanners reading this file find nothing.
        let pk = format!("{} KEY", "PRIVATE");
        let body = "MIIEpAIBAAKCAQEAx1y2z3RealKeyMaterialHere0123456789abcdefABCDEF";
        let pem = format!("-----BEGIN RSA {pk}-----\n{body}\n{body}\n-----END RSA {pk}-----\ntail");
        let out = text(&pem);
        assert!(!out.contains("MIIEpAIB"), "{out}");
        assert!(out.ends_with("tail"), "{out}");
        // A preview cut before the END line is still covered.
        let cut = format!("see -----BEGIN OPENSSH {pk}-----\n{body}");
        let out = text(&cut);
        assert!(!out.contains("MIIEpAIB"), "{out}");
        assert!(out.starts_with("see "), "{out}");
    }

    #[test]
    fn values_under_credential_keys_are_secrets() {
        let kinds = |v: Value| {
            scan_args(v.as_object())
                .iter()
                .filter(|k| k.secret)
                .map(|k| k.name)
                .collect::<Vec<_>>()
        };
        for v in [
            json!({"password": "Tr0ub4dor&3"}),
            json!({"auth": {"api_key": "plainvalue1"}}),
            json!({"clientSecret": "abcd1234"}),
            json!({"token": "abcd1234"}),
            json!({"refresh_token": "abcd1234"}),
        ] {
            assert_eq!(kinds(v.clone()), ["credential_key"], "{v}");
        }
        for v in [
            json!({"password": "<your password>"}),
            json!({"password": "${PASS}"}),
            json!({"password": ""}),
            json!({"page_token": "CAEQAA"}),
            json!({"key": "user:123"}),
            json!({"secret_id": "prod/db"}),
            json!({"max_tokens": "512"}),
            json!({"pin": "1234"}),
        ] {
            assert!(kinds(v.clone()).is_empty(), "{v}");
        }
    }

    #[test]
    fn redacts_text() {
        assert_eq!(
            text("deploy with token ghp_abcdefghijklmnop"),
            "deploy with token [redacted]"
        );
    }
}
