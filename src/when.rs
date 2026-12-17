//! Conditional rules: `[[agents.<name>.when]]` entries that look at a call's arguments.
//!
//! ```toml
//! [[agents.bot.when]]
//! tool = "web__*"                 # exact name or glob, as in [agents.<name>.tools]
//! arg = "url"                     # argument path: `url`, `options.url`; arrays: every element
//! not = true                      # optional: the rule applies when the test does NOT hold
//! domain_of = ["docs.rs", "crates.io"]
//! rule = "ask"                    # ask or deny
//! ```
//!
//! Exactly one test per entry: `equals`, `glob`, `regex` (anchored, at most 1,000 characters),
//! `in`, `not_in`, `domain_of` (URL host or email domain, subdomains included) or `path_under`
//! (canonical paths, symlinks resolved).
//!
//! Tests run on canonical values: path values (under path-like keys, or absolute paths) as
//! canonical paths, command values as their argv joined by single spaces, other strings as
//! written, numbers and booleans as JSON text.
//!
//! A condition can only tighten a decision: an entry's `rule` is `ask` or `deny`, and the call
//! gets the strictest of the tool rule, every matching entry and every check. To allow only some
//! values, allow the tool and add `not = true` entries that ask or deny for everything else.
//!
//! If the argument is missing, not a string/number/boolean, or can't be read the way the test
//! needs (a `domain_of` value that is no URL or email, a `path_under` value that is no valid
//! path), the entry asks (`rule.when.unreadable`) instead of matching or not, unless
//! `if_missing = "skip"` says a missing argument is fine. It never allows.

use std::{borrow::Cow, path::PathBuf, sync::OnceLock};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{canon, policy::Rule};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IfMissing {
    /// A missing argument makes the entry ask.
    #[default]
    Ask,
    /// A missing argument makes the entry not apply.
    Skip,
}

/// How an entry reads its argument. `auto` decides by the key name and the value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    #[default]
    Auto,
    /// A shell command: argv-normalised; shell syntax makes it unreadable.
    Command,
    /// A file path: canonicalised; relative paths and `..` are unreadable.
    Path,
    /// Plain text, compared as written.
    Text,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WhenRule {
    pub tool: String,
    pub arg: String,
    pub rule: Rule,
    #[serde(default)]
    pub not: bool,
    #[serde(default)]
    pub if_missing: IfMissing,
    #[serde(default)]
    pub kind: ValueKind,
    pub equals: Option<String>,
    pub glob: Option<String>,
    pub regex: Option<String>,
    #[serde(rename = "in")]
    pub in_: Option<Vec<String>>,
    pub not_in: Option<Vec<String>>,
    pub domain_of: Option<Vec<String>>,
    pub path_under: Option<Vec<String>>,
    /// The test, built once.
    #[serde(skip)]
    compiled: OnceLock<Test>,
}

const REGEX_MAX: usize = 1000;

/// A checked, ready-to-run test.
#[derive(Debug, Clone)]
enum Test {
    Equals(String),
    Glob(String),
    Regex(Regex),
    In(Vec<String>),
    NotIn(Vec<String>),
    DomainOf(Vec<String>),
    PathUnder(Vec<PathBuf>),
}

impl WhenRule {
    /// Check the entry: one test, a stricter-only rule, a regex that compiles.
    pub fn validate(&self) -> anyhow::Result<()> {
        self.test().map(|_| ())
    }

    /// A configured pattern, canonicalised when this entry reads its argument as a path.
    fn pattern(&self, p: &str) -> String {
        let last = self.arg.rsplit('.').next().unwrap_or(&self.arg);
        if self.kind == ValueKind::Text || is_command(self.kind, last) {
            p.to_string()
        } else {
            canon_pattern(p)
        }
    }

    fn test(&self) -> anyhow::Result<Test> {
        if self.rule == Rule::Allow {
            anyhow::bail!(
                "when rule for {} ({}): rule must be ask or deny; a condition can only tighten",
                self.tool,
                self.arg
            );
        }
        if self.arg.is_empty() || self.tool.is_empty() {
            anyhow::bail!("when rule: tool and arg must be set");
        }
        let mut tests = Vec::new();
        if let Some(v) = &self.equals {
            tests.push(Test::Equals(self.pattern(v)));
        }
        if let Some(v) = &self.glob {
            tests.push(Test::Glob(self.pattern(v)));
        }
        if let Some(v) = &self.regex {
            if v.len() > REGEX_MAX {
                anyhow::bail!("when rule for {}: regex longer than {REGEX_MAX}", self.tool);
            }
            // The pattern is wrapped as `^(?:…)$`; an unbalanced `)` could close the group
            // early and turn the rest into an unanchored alternative.
            if !balanced_groups(v) {
                anyhow::bail!(
                    "when rule for {}: regex has unbalanced parentheses",
                    self.tool
                );
            }
            let re = regex::RegexBuilder::new(&format!("^(?:{v})$"))
                .size_limit(1 << 20)
                .dfa_size_limit(1 << 20)
                .build()
                .map_err(|e| anyhow::anyhow!("when rule for {}: bad regex: {e}", self.tool))?;
            // Regexes run on canonical text. One that starts with an absolute path written
            // differently from its canonical form (`/tmp` on macOS is `/private/tmp`) would
            // never match: refuse it and say what to write.
            let literal: String = v
                .chars()
                .take_while(|c| !".*+?()[]{}|^$\\".contains(*c))
                .collect();
            if matches!(self.kind, ValueKind::Auto | ValueKind::Path)
                && std::path::Path::new(&literal).has_root()
            {
                let dir = match literal.rfind('/') {
                    Some(i) if i > 0 => &literal[..i],
                    _ => literal.as_str(),
                };
                let c = canon_pattern(dir);
                if c != dir {
                    anyhow::bail!(
                        "when rule for {}: regex starts with {dir:?}, which is {c:?} once \
                         canonical; regexes run on canonical paths, so write {c:?}",
                        self.tool
                    );
                }
            }
            tests.push(Test::Regex(re));
        }
        if let Some(v) = &self.in_ {
            tests.push(Test::In(v.iter().map(|p| self.pattern(p)).collect()));
        }
        if let Some(v) = &self.not_in {
            tests.push(Test::NotIn(v.iter().map(|p| self.pattern(p)).collect()));
        }
        if let Some(v) = &self.domain_of {
            let mut ds = Vec::new();
            for d in v {
                // The ASCII (punycode) form, which is how URL hosts are compared.
                let d = d.trim().trim_end_matches('.');
                let host = url::Url::parse(&format!("http://{d}/"))
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_string))
                    .filter(|h| !h.is_empty() && !d.contains(['/', '@', ':']))
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "when rule for {}: domain_of {d:?} is not a domain",
                            self.tool
                        )
                    })?;
                let host = host.trim_matches(['[', ']']).to_string();
                if !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                {
                    anyhow::bail!(
                        "when rule for {}: domain_of {d:?} is not a plain domain (no wildcards: \
                         subdomains are already included)",
                        self.tool
                    );
                }
                ds.push(host);
            }
            tests.push(Test::DomainOf(ds));
        }
        if let Some(v) = &self.path_under {
            let mut bases = Vec::new();
            for p in v {
                if !std::path::Path::new(p).has_root() {
                    anyhow::bail!(
                        "when rule for {}: path_under {p:?} must be an absolute path",
                        self.tool
                    );
                }
                let base = canon::path(p).map_err(|code| {
                    anyhow::anyhow!(
                        "when rule for {}: path_under {p:?} refused ({code})",
                        self.tool
                    )
                })?;
                if base.as_os_str().is_empty() || !base.has_root() {
                    anyhow::bail!(
                        "when rule for {}: path_under {p:?} is not absolute",
                        self.tool
                    );
                }
                bases.push(base);
            }
            tests.push(Test::PathUnder(bases));
        }
        if tests.len() != 1 {
            anyhow::bail!(
                "when rule for {} ({}): set exactly one of equals, glob, regex, in, not_in, \
                 domain_of, path_under",
                self.tool,
                self.arg
            );
        }
        Ok(tests.remove(0))
    }

    fn applies_to(&self, tool: &str) -> bool {
        let canonical = canon::name(tool);
        let m = |t: &str| {
            if self.tool.contains('*') {
                crate::policy::glob(&self.tool, t)
            } else {
                self.tool == t
            }
        };
        m(tool) || m(&canonical)
    }
}

/// One value an entry looks at: the key it sits under and the value.
fn values<'a>(
    args: Option<&'a Map<String, Value>>,
    path: &str,
    kind: ValueKind,
) -> Option<Vec<(&'a str, Cow<'a, Value>)>> {
    let mut parts = path.split('.');
    let first = parts.next()?;
    let (mut key, mut v) = args?.get_key_value(first).map(|(k, v)| (k.as_str(), v))?;
    for p in parts {
        // Present but not an object (an array, a string): unreadable, not missing.
        let Some(obj) = v.as_object() else {
            return Some(vec![(key, Cow::Owned(Value::Null))]);
        };
        let (k, next) = obj.get_key_value(p)?;
        key = k;
        v = next;
    }
    Some(match v {
        // A command given as an argv array is one command: test it whole, quoted as a shell
        // would read it, so a rule on "git push*" sees ["git", "push", "--force"].
        // A command given as an argv array is one command: test it whole (in `canonical`).
        Value::Array(_) if is_command(kind, key) => vec![(key, Cow::Borrowed(v))],
        Value::Array(items) => items.iter().map(|i| (key, Cow::Borrowed(i))).collect(),
        other => vec![(key, Cow::Borrowed(other))],
    })
}

/// Shell syntax that makes one command string run more than one program, or redirect: a
/// command holding any of it can't be judged by its first words.
const SHELL_META: &[&str] = &[
    ";", "&", "|", "`", "$", ">", "<", "\n", "\r", "*", "?", "~", "{", "}", "[", "]",
];

/// Argument names that hold a shell command, beyond the ones `canon` knows.
const MORE_COMMAND_KEYS: &[&str] = &[
    "commandline",
    "cmdline",
    "commands",
    "shellcommand",
    "bash",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
];

fn is_command(kind: ValueKind, key: &str) -> bool {
    match kind {
        ValueKind::Command => true,
        ValueKind::Path | ValueKind::Text => false,
        ValueKind::Auto => {
            let k: String = key
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            canon::is_command_key(key) || MORE_COMMAND_KEYS.contains(&k.as_str())
        }
    }
}

/// Split a key into lower-case words on separators and camelCase (`filePath` → file, path).
fn key_words(key: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
        } else if c.is_ascii_uppercase() && prev_lower {
            words.push(std::mem::take(&mut cur));
            cur.push(c.to_ascii_lowercase());
            prev_lower = false;
        } else {
            prev_lower = c.is_ascii_lowercase();
            cur.push(c.to_ascii_lowercase());
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// True if an argument name names a path: `path`, `file_path`, `filePath`, `source`, … but
/// not words that merely end in one (`profile`, `compile`).
fn when_is_path_key(key: &str) -> bool {
    const EXACT: &[&str] = &[
        "path",
        "paths",
        "file",
        "files",
        "filename",
        "filepath",
        "dir",
        "directory",
        "folder",
        "cwd",
        "root",
        "source",
        "destination",
        "src",
        "dst",
        "dest",
        "target",
    ];
    const ENDS: &[&str] = &["path", "file", "dir", "directory", "folder"];
    let k: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    if EXACT.contains(&k.as_str()) {
        return true;
    }
    let words = key_words(key);
    words.len() > 1 && words.last().is_some_and(|w| ENDS.contains(&w.as_str()))
}

fn is_path(kind: ValueKind, key: &str, s: &str) -> bool {
    match kind {
        ValueKind::Path => true,
        ValueKind::Command | ValueKind::Text => false,
        ValueKind::Auto => when_is_path_key(key) || canon::looks_like_path(s),
    }
}

/// True if parentheses and brackets in a regex are balanced (outside escapes and classes).
fn balanced_groups(v: &str) -> bool {
    let mut depth: i32 = 0;
    let mut in_class = false;
    let mut escaped = false;
    for c in v.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => depth += 1,
            ')' if !in_class => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0 && !in_class
}

/// True if a path, as written, steps up with `..`. With a symlink inside the path, the system
/// applies `..` after following the link, so the lexical form can't be trusted.
fn has_parent_step(s: &str) -> bool {
    s.split(['/', '\\']).any(|part| part == "..")
}

/// A configured value that is an absolute path, written the way values are canonicalised
/// (symlinks resolved, `/` separators), so `/tmp/*` matches `/private/tmp/x` on macOS. For a
/// glob, the directory part before the first `*` is canonicalised.
fn canon_pattern(p: &str) -> String {
    if !std::path::Path::new(p).has_root() || p.contains("://") || has_parent_step(p) {
        return p.to_string();
    }
    if !p.contains('*') {
        return canon::path(p)
            .map(|c| path_text(&c))
            .unwrap_or_else(|_| p.to_string());
    }
    let star = p.find('*').unwrap_or(p.len());
    let cut = p[..star].rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
    let (dir, rest) = p.split_at(cut);
    let dir = dir.trim_end_matches(['/', '\\']);
    let dir = if dir.is_empty() { "/" } else { dir };
    match canon::path(if rest.is_empty() { p } else { dir }) {
        Ok(c) if rest.is_empty() => path_text(&c),
        Ok(c) => {
            let c = path_text(&c);
            format!("{}/{rest}", c.trim_end_matches('/'))
        }
        Err(_) => p.to_string(),
    }
}

/// The canonical text of one value, or `None` if it can't be read (objects, nulls, refused
/// paths, unsplittable commands).
fn canonical(kind: ValueKind, key: &str, v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            if is_command(kind, key) {
                if SHELL_META.iter().any(|m| s.contains(m)) {
                    return None;
                }
                shlex::split(s).map(|argv| argv.join(" "))
            } else if is_path(kind, key, s) {
                // `..` can't be trusted (symlinks), and a relative or `~` path depends on the
                // tool's working directory and home, which icy doesn't know: unreadable.
                if has_parent_step(s) || !std::path::Path::new(s).has_root() {
                    return None;
                }
                canon::path(s).ok().map(|p| path_text(&p))
            } else {
                Some(s.clone())
            }
        }
        Value::Number(n) => Some(match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => i.to_string(),
            (_, Some(u)) => u.to_string(),
            _ => number_text(n.as_f64()?, &n.to_string()),
        }),
        // A command given as an argv array: joined as a shell would quote it. An array is
        // never expanded by a shell, so its elements are not checked for shell syntax.
        Value::Array(items) if is_command(kind, key) => {
            let words: Option<Vec<&str>> = items.iter().map(Value::as_str).collect();
            words.and_then(|w| shlex::try_join(w).ok())
        }
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A canonical path as text with `/` separators, so patterns read the same on every system.
fn path_text(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// One text for every spelling of a number: `3`, `3.0` and `3e0` are all `3`.
fn number_text(f: f64, as_written: &str) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 9_007_199_254_740_992.0 {
        format!("{}", f as i64)
    } else if f.is_finite() {
        format!("{f}")
    } else {
        as_written.to_string()
    }
}

/// Compare a configured value with a value's text. For number arguments, a configured value
/// that is a number is compared as a number (`0` matches `0.0`).
fn same(rule_value: &str, text: &str, is_number: bool) -> bool {
    if is_number {
        let r = rule_value.trim();
        // Integers compare exactly (no rounding through f64 above 2^53).
        if let Ok(i) = r.parse::<i128>() {
            return i.to_string() == text;
        }
        if let Ok(f) = r.parse::<f64>() {
            return number_text(f, rule_value) == text;
        }
    }
    rule_value == text
}

/// The host of a URL or the domain of an email address, lower-cased, without a trailing dot.
/// A string holding more than one address (`a@x,b@y`) can't be read.
fn domain(s: &str) -> Option<String> {
    let s = s.trim();
    let host = if let Ok(u) = url::Url::parse(s)
        && let Some(h) = u.host_str()
        && !h.is_empty()
    {
        h.to_string()
    } else if let Some((local, d)) = s.split_once('@')
        && !local.is_empty()
        && !local.contains([',', ';', '<', '>', '"', ' ', '\t', '\n', ':'])
        && d.contains('.')
        && !d.contains(['@', ',', ';', '<', '>', '/', ' ', ':', '\t', '\n'])
    {
        url::Url::parse(&format!("http://{d}"))
            .ok()?
            .host_str()?
            .to_string()
    } else {
        return None;
    };
    Some(
        host.trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase(),
    )
}

/// Whether the test holds for one value; `None` if the value can't be read for this test.
fn holds(test: &Test, kind: ValueKind, key: &str, v: &Value) -> Option<bool> {
    let text = canonical(kind, key, v)?;
    Some(match test {
        Test::Equals(e) => same(e, &text, v.is_number()),
        Test::Glob(g) => crate::policy::glob(g, &text),
        Test::Regex(re) => re.is_match(&text),
        Test::In(list) => list.iter().any(|e| same(e, &text, v.is_number())),
        Test::NotIn(list) => !list.iter().any(|e| same(e, &text, v.is_number())),
        Test::DomainOf(ds) => {
            let Value::String(s) = v else { return None };
            let host = domain(s)?;
            ds.iter()
                .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        }
        Test::PathUnder(bases) => {
            let Value::String(s) = v else { return None };
            // A relative path depends on the tool's working directory, and `..` after a
            // symlink goes elsewhere than it reads: unreadable.
            if !std::path::Path::new(s).has_root() || has_parent_step(s) {
                return None;
            }
            let p = canon::path(s).ok()?;
            bases.iter().any(|b| p.starts_with(b))
        }
    })
}

/// What every entry that applies to this call says, as `(rule, reason code)`.
pub fn evaluate(
    rules: &[WhenRule],
    tool: &str,
    args: Option<&Map<String, Value>>,
) -> Vec<(Rule, &'static str)> {
    let mut out = Vec::new();
    for w in rules.iter().filter(|w| w.applies_to(tool)) {
        let test = match w.compiled.get() {
            Some(t) => Ok(t),
            None => w.test().map(|t| w.compiled.get_or_init(|| t)),
        };
        let Ok(test) = test else {
            // Validated at load; if it still fails, don't let it pass silently.
            out.push((Rule::Ask, "rule.when.unreadable"));
            continue;
        };
        let Some(vals) = values(args, &w.arg, w.kind) else {
            if w.if_missing == IfMissing::Ask {
                out.push((Rule::Ask, "rule.when.unreadable"));
            }
            continue;
        };
        if vals.is_empty() && w.if_missing == IfMissing::Ask {
            out.push((Rule::Ask, "rule.when.unreadable"));
            continue;
        }
        // The entry matches if the (possibly negated) test holds for any value.
        let mut unreadable = false;
        let mut matched = false;
        for (key, v) in vals {
            match holds(test, w.kind, key, &v) {
                Some(h) => matched |= h != w.not,
                None => unreadable = true,
            }
        }
        if matched {
            out.push((w.rule, "rule.when"));
        } else if unreadable {
            out.push((Rule::Ask, "rule.when.unreadable"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_text: &str) -> anyhow::Result<WhenRule> {
        let w: WhenRule = toml::from_str(toml_text)?;
        w.validate()?;
        Ok(w)
    }

    #[test]
    fn validation() {
        assert!(parse("tool = \"t\"\narg = \"a\"\nrule = \"deny\"\nequals = \"x\"").is_ok());
        let allow = parse("tool = \"t\"\narg = \"a\"\nrule = \"allow\"\nequals = \"x\"");
        assert!(allow.unwrap_err().to_string().contains("only tighten"));
        let two = parse("tool = \"t\"\narg = \"a\"\nrule = \"ask\"\nequals = \"x\"\nglob = \"y\"");
        assert!(two.unwrap_err().to_string().contains("exactly one"));
        let none = parse("tool = \"t\"\narg = \"a\"\nrule = \"ask\"");
        assert!(none.is_err());
        let bad = parse("tool = \"t\"\narg = \"a\"\nrule = \"ask\"\nregex = \"[z-a]\"");
        assert!(bad.unwrap_err().to_string().contains("bad regex"));
        let unbal = parse("tool = \"t\"\narg = \"a\"\nrule = \"ask\"\nregex = \"(\"");
        assert!(unbal.unwrap_err().to_string().contains("unbalanced"));
        let long = format!(
            "tool = \"t\"\narg = \"a\"\nrule = \"ask\"\nregex = \"{}\"",
            "a".repeat(1001)
        );
        assert!(parse(&long).is_err());
        assert!(
            parse("tool = \"t\"\narg = \"a\"\nrule = \"ask\"\nequals = \"x\"\nextra = 1").is_err()
        );
        // path_under bases must be absolute; ".", "" and relative ones are refused.
        for base in [".", "", "./", "src"] {
            let t =
                format!("tool = \"t\"\narg = \"a\"\nrule = \"deny\"\npath_under = [\"{base}\"]");
            assert!(parse(&t).is_err(), "{base:?}");
        }
        let t = "tool = \"t\"\narg = \"a\"\nrule = \"deny\"\ndomain_of = [\"a/b\"]";
        assert!(parse(t).is_err());
        let t = "tool = \"t\"\narg = \"a\"\nrule = \"deny\"\ndomain_of = [\"*.evil.example\"]";
        assert!(parse(t).unwrap_err().to_string().contains("no wildcards"));
        let t = "tool = \"t\"\narg = \"a\"\nrule = \"deny\"\nkind = \"command\"\nglob = \"x*\"";
        assert!(parse(t).is_ok());
        // Regexes that close the wrapper group early are refused.
        for bad in ["a)|(?:.*", "(a", "a[)"] {
            let t = format!("tool = \"t\"\narg = \"a\"\nrule = \"deny\"\nregex = \"{bad}\"");
            if bad == "a[)" {
                // An unclosed class is a bad regex anyway; also refused.
                assert!(parse(&t).is_err(), "{bad}");
            } else {
                assert!(parse(&t).is_err(), "{bad}");
            }
        }
        assert!(
            parse("tool = \"t\"\narg = \"a\"\nrule = \"deny\"\nregex = \"(?:foo|bar)\\\\d+\"")
                .is_ok()
        );
        assert_eq!(key_words("filePath"), ["file", "path"]);
        assert!(!when_is_path_key("profile"));
        assert!(when_is_path_key("filePath"));
        assert!(when_is_path_key("config_file"));
        assert!(when_is_path_key("path"));
    }

    #[cfg(unix)]
    #[test]
    fn path_patterns_are_canonicalised_like_values() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
        let link = dir.path().join("link");
        let real = path_text(&std::fs::canonicalize(&real).unwrap());
        assert_eq!(
            canon_pattern(&format!("{}/*", link.display())),
            format!("{real}/*")
        );
        assert_eq!(
            canon_pattern(&format!("{}/a.txt", link.display())),
            format!("{real}/a.txt")
        );
        // Not paths: unchanged.
        assert_eq!(canon_pattern("release/*"), "release/*");
        assert_eq!(canon_pattern("https://x.example/*"), "https://x.example/*");
    }

    #[test]
    fn config_loads_and_hash_covers_when() {
        let text = r#"
            [agents.bot.tools]
            "t__x" = "allow"
            [[agents.bot.when]]
            tool = "t__x"
            arg = "url"
            domain_of = ["docs.rs"]
            not = true
            rule = "ask"
        "#;
        let cfg = crate::config::Config::parse(text).unwrap();
        assert_eq!(cfg.when_for("bot").len(), 1);
        let rules = cfg.rules_for("bot");
        assert_ne!(
            crate::policy::rules_hash_with(&rules, cfg.when_for("bot")),
            crate::policy::rules_hash(&rules)
        );
        let bad = text.replace("rule = \"ask\"", "rule = \"allow\"");
        assert!(crate::config::Config::parse(&bad).is_err());
    }
}
