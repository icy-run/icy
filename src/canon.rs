//! Canonical forms, computed once per call, so checks see one meaning of each value.
//!
//! - **Tool names:** NFKC-normalised and lower-cased. A name whose canonical form would change
//!   the rule that applies is denied, so look-alike or mixed-case spellings can't pick a
//!   different rule from the one the owner wrote.
//! - **Paths** (string arguments under path-like keys, or values that look like absolute paths):
//!   `.` and `..` are resolved, then symlinks are resolved for the part that exists. UNC, device
//!   (`\\?\`, `\\.\`), reserved Windows device names and NUL bytes are refused.
//! - **Commands** (string arguments under command-like keys) are split into argv with POSIX
//!   shell quoting rules. A command that can't be split (unbalanced quotes) needs approval.
//!
//! Duplicate JSON keys are refused before arguments are parsed at all; see
//! [`has_duplicate_keys`], which the daemon runs on every `/mcp` request body.

use std::{
    collections::{BTreeMap, HashSet},
    path::{Component, Path, PathBuf},
};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use crate::policy::{self, Rule};

/// NFKC, then Unicode lower case.
pub fn name(raw: &str) -> String {
    raw.nfkc().collect::<String>().to_lowercase()
}

/// The rule for a tool name, taking canonical forms into account.
///
/// If the name is already canonical, this is [`policy::decide`]. Otherwise the raw name is
/// matched against the rules as written, the canonical name against the rules with canonical
/// keys, and if the two disagree the call is denied.
pub fn decide(rules: &BTreeMap<String, Rule>, raw: &str) -> (Rule, Option<&'static str>) {
    let canonical = name(raw);
    let as_written = policy::decide(rules, raw);
    if canonical == raw {
        return (as_written, None);
    }
    let mut canon_rules: BTreeMap<String, Rule> = BTreeMap::new();
    for (pattern, rule) in rules {
        let e = canon_rules.entry(name(pattern)).or_insert(*rule);
        *e = (*e).max(*rule);
    }
    let canon = policy::decide(&canon_rules, &canonical);
    if canon == as_written {
        (as_written, None)
    } else {
        (Rule::Deny, Some("name.noncanonical"))
    }
}

/// What canonicalising one call's arguments found.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Args {
    /// `(argument path, canonical path)` for every path-like value.
    pub paths: Vec<(String, PathBuf)>,
    /// `(argument path, argv)` for every command-like value that could be split.
    pub commands: Vec<(String, Vec<String>)>,
    /// Problems, as `(reason code, rule)`. A refused path denies; an unsplittable command asks.
    pub findings: Vec<(&'static str, Rule)>,
}

impl Args {
    /// The strictest rule any finding asks for, if any.
    pub fn rule(&self) -> Option<Rule> {
        self.findings.iter().map(|(_, r)| *r).max()
    }
}

const PATH_KEYS: &[&str] = &[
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
const COMMAND_KEYS: &[&str] = &["command", "cmd", "shell", "script"];

const PATH_SUFFIXES: &[&str] = &["path", "file", "dir", "directory", "folder"];

fn norm_key(key: &str) -> String {
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

pub(crate) fn is_path_key(key: &str) -> bool {
    let k = norm_key(key);
    PATH_KEYS.contains(&k.as_str()) || PATH_SUFFIXES.iter().any(|s| k.ends_with(s))
}

pub(crate) fn is_command_key(key: &str) -> bool {
    COMMAND_KEYS.contains(&norm_key(key).as_str())
}

/// Canonicalise the path and command values in one call's arguments.
pub fn args(arguments: Option<&Map<String, Value>>) -> Args {
    let mut out = Args::default();
    if let Some(a) = arguments {
        for (k, v) in a {
            walk(k, k, v, &mut out, 0);
        }
    }
    out
}

fn walk(key: &str, at: &str, v: &Value, out: &mut Args, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Value::String(s) => {
            if is_command_key(key) {
                match shlex::split(s) {
                    Some(argv) => out.commands.push((at.to_string(), argv)),
                    None => out.findings.push(("command.unparseable", Rule::Ask)),
                }
            } else if is_path_key(key) || looks_like_path(s) {
                match path(s) {
                    Ok(p) => out.paths.push((at.to_string(), p)),
                    Err(code) => out.findings.push((code, Rule::Deny)),
                }
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk(key, &format!("{at}[{i}]"), item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                walk(k, &format!("{at}.{k}"), item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// A value under a key that isn't path-like counts as a path only if it is one unbroken absolute
/// path: `/x`, `~/x`, `C:\x` or `\\server\x`. (`//x` is left alone there: it is more often a
/// comment or a protocol-relative URL.)
pub(crate) fn looks_like_path(s: &str) -> bool {
    let b = s.as_bytes();
    if s.contains(char::is_whitespace) {
        return false;
    }
    (s.starts_with('/') && !s.starts_with("//"))
        || s.starts_with("\\\\")
        || s.starts_with("~/")
        || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
}

const DEVICE_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "conin$",
    "conout$",
];

/// The canonical form of one path, or the reason code it was refused.
pub fn path(raw: &str) -> Result<PathBuf, &'static str> {
    if raw.contains('\0') {
        return Err("path.nul");
    }
    let unified = raw.replace('\\', "/");
    if unified.starts_with("//?/") || unified.starts_with("//./") {
        return Err("path.device");
    }
    if unified.starts_with("//") {
        return Err("path.unc");
    }
    // Reserved device names (`CON`, `aux.rs`) open a device only on Windows; elsewhere they are
    // ordinary file names.
    for part in unified.split('/').filter(|_| cfg!(windows)) {
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_lowercase();
        if DEVICE_NAMES.contains(&stem.as_str()) {
            return Err("path.device");
        }
    }
    let lexical = lexical(Path::new(raw));
    Ok(resolve_existing(&lexical))
}

/// Resolve `.` and `..` without touching the file system. `..` never climbs above the root.
fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                // `a/..` cancels; `..` above the root stays at the root.
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                // Leading `..` in a relative path add up: `../../x` stays `../../x`.
                _ => out.push(".."),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve symlinks in the longest part of `p` that exists, and keep the rest as written.
fn resolve_existing(p: &Path) -> PathBuf {
    let mut existing = p.to_path_buf();
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&existing) {
            let mut out = strip_verbatim(real);
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (
            existing.file_name().map(|f| f.to_owned()),
            existing.parent(),
        ) {
            (Some(name), Some(parent)) => {
                rest.push(name);
                existing = parent.to_path_buf();
            }
            _ => return p.to_path_buf(),
        }
    }
}

/// `std::fs::canonicalize` returns `\\?\C:\...` on Windows; keep the ordinary form.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p,
    }
}

/// True if any JSON object in `body` repeats a key. Invalid JSON returns false (the MCP layer
/// rejects it).
pub fn has_duplicate_keys(body: &[u8]) -> bool {
    let mut de = serde_json::Deserializer::from_slice(body);
    matches!(DupCheck.deserialize(&mut de), Err(e) if e.to_string().starts_with(DUP))
}

const DUP: &str = "icy: duplicate key";

struct DupCheck;

impl<'de> DeserializeSeed<'de> for DupCheck {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(DupCheck)
    }
}

impl<'de> Visitor<'de> for DupCheck {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(DupCheck)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if !seen.insert(k) {
                return Err(de::Error::custom(DUP));
            }
            map.next_value_seed(DupCheck)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rules(pairs: &[(&str, Rule)]) -> BTreeMap<String, Rule> {
        pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    #[test]
    fn names() {
        assert_eq!(name("files__read"), "files__read");
        assert_eq!(name("Files__READ"), "files__read");
        assert_eq!(name("ｆｉｌｅｓ__ｒｅａｄ"), "files__read");
    }

    #[test]
    fn canonical_name_decides() {
        let r = rules(&[("files__delete", Rule::Deny), ("files__*", Rule::Allow)]);
        assert_eq!(decide(&r, "files__read"), (Rule::Allow, None));
        // A full-width spelling would otherwise dodge the exact deny.
        assert_eq!(
            decide(&r, "files__ｄｅｌｅｔｅ"),
            (Rule::Deny, Some("name.noncanonical"))
        );
        // Mixed case that leads to the same rule is fine.
        assert_eq!(decide(&r, "files__Read"), (Rule::Allow, None));
    }

    #[test]
    fn paths() {
        assert!(path("/tmp/a/../b/./c").unwrap().ends_with("b/c"));
        assert_eq!(path(r"\\server\share\x"), Err("path.unc"));
        assert_eq!(path("//server/share"), Err("path.unc"));
        assert_eq!(path(r"\\?\C:\x"), Err("path.device"));
        assert_eq!(path(r"\\.\PhysicalDrive0"), Err("path.device"));
        let on_windows = |code| if cfg!(windows) { Err(code) } else { Ok(()) };
        assert_eq!(
            path("C:/temp/nul.txt").map(|_| ()),
            on_windows("path.device")
        );
        assert_eq!(
            path("/home/me/proj/src/aux.rs").map(|_| ()),
            on_windows("path.device")
        );
        assert_eq!(path("/a/b\0c"), Err("path.nul"));
        // `..` never climbs above the root.
        assert_eq!(lexical(Path::new("/../../etc")), PathBuf::from("/etc"));
        // In a relative path, leading `..` add up instead of cancelling each other.
        assert_eq!(
            lexical(Path::new("../../etc/passwd")),
            PathBuf::from("../../etc/passwd")
        );
        assert_eq!(lexical(Path::new("a/../../b")), PathBuf::from("../b"));
        assert_eq!(lexical(Path::new("a/b/../c")), PathBuf::from("a/c"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("link")).unwrap();
        let p = path(dir.path().join("link/new.txt").to_str().unwrap()).unwrap();
        assert_eq!(p, std::fs::canonicalize(&real).unwrap().join("new.txt"));
    }

    #[test]
    fn args_findings() {
        let a = json!({
            "path": "/srv/../srv/data.txt",
            "command": "git log --format='%H %s'",
            "nested": {"filePath": "//evil/share"},
            "note": "just text",
        });
        let out = args(a.as_object());
        let code =
            args(json!({"content": "// TODO: fix", "url": "//cdn.example/x.js"}).as_object());
        assert!(code.findings.is_empty());
        assert_eq!(
            out.commands,
            vec![(
                "command".into(),
                vec!["git", "log", "--format=%H %s"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )]
        );
        assert_eq!(out.paths.len(), 1);
        assert_eq!(out.findings, vec![("path.unc", Rule::Deny)]);
        assert_eq!(out.rule(), Some(Rule::Deny));

        let bad = args(json!({"cmd": "echo 'unclosed"}).as_object());
        assert_eq!(bad.findings, vec![("command.unparseable", Rule::Ask)]);
    }

    #[test]
    fn duplicate_keys() {
        assert!(!has_duplicate_keys(br#"{"a":1,"b":{"a":2}}"#));
        assert!(has_duplicate_keys(br#"{"a":1,"a":2}"#));
        assert!(has_duplicate_keys(
            br#"{"params":{"arguments":{"to":"x","to":"y"}}}"#
        ));
        assert!(has_duplicate_keys(br#"[{"k":1},{"k":1,"k":2}]"#));
        assert!(!has_duplicate_keys(b"not json"));
    }
}
