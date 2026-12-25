//! Deterministic metadata extraction from canonical MCP `tools/call` arguments and return-payload
//! taint classification.
//!
//! Security invariants:
//! - Never coerces floats to strings for money fields: preserves raw JSON types so `icy-canon`
//!   fails closed on non-string numbers.
//! - Extracts candidate paths, URLs, monetary payloads, payees, recipients, git branches, and
//!   memory keys deterministically for Ring-0 canonicalization and PDP evaluation.

use std::net::IpAddr;

use icy_canon::check_forbidden_ip;
use icy_pdp::taint_observation;
use icy_types::{CanonicalPath, SensitivityLevel, TaintState, TrustLevel};
use serde_json::{Map, Value};
use uuid::Uuid;

/// Deterministic security metadata extracted from an MCP `tools/call` argument map.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtractedCallMetadata {
    /// Candidate filesystem paths to confine via Ring-0 (`openat2` / `lstat` walk).
    pub candidate_paths: Vec<String>,
    /// Candidate URLs to validate via Ring-0 (`UrlGuard`, PSL, connect-time IP checks).
    pub candidate_urls: Vec<String>,
    /// Optional raw JSON string encoding `{ "amount": ..., "currency": ... }` for strict Ring-0
    /// `Decimal` + ISO-4217 validation.
    pub raw_money_json: Option<String>,
    /// Optional payee identifier for monetary calls.
    pub spend_payee: Option<String>,
    /// Optional idempotency key for monetary calls.
    pub spend_idempotency_key: Option<String>,
    /// Optional git branch target for owner-scope verification.
    pub git_branch: Option<String>,
    /// Optional email recipient targets for owner-scope verification.
    pub email_recipients: Vec<String>,
    /// Persistent memory keys read by this call.
    pub memory_keys_read: Vec<String>,
    /// Persistent memory keys written by this call.
    pub memory_keys_written: Vec<String>,
    /// Primary audit target string stored in `events.target`.
    pub primary_target: Option<String>,
    /// Paths recognised by what they look like, under names that don't say "path". See
    /// [`Self::settle_found`].
    pub found_paths: Vec<String>,
    /// Things icy saw but can't check itself, so the owner has to be asked.
    pub unchecked: Vec<&'static str>,
    /// An amount of money that isn't part of `raw_money_json`, so no spend cap counts it.
    pub uncounted_amount: bool,
}

impl ExtractedCallMetadata {
    /// Decides what to do with the paths and amounts found by their looks, and returns the reasons
    /// to ask the owner.
    ///
    /// With `checks_paths`, a found path has to be inside the allowed folders like any other. A
    /// server without `allowed_roots` may well use `/v1/users` for something else, so there it is
    /// a question and not a refusal.
    pub fn settle_found(
        &mut self,
        checks_paths: bool,
        has_spend_caps: bool,
        moves_money: bool,
    ) -> Vec<String> {
        let mut asks: Vec<String> = self.unchecked.iter().map(|&r| r.to_owned()).collect();
        let found = std::mem::take(&mut self.found_paths);
        if checks_paths {
            for path in found {
                push_new(&mut self.candidate_paths, path);
            }
            if self.primary_target.is_none() {
                self.primary_target = self.candidate_paths.first().cloned();
            }
        } else if let Some(path) = found.into_iter().next() {
            asks.push("path_without_allowed_roots".to_owned());
            self.primary_target.get_or_insert(path);
        }
        if has_spend_caps && self.uncounted_amount {
            asks.push("amount_not_counted".to_owned());
        } else if has_spend_caps && moves_money && !self.has_counted_amount() {
            asks.push("payment_without_amount".to_owned());
        }
        asks
    }

    /// Whether the spend caps get an amount above zero. Some tools take zero as "all of it".
    fn has_counted_amount(&self) -> bool {
        self.raw_money_json.as_deref().is_some_and(|raw| {
            // An amount that can't be read is refused later on, so it isn't missing.
            icy_canon::parse_money_amount_json(raw).map_or(true, |money| !money.amount.is_zero())
        })
    }

    /// Fills in what the spend caps need when a payment doesn't say it, so that each such call is
    /// a payment of its own to an unknown payee. Returns the key if it was made up here.
    pub fn complete_payment(&mut self, call_id: Uuid) -> Option<String> {
        self.raw_money_json.as_ref()?;
        self.spend_payee
            .get_or_insert_with(|| format!("no payee named ({call_id})"));
        if self.spend_idempotency_key.is_some() {
            return None;
        }
        let key = format!("icy:{call_id}");
        self.spend_idempotency_key = Some(key.clone());
        Some(key)
    }
}

const PATH_KEYS: &[&str] = &[
    "path",
    "file_path",
    "filepath",
    "source_path",
    "dest_path",
    "destination_path",
    "target_path",
    "directory",
    "dir",
];

const URL_KEYS: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "webhook_url",
    "callback_url",
    "href",
];

const EMAIL_KEYS: &[&str] = &["to", "cc", "bcc", "recipient", "recipients"];

/// Names of values that are writing, code or a search, compared without `_` and `-`. What they say
/// isn't something the tool opens, and a file's content may well mention paths.
const PROSE_KEYS: &[&str] = &[
    "text",
    "body",
    "content",
    "contents",
    "message",
    "description",
    "prompt",
    "title",
    "subject",
    "summary",
    "note",
    "notes",
    "comment",
    "caption",
    "html",
    "markdown",
    "oldstring",
    "newstring",
    "oldtext",
    "newtext",
    "query",
    "q",
    "question",
    "regex",
    "command",
    "cmd",
    "script",
    "code",
    "sql",
];

/// Words in an argument's name that mean an amount of money, unless a [`NOT_MONEY_WORDS`] word is
/// there too, as in `max_price` or `total_count`.
const MONEY_WORDS: &[&str] = &[
    "money", "amount", "total", "subtotal", "price", "cost", "fee", "payment", "payout", "charge",
];

const NOT_MONEY_WORDS: &[&str] = &[
    "max", "min", "limit", "count", "filter", "pages", "results", "items", "tokens", "bytes",
];

/// Addresses other than `http` and `https` that make a server fetch something.
const OTHER_FETCH_SCHEMES: &[&str] = &[
    "ws",
    "wss",
    "ftp",
    "ftps",
    "sftp",
    "tftp",
    "gopher",
    "dict",
    "ldap",
    "ldaps",
    "jar",
    "smb",
    "ssh",
    "scp",
    "rsync",
    "telnet",
    "nfs",
    "git",
    "git+ssh",
    "git+http",
    "git+https",
    "svn",
    "redis",
    "rediss",
    "mysql",
    "postgres",
    "postgresql",
    "mongodb",
    "mongodb+srv",
    "amqp",
    "amqps",
    "smtp",
    "smtps",
    "imap",
    "imaps",
    "rtsp",
];

/// Names of values that say which machine to connect to, compared without `_` and `-`.
const HOST_KEYS: &[&str] = &[
    "host",
    "hostname",
    "hosts",
    "hostport",
    "ip",
    "ipaddress",
    "ipaddr",
    "address",
    "addr",
    "server",
    "target",
    "domain",
    "remotehost",
    "proxy",
];

/// How deep icy looks into nested arguments, and how many paths and addresses it checks in a call.
/// Anything beyond that is a question for the owner.
const MAX_DEPTH: usize = 16;
const MAX_FOUND: usize = 64;

const TOO_MUCH_TO_CHECK: &str = "arguments_too_large_to_check";
const ADDRESS_NOT_CHECKED: &str = "address_not_checked";

const EXTERNAL_READ_MARKERS: &[&str] = &[
    "fetch",
    "http",
    "web",
    "browse",
    "search",
    "read_email",
    "get_email",
    "read_message",
    "get_message",
    "list_messages",
    "inbox",
    "scrape",
    "download",
    "rss",
];

const SENSITIVE_PATH_MARKERS: &[&str] = &[
    ".env",
    "secret",
    "credential",
    "password",
    "private",
    "id_rsa",
    "id_ed25519",
    "token",
    "payroll",
    ".pem",
    ".key",
];

/// Extracts Ring-0 / PDP security metadata from canonical MCP `tools/call` arguments.
#[must_use]
pub fn extract_call_metadata(tool_name: &str, args: &Map<String, Value>) -> ExtractedCallMetadata {
    let mut meta = ExtractedCallMetadata::default();
    let lower_tool = tool_name.to_ascii_lowercase();
    let is_memory_write = lower_tool.contains("write")
        || lower_tool.contains("set")
        || lower_tool.contains("save")
        || lower_tool.contains("put")
        || lower_tool.contains("store");

    for (key, val) in args {
        let lower_key = key.to_ascii_lowercase();

        if PATH_KEYS.contains(&lower_key.as_str()) || lower_key == "paths" {
            push_string_or_array(val, &mut meta.candidate_paths);
        } else if URL_KEYS.contains(&lower_key.as_str()) || lower_key == "urls" {
            push_string_or_array(val, &mut meta.candidate_urls);
        }

        if EMAIL_KEYS.contains(&lower_key.as_str()) {
            let mut candidates = Vec::new();
            push_string_or_array(val, &mut candidates);
            for item in candidates {
                if item.contains('@') {
                    meta.email_recipients.push(item);
                }
            }
        }

        if (lower_key == "branch" || lower_key == "git_branch")
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.git_branch = Some(s.to_owned());
        }

        if (lower_key == "payee" || lower_key == "recipient" || lower_key == "merchant")
            && meta.spend_payee.is_none()
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.spend_payee = Some(s.to_owned());
        }

        if lower_key == "idempotency_key"
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            meta.spend_idempotency_key = Some(s.to_owned());
        }

        if lower_key == "memory_key" || lower_key == "memory_keys" {
            if is_memory_write {
                push_string_or_array(val, &mut meta.memory_keys_written);
            } else {
                push_string_or_array(val, &mut meta.memory_keys_read);
            }
        }
    }

    // icy-canon wants the amount as text, and refuses anything it can't read exactly.
    if let Some(money_val) = args.get("money") {
        let mut money_val = money_val.clone();
        if let Some(money) = money_val.as_object_mut() {
            for (key, val) in money {
                match key.as_str() {
                    "amount" => *val = exact_amount(val),
                    "currency" => *val = upper_currency(val),
                    _ => {}
                }
            }
        }
        if let Ok(serialized) = serde_json::to_string(&money_val) {
            meta.raw_money_json = Some(serialized);
        }
    } else if let (Some(amount_val), Some(currency_val)) =
        (args.get("amount"), args.get("currency"))
    {
        let mut money_obj = Map::new();
        money_obj.insert("amount".to_owned(), exact_amount(amount_val));
        money_obj.insert("currency".to_owned(), upper_currency(currency_val));
        if let Ok(serialized) = serde_json::to_string(&Value::Object(money_obj)) {
            meta.raw_money_json = Some(serialized);
        }
    }

    let finds_files = lower_tool.contains("glob") || lower_tool.contains("file");
    for (key, val) in args {
        // The amount the spend caps already count.
        let counted = if args.contains_key("money") {
            key == "money"
        } else {
            key == "amount" && meta.raw_money_json.is_some()
        };
        if !counted {
            find_by_looks(key, val, 0, finds_files, &mut meta);
        }
    }

    meta.primary_target = meta
        .candidate_paths
        .first()
        .cloned()
        .or_else(|| meta.candidate_urls.first().cloned())
        .or_else(|| meta.email_recipients.first().cloned())
        .or_else(|| meta.spend_payee.clone())
        .or_else(|| meta.git_branch.clone());

    meta
}

/// Classifies taint introduced by an upstream tool call's return payload so the session taint
/// lattice monotonically absorbs untrusted external data or sensitive local data.
///
/// An answer is untrusted unless the owner trusts the server (`answers_trusted`). A tool whose name
/// says it reads from outside, or an answer that says it is untrusted, stays untrusted even then.
#[must_use]
pub fn classify_return_payload_taint(
    answers_trusted: bool,
    listed_private: bool,
    namespaced_tool: &str,
    tool_name: &str,
    resolved_paths: &[CanonicalPath],
    upstream_result: &Value,
) -> Option<TaintState> {
    let lower_tool = tool_name.to_ascii_lowercase();
    let lower_ns = namespaced_tool.to_ascii_lowercase();

    let mut trust = if answers_trusted {
        TrustLevel::Trusted
    } else {
        TrustLevel::Untrusted
    };
    let mut sens = if listed_private {
        SensitivityLevel::Sensitive
    } else {
        SensitivityLevel::Public
    };

    if EXTERNAL_READ_MARKERS
        .iter()
        .any(|m| lower_tool.contains(m) || lower_ns.contains(m))
    {
        trust = trust.join(TrustLevel::Untrusted);
    }

    if resolved_paths.iter().any(|p| {
        let lower = p.canonical.to_ascii_lowercase();
        SENSITIVE_PATH_MARKERS.iter().any(|m| lower.contains(m))
    }) {
        sens = sens.join(SensitivityLevel::Sensitive);
    }

    // Optional explicit structured taint annotations from upstream MCP servers / fixtures.
    if let Some(obj) = upstream_result.as_object() {
        if let Some(t) = obj.get("_icy_taint_trust").and_then(Value::as_str) {
            match t {
                "untrusted" => trust = trust.join(TrustLevel::Untrusted),
                "derived" => trust = trust.join(TrustLevel::Derived),
                "sanitized" => trust = trust.join(TrustLevel::Sanitized),
                _ => {}
            }
        }
        if obj.get("_icy_taint_sens").and_then(Value::as_str) == Some("sensitive") {
            sens = sens.join(SensitivityLevel::Sensitive);
        }
    }

    if trust == TrustLevel::Trusted && sens == SensitivityLevel::Public {
        None
    } else {
        Some(taint_observation(
            trust,
            sens,
            format!("tool_return:{namespaced_tool}"),
        ))
    }
}

/// Looks for paths, web addresses and amounts in `val`, whatever its name and however deep.
///
/// The checks above go by name, so a server that calls its path `source`, or nests it, would
/// otherwise get a path nobody checked.
fn find_by_looks(
    key: &str,
    val: &Value,
    depth: usize,
    finds_files: bool,
    meta: &mut ExtractedCallMetadata,
) {
    if depth > MAX_DEPTH {
        push_new(&mut meta.unchecked, TOO_MUCH_TO_CHECK);
        return;
    }
    match val {
        Value::Object(map) => {
            for (key, val) in map {
                // As in `{"files": {"/etc/passwd": "..."}}`.
                if looks_like_path(key.trim()) {
                    add_found(key.trim(), |m| &mut m.found_paths, meta);
                }
                find_by_looks(key, val, depth + 1, finds_files, meta);
            }
        }
        Value::Array(items) => {
            for item in items {
                find_by_looks(key, item, depth + 1, finds_files, meta);
            }
        }
        Value::Number(_) => {
            meta.uncounted_amount |= is_uncounted_amount(key);
        }
        Value::String(s) => {
            let plain_key: String = key
                .chars()
                .filter(|c| !matches!(c, '_' | '-'))
                .flat_map(char::to_lowercase)
                .collect();
            if PROSE_KEYS.contains(&plain_key.as_str()) || (plain_key == "pattern" && !finds_files)
            {
                return;
            }
            let text = s.trim();
            if text.starts_with(['{', '['])
                && let Ok(inner) = serde_json::from_str::<Value>(text)
            {
                find_by_looks(key, &inner, depth + 1, finds_files, meta);
                return;
            }
            if names_private_machine(&plain_key, text) {
                push_new(&mut meta.unchecked, ADDRESS_NOT_CHECKED);
            }
            if looks_like_amount(text) {
                meta.uncounted_amount |= is_uncounted_amount(key);
                return;
            }

            let named_path = plain_key == "paths"
                || PATH_KEYS
                    .iter()
                    .any(|name| name.replace('_', "") == plain_key);
            match address_kind(text) {
                Some(Address::Web) => add_found(text, |m| &mut m.candidate_urls, meta),
                Some(Address::File(path)) => add_found(&path, |m| &mut m.found_paths, meta),
                Some(Address::Other) => push_new(&mut meta.unchecked, ADDRESS_NOT_CHECKED),
                None if looks_like_path(text) || (named_path && !text.is_empty()) => {
                    add_found(text, |m| &mut m.found_paths, meta);
                }
                None => {}
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// Adds `value` once, unless the call already has more than icy will check.
fn add_found(
    value: &str,
    list: impl Fn(&mut ExtractedCallMetadata) -> &mut Vec<String>,
    meta: &mut ExtractedCallMetadata,
) {
    // Already checked under its own name. Those keep their spaces, so compare without them.
    let known = |v: &String| v.trim() == value;
    if meta.candidate_paths.iter().any(known) || meta.candidate_urls.iter().any(known) {
        return;
    }
    let list_len = list(meta).len();
    if list_len >= MAX_FOUND {
        push_new(&mut meta.unchecked, TOO_MUCH_TO_CHECK);
    } else {
        push_new(list(meta), value.to_owned());
    }
}

fn push_new<T: PartialEq>(list: &mut Vec<T>, value: T) {
    if !list.contains(&value) {
        list.push(value);
    }
}

enum Address {
    Web,
    File(String),
    Other,
}

/// An address of this machine or a private network without `http://` in front, which the URL checks
/// never see: `169.254.169.254`, `[::1]:80`, or `localhost` and `0x7f000001` in a value named like
/// a host.
fn names_private_machine(plain_key: &str, text: &str) -> bool {
    if plain_key == "version" {
        return false;
    }
    let machine = text.split('/').next().unwrap_or(text);
    let host = match machine.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match machine.split_once(':') {
            Some((host, port)) if !port.contains(':') => host,
            _ => machine,
        },
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return check_forbidden_ip(ip).is_some();
    }
    if !HOST_KEYS.contains(&plain_key) || host.is_empty() {
        return false;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // Other ways to write an IPv4 address: one number, hex, octal, or fewer than four parts.
    let number = |part: &str| match part.strip_prefix("0x") {
        Some(hex) => hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()),
    };
    host == "localhost"
        || [".localhost", ".internal", ".local"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
        || host.split('.').all(number)
}

/// Reads the scheme the way a URL parser would: any case, and ignoring tabs and line breaks.
fn address_kind(text: &str) -> Option<Address> {
    let joined: String = text
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let (scheme, rest) = joined.split_once(':')?;
    let scheme = scheme.to_ascii_lowercase();
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        return None;
    }
    match scheme.as_str() {
        "http" | "https" => Some(Address::Web),
        "file" => {
            let path = rest.strip_prefix("//").unwrap_or(rest);
            Some(Address::File(path.to_owned()))
        }
        other if OTHER_FETCH_SCHEMES.contains(&other) => Some(Address::Other),
        _ => None,
    }
}

/// A full path, a home folder, or anything that climbs out of its folder with `..`.
///
/// A plain relative path such as `notes/a.md` isn't recognised: it can't be told from other text.
fn looks_like_path(text: &str) -> bool {
    let b = text.as_bytes();
    text.starts_with('/')
        || text == "~"
        || (text.starts_with('~') && text.contains('/'))
        || text.starts_with("\\\\")
        || (cfg!(windows) && text.starts_with('\\'))
        || (b.len() > 2
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'/' | b'\\'))
        || text.split(['/', '\\']).any(|part| part == "..")
}

/// A plain JSON number as the same number in text: `10.5` as `"10.5"`. Up to 15 digits that is
/// exact. Anything else stays as it is, and icy-canon refuses it.
fn exact_amount(val: &Value) -> Value {
    let Value::Number(number) = val else {
        return val.clone();
    };
    let text = number.to_string();
    let digits = text.chars().filter(char::is_ascii_digit).count();
    if digits <= 15 && text.chars().all(|c| c.is_ascii_digit() || c == '.') {
        Value::String(text)
    } else {
        val.clone()
    }
}

/// `usd` as `USD`.
fn upper_currency(val: &Value) -> Value {
    match val.as_str() {
        Some(text) if text.len() == 3 => Value::String(text.to_ascii_uppercase()),
        _ => val.clone(),
    }
}

/// A number written as text, with or without a currency: `48.00`, `$1,200` or `48 USD`.
fn looks_like_amount(text: &str) -> bool {
    text.len() <= 40
        && text.chars().any(|c| c.is_ascii_digit())
        && text
            .split(|c: char| !c.is_alphabetic())
            .all(|word| word.is_empty() || word.chars().count() == 3)
        && !text.contains(['/', ':', '\\'])
}

fn is_uncounted_amount(key: &str) -> bool {
    let words = words_in(key);
    let has = |list: &[&str]| words.iter().any(|w| list.contains(&w.as_str()));
    has(MONEY_WORDS) && !has(NOT_MONEY_WORDS)
}

/// `totalAmount` and `total_amount` are both `total` and `amount`.
fn words_in(key: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut after_lower = false;
    for c in key.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && after_lower) {
            words.push(String::new());
        }
        if c.is_alphanumeric()
            && let Some(word) = words.last_mut()
        {
            word.extend(c.to_lowercase());
        }
        after_lower = c.is_lowercase();
    }
    words
}

/// Counts the rows in a tool result, for the export ceiling. icy counts them itself; a total
/// claimed by the tool is ignored. Every array item counts, and text that is not JSON counts by
/// line. `structuredContent` usually repeats the text blocks, so the larger of the two is used.
#[must_use]
pub fn count_result_rows(result: &Value) -> u64 {
    fn items(value: &Value) -> u64 {
        match value {
            Value::Array(list) => list
                .iter()
                .fold(list.len() as u64, |n, v| n.saturating_add(items(v))),
            Value::Object(map) => map.values().fold(0, |n, v| n.saturating_add(items(v))),
            _ => 0,
        }
    }
    let Some(blocks) = result.get("content").and_then(Value::as_array) else {
        return items(result);
    };
    let text = blocks
        .iter()
        .filter_map(|b| {
            b.get("text")
                .or_else(|| b.pointer("/resource/text"))
                .and_then(Value::as_str)
        })
        .fold(0u64, |n, text| {
            let rows = serde_json::from_str::<Value>(text).map_or_else(
                |_| text.lines().filter(|l| !l.trim().is_empty()).count() as u64,
                |parsed| items(&parsed),
            );
            n.saturating_add(rows)
        });
    text.max(result.get("structuredContent").map_or(0, items))
}

fn push_string_or_array(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) if !s.trim().is_empty() => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Value::String(s) = item
                    && !s.trim().is_empty()
                {
                    out.push(s.clone());
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_paths_urls_money_and_emails() {
        let args = json!({
            "path": "/workspace/report.txt",
            "url": "https://example.com/api",
            "to": ["ops@example.com"],
            "amount": "48.00",
            "currency": "USD",
            "payee": "vendor@example.com",
            "idempotency_key": "idem-1"
        });
        let meta = extract_call_metadata("send", args.as_object().expect("obj"));
        assert_eq!(meta.candidate_paths, vec!["/workspace/report.txt"]);
        assert_eq!(meta.candidate_urls, vec!["https://example.com/api"]);
        assert_eq!(meta.email_recipients, vec!["ops@example.com"]);
        assert_eq!(meta.spend_payee.as_deref(), Some("vendor@example.com"));
        assert_eq!(meta.spend_idempotency_key.as_deref(), Some("idem-1"));
        assert!(meta.raw_money_json.is_some());
    }

    #[test]
    fn classifies_external_read_and_sensitive_file_taint() {
        let sensitive_path = CanonicalPath {
            original: "/workspace/.env".to_owned(),
            canonical: "/workspace/.env".to_owned(),
            root: "/workspace".to_owned(),
            verified_beneath_root: true,
        };
        let taint = classify_return_payload_taint(
            true,
            false,
            "files__read_file",
            "read_file",
            &[sensitive_path],
            &json!({"content": "SECRET=1"}),
        )
        .expect("sensitive file should taint");
        assert_eq!(taint.sens, SensitivityLevel::Sensitive);

        let web_taint = classify_return_payload_taint(
            true,
            false,
            "web__fetch",
            "fetch",
            &[],
            &json!({"body": "hello"}),
        )
        .expect("web fetch should taint untrusted");
        assert_eq!(web_taint.trust, TrustLevel::Untrusted);

        let issue = json!({"body": "hello"});
        let unlisted = classify_return_payload_taint(
            false,
            false,
            "desk__get_issue",
            "get_issue",
            &[],
            &issue,
        )
        .expect("an answer is untrusted unless the owner trusts the server");
        assert_eq!(unlisted.trust, TrustLevel::Untrusted);
        assert!(
            classify_return_payload_taint(true, false, "desk__get_issue", "get_issue", &[], &issue)
                .is_none()
        );
    }

    fn found(tool: &str, args: Value) -> ExtractedCallMetadata {
        extract_call_metadata(tool, args.as_object().expect("obj"))
    }

    #[test]
    fn finds_paths_whatever_they_are_called() {
        for args in [
            json!({ "source": "/etc/passwd" }),
            json!({ "options": { "where": "/etc/passwd" } }),
            json!({ "options": { "path": "/etc/passwd" } }),
            json!({ "list": [["/etc/passwd"]] }),
            json!({ "payload": "{\"in\": \"/etc/passwd\"}" }),
            json!({ "target": "file:///etc/passwd" }),
            json!({ "target": " FILE:/etc/passwd " }),
        ] {
            let mut meta = found("copy", args.clone());
            assert!(meta.settle_found(true, false, false).is_empty(), "{args}");
            assert_eq!(meta.candidate_paths, ["/etc/passwd"], "{args}");
            assert_eq!(meta.primary_target.as_deref(), Some("/etc/passwd"));

            let mut meta = found("copy", args.clone());
            assert_eq!(
                meta.settle_found(false, false, false),
                ["path_without_allowed_roots"],
                "{args}"
            );
            assert!(meta.candidate_paths.is_empty(), "{args}");
        }
        for path in [
            "~/.ssh/id_rsa",
            "a/../../b",
            "..",
            "C:\\x",
            "c:/x",
            "\\\\host\\x",
        ] {
            assert_eq!(found("copy", json!({ "from": path })).found_paths, [path]);
        }
    }

    #[test]
    fn finds_addresses_whatever_they_are_called() {
        for address in [
            "http://169.254.169.254/x",
            "HTTP:169.254.169.254",
            "ht\ntps://a.test",
        ] {
            for args in [
                json!({ "target": address }),
                json!({ "options": { "url": address } }),
                json!({ "payload": json!({ "x": address }).to_string() }),
            ] {
                assert_eq!(found("load", args).candidate_urls, [address]);
            }
        }
        let mut meta = found("load", json!({ "target": "gopher://127.0.0.1:6379/x" }));
        assert_eq!(
            meta.settle_found(true, false, false),
            ["address_not_checked"]
        );
    }

    #[test]
    fn asks_about_private_machines_without_a_url() {
        for args in [
            json!({ "host": "169.254.169.254" }),
            json!({ "anything": "169.254.169.254" }),
            json!({ "options": { "where": "10.0.0.5:6379" } }),
            json!({ "peers": ["127.0.0.1/admin"] }),
            json!({ "address": "[::1]" }),
            json!({ "address": "[::1]:80" }),
            json!({ "address": "::1" }),
            json!({ "host": "0x7f000001" }),
            json!({ "host": "2130706433" }),
            json!({ "host": "127.1" }),
            json!({ "host-name": "LOCALHOST" }),
            json!({ "server": "localhost:5432" }),
            json!({ "domain": "metadata.google.internal." }),
            json!({ "target": "redis://10.0.0.5" }),
            json!({ "repo": "ssh://10.0.0.5/x" }),
        ] {
            let mut meta = found("connect", args.clone());
            assert_eq!(
                meta.settle_found(true, true, false),
                ["address_not_checked"],
                "{args}"
            );
        }
        for args in [
            json!({ "host": "example.com", "server": "eu-1", "address": "12 High St" }),
            json!({ "ip": "8.8.8.8", "version": "10.0.0.1", "release": "1.2.3" }),
            json!({ "id": "2130706433", "count": "42", "time": "12:30" }),
            json!({ "target": "production", "text": "try localhost" }),
        ] {
            assert!(
                found("connect", args.clone())
                    .settle_found(true, true, false)
                    .is_empty(),
                "{args}"
            );
        }
    }

    #[test]
    fn a_private_address_does_not_hide_a_path() {
        let mut meta = found("copy", json!({ "from": "127.0.0.1/../../etc/passwd" }));
        assert_eq!(
            meta.settle_found(true, false, false),
            ["address_not_checked"]
        );
        assert_eq!(meta.candidate_paths, ["127.0.0.1/../../etc/passwd"]);
    }

    #[test]
    fn finds_paths_in_names_and_in_camel_case() {
        for (args, path) in [
            (json!({ "files": { "/etc/passwd": "x" } }), "/etc/passwd"),
            (json!({ "sourcePath": "notes/a.md" }), "notes/a.md"),
            (json!({ "o": { "target-path": "b.md" } }), "b.md"),
            (json!({ "from": "~root/x" }), "~root/x"),
        ] {
            assert_eq!(found("copy", args).found_paths, [path]);
        }
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let mut meta = found(
            "write_note",
            json!({
                "content": "{\"path\": \"/etc/passwd\"}",
                "message": "/start",
                "newString": "/usr/bin/env",
                "blocks": [{ "text": "http://127.0.0.1" }],
                "pattern": "/api/",
                "status": "done",
                "time": "12:30",
                "topic": "http: a history",
                "name": "a..b",
                "file": "notes/a.md"
            }),
        );
        assert!(meta.settle_found(true, true, false).is_empty());
        assert_eq!(meta.candidate_paths, Vec::<String>::new());
        assert_eq!(meta.candidate_urls, Vec::<String>::new());
        assert_eq!(
            found("search_files", json!({ "pattern": "/etc/*" })).found_paths,
            ["/etc/*"]
        );
    }

    #[test]
    fn asks_about_a_payment_without_an_amount() {
        for (args, asks) in [
            (json!({ "order_id": "A-1" }), true),
            (json!({ "amount": null, "currency": "USD" }), false),
            (json!({ "amount": "0.00", "currency": "USD" }), true),
            (json!({ "amount": 10, "currency": "usd" }), false),
        ] {
            let mut meta = found("refund", args.clone());
            let expected: &[&str] = if asks {
                &["payment_without_amount"]
            } else {
                &[]
            };
            assert_eq!(meta.settle_found(true, true, true), expected, "{args}");
            assert!(meta.settle_found(true, false, true).is_empty(), "{args}");
        }
    }

    #[test]
    fn reads_a_plain_number_as_an_amount() {
        let money = |amount: Value| {
            found("pay", json!({ "amount": amount, "currency": "usd" }))
                .raw_money_json
                .unwrap()
        };
        assert_eq!(money(json!(10.5)), r#"{"amount":"10.5","currency":"USD"}"#);
        assert_eq!(money(json!(1000)), r#"{"amount":"1000","currency":"USD"}"#);
        for unclear in [json!(-5), json!(1e30), json!(0.1 + 0.2), json!(true)] {
            assert!(
                icy_canon::parse_money_amount_json(&money(unclear.clone())).is_err(),
                "{unclear}"
            );
        }
    }

    #[test]
    fn asks_about_amounts_no_cap_counts() {
        for args in [
            json!({ "total": "4000.00" }),
            json!({ "totalAmount": 4000 }),
            json!({ "price": "$4,000" }),
            json!({ "cost": "4000 USD" }),
            json!({ "amount": "4000.00" }),
            json!({ "order": { "amount": "4000.00", "currency": "USD" } }),
            json!({ "amount": "1.00", "currency": "USD", "total": "4000.00" }),
            json!({ "money": { "amount": "1.00", "currency": "USD" }, "amount": "4000.00", "currency": "USD" }),
        ] {
            let mut meta = found("pay", args.clone());
            assert_eq!(
                meta.settle_found(true, true, false),
                ["amount_not_counted"],
                "{args}"
            );
            assert!(
                found("pay", args)
                    .settle_found(true, false, false)
                    .is_empty()
            );
        }
        for args in [
            json!({ "amount": "48.00", "currency": "USD" }),
            json!({ "money": { "amount": "48.00", "currency": "USD" } }),
            json!({ "max_price": 20, "total_count": 3, "page": 2 }),
            json!({ "total": "all of them", "price_id": "price_1abc" }),
        ] {
            assert!(
                found("pay", args.clone())
                    .settle_found(true, true, false)
                    .is_empty(),
                "{args}"
            );
        }
    }

    #[test]
    fn asks_when_there_is_too_much_to_check() {
        let mut deep = json!("/etc/passwd");
        for _ in 0..40 {
            deep = json!({ "x": deep });
        }
        let many: Vec<String> = (0..100).map(|i| format!("/tmp/{i}")).collect();
        for args in [json!({ "x": deep }), json!({ "x": many })] {
            let mut meta = found("copy", args);
            assert_eq!(meta.settle_found(true, false, false), [TOO_MUCH_TO_CHECK]);
        }
    }
}
