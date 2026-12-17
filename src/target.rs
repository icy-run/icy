//! The URL target guard: a tool argument that is a URL must not point at this machine, the local
//! network, a cloud metadata service or icy itself.
//!
//! Checked values: any string argument that parses as a URL with a host, whatever its scheme
//! (`http`, `redis`, `gopher`, …), and, under URL-like keys (`url`, `endpoint`, `host`,
//! `webhook`, …), a bare `host[:port]`. Whitespace hides a value only when it is free text: one
//! under a URL-like key, or one that begins with `scheme://`, is parsed as URL parsers would.
//! Hosts are parsed the way browsers parse them, so `2130706433`, `0x7f.1` and `0177.0.0.1` are
//! all `127.0.0.1`, and IPv6 forms that carry an IPv4 address (`::ffff:127.0.0.1`, NAT64
//! `64:ff9b::/96`, 6to4 `2002::/16`) are checked as that IPv4 address.
//!
//! This module is the part that needs no network: addresses, `localhost`, `*.localhost` and
//! known metadata names. `netcheck` resolves names, follows redirects and pins the address.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::LazyLock,
};

use regex::Regex;

use serde_json::{Map, Value};
use url::{Host, Url};

const SCHEMES: &[&str] = &["http", "https", "ws", "wss", "ftp"];
const URL_KEYS: &[&str] = &[
    "url", "uri", "href", "link", "endpoint", "host", "hostname", "server", "address", "webhook",
    "callback", "target", "domain", "origin", "baseurl", "proxy",
];
const METADATA_NAMES: &[&str] = &[
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
];

/// Reason codes for every refused URL target in the arguments, each once.
pub fn check_args(args: Option<&Map<String, Value>>, listen: SocketAddr) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Some(a) = args {
        for (k, v) in a {
            walk(k, v, listen, &mut out, 0);
        }
    }
    out
}

fn walk(key: &str, v: &Value, listen: SocketAddr, out: &mut Vec<&'static str>, depth: usize) {
    if depth > 32 {
        return;
    }
    match v {
        Value::String(s) => {
            if let Some(code) = check_value(key, s, listen)
                && !out.contains(&code)
            {
                out.push(code);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|i| walk(key, i, listen, out, depth + 1)),
        Value::Object(map) => {
            for (k, i) in map {
                walk(k, i, listen, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn url_key(key: &str) -> bool {
    let k: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    URL_KEYS.iter().any(|w| k == *w || k.ends_with(w))
}

/// True if `s` starts with `scheme://`.
fn has_authority(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, _)| {
        let mut c = scheme.chars();
        c.next().is_some_and(|f| f.is_ascii_alphabetic())
            && c.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// True if `s` starts with `scheme:` (letters, digits, `+`, `-`, `.`, then a colon).
fn has_scheme(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, rest)| {
        let mut c = scheme.chars();
        c.next().is_some_and(|f| f.is_ascii_alphabetic())
            && c.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && !rest.chars().all(|c| c.is_ascii_digit())
            && !rest.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// True if `s` is `scheme://` with a non-empty host part.
fn has_authority_with_host(s: &str) -> bool {
    s.split_once("://")
        .is_some_and(|(_, rest)| !rest.is_empty() && !rest.starts_with('/'))
}

/// One place an argument points at: a host, its port, and the whole URL for `http`/`https`.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub host: Host<String>,
    pub port: Option<u16>,
    /// The URL itself when it is `http` or `https`, for following redirects.
    pub http: Option<Url>,
}

/// URLs inside longer text: `scheme://` followed by anything up to whitespace or a quote.
static URL_IN_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]{0,15}://[^\s<>"'`\\]+"#).expect("valid pattern")
});

/// Read one candidate as a host (and URL). `url_key`: a bare `host[:port]` counts too.
fn parse_one(url_key: bool, s: &str) -> Option<Found> {
    match Url::parse(s) {
        Ok(u) if SCHEMES.contains(&u.scheme()) => Some(Found {
            host: u.host()?.to_owned(),
            port: u.port_or_known_default(),
            http: matches!(u.scheme(), "http" | "https").then(|| u.clone()),
        }),
        // Any other scheme with a host (`redis://`, `gopher://`, `postgres://`): the host is
        // read the way a browser reads an http host, so `127.1` and `[::1]` are still caught.
        Ok(u) if u.host_str().is_some_and(|h| !h.is_empty()) => {
            let h = u.host_str()?;
            let http = Url::parse(&format!("http://{h}")).ok()?;
            Some(Found {
                host: http.host()?.to_owned(),
                port: u.port(),
                http: None,
            })
        }
        Ok(_) | Err(_) if !url_key => None,
        // A value with a scheme but no host (`file:///etc/hosts`, `data:...`) is not a host.
        _ if has_scheme(s) && !has_authority_with_host(s) => None,
        // A bare `host` or `host:port` under a URL-like key.
        _ => {
            let u = Url::parse(&format!("http://{s}")).ok()?;
            Some(Found {
                host: u.host()?.to_owned(),
                port: u.port_or_known_default(),
                http: None,
            })
        }
    }
}

/// Every host one string value points at: the value as a whole (a URL, or a bare host under a
/// URL-like key) and every `scheme://` URL inside it (free text, JSON held in a string).
pub fn find(key: &str, raw: &str) -> Vec<Found> {
    let s = raw.trim();
    let mut out: Vec<Found> = Vec::new();
    if s.is_empty() {
        return out;
    }
    let url_key = url_key(key);
    // URL parsers drop tabs and newlines and encode spaces, so a value under a URL-like key, or
    // one that begins with `scheme://`, is parsed whole even with whitespace in it.
    if (!s.contains(char::is_whitespace) || url_key || has_authority(s))
        && let Some(f) = parse_one(url_key, s)
    {
        out.push(f);
    }
    // Tabs and newlines inside a URL in free text are stripped by URL parsers: drop them
    // before matching so `http://169.254.\t169.254/` is seen as one URL.
    let clean: String = s
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    for m in URL_IN_TEXT.find_iter(&clean) {
        let raw = m.as_str();
        let t = raw.trim_end_matches(['.', ',', ';', ':', ')', '}', '!', '?', '*']);
        // A trailing `]` may be prose, or close an IPv6 literal: try both.
        let mut candidates = vec![t];
        if let Some(stripped) = t.strip_suffix(']') {
            candidates.push(stripped);
        }
        for c in candidates {
            if let Some(f) = parse_one(false, c)
                && !out.contains(&f)
            {
                out.push(f);
            }
        }
    }
    out
}

/// The reason code if a host is refused without looking it up: an address in a refused range,
/// `localhost`, a metadata name, or icy's own port.
pub fn classify_found(f: &Found, listen: SocketAddr) -> Option<&'static str> {
    let local = match &f.host {
        Host::Ipv4(ip) => classify(IpAddr::V4(*ip)),
        Host::Ipv6(ip) => classify(IpAddr::V6(*ip)),
        Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if d == "localhost" || d.ends_with(".localhost") {
                Some("url.target.loopback")
            } else if METADATA_NAMES.contains(&d.as_str()) {
                Some("url.target.metadata")
            } else {
                None
            }
        }
    }?;
    Some(at_port(local, f.port, listen))
}

/// `url.target.icy` for a loopback or unspecified target on icy's own port, else `code`.
pub fn at_port(code: &'static str, port: Option<u16>, listen: SocketAddr) -> &'static str {
    let this_machine = matches!(code, "url.target.loopback" | "url.target.unspecified");
    if this_machine && port == Some(listen.port()) {
        "url.target.icy"
    } else {
        code
    }
}

/// The reason code if one value names a refused target.
pub fn check_value(key: &str, raw: &str, listen: SocketAddr) -> Option<&'static str> {
    find(key, raw)
        .iter()
        .find_map(|f| classify_found(f, listen))
}

/// Every target in the arguments that passed the static checks above, each once: names to
/// resolve, public addresses, and URLs to follow redirects from (`netcheck`).
pub fn all_targets(args: Option<&Map<String, Value>>, listen: SocketAddr) -> Vec<Found> {
    fn walk(key: &str, v: &Value, listen: SocketAddr, out: &mut Vec<Found>, depth: usize) {
        if depth > 32 {
            return;
        }
        match v {
            Value::String(s) => {
                for f in find(key, s) {
                    if classify_found(&f, listen).is_none() && !out.contains(&f) {
                        out.push(f);
                    }
                }
            }
            Value::Array(items) => items
                .iter()
                .for_each(|i| walk(key, i, listen, out, depth + 1)),
            Value::Object(map) => {
                for (k, i) in map {
                    walk(k, i, listen, out, depth + 1);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if let Some(a) = args {
        for (k, v) in a {
            walk(k, v, listen, &mut out, 0);
        }
    }
    out
}

/// The reason code for an address icy refuses as a target, or `None` for a public one.
pub fn classify(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_v4(v4);
            }
            classify_v6(v6)
        }
    }
}

fn classify_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    Some(if ip.is_loopback() {
        "url.target.loopback"
    } else if o[0] == 0 {
        "url.target.unspecified"
    } else if ip == Ipv4Addr::new(169, 254, 169, 254) || ip == Ipv4Addr::new(100, 100, 100, 200) {
        "url.target.metadata"
    } else if ip.is_link_local() {
        "url.target.link_local"
    } else if ip.is_private() {
        "url.target.private"
    } else if o[0] == 100 && (64..128).contains(&o[1]) {
        "url.target.cgnat"
    } else if ip.is_broadcast() {
        "url.target.broadcast"
    } else {
        return None;
    })
}

fn classify_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let seg = ip.segments();
    Some(if ip.is_loopback() {
        "url.target.loopback"
    } else if ip.is_unspecified() {
        "url.target.unspecified"
    } else if ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) {
        "url.target.metadata"
    } else if seg[0] & 0xffc0 == 0xfe80 {
        "url.target.link_local"
    } else if seg[0] & 0xfe00 == 0xfc00 {
        "url.target.private"
    } else if let Some(v4) = embedded_v4(&seg) {
        // NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) and 6to4 (`2002::/16`) carry an IPv4
        // address that the network translates to: check that address.
        return classify_v4(v4);
    } else if seg[0..6] == [0, 0, 0, 0, 0, 0] {
        // IPv4-compatible (deprecated) form, `::a.b.c.d`.
        return classify_v4(Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        ));
    } else {
        return None;
    })
}

fn embedded_v4(seg: &[u16; 8]) -> Option<Ipv4Addr> {
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if seg[0] == 0x64 && seg[1] == 0xff9b && (seg[2..6] == [0, 0, 0, 0] || seg[2] == 1) {
        Some(v4(seg[6], seg[7]))
    } else if seg[0] == 0x2002 {
        Some(v4(seg[1], seg[2]))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn listen() -> SocketAddr {
        "127.0.0.1:8737".parse().unwrap()
    }

    fn code(v: &str) -> Option<&'static str> {
        check_value("text", v, listen())
    }

    #[test]
    fn loopback_in_every_encoding() {
        for v in [
            "http://127.0.0.1/x",
            "http://127.1.2.3/",
            "http://localhost:3000/",
            "http://api.localhost/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://017700000001/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "ws://LOCALHOST./socket",
        ] {
            assert_eq!(code(v), Some("url.target.loopback"), "{v}");
        }
    }

    #[test]
    fn other_refused_ranges() {
        let cases = [
            (
                "http://169.254.169.254/latest/meta-data/",
                "url.target.metadata",
            ),
            ("http://metadata.google.internal/", "url.target.metadata"),
            ("http://[fd00:ec2::254]/", "url.target.metadata"),
            ("http://100.100.100.200/", "url.target.metadata"),
            ("http://169.254.10.1/", "url.target.link_local"),
            ("http://[fe80::1]/", "url.target.link_local"),
            ("http://10.0.0.5/", "url.target.private"),
            ("https://172.16.4.4/", "url.target.private"),
            ("http://192.168.1.1/", "url.target.private"),
            ("http://[fd12::1]/", "url.target.private"),
            ("http://100.64.0.1/", "url.target.cgnat"),
            ("http://0.0.0.0:80/", "url.target.unspecified"),
            ("http://[::]/", "url.target.unspecified"),
            ("http://[::10.1.2.3]/", "url.target.private"),
            ("http://127.0.0.1:8737/mcp", "url.target.icy"),
            ("http://localhost:8737/admin/thaw", "url.target.icy"),
        ];
        for (v, want) in cases {
            assert_eq!(code(v), Some(want), "{v}");
        }
    }

    #[test]
    fn public_and_non_url_values_pass() {
        for v in [
            "https://example.com/a",
            "https://8.8.8.8/",
            "http://172.32.0.1/",
            "http://100.128.0.1/",
            "https://[2606:4700::1111]/",
            "mailto:someone@example.com",
            "file:///etc/hosts",
            "localhost is a word",
            "127.0.0.1",
        ] {
            assert_eq!(code(v), None, "{v}");
        }
    }

    #[test]
    fn bare_hosts_under_url_keys() {
        assert_eq!(
            check_value("host", "127.0.0.1:6379", listen()),
            Some("url.target.loopback")
        );
        assert_eq!(
            check_value("webhookUrl", "10.1.1.1", listen()),
            Some("url.target.private")
        );
        assert_eq!(check_value("host", "example.com", listen()), None);
    }

    #[test]
    fn any_scheme_with_a_host_is_checked() {
        for key in ["url", "text"] {
            for (v, want) in [
                ("redis://127.0.0.1:6379/", "url.target.loopback"),
                (
                    "gopher://169.254.169.254/latest/meta-data",
                    "url.target.metadata",
                ),
                ("postgres://user@10.0.0.9:5432/db", "url.target.private"),
                ("dict://127.1:11211/", "url.target.loopback"),
                ("ldap://[::1]/", "url.target.loopback"),
            ] {
                assert_eq!(check_value(key, v, listen()), Some(want), "{key} {v}");
            }
            assert_eq!(
                check_value(key, "redis://cache.example.com/", listen()),
                None
            );
        }
    }

    #[test]
    fn whitespace_does_not_hide_a_url() {
        for (key, v, want) in [
            (
                "url",
                "http://169.254.169.254/latest/meta-data/?a= b",
                "url.target.metadata",
            ),
            ("url", "http://169.254.\t169.254/", "url.target.metadata"),
            ("url", " http://10.0.0.1/\n", "url.target.private"),
            ("text", "http://127.0.0.1/a b", "url.target.loopback"),
        ] {
            assert_eq!(check_value(key, v, listen()), Some(want), "{v:?}");
        }
        // Free text that mentions a URL is checked too.
        assert_eq!(
            code("see http://127.0.0.1 later"),
            Some("url.target.loopback")
        );
    }

    #[test]
    fn nat64_and_6to4_are_checked_as_ipv4() {
        for (v, want) in [
            ("http://[64:ff9b::a9fe:a9fe]/", "url.target.metadata"),
            ("http://[64:ff9b::7f00:1]/", "url.target.loopback"),
            ("http://[64:ff9b:1::a00:1]/", "url.target.private"),
            ("http://[2002:a9fe:a9fe::1]/", "url.target.metadata"),
            ("http://[2002:c0a8:101::]/", "url.target.private"),
        ] {
            assert_eq!(code(v), Some(want), "{v}");
        }
        assert_eq!(code("http://[64:ff9b::808:808]/"), None);
        assert_eq!(code("http://[2002:808:808::1]/"), None);
    }

    #[test]
    fn args_are_walked() {
        let a = json!({
            "url": "https://example.com",
            "fetch": [{"target": "http://[::1]:9000"}, "http://10.0.0.1/x"],
            "note": "see http://127.0.0.1 later",
        });
        assert_eq!(
            check_args(a.as_object(), listen()),
            ["url.target.loopback", "url.target.private"]
        );
    }
}
