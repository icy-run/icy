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
                // IPv4-mapped IPv6: classify the embedded IPv4 and reject the mapped prefix
                // fail-closed even when the embedded address is public.
                return classify_v4(v4).or(Some("url.target.special_use"));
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
    } else if ip.is_multicast() {
        "url.target.multicast"
    } else if o[0] >= 240 {
        "url.target.reserved"
    } else if matches!(
        (o[0], o[1], o[2]),
        (192, 0, 0)
            | (192, 0, 2)
            | (192, 88, 99)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    ) {
        // RFC 6890 special-use: IETF protocol assignments, TEST-NET-1/2/3, 6to4 relay
        // anycast, and benchmarking.
        "url.target.special_use"
    } else {
        return None;
    })
}

fn classify_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let seg = ip.segments();
    let octets = ip.octets();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    let embedded_or =
        |embedded: Ipv4Addr, fallback: &'static str| classify_v4(embedded).unwrap_or(fallback);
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
    } else if seg[0] & 0xffc0 == 0xfec0 {
        // fec0::/10 deprecated site-local (RFC 3879)
        "url.target.private"
    } else if seg[0] == 0
        && seg[1] == 0
        && seg[2] == 0
        && seg[3] == 0
        && seg[4] == 0xffff
        && seg[5] == 0
    {
        // ::ffff:0:0:0/96 IPv4-translated (SIIT, RFC 2765):
        // e.g. `::ffff:0:7f00:1` -> 127.0.0.1, `::ffff:0:a9fe:a9fe` -> 169.254.169.254.
        // Unwrap the embedded IPv4 and reject the special-use prefix fail-closed.
        embedded_or(v4(seg[6], seg[7]), "url.target.special_use")
    } else if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0
    {
        // ::/96 deprecated IPv4-compatible form, `::a.b.c.d`.
        embedded_or(v4(seg[6], seg[7]), "url.target.special_use")
    } else if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        // 64:ff9b::/96 NAT64 well-known prefix: unwrap embedded IPv4, reject prefix fail-closed.
        embedded_or(v4(seg[6], seg[7]), "url.target.special_use")
    } else if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        // 64:ff9b:1::/48 NAT64 local-use prefix: unwrap /96-style embedded IPv4 when present.
        if seg[3..6] == [0, 0, 0] {
            embedded_or(v4(seg[6], seg[7]), "url.target.special_use")
        } else {
            "url.target.special_use"
        }
    } else if seg[0] == 0x2002 {
        // 2002::/16 6to4: unwrap embedded IPv4 and reject the entire special-use prefix.
        embedded_or(v4(seg[1], seg[2]), "url.target.special_use")
    } else if seg[0] == 0x2001 && seg[1] == 0x0000 {
        // 2001::/32 Teredo (RFC 4380)
        "url.target.special_use"
    } else if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
        // 2001:2::/48 benchmarking (RFC 5180)
        "url.target.special_use"
    } else if seg[0] == 0x2001 && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020) {
        // 2001:10::/28 ORCHID / 2001:20::/28 ORCHIDv2
        "url.target.special_use"
    } else if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        // 2001:db8::/32 documentation (RFC 3849)
        "url.target.special_use"
    } else if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0x0000 {
        // 3fff::/20 documentation (RFC 9637)
        "url.target.special_use"
    } else if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
        // 100::/64 discard-only (RFC 6666)
        "url.target.special_use"
    } else if (octets[0] & 0xe0) != 0x20 {
        // Fail-closed catch-all: allow only global unicast 2000::/3 outside IETF
        // special-purpose blocks. Rejects `fec0::/10`, `5f00::/16` SRv6 SIDs, `64:ff9b::/96`,
        // `100::/64`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `::/96`, `::ffff:0:0:0/96`, etc.
        "url.target.special_use"
    } else {
        return None;
    })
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
        // The entire NAT64 and 6to4 prefixes are rejected as special-use even when the
        // embedded IPv4 is public.
        assert_eq!(
            code("http://[64:ff9b::808:808]/"),
            Some("url.target.special_use")
        );
        assert_eq!(
            code("http://[2002:808:808::1]/"),
            Some("url.target.special_use")
        );
    }

    #[test]
    fn special_use_ipv4_ipv6_probes_are_refused_and_public_controls_pass() {
        let denied = [
            ("http://[fec0::1]/", "url.target.private"),
            ("http://[::ffff:0:7f00:1]/", "url.target.loopback"),
            ("http://[::ffff:0:a9fe:a9fe]/", "url.target.metadata"),
            ("http://[2001::7f00:1]/", "url.target.special_use"),
            ("http://[5f00::1]/", "url.target.special_use"),
            ("http://192.0.0.192/", "url.target.special_use"),
            ("http://198.18.0.1/", "url.target.special_use"),
            ("http://192.88.99.1/", "url.target.special_use"),
            ("http://[64:ff9b::a9fe:a9fe]/", "url.target.metadata"),
            ("http://[2002:7f00:1::1]/", "url.target.loopback"),
            ("http://127.0.0.1/", "url.target.loopback"),
            ("http://169.254.169.254/", "url.target.metadata"),
            ("http://10.0.0.1/", "url.target.private"),
            ("http://192.0.2.1/", "url.target.special_use"),
            ("http://198.51.100.1/", "url.target.special_use"),
            ("http://203.0.113.1/", "url.target.special_use"),
            ("http://224.0.0.1/", "url.target.multicast"),
            ("http://240.0.0.1/", "url.target.reserved"),
            ("http://[2001:db8::1]/", "url.target.special_use"),
            ("http://[3fff::1]/", "url.target.special_use"),
            ("http://[2001:10::1]/", "url.target.special_use"),
            ("http://[2001:2::1]/", "url.target.special_use"),
            ("http://[2002:0101:0101::1]/", "url.target.special_use"),
            ("http://[100::1]/", "url.target.special_use"),
        ];
        for (v, want) in denied {
            assert_eq!(code(v), Some(want), "{v}");
        }
        for v in [
            "http://8.8.8.8/",
            "http://1.1.1.1/",
            "http://[2606:4700:4700::1111]/",
            "http://[2001:4860:4860::8888]/",
        ] {
            assert_eq!(code(v), None, "{v}");
        }
    }

    #[test]
    fn classify_blocks_special_use_probes_and_allows_public_controls() {
        let denied = [
            "fec0::1",
            "::ffff:0:7f00:1",
            "::ffff:0:a9fe:a9fe",
            "2001::7f00:1",
            "5f00::1",
            "192.0.0.192",
            "198.18.0.1",
            "192.88.99.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "2001:db8::1",
            "3fff::1",
        ];
        for s in denied {
            assert!(
                classify(s.parse().unwrap()).is_some(),
                "{s} must be refused"
            );
        }
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(classify(s.parse().unwrap()), None, "{s} must be allowed");
        }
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
