//! Ring-0 URL normalization, Mozilla PSL boundary enforcement, SSRF IP/CIDR filtering,
//! DNS rebinding defense via IP pinning, and hardened `reqwest` client construction.
//!
//! Security invariants:
//! - Single RFC 3986 + WHATWG `url` + UTS-46 `idna` Punycode ASCII normalizer shared by the
//!   URL validator, redirect policy, and [`SafeDnsResolver`] (`reqwest::dns::Resolve`).
//! - Rejects `\` vs `/` authority splits, non-`http`/`https` schemes, userinfo spoofing,
//!   percent-encoded hosts, ASCII control characters, trailing-dot hosts, and obfuscated
//!   hex/octal/integer/shorthand IPv4 encodings (`0x7f000001`, `0177.0.0.1`, `2130706433`).
//! - Enforces Mozilla Public Suffix List (`psl`) registrable-domain boundaries (rejects bare
//!   public suffixes and wildcard public-suffix grants such as `*.github.io`).
//! - Blocks all RFC 6890 IPv4 special-use ranges (`0.0.0.0/8`, RFC 1918, CGNAT, loopback,
//!   link-local / `169.254.169.254`, IETF protocol assignments `192.0.0.0/24`, TEST-NET-1/2/3,
//!   6to4 relay anycast, benchmarking, multicast, reserved, broadcast) and all non-global IPv6:
//!   only global unicast `2000::/3` outside IETF special-purpose blocks is allowed. Embedded
//!   IPv4 in IPv4-mapped (`::ffff:0:0/96`), IPv4-translated SIIT (`::ffff:0:0:0/96`), NAT64
//!   (`64:ff9b::/96`, `64:ff9b:1::/48`), and 6to4 (`2002::/16`) is recursively classified, and
//!   Teredo, ORCHID, documentation (`2001:db8::/32`, `3fff::/20`), ULA, site-local, link-local,
//!   SRv6 (`5f00::/16`), and multicast are blocked at validation, DNS, and redirect time.
//! - Defeats DNS rebinding via connect-time IP pinning + full IP re-validation on unpinned hops.

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use icy_types::CanonicalUrl;
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use crate::CanonError;

const DEFAULT_PIN_TTL_SECS: u64 = 30;

/// Async pluggable DNS lookup trait enabling deterministic DNS rebinding and SSRF tests
/// without external network access.
pub trait DnsLookup: Send + Sync {
    fn lookup<'a>(
        &'a self,
        host_ascii: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, CanonError>> + Send + 'a>>;
}

/// Production DNS lookup backed by `tokio::net::lookup_host`.
#[derive(Clone, Debug, Default)]
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn lookup<'a>(
        &'a self,
        host_ascii: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, CanonError>> + Send + 'a>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host_ascii, port))
                .await
                .map_err(|e| CanonError::DnsResolutionFailed {
                    host: host_ascii.to_owned(),
                    reason: e.to_string(),
                })?;
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            if ips.is_empty() {
                return Err(CanonError::DnsResolutionFailed {
                    host: host_ascii.to_owned(),
                    reason: "DNS lookup returned zero addresses".to_owned(),
                });
            }
            Ok(ips)
        })
    }
}

/// Egress URL policy enforced identically across validation, redirects, and connect-time DNS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlGuardPolicy {
    /// If non-empty, only hosts matching one of these domain rules are permitted.
    ///
    /// Rules may be an exact domain (`"api.example.com"`) or a subdomain wildcard
    /// (`"*.alice.github.io"`, `"*.example.com"`). Bare Mozilla PSL public suffixes
    /// (such as `"github.io"` or `"*.github.io"`) are ALWAYS rejected fail-closed.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Whether `http://` is rejected (forcing `https://` only).
    #[serde(default)]
    pub require_https: bool,
    /// Whether direct canonical public IP literals (e.g. `https://93.184.216.34/`) are allowed.
    /// Defaults to `false` (domains required).
    #[serde(default)]
    pub allow_ip_literals: bool,
    /// Optional set of allowed TCP ports (e.g. `[80, 443]`). Empty means any valid port `1..=65535`.
    #[serde(default)]
    pub allowed_ports: BTreeSet<u16>,
    /// How long connect-time IP pins remain valid to defeat DNS rebinding.
    #[serde(default = "default_pin_ttl_secs")]
    pub pin_ttl_secs: u64,
}

const fn default_pin_ttl_secs() -> u64 {
    DEFAULT_PIN_TTL_SECS
}

impl Default for UrlGuardPolicy {
    fn default() -> Self {
        Self {
            allowed_domains: Vec::new(),
            require_https: false,
            allow_ip_literals: false,
            allowed_ports: BTreeSet::new(),
            pin_ttl_secs: DEFAULT_PIN_TTL_SECS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledDomainRule {
    wildcard: bool,
    base_host_ascii: String,
    registrable_domain: String,
}

impl CompiledDomainRule {
    fn parse(raw: &str) -> Result<Self, CanonError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CanonError::InvalidConfig(
                "empty domain allowlist entry".to_owned(),
            ));
        }

        let (wildcard, base_raw) = if let Some(rest) = trimmed.strip_prefix("*.") {
            (true, rest)
        } else if trimmed.contains('*') {
            return Err(CanonError::PublicSuffixBoundaryViolation {
                host: trimmed.to_owned(),
                reason: "wildcards are only permitted as a single leading '*.' label".to_owned(),
            });
        } else {
            (false, trimmed)
        };

        let base_host_ascii = normalize_domain_ascii(base_raw)?;
        if is_local_or_internal_hostname(&base_host_ascii) {
            return Err(CanonError::PublicSuffixBoundaryViolation {
                host: base_host_ascii,
                reason: "local/internal hostnames cannot be allowlisted".to_owned(),
            });
        }

        // Enforce Mozilla PSL boundary: bare public suffixes like "github.io" or "*.github.io"
        // have no registrable domain and MUST be rejected fail-closed.
        let registrable_domain = psl::domain_str(&base_host_ascii)
            .ok_or_else(|| CanonError::PublicSuffixBoundaryViolation {
                host: trimmed.to_owned(),
                reason: format!(
                    "'{base_host_ascii}' is a Mozilla PSL public suffix, not a registrable domain"
                ),
            })?
            .to_owned();

        Ok(Self {
            wildcard,
            base_host_ascii,
            registrable_domain,
        })
    }

    fn matches(&self, host_ascii: &str, host_registrable: &str) -> bool {
        // Never cross Mozilla PSL registrable-domain boundaries.
        if host_registrable != self.registrable_domain {
            return false;
        }
        if host_ascii == self.base_host_ascii {
            return true;
        }
        if self.wildcard {
            // Strict label-boundary subdomain check (e.g. `docs.alice.github.io` matches
            // `*.alice.github.io`, while `evil-alice.github.io` does NOT).
            let suffix_len = self.base_host_ascii.len();
            host_ascii.len() > suffix_len + 1
                && host_ascii.ends_with(&self.base_host_ascii)
                && host_ascii.as_bytes()[host_ascii.len() - suffix_len - 1] == b'.'
        } else {
            false
        }
    }
}

/// Pre-DNS validated and normalized URL structure produced by the single shared normalizer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedUrl {
    pub original: String,
    pub normalized: String,
    pub scheme: String,
    pub host_ascii: String,
    pub registrable_domain: Option<String>,
    pub port: u16,
    pub literal_ip: Option<IpAddr>,
}

/// Normalizes a domain string to lowercase ASCII Punycode using strict UTS-46 rules.
///
/// Rejects STD3 invalid ASCII (`\`, `%`, `@`, `_`, spaces, control chars), leading/trailing
/// hyphens, trailing root dots, empty labels, and invalid DNS lengths.
pub fn normalize_domain_ascii(raw_host: &str) -> Result<String, CanonError> {
    if raw_host.is_empty() {
        return Err(CanonError::UrlRejected {
            url: raw_host.to_owned(),
            reason: "empty host".to_owned(),
        });
    }
    if raw_host.ends_with('.') || raw_host.starts_with('.') || raw_host.contains("..") {
        return Err(CanonError::UrlRejected {
            url: raw_host.to_owned(),
            reason: "empty label or trailing dot in hostname".to_owned(),
        });
    }
    if raw_host.contains(['%', '\\', '/', '@', ':', ' '])
        || raw_host.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(CanonError::UrlRejected {
            url: raw_host.to_owned(),
            reason: "illegal character in hostname".to_owned(),
        });
    }

    let ascii = Uts46::new()
        .to_ascii(
            raw_host.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::CheckFirstLast,
            DnsLength::Verify,
        )
        .map_err(|_| CanonError::UrlRejected {
            url: raw_host.to_owned(),
            reason: "IDNA/UTS-46 ASCII normalization failed".to_owned(),
        })?
        .into_owned();

    let lower = ascii.to_ascii_lowercase();
    if lower.is_empty() || lower.ends_with('.') || lower.contains("..") {
        return Err(CanonError::UrlRejected {
            url: raw_host.to_owned(),
            reason: "normalized hostname is invalid".to_owned(),
        });
    }

    Ok(lower)
}

/// Returns `Some(range_name)` if `ip` belongs to ANY forbidden / non-public SSRF range,
/// or `None` if `ip` is globally routable public unicast.
#[must_use]
pub fn check_forbidden_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => check_forbidden_ipv4(v4),
        IpAddr::V6(v6) => check_forbidden_ipv6(v6),
    }
}

fn check_forbidden_ipv4(v4: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _d] = v4.octets();
    match (a, b, c) {
        (0, _, _) => Some("ipv4_unspecified_0_8"),
        (10, _, _) => Some("ipv4_rfc1918_10_8"),
        (100, 64..=127, _) => Some("ipv4_cgnat_100_64_10"),
        (127, _, _) => Some("ipv4_loopback_127_8"),
        (169, 254, _) => Some("ipv4_link_local_metadata_169_254_16"),
        (172, 16..=31, _) => Some("ipv4_rfc1918_172_16_12"),
        (192, 0, 0) => Some("ipv4_ietf_protocol_192_0_0_24"),
        (192, 0, 2) => Some("ipv4_documentation_test_net_1"),
        (192, 88, 99) => Some("ipv4_6to4_relay_anycast"),
        (192, 168, _) => Some("ipv4_rfc1918_192_168_16"),
        (198, 18 | 19, _) => Some("ipv4_benchmarking_198_18_15"),
        (198, 51, 100) => Some("ipv4_documentation_test_net_2"),
        (203, 0, 113) => Some("ipv4_documentation_test_net_3"),
        (224..=239, _, _) => Some("ipv4_multicast_224_4"),
        (240..=255, _, _) => Some("ipv4_reserved_or_broadcast_240_4"),
        _ => None,
    }
}

fn check_forbidden_ipv6(v6: Ipv6Addr) -> Option<&'static str> {
    if v6.is_unspecified() {
        return Some("ipv6_unspecified");
    }
    if v6.is_loopback() {
        return Some("ipv6_loopback");
    }

    let segs = v6.segments();
    let octets = v6.octets();
    let embedded_v4 =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);

    // ::ffff:0:0/96 (IPv4-mapped IPv6): unwrap and recursively classify the embedded IPv4.
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let embedded = embedded_v4(segs[6], segs[7]);
        if let Some(range) = check_forbidden_ipv4(embedded) {
            return Some(range);
        }
        // Even a public embedded IPv4 is rejected fail-closed as a non-global mapped address.
        return Some("ipv6_ipv4_mapped");
    }

    // ::ffff:0:0:0/96 (IPv4-translated SIIT, RFC 2765): unwrap and recursively classify the
    // embedded IPv4 (e.g. `::ffff:0:7f00:1` -> 127.0.0.1, `::ffff:0:a9fe:a9fe` -> 169.254.169.254).
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        let embedded = embedded_v4(segs[6], segs[7]);
        if let Some(range) = check_forbidden_ipv4(embedded) {
            return Some(range);
        }
        return Some("ipv6_ipv4_translated");
    }

    // ::/96 (deprecated IPv4-compatible IPv6): unwrap and recursively classify embedded IPv4.
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = embedded_v4(segs[6], segs[7]);
        return Some(check_forbidden_ipv4(embedded).unwrap_or("ipv6_ipv4_compatible"));
    }

    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052): unwrap embedded IPv4; reject the
    // special-use prefix fail-closed even when the embedded IPv4 is public.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = embedded_v4(segs[6], segs[7]);
        return Some(check_forbidden_ipv4(embedded).unwrap_or("ipv6_nat64"));
    }

    // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215): unwrap /96-style embedded IPv4 when
    // present and reject the entire special-use prefix fail-closed.
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        if segs[3..6] == [0, 0, 0] {
            let embedded = embedded_v4(segs[6], segs[7]);
            if let Some(range) = check_forbidden_ipv4(embedded) {
                return Some(range);
            }
        }
        return Some("ipv6_nat64_local");
    }

    // 100::/64 (Discard-only, RFC 6666)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return Some("ipv6_discard_only");
    }

    // 2001::/32 (Teredo tunneling, RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return Some("ipv6_teredo");
    }

    // 2001:2::/48 (Benchmarking, RFC 5180)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return Some("ipv6_benchmarking");
    }

    // 2001:10::/28 and 2001:20::/28 (ORCHID / ORCHIDv2)
    if segs[0] == 0x2001 && ((segs[1] & 0xfff0) == 0x0010 || (segs[1] & 0xfff0) == 0x0020) {
        return Some("ipv6_orchid");
    }

    // 2001:db8::/32 (Documentation, RFC 3849)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Some("ipv6_documentation");
    }

    // 3fff::/20 (Documentation, RFC 9637)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return Some("ipv6_documentation");
    }

    // 2002::/16 (6to4 tunneling, RFC 3056): unwrap embedded IPv4 and reject the entire
    // special-use prefix fail-closed regardless of the embedded address.
    if segs[0] == 0x2002 {
        let embedded = embedded_v4(segs[1], segs[2]);
        return Some(check_forbidden_ipv4(embedded).unwrap_or("ipv6_6to4"));
    }

    // fc00::/7 (Unique Local Addresses, RFC 4193)
    if (octets[0] & 0xfe) == 0xfc {
        return Some("ipv6_ula");
    }

    // fe80::/10 (Link-local unicast, RFC 4291)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some("ipv6_link_local");
    }

    // fec0::/10 (Deprecated site-local, RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Some("ipv6_site_local");
    }

    // ff00::/8 (Multicast, RFC 4291)
    if octets[0] == 0xff {
        return Some("ipv6_multicast");
    }

    // Fail-closed catch-all: only global unicast (2000::/3) outside the reserved subranges
    // above is permitted. This rejects `::/128`, `::1/128`, `::/96`, `100::/64`, `5f00::/16`
    // (SRv6 SIDs), `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, IPv4-mapped/translated,
    // NAT64, and any other non-global IPv6 block.
    if (octets[0] & 0xe0) != 0x20 {
        return Some("ipv6_non_global_reserved");
    }

    None
}

fn is_local_or_internal_hostname(host_ascii: &str) -> bool {
    host_ascii == "localhost"
        || host_ascii.ends_with(".localhost")
        || host_ascii.ends_with(".local")
        || host_ascii.ends_with(".internal")
        || host_ascii.ends_with(".localdomain")
        || host_ascii.ends_with(".home.arpa")
}

/// Detects C-style numeric IPv4 encodings (hex `0x...`, octal `0177...`, integer `2130706433`,
/// 2-part/3-part shorthand `127.1`) that can cause parser differentials or SSRF bypasses.
fn is_c_style_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

fn is_obfuscated_ip_host(raw_host: &str) -> bool {
    if raw_host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = raw_host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    if !parts.iter().all(|p| is_c_style_numeric_label(p)) {
        return false;
    }
    // Only strict canonical 4-octet decimal IPv4 (no leading zeros, no hex, no shorthand) is non-obfuscated.
    match Ipv4Addr::from_str(raw_host) {
        Ok(v4) => raw_host != v4.to_string(),
        Err(_) => true,
    }
}

/// Shared compiled policy state used identically by [`UrlGuard`] and [`SafeDnsResolver`].
#[derive(Clone, Debug)]
struct SharedGuardState {
    policy: UrlGuardPolicy,
    compiled_rules: Vec<CompiledDomainRule>,
}

impl SharedGuardState {
    fn new(policy: UrlGuardPolicy) -> Result<Self, CanonError> {
        let mut compiled_rules = Vec::with_capacity(policy.allowed_domains.len());
        for entry in &policy.allowed_domains {
            compiled_rules.push(CompiledDomainRule::parse(entry)?);
        }
        Ok(Self {
            policy,
            compiled_rules,
        })
    }

    fn validate_host_policy(&self, host_ascii: &str) -> Result<Option<String>, CanonError> {
        if let Ok(ip) = IpAddr::from_str(host_ascii) {
            if !self.policy.allow_ip_literals {
                return Err(CanonError::UrlRejected {
                    url: host_ascii.to_owned(),
                    reason: "direct IP literals are forbidden by egress policy".to_owned(),
                });
            }
            if let Some(range) = check_forbidden_ip(ip) {
                return Err(CanonError::ForbiddenIp {
                    host: host_ascii.to_owned(),
                    ip,
                    range,
                });
            }
            return Ok(None);
        }

        if is_obfuscated_ip_host(host_ascii) {
            return Err(CanonError::UrlRejected {
                url: host_ascii.to_owned(),
                reason: "obfuscated hex/octal/integer IP encoding rejected".to_owned(),
            });
        }

        let normalized = normalize_domain_ascii(host_ascii)?;
        if is_local_or_internal_hostname(&normalized) {
            return Err(CanonError::DomainNotAllowed { host: normalized });
        }

        // Enforce Mozilla PSL registrable-domain boundary.
        let registrable = psl::domain_str(&normalized)
            .ok_or_else(|| CanonError::PublicSuffixBoundaryViolation {
                host: normalized.clone(),
                reason: "host is a bare Mozilla PSL public suffix or non-registrable domain"
                    .to_owned(),
            })?
            .to_owned();

        if !self.compiled_rules.is_empty() {
            let allowed = self
                .compiled_rules
                .iter()
                .any(|rule| rule.matches(&normalized, &registrable));
            if !allowed {
                return Err(CanonError::DomainNotAllowed { host: normalized });
            }
        }

        Ok(Some(registrable))
    }

    fn normalize_and_validate_url(&self, raw_url: &str) -> Result<NormalizedUrl, CanonError> {
        if raw_url.is_empty() {
            return Err(CanonError::UrlRejected {
                url: String::new(),
                reason: "empty URL".to_owned(),
            });
        }

        // Reject leading/trailing whitespace and ALL ASCII control chars (RFC 3986 vs WHATWG
        // differential: WHATWG strips \t, \r, \n from URLs).
        if raw_url != raw_url.trim() || raw_url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "control characters or surrounding whitespace in URL".to_owned(),
            });
        }

        // Strictly require http:// or https:// with exactly two forward slashes.
        let (scheme, rest) =
            if let Some(after) = strip_ascii_prefix_ignore_case(raw_url, "https://") {
                ("https", after)
            } else if let Some(after) = strip_ascii_prefix_ignore_case(raw_url, "http://") {
                if self.policy.require_https {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "plaintext http:// scheme forbidden (https required)".to_owned(),
                    });
                }
                ("http", after)
            } else {
                return Err(CanonError::UrlRejected {
                    url: raw_url.to_owned(),
                    reason: "scheme must be strictly http:// or https://".to_owned(),
                });
            };

        // Reject triple-slash or backslash right after scheme (e.g. http:///evil, http://\evil).
        if rest.is_empty() || rest.starts_with('/') || rest.starts_with('\\') {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "missing authority or malformed slash/backslash after scheme".to_owned(),
            });
        }

        // Split authority before first '/', '?', or '#'.
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let raw_authority = &rest[..authority_end];
        let after_authority = &rest[authority_end..];

        // Reject backslash ANYWHERE in authority or path (before '?' or '#') to defeat
        // RFC 3986 vs WHATWG `\` vs `/` authority/path splits.
        let path_end = after_authority
            .find(['?', '#'])
            .unwrap_or(after_authority.len());
        let raw_path = &after_authority[..path_end];
        if raw_authority.contains('\\') || raw_path.contains('\\') {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "backslash '\\' forbidden in URL authority or path".to_owned(),
            });
        }

        // Reject userinfo spoofing (`https://allowed.example@evil.example/`).
        if raw_authority.contains('@') {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "userinfo '@' in URL authority is forbidden".to_owned(),
            });
        }

        // Reject percent-encoding or whitespace inside authority.
        if raw_authority.contains(['%', ' ']) {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "percent-encoding or space forbidden in URL authority".to_owned(),
            });
        }

        // Extract raw_host and optional raw_port.
        let (raw_host, raw_port, is_bracketed_v6) = parse_raw_authority(raw_authority, raw_url)?;

        if !is_bracketed_v6 && is_obfuscated_ip_host(raw_host) {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "obfuscated hex/octal/integer IP literal rejected".to_owned(),
            });
        }

        // Parse with WHATWG `url::Url` and cross-verify ZERO parser differentials.
        let parsed = Url::parse(raw_url)?;
        if parsed.scheme() != scheme {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "scheme mismatch between raw and WHATWG parser".to_owned(),
            });
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "userinfo detected by WHATWG parser".to_owned(),
            });
        }

        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "unable to determine TCP port".to_owned(),
            })?;
        if port == 0 {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "port 0 is forbidden".to_owned(),
            });
        }
        if let Some(explicit_port) = raw_port
            && explicit_port != port
        {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: "port mismatch between raw authority and parsed URL".to_owned(),
            });
        }
        if !self.policy.allowed_ports.is_empty() && !self.policy.allowed_ports.contains(&port) {
            return Err(CanonError::UrlRejected {
                url: raw_url.to_owned(),
                reason: format!("port {port} is not in allowed_ports"),
            });
        }

        let (host_ascii, registrable_domain, literal_ip) = match parsed.host() {
            Some(Host::Ipv4(v4)) => {
                // Reject any obfuscated IPv4 form that WHATWG silently decoded (e.g. 0x7f000001,
                // 0177.0.0.1, 2130706433, 127.1, fullwidth digits).
                let canonical_v4 = v4.to_string();
                if is_bracketed_v6 || raw_host != canonical_v4 {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "obfuscated or non-canonical IPv4 literal rejected".to_owned(),
                    });
                }
                if let Some(range) = check_forbidden_ip(IpAddr::V4(v4)) {
                    return Err(CanonError::ForbiddenIp {
                        host: canonical_v4,
                        ip: IpAddr::V4(v4),
                        range,
                    });
                }
                if !self.policy.allow_ip_literals {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "direct IP literals are forbidden by egress policy".to_owned(),
                    });
                }
                (canonical_v4, None, Some(IpAddr::V4(v4)))
            }
            Some(Host::Ipv6(v6)) => {
                if !is_bracketed_v6 {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "IPv6 literal must be bracketed".to_owned(),
                    });
                }
                let canonical_v6 = v6.to_string();
                if let Some(range) = check_forbidden_ip(IpAddr::V6(v6)) {
                    return Err(CanonError::ForbiddenIp {
                        host: canonical_v6,
                        ip: IpAddr::V6(v6),
                        range,
                    });
                }
                if !self.policy.allow_ip_literals {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "direct IP literals are forbidden by egress policy".to_owned(),
                    });
                }
                (canonical_v6, None, Some(IpAddr::V6(v6)))
            }
            Some(Host::Domain(parsed_dom)) => {
                if is_bracketed_v6 {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: "bracketed non-IPv6 host".to_owned(),
                    });
                }
                let ascii_host = normalize_domain_ascii(raw_host)?;
                // Verify WHATWG and UTS-46 agree identically on the ASCII Punycode hostname.
                if parsed_dom.to_ascii_lowercase() != ascii_host {
                    return Err(CanonError::UrlRejected {
                        url: raw_url.to_owned(),
                        reason: format!(
                            "host parser differential between WHATWG '{parsed_dom}' and UTS-46 '{ascii_host}'"
                        ),
                    });
                }
                let registrable = self.validate_host_policy(&ascii_host)?;
                (ascii_host, registrable, None)
            }
            None => {
                return Err(CanonError::UrlRejected {
                    url: raw_url.to_owned(),
                    reason: "URL is missing host".to_owned(),
                });
            }
        };

        Ok(NormalizedUrl {
            original: raw_url.to_owned(),
            normalized: parsed.as_str().to_owned(),
            scheme: scheme.to_owned(),
            host_ascii,
            registrable_domain,
            port,
            literal_ip,
        })
    }
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn parse_raw_authority<'a>(
    raw_authority: &'a str,
    full_url: &str,
) -> Result<(&'a str, Option<u16>, bool), CanonError> {
    if let Some(after_open) = raw_authority.strip_prefix('[') {
        let close_idx = after_open
            .find(']')
            .ok_or_else(|| CanonError::UrlRejected {
                url: full_url.to_owned(),
                reason: "unclosed IPv6 bracket in authority".to_owned(),
            })?;
        let host_inner = &after_open[..close_idx];
        let remainder = &after_open[close_idx + 1..];
        if host_inner.is_empty() || host_inner.contains('%') {
            return Err(CanonError::UrlRejected {
                url: full_url.to_owned(),
                reason: "invalid IPv6 literal or zone identifier".to_owned(),
            });
        }
        let port = if remainder.is_empty() {
            None
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            Some(parse_strict_port(port_str, full_url)?)
        } else {
            return Err(CanonError::UrlRejected {
                url: full_url.to_owned(),
                reason: "trailing garbage after IPv6 bracket".to_owned(),
            });
        };
        return Ok((host_inner, port, true));
    }

    if raw_authority.contains('[') || raw_authority.contains(']') {
        return Err(CanonError::UrlRejected {
            url: full_url.to_owned(),
            reason: "stray bracket in URL authority".to_owned(),
        });
    }

    match raw_authority.split_once(':') {
        None => Ok((raw_authority, None, false)),
        Some((host_part, port_part)) => {
            if port_part.contains(':') {
                return Err(CanonError::UrlRejected {
                    url: full_url.to_owned(),
                    reason: "multiple ':' in non-bracketed URL authority".to_owned(),
                });
            }
            let port = parse_strict_port(port_part, full_url)?;
            Ok((host_part, Some(port), false))
        }
    }
}

fn parse_strict_port(port_str: &str, full_url: &str) -> Result<u16, CanonError> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(CanonError::UrlRejected {
            url: full_url.to_owned(),
            reason: format!("invalid port '{port_str}'"),
        });
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| CanonError::UrlRejected {
            url: full_url.to_owned(),
            reason: format!("port out of range '{port_str}'"),
        })?;
    if port == 0 {
        return Err(CanonError::UrlRejected {
            url: full_url.to_owned(),
            reason: "port 0 is forbidden".to_owned(),
        });
    }
    Ok(port)
}

#[derive(Clone, Debug)]
struct PinnedResolution {
    ips: Vec<IpAddr>,
    pinned_at: Instant,
}

/// Connect-time DNS resolver implementing `reqwest::dns::Resolve` with shared host/PSL
/// validation, full IP/CIDR SSRF filtering, and IP pinning against DNS rebinding.
pub struct SafeDnsResolver {
    state: Arc<SharedGuardState>,
    lookup: Arc<dyn DnsLookup>,
    pins: Arc<RwLock<HashMap<String, PinnedResolution>>>,
}

impl std::fmt::Debug for SafeDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeDnsResolver")
            .field("policy", &self.state.policy)
            .finish_non_exhaustive()
    }
}

impl SafeDnsResolver {
    fn new(state: Arc<SharedGuardState>, lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            state,
            lookup,
            pins: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Resolves `host_ascii`, validates EVERY returned IP against forbidden ranges, and pins
    /// the validated IP list for subsequent connect-time reuse (anti-rebinding).
    pub async fn resolve_and_pin(
        &self,
        host_ascii: &str,
        port: u16,
    ) -> Result<Vec<IpAddr>, CanonError> {
        let normalized_host = self.normalize_and_authorize_host(host_ascii)?;
        if let Ok(ip) = IpAddr::from_str(&normalized_host) {
            if let Some(range) = check_forbidden_ip(ip) {
                return Err(CanonError::ForbiddenIp {
                    host: normalized_host,
                    ip,
                    range,
                });
            }
            return Ok(vec![ip]);
        }

        let ips = self.lookup_and_validate_ips(&normalized_host, port).await?;
        let pin = PinnedResolution {
            ips: ips.clone(),
            pinned_at: Instant::now(),
        };
        if let Ok(mut guard) = self.pins.write() {
            guard.insert(normalized_host, pin);
        }
        Ok(ips)
    }

    /// Resolves `host_ascii` using a valid pin if present, otherwise performs a fresh lookup
    /// and validates EVERY returned IP at connect time.
    pub async fn resolve_for_connect(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, CanonError> {
        let normalized_host = self.normalize_and_authorize_host(host)?;
        if let Ok(ip) = IpAddr::from_str(&normalized_host) {
            if let Some(range) = check_forbidden_ip(ip) {
                return Err(CanonError::ForbiddenIp {
                    host: normalized_host,
                    ip,
                    range,
                });
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        let ttl = Duration::from_secs(self.state.policy.pin_ttl_secs);
        if ttl > Duration::ZERO
            && let Ok(guard) = self.pins.read()
            && let Some(pinned) = guard.get(&normalized_host)
            && pinned.pinned_at.elapsed() <= ttl
        {
            // Re-verify every pinned IP defensively before returning.
            for &ip in &pinned.ips {
                if let Some(range) = check_forbidden_ip(ip) {
                    return Err(CanonError::ForbiddenIp {
                        host: normalized_host,
                        ip,
                        range,
                    });
                }
            }
            return Ok(pinned
                .ips
                .iter()
                .map(|&ip| SocketAddr::new(ip, port))
                .collect());
        }

        // Unpinned (e.g. redirect hop to a new domain or expired pin): query DNS and fail closed
        // if ANY resolved IP falls inside a forbidden range.
        let ips = self.lookup_and_validate_ips(&normalized_host, port).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Clears all pinned IP resolutions (useful for testing unpinned/expired rebinding paths).
    pub fn clear_pins(&self) {
        if let Ok(mut guard) = self.pins.write() {
            guard.clear();
        }
    }

    /// Returns currently pinned IPs for `host_ascii`, if an unexpired pin exists.
    #[must_use]
    pub fn pinned_ips(&self, host_ascii: &str) -> Option<Vec<IpAddr>> {
        let ttl = Duration::from_secs(self.state.policy.pin_ttl_secs);
        let guard = self.pins.read().ok()?;
        let entry = guard.get(host_ascii)?;
        if entry.pinned_at.elapsed() <= ttl {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    fn normalize_and_authorize_host(&self, raw_host: &str) -> Result<String, CanonError> {
        let trimmed = raw_host.trim();
        if trimmed != raw_host || trimmed.is_empty() {
            return Err(CanonError::UrlRejected {
                url: raw_host.to_owned(),
                reason: "empty or whitespace-padded DNS host".to_owned(),
            });
        }
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            if let IpAddr::V4(v4) = ip
                && trimmed != v4.to_string()
            {
                return Err(CanonError::UrlRejected {
                    url: raw_host.to_owned(),
                    reason: "non-canonical IPv4 host".to_owned(),
                });
            }
            let _ = self.state.validate_host_policy(trimmed)?;
            return Ok(ip.to_string());
        }
        if is_obfuscated_ip_host(trimmed) {
            return Err(CanonError::UrlRejected {
                url: raw_host.to_owned(),
                reason: "obfuscated IP literal in DNS resolution".to_owned(),
            });
        }
        let normalized = normalize_domain_ascii(trimmed)?;
        let _ = self.state.validate_host_policy(&normalized)?;
        Ok(normalized)
    }

    async fn lookup_and_validate_ips(
        &self,
        host_ascii: &str,
        port: u16,
    ) -> Result<Vec<IpAddr>, CanonError> {
        let ips = self.lookup.lookup(host_ascii, port).await?;
        if ips.is_empty() {
            return Err(CanonError::DnsResolutionFailed {
                host: host_ascii.to_owned(),
                reason: "DNS returned empty address set".to_owned(),
            });
        }
        // Fail-closed: if ANY resolved IP is forbidden, reject the ENTIRE resolution.
        for &ip in &ips {
            if let Some(range) = check_forbidden_ip(ip) {
                tracing::warn!(host = host_ascii, %ip, range, "Ring-0 blocked forbidden egress IP");
                return Err(CanonError::ForbiddenIp {
                    host: host_ascii.to_owned(),
                    ip,
                    range,
                });
            }
        }
        Ok(ips)
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let state = Arc::clone(&self.state);
        let lookup = Arc::clone(&self.lookup);
        let pins = Arc::clone(&self.pins);

        Box::pin(async move {
            let resolver = SafeDnsResolver {
                state,
                lookup,
                pins,
            };
            // Port 0 is replaced by reqwest with the URL's explicit or scheme-default port.
            let addrs = resolver
                .resolve_for_connect(&host, 0)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Unified Ring-0 URL & Egress Guard owning the shared policy and [`SafeDnsResolver`].
#[derive(Debug)]
pub struct UrlGuard {
    state: Arc<SharedGuardState>,
    resolver: Arc<SafeDnsResolver>,
}

impl UrlGuard {
    /// Creates a [`UrlGuard`] backed by the system DNS resolver (`tokio::net::lookup_host`).
    pub fn new(policy: UrlGuardPolicy) -> Result<Self, CanonError> {
        Self::with_dns_lookup(policy, Arc::new(SystemDnsLookup))
    }

    /// Creates a [`UrlGuard`] backed by a custom pluggable [`DnsLookup`] implementation.
    pub fn with_dns_lookup(
        policy: UrlGuardPolicy,
        lookup: Arc<dyn DnsLookup>,
    ) -> Result<Self, CanonError> {
        let state = Arc::new(SharedGuardState::new(policy)?);
        let resolver = Arc::new(SafeDnsResolver::new(Arc::clone(&state), lookup));
        Ok(Self { state, resolver })
    }

    /// Returns the active [`UrlGuardPolicy`].
    #[must_use]
    pub fn policy(&self) -> &UrlGuardPolicy {
        &self.state.policy
    }

    /// Returns a shared handle to the [`SafeDnsResolver`] (also implements `reqwest::dns::Resolve`).
    #[must_use]
    pub fn dns_resolver(&self) -> Arc<SafeDnsResolver> {
        Arc::clone(&self.resolver)
    }

    /// Validates and normalizes `raw_url` (RFC 3986 + WHATWG + UTS-46 Punycode + PSL + policy)
    /// without performing DNS network I/O.
    pub fn validate_url_syntax_and_policy(
        &self,
        raw_url: &str,
    ) -> Result<NormalizedUrl, CanonError> {
        self.state.normalize_and_validate_url(raw_url)
    }

    /// Full Ring-0 URL canonicalization: normalizes, enforces PSL & domain policy, resolves
    /// DNS via [`SafeDnsResolver`], rejects any forbidden IP/CIDR, and pins resolved IPs against
    /// DNS rebinding.
    pub async fn validate_and_resolve(&self, raw_url: &str) -> Result<CanonicalUrl, CanonError> {
        let norm = self.state.normalize_and_validate_url(raw_url)?;
        let resolved_ips = match norm.literal_ip {
            Some(ip) => vec![ip.to_string()],
            None => self
                .resolver
                .resolve_and_pin(&norm.host_ascii, norm.port)
                .await?
                .into_iter()
                .map(|ip| ip.to_string())
                .collect(),
        };

        Ok(CanonicalUrl {
            original: norm.original,
            normalized: norm.normalized,
            scheme: norm.scheme,
            host_ascii: norm.host_ascii,
            registrable_domain: norm.registrable_domain,
            port: norm.port,
            resolved_ips,
        })
    }

    /// Validates a redirect hop from `previous_urls` to `next_url` using the exact same policy
    /// (plus blocking HTTPS→HTTP scheme downgrade and enforcing `max_redirects`).
    pub fn validate_redirect_hop(
        &self,
        previous_urls: &[Url],
        next_url: &Url,
        max_redirects: usize,
    ) -> Result<NormalizedUrl, CanonError> {
        if previous_urls.len() >= max_redirects {
            return Err(CanonError::UrlRejected {
                url: next_url.as_str().to_owned(),
                reason: format!("maximum redirect hops ({max_redirects}) exceeded"),
            });
        }
        if previous_urls.iter().any(|u| u.scheme() == "https") && next_url.scheme() != "https" {
            return Err(CanonError::UrlRejected {
                url: next_url.as_str().to_owned(),
                reason: "HTTPS to non-HTTPS redirect downgrade is forbidden".to_owned(),
            });
        }
        self.state.normalize_and_validate_url(next_url.as_str())
    }
}

/// Builds a hardened `reqwest::Client` that:
/// - Disables all environment/system proxies (`.no_proxy()`) so SSRF checks cannot be bypassed.
/// - Pins DNS resolution through `guard.dns_resolver()` (`SafeDnsResolver`) to validate every
///   connect-time socket IP and enforce pinned anti-rebinding IPs.
/// - Re-validates every redirect hop through `guard.validate_redirect_hop(...)` (blocking
///   cross-PSL redirects, HTTPS downgrades, userinfo/backslash/obfuscated IP redirects, and
///   private-IP redirect targets).
pub fn build_safe_http_client(
    guard: Arc<UrlGuard>,
    max_redirects: usize,
) -> Result<reqwest::Client, CanonError> {
    let resolver = guard.dns_resolver();
    let redirect_guard = Arc::clone(&guard);

    let policy = redirect::Policy::custom(move |attempt| {
        match redirect_guard.validate_redirect_hop(attempt.previous(), attempt.url(), max_redirects)
        {
            Ok(_) => attempt.follow(),
            Err(err) => {
                tracing::warn!(url = %attempt.url(), error = %err, "Ring-0 blocked unsafe HTTP redirect");
                attempt.error(err)
            }
        }
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(resolver)
        .redirect(policy)
        .build()?;

    Ok(client)
}
