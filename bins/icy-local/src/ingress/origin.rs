//! Strict HTTP `Origin` header validation for loopback ingress defense.
//!
//! Security invariants:
//! - Prevents cross-origin browser pages and DNS-rebinding attacks from invoking local MCP
//!   or admin endpoints (`127.0.0.1:8737`).
//! - If no `Origin` header is present (non-browser MCP clients, local SDKs, UDS clients),
//!   the request is permitted to proceed to authentication.
//! - If ANY `Origin` header is present, every value MUST be a strict loopback origin:
//!   `http://127.0.0.1[:port]`, `http://localhost[:port]`, `http://[::1][:port]`, or their
//!   `https://` equivalents.
//! - Rejects multiple `Origin` headers (header smuggling), `"null"`, evil suffixes
//!   (`http://localhost.evil.com`), subdomains (`http://evil.localhost`), non-loopback IPs
//!   (`http://127.0.0.2`, `http://0.0.0.0`), obfuscated numeric IPs (`http://2130706433`),
//!   userinfo (`http://localhost@evil.com`), paths/queries/fragments, and `:0` ports with
//!   HTTP `403 Forbidden`.

use std::net::{Ipv4Addr, Ipv6Addr};

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use url::{Host, Url};

/// Error returned when an HTTP `Origin` header violates strict loopback origin rules.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    /// Multiple `Origin` headers were sent (potential header smuggling).
    #[error("multiple Origin headers are not permitted")]
    MultipleOriginHeaders,
    /// The `Origin` header was not valid ASCII/UTF-8 or contained control characters.
    #[error("malformed Origin header encoding")]
    InvalidEncoding,
    /// The `Origin` header failed strict loopback origin verification.
    #[error("forbidden non-loopback Origin header: {reason}")]
    ForbiddenOrigin { reason: String },
}

/// Validates a single raw `Origin` header value against strict loopback origin rules.
///
/// Accepts ONLY:
/// - `http://127.0.0.1[:port]` / `https://127.0.0.1[:port]`
/// - `http://localhost[:port]` / `https://localhost[:port]`
/// - `http://[::1][:port]` / `https://[::1][:port]`
pub fn validate_loopback_origin(raw: &str) -> Result<(), OriginError> {
    if raw.is_empty() || raw.len() > 256 {
        return Err(OriginError::ForbiddenOrigin {
            reason: "empty or oversized Origin".to_owned(),
        });
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin contains whitespace or control characters".to_owned(),
        });
    }
    if raw.eq_ignore_ascii_case("null") {
        return Err(OriginError::ForbiddenOrigin {
            reason: "null Origin is forbidden".to_owned(),
        });
    }

    // Extract authority strictly after `http://` or `https://` (case-insensitive scheme).
    let authority = if let Some(rest) = strip_scheme_prefix(raw, "http://") {
        rest
    } else if let Some(rest) = strip_scheme_prefix(raw, "https://") {
        rest
    } else {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin scheme must be http or https".to_owned(),
        });
    };

    // Per RFC 6454, serialized Origin is strictly `scheme "://" host [ ":" port ]`
    // with zero path, query, fragment, or userinfo.
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin must not contain path, query, fragment, or userinfo".to_owned(),
        });
    }

    // Strict literal host check BEFORE URL normalization so decimal/octal/hex IP encodings
    // (e.g. `http://2130706433` or `http://0177.0.0.1`) cannot masquerade as `127.0.0.1`.
    let (host_literal, port_literal) = split_authority_host_port(authority)?;
    let literal_is_loopback = host_literal == "127.0.0.1"
        || host_literal.eq_ignore_ascii_case("localhost")
        || host_literal == "[::1]";
    if !literal_is_loopback {
        return Err(OriginError::ForbiddenOrigin {
            reason: format!("host '{host_literal}' is not a strict loopback origin"),
        });
    }

    if let Some(port_str) = port_literal {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OriginError::ForbiddenOrigin {
                reason: "invalid port in Origin".to_owned(),
            });
        }
        let port: u16 = port_str.parse().map_err(|_| OriginError::ForbiddenOrigin {
            reason: "port out of range in Origin".to_owned(),
        })?;
        if port == 0 {
            return Err(OriginError::ForbiddenOrigin {
                reason: "port 0 is forbidden in Origin".to_owned(),
            });
        }
    }

    // Cross-verify with `url::Url` parser as defense-in-depth.
    let parsed = Url::parse(raw).map_err(|_| OriginError::ForbiddenOrigin {
        reason: "unparseable Origin URL".to_owned(),
    })?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin scheme must be http or https".to_owned(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin userinfo is forbidden".to_owned(),
        });
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OriginError::ForbiddenOrigin {
            reason: "Origin query/fragment is forbidden".to_owned(),
        });
    }
    if parsed.port() == Some(0) {
        return Err(OriginError::ForbiddenOrigin {
            reason: "port 0 is forbidden in Origin".to_owned(),
        });
    }

    match parsed.host() {
        Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => Ok(()),
        Some(Host::Ipv4(ip)) if ip == Ipv4Addr::LOCALHOST => Ok(()),
        Some(Host::Ipv6(ip)) if ip == Ipv6Addr::LOCALHOST => Ok(()),
        _ => Err(OriginError::ForbiddenOrigin {
            reason: "parsed host is not strict loopback".to_owned(),
        }),
    }
}

/// Checks all `Origin` headers on an inbound HTTP request.
///
/// Missing `Origin` is allowed; a single valid loopback `Origin` is allowed; any non-loopback,
/// malformed, or duplicated `Origin` header is rejected fail-closed.
pub fn check_origin_headers(headers: &HeaderMap) -> Result<(), OriginError> {
    let mut values = headers.get_all(http::header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(OriginError::MultipleOriginHeaders);
    }
    let raw = first.to_str().map_err(|_| OriginError::InvalidEncoding)?;
    validate_loopback_origin(raw)
}

/// Axum middleware enforcing strict loopback `Origin` header validation across all HTTP routes.
///
/// Immediately rejects non-loopback `Origin` headers with HTTP `403 Forbidden` before invoking
/// any route handler.
pub async fn origin_guard_middleware(req: Request<Body>, next: Next) -> Response {
    if let Err(err) = check_origin_headers(req.headers()) {
        tracing::warn!(error = %err, "rejected inbound HTTP request with forbidden Origin header");
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": err.to_string(),
                "error_code": "ICY_FORBIDDEN_ORIGIN",
            })),
        )
            .into_response();
    }
    next.run(req).await
}

fn strip_scheme_prefix<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
    let bytes = raw.as_bytes();
    let pbytes = prefix.as_bytes();
    if bytes.len() < pbytes.len() {
        return None;
    }
    if bytes[..pbytes.len()].eq_ignore_ascii_case(pbytes) {
        Some(&raw[pbytes.len()..])
    } else {
        None
    }
}

fn split_authority_host_port(authority: &str) -> Result<(&str, Option<&str>), OriginError> {
    if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(OriginError::ForbiddenOrigin {
                reason: "unclosed IPv6 bracket in Origin".to_owned(),
            });
        };
        let host = &authority[..=end_bracket];
        let rest = &authority[end_bracket + 1..];
        if rest.is_empty() {
            Ok((host, None))
        } else if let Some(port) = rest.strip_prefix(':') {
            Ok((host, Some(port)))
        } else {
            Err(OriginError::ForbiddenOrigin {
                reason: "unexpected trailing characters after IPv6 host".to_owned(),
            })
        }
    } else if let Some((host, port)) = authority.split_once(':') {
        Ok((host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn accepts_strict_loopback_origins() {
        let valid = [
            "http://127.0.0.1",
            "http://127.0.0.1:8737",
            "https://127.0.0.1",
            "https://127.0.0.1:8443",
            "http://localhost",
            "http://localhost:3000",
            "https://localhost",
            "https://LOCALHOST:8737",
            "HTTP://LocalHost:8737",
            "http://[::1]",
            "http://[::1]:8737",
            "https://[::1]",
            "https://[::1]:8443",
        ];
        for origin in valid {
            assert!(
                validate_loopback_origin(origin).is_ok(),
                "expected valid loopback origin: {origin}"
            );
        }
    }

    #[test]
    fn rejects_evil_and_non_loopback_origins() {
        let invalid = [
            "",
            "null",
            "NULL",
            "https://evil.example",
            "http://localhost.evil.com",
            "http://localhost.attacker.com:8737",
            "http://evil.localhost",
            "http://127.0.0.1.evil.com",
            "http://127.0.0.2:8737",
            "http://0.0.0.0:8737",
            "http://2130706433:8737",
            "http://0177.0.0.1:8737",
            "http://[0:0:0:0:0:0:0:1]:8737",
            "http://localhost@evil.com",
            "http://evil.com@localhost",
            "http://localhost/path",
            "http://localhost/",
            "http://localhost?a=1",
            "http://localhost#frag",
            "http://localhost:0",
            "http://localhost:99999",
            "http://localhost:abc",
            "http://localhost:",
            "ws://localhost:8737",
            "file://localhost",
            "javascript://localhost",
            "http://localhost:8737 ",
            " http://localhost:8737",
            "http://localhost.",
        ];
        for origin in invalid {
            assert!(
                validate_loopback_origin(origin).is_err(),
                "expected forbidden origin to be rejected: {origin}"
            );
        }
    }

    #[test]
    fn rejects_multiple_origin_headers() {
        let mut headers = HeaderMap::new();
        headers.append(
            http::header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8737"),
        );
        headers.append(
            http::header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert_eq!(
            check_origin_headers(&headers),
            Err(OriginError::MultipleOriginHeaders)
        );
    }

    #[test]
    fn allows_missing_origin_header() {
        let headers = HeaderMap::new();
        assert!(check_origin_headers(&headers).is_ok());
    }
}
