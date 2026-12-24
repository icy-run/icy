//! Per-agent bearer token authentication and Unix `SO_PEERCRED` identity binding.
//!
//! Security invariants:
//! - When `[agents.*]` is configured in `icy.toml`, every `/mcp` and `/v1/check` request MUST
//!   authenticate via `Authorization: Bearer <token>` OR via a Unix domain socket peer UID
//!   (`SO_PEERCRED` / `LOCAL_PEERCRED`) matching a unique `[agents.<id>].allowed_uid`.
//! - Bearer tokens are hashed with `SHA-256` and compared against EVERY configured agent digest
//!   using constant-time 32-byte equality (`icy_approve::ct_eq_32`) without early exit.
//! - `agent_id` is ALWAYS derived strictly server-side from the matched `[agents.<id>]` key.
//!   Self-asserted `X-Icy-Agent` / `X-Icy-Agent-Id` headers claiming a different agent are
//!   rejected fail-closed with HTTP `403 Forbidden`, and client-supplied JSON `agent_id` fields
//!   are overwritten with the server-authenticated `agent_id`.
//! - When `[agents.*]` is empty, backward-compatible legacy identity resolution is preserved.
//! - Raw bearer tokens are NEVER logged or included in error payloads.

use std::collections::BTreeMap;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use icy_approve::ct_eq_32;
use icy_canon::hex_encode_32;
use icy_config::AgentAuthConfig;
use icy_store_sqlite::SqliteStore;
use icy_types::AgentIdentity;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::error::{LocalError, LocalResult};
use crate::ingress::uds::UnixPeerCred;

/// Self-asserted agent header (short form).
pub const HEADER_ICY_AGENT: &str = "x-icy-agent";
/// Self-asserted agent header (canonical form).
pub const HEADER_ICY_AGENT_ID: &str = "x-icy-agent-id";
/// Task boundary header restricted exclusively to `trusted_harness == true` callers.
pub const HEADER_ICY_TASK: &str = "x-icy-task";

/// Person a request acts for. See [`AgentAuthenticator::resolve_user_id`].
pub const HEADER_ICY_USER_ID: &str = "x-icy-user-id";

const MAX_AGENT_HEADER_LEN: usize = 256;

/// Mechanism that established the authenticated agent identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMethod {
    /// Verified via `Authorization: Bearer <token>` matching `[agents.<id>].token_sha256`
    /// or an active row in SQLite `agent_tokens`.
    BearerToken,
    /// Verified via Unix domain socket `SO_PEERCRED` / `LOCAL_PEERCRED` matching
    /// `[agents.<id>].allowed_uid`.
    UnixPeerCred(UnixPeerCred),
    /// Legacy unauthenticated mode when both `[agents.*]` and SQLite `agent_tokens` are empty.
    LegacyUnconfigured,
}

/// Server-derived authenticated agent identity attached to an inbound request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedAgent {
    /// Authoritative agent identifier resolved server-side.
    pub agent_id: String,
    /// Whether this verified identity is a trusted harness permitted to set/rotate `X-Icy-Task`.
    pub trusted_harness: bool,
    /// Mechanism used to authenticate this agent.
    pub method: AuthMethod,
}

impl AuthenticatedAgent {
    /// Converts this authenticated caller into a verified [`icy_types::AgentIdentity`].
    #[must_use]
    pub fn identity(&self) -> AgentIdentity {
        AgentIdentity {
            agent_id: self.agent_id.clone(),
            trusted_harness: self.trusted_harness,
        }
    }
}

/// Fail-closed ingress authentication error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// No `Authorization` header (and no matching UDS peer credential) was supplied.
    #[error("missing agent bearer token")]
    MissingCredentials,
    /// `Authorization` header was duplicated, non-UTF-8, or not a valid `Bearer <token>`.
    #[error("malformed Authorization header")]
    MalformedAuthorizationHeader,
    /// Presented bearer token did not match any configured agent digest (or matched ambiguously).
    #[error("invalid agent bearer token")]
    InvalidBearerToken,
    /// Connected over Unix domain socket without a bearer token, but peer credentials failed or
    /// did not match any configured `[agents.<id>].allowed_uid`.
    #[error("Unix peer UID {uid:?} is not authorized for any configured agent")]
    PeerUidUnauthorized { uid: Option<u32> },
    /// Connected over Unix domain socket without a bearer token, and peer UID matched multiple
    /// configured agents ambiguously (fail-closed; must present explicit bearer token).
    #[error("Unix peer UID {uid} matches multiple agents; explicit bearer token required")]
    AmbiguousPeerUid { uid: u32 },
    /// Client sent a self-asserted `X-Icy-Agent` or `X-Icy-Agent-Id` header claiming a different
    /// (or malformed) agent identity than the server-authenticated agent.
    #[error("spoofed agent identity header does not match authenticated agent")]
    SpoofedAgentHeader,
    /// Client named a user other than the one its `[agents.<id>].user_id` sets.
    #[error("X-Icy-User-Id does not match this agent's user_id")]
    SpoofedUserHeader,
    /// Caller without `trusted_harness = true` attempted to set or rotate `X-Icy-Task` /
    /// `task_epoch_id`.
    #[error("untrusted agent is not permitted to set or rotate X-Icy-Task")]
    UntrustedTaskRotation,
    /// The session id was first used by a different agent.
    #[error("this session belongs to another agent; start a new session")]
    SessionOwnedByOther,
    /// SQLite `agent_tokens` lookup failed; failing closed rather than falling back.
    #[error("agent token store unavailable (fail-closed): {detail}")]
    StoreUnavailable { detail: String },
}

impl AuthError {
    /// Maps the authentication failure to its fail-closed HTTP status code (`401`, `403`, or `503`).
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::MissingCredentials
            | Self::MalformedAuthorizationHeader
            | Self::InvalidBearerToken => StatusCode::UNAUTHORIZED,
            Self::PeerUidUnauthorized { .. }
            | Self::AmbiguousPeerUid { .. }
            | Self::SpoofedAgentHeader
            | Self::SpoofedUserHeader
            | Self::UntrustedTaskRotation
            | Self::SessionOwnedByOther => StatusCode::FORBIDDEN,
            Self::StoreUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Stable machine-readable error code for JSON error responses.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MissingCredentials => "ICY_AUTH_MISSING_TOKEN",
            Self::MalformedAuthorizationHeader => "ICY_AUTH_MALFORMED_HEADER",
            Self::InvalidBearerToken => "ICY_AUTH_INVALID_TOKEN",
            Self::PeerUidUnauthorized { .. } => "ICY_AUTH_UID_UNAUTHORIZED",
            Self::AmbiguousPeerUid { .. } => "ICY_AUTH_UID_AMBIGUOUS",
            Self::SpoofedAgentHeader => "ICY_AUTH_SPOOFED_AGENT",
            Self::SpoofedUserHeader => "ICY_AUTH_SPOOFED_USER",
            Self::UntrustedTaskRotation => "ICY_AUTH_UNTRUSTED_TASK_ROTATION",
            Self::SessionOwnedByOther => "ICY_AUTH_SESSION_OWNED",
            Self::StoreUnavailable { .. } => "ICY_AUTH_STORE_UNAVAILABLE",
        }
    }

    /// Converts this authentication failure into an HTTP JSON response (`401`, `403`, or `503`).
    #[must_use]
    pub fn into_http_response(self) -> Response {
        let status = self.status_code();
        let code = self.error_code();
        let mut resp = (
            status,
            axum::Json(json!({
                "error": self.to_string(),
                "error_code": code,
            })),
        )
            .into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static("Bearer realm=\"icy-local\""),
            );
        }
        resp
    }
}

#[derive(Clone, Debug)]
struct ConfiguredAgent {
    agent_id: String,
    token_sha256: [u8; 32],
    allowed_uid: Option<u32>,
    trusted_harness: bool,
    user_id: Option<String>,
    team: Option<String>,
}

/// Constant-time per-agent authenticator backed by `[agents.*]` from `icy.toml`
/// and/or active rows in SQLite `agent_tokens`.
#[derive(Clone, Debug, Default)]
pub struct AgentAuthenticator {
    agents: Vec<ConfiguredAgent>,
    store: Option<SqliteStore>,
}

impl AgentAuthenticator {
    /// Creates an unconfigured (empty) authenticator preserving legacy mode.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            agents: Vec::new(),
            store: None,
        }
    }

    /// Builds an [`AgentAuthenticator`] from `[agents.*]` config entries, validating all
    /// `token_sha256` digests up front (fail-closed on malformed hex).
    pub fn from_config(agents: &BTreeMap<String, AgentAuthConfig>) -> LocalResult<Self> {
        let mut parsed = Vec::with_capacity(agents.len());
        for (agent_id, cfg) in agents {
            let trimmed = agent_id.trim();
            if trimmed.is_empty() || trimmed != agent_id {
                return Err(LocalError::Gateway(format!(
                    "invalid agent identifier '{agent_id}' in [agents.*]"
                )));
            }
            let digest = cfg.token_sha256_bytes()?;
            parsed.push(ConfiguredAgent {
                agent_id: agent_id.clone(),
                token_sha256: digest,
                allowed_uid: cfg.allowed_uid,
                trusted_harness: cfg.trusted_harness,
                user_id: cfg.user_id.clone(),
                team: cfg.team.clone(),
            });
        }
        Ok(Self {
            agents: parsed,
            store: None,
        })
    }

    /// Every agent in `agent_id`'s team, itself included. Empty when it isn't in one.
    #[must_use]
    pub fn team_of(&self, agent_id: &str) -> Vec<&str> {
        let team = self
            .agents
            .iter()
            .find(|a| a.agent_id == agent_id)
            .and_then(|a| a.team.as_deref());
        let Some(team) = team else {
            return Vec::new();
        };
        self.agents
            .iter()
            .filter(|a| a.team.as_deref() == Some(team))
            .map(|a| a.agent_id.as_str())
            .collect()
    }

    /// Attaches a [`SqliteStore`] so active rows in SQLite `agent_tokens` are also queried
    /// during bearer-token authentication.
    #[must_use]
    pub fn with_store(mut self, store: SqliteStore) -> Self {
        self.store = Some(store);
        self
    }

    /// Returns `true` when `[agents.*]` static config authentication is active.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.agents.is_empty()
    }

    /// Returns `true` when either `[agents.*]` config OR SQLite `agent_tokens` has active entries.
    pub async fn is_enabled_async(&self) -> Result<bool, AuthError> {
        if !self.agents.is_empty() {
            return Ok(true);
        }
        if let Some(store) = &self.store {
            let active = store.list_active_agent_tokens().await.map_err(|err| {
                AuthError::StoreUnavailable {
                    detail: err.to_string(),
                }
            })?;
            return Ok(!active.is_empty());
        }
        Ok(false)
    }

    /// Number of statically configured `[agents.*]` entries.
    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    /// Authenticates an inbound request synchronously against static `[agents.*]` config
    /// and returns the authoritative server-side `agent_id` + `trusted_harness`.
    ///
    /// - When `[agents.*]` is non-empty:
    ///   1. If an `Authorization` header is present, strictly validates it as `Bearer <token>`
    ///      against every configured agent via `SHA-256` + `icy_approve::ct_eq_32`. Never falls
    ///      back to UDS credentials if an explicit `Authorization` header fails.
    ///   2. Otherwise, if `unix_peer` is `Some(maybe_cred)` (request arrived over UDS), matches
    ///      `cred.uid` against `[agents.<id>].allowed_uid` (requiring a unique match).
    ///   3. Otherwise fails closed with `401 Unauthorized`.
    ///   4. Rejects any self-asserted `X-Icy-Agent` or `X-Icy-Agent-Id` header that disagrees
    ///      with the server-authenticated `agent_id` with `403 Forbidden`.
    /// - When `[agents.*]` is empty:
    ///   Preserves backward-compatible legacy mode, resolving `agent_id` from `X-Icy-Agent-Id`,
    ///   `X-Icy-Agent`, or `fallback_agent_id` (`"default-agent"`).
    pub fn authenticate(
        &self,
        headers: &HeaderMap,
        unix_peer: Option<Option<UnixPeerCred>>,
        fallback_agent_id: &str,
    ) -> Result<AuthenticatedAgent, AuthError> {
        if !self.is_enabled() {
            let legacy_id = extract_valid_header(headers, HEADER_ICY_AGENT_ID)
                .or_else(|| extract_valid_header(headers, HEADER_ICY_AGENT))
                .unwrap_or_else(|| fallback_agent_id.to_owned());
            return Ok(AuthenticatedAgent {
                agent_id: legacy_id,
                trusted_harness: false,
                method: AuthMethod::LegacyUnconfigured,
            });
        }

        let auth_headers_count = headers.get_all(http::header::AUTHORIZATION).iter().count();
        let authenticated = if auth_headers_count > 1 {
            return Err(AuthError::MalformedAuthorizationHeader);
        } else if auth_headers_count == 1 {
            let token = parse_bearer_token(headers)?;
            let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
            let identity = self
                .match_config_bearer_digest_ct(&digest)?
                .ok_or(AuthError::InvalidBearerToken)?;
            AuthenticatedAgent {
                agent_id: identity.agent_id,
                trusted_harness: identity.trusted_harness,
                method: AuthMethod::BearerToken,
            }
        } else if let Some(peer_opt) = unix_peer {
            let cred = peer_opt.ok_or(AuthError::PeerUidUnauthorized { uid: None })?;
            let identity = self.match_peer_uid(cred.uid)?;
            AuthenticatedAgent {
                agent_id: identity.agent_id,
                trusted_harness: identity.trusted_harness,
                method: AuthMethod::UnixPeerCred(cred),
            }
        } else {
            return Err(AuthError::MissingCredentials);
        };

        // Anti-spoofing check: if the client explicitly sent `X-Icy-Agent` or `X-Icy-Agent-Id`,
        // reject any attempt to claim a different (or malformed) agent identity.
        verify_no_spoofed_agent_headers(headers, &authenticated.agent_id)?;

        Ok(authenticated)
    }

    /// Authenticates an inbound request against BOTH `[agents.*]` in `icy.toml` AND active
    /// (`revoked_at IS NULL`) rows in SQLite `agent_tokens`, returning a verified
    /// [`AuthenticatedAgent`] (convertible to [`icy_types::AgentIdentity`]).
    ///
    /// Security invariants:
    /// - If EITHER `[agents.*]` OR SQLite `agent_tokens` has at least one active entry,
    ///   authentication is mandatory (fail-closed `401 Unauthorized` when missing/invalid).
    /// - Scans ALL configured `[agents.*]` entries AND ALL active SQLite `agent_tokens` rows
    ///   using constant-time 32-byte digest comparison without early exit.
    /// - Never falls back to UDS peer credentials when an explicit `Authorization` header fails.
    /// - Fails closed on ambiguous matches across distinct `agent_id`s or SQLite store errors.
    pub async fn authenticate_async(
        &self,
        headers: &HeaderMap,
        unix_peer: Option<Option<UnixPeerCred>>,
        fallback_agent_id: &str,
    ) -> Result<AuthenticatedAgent, AuthError> {
        if !self.is_enabled_async().await? {
            let legacy_id = extract_valid_header(headers, HEADER_ICY_AGENT_ID)
                .or_else(|| extract_valid_header(headers, HEADER_ICY_AGENT))
                .unwrap_or_else(|| fallback_agent_id.to_owned());
            return Ok(AuthenticatedAgent {
                agent_id: legacy_id,
                trusted_harness: false,
                method: AuthMethod::LegacyUnconfigured,
            });
        }

        let auth_headers_count = headers.get_all(http::header::AUTHORIZATION).iter().count();
        let authenticated = if auth_headers_count > 1 {
            return Err(AuthError::MalformedAuthorizationHeader);
        } else if auth_headers_count == 1 {
            let token = parse_bearer_token(headers)?;
            let identity = self.match_bearer_token_all_ct(token).await?;
            AuthenticatedAgent {
                agent_id: identity.agent_id,
                trusted_harness: identity.trusted_harness,
                method: AuthMethod::BearerToken,
            }
        } else if let Some(peer_opt) = unix_peer {
            let cred = peer_opt.ok_or(AuthError::PeerUidUnauthorized { uid: None })?;
            let identity = self.match_peer_uid(cred.uid)?;
            AuthenticatedAgent {
                agent_id: identity.agent_id,
                trusted_harness: identity.trusted_harness,
                method: AuthMethod::UnixPeerCred(cred),
            }
        } else {
            return Err(AuthError::MissingCredentials);
        };

        verify_no_spoofed_agent_headers(headers, &authenticated.agent_id)?;
        Ok(authenticated)
    }

    /// Decides which user's spend cap and known payees apply to a request.
    ///
    /// - An agent with `[agents.<id>].user_id` always gets that user. Naming another is refused.
    /// - Without one, only a `trusted_harness` caller may name the user. Any other agent has no
    ///   user, so a payment fails closed when `per_user_daily_max` is set.
    /// - Without agent tokens the agent names itself too, so the header is taken as sent.
    pub fn resolve_user_id(
        &self,
        authenticated: &AuthenticatedAgent,
        headers: &HeaderMap,
    ) -> Result<Option<String>, AuthError> {
        if authenticated.method == AuthMethod::LegacyUnconfigured {
            return Ok(extract_valid_header(headers, HEADER_ICY_USER_ID));
        }
        let bound = self
            .agents
            .iter()
            .find(|agent| agent.agent_id == authenticated.agent_id)
            .and_then(|agent| agent.user_id.as_deref());
        if let Some(user_id) = bound {
            let all_match = headers
                .get_all(HEADER_ICY_USER_ID)
                .iter()
                .all(|v| v.to_str().is_ok_and(|s| s.trim() == user_id));
            return if all_match {
                Ok(Some(user_id.to_owned()))
            } else {
                Err(AuthError::SpoofedUserHeader)
            };
        }
        if authenticated.trusted_harness {
            return Ok(extract_valid_header(headers, HEADER_ICY_USER_ID));
        }
        Ok(None)
    }

    /// Scans EVERY configured `[agents.*]` entry using constant-time 32-byte digest comparison
    /// (`ct_eq_32`) without short-circuiting so response timing cannot reveal which entry matched.
    fn match_config_bearer_digest_ct(
        &self,
        digest: &[u8; 32],
    ) -> Result<Option<AgentIdentity>, AuthError> {
        let mut matched_idx: Option<usize> = None;
        let mut match_count: usize = 0;

        for (idx, agent) in self.agents.iter().enumerate() {
            if ct_eq_32(digest, &agent.token_sha256) {
                matched_idx = Some(idx);
                match_count += 1;
            }
        }

        match (match_count, matched_idx) {
            (0, _) => Ok(None),
            (1, Some(idx)) => Ok(Some(AgentIdentity {
                agent_id: self.agents[idx].agent_id.clone(),
                trusted_harness: self.agents[idx].trusted_harness,
            })),
            _ => Err(AuthError::InvalidBearerToken),
        }
    }

    /// Scans BOTH `[agents.*]` config AND active SQLite `agent_tokens` rows using constant-time
    /// SHA-256 digest comparison.
    async fn match_bearer_token_all_ct(&self, token: &str) -> Result<AgentIdentity, AuthError> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let cfg_res = self.match_config_bearer_digest_ct(&digest);
        let db_match = if let Some(store) = &self.store {
            store
                .lookup_agent_by_token_sha256(&digest)
                .await
                .map_err(|err| AuthError::StoreUnavailable {
                    detail: err.to_string(),
                })?
        } else {
            None
        };

        let cfg_match = cfg_res?;
        match (cfg_match, db_match) {
            (Some(cfg_id), None) => Ok(cfg_id),
            (None, Some(db_id)) => Ok(db_id),
            (Some(cfg_id), Some(db_id)) => {
                if cfg_id.agent_id == db_id.agent_id {
                    // Fail-closed if config and SQLite disagree on `trusted_harness`.
                    Ok(AgentIdentity {
                        agent_id: cfg_id.agent_id,
                        trusted_harness: cfg_id.trusted_harness && db_id.trusted_harness,
                    })
                } else {
                    Err(AuthError::InvalidBearerToken)
                }
            }
            (None, None) => Err(AuthError::InvalidBearerToken),
        }
    }

    /// Resolves a unique agent whose `allowed_uid == Some(uid)`.
    /// Fails closed on zero or ambiguous matches.
    fn match_peer_uid(&self, uid: u32) -> Result<AgentIdentity, AuthError> {
        let mut matched: Option<&ConfiguredAgent> = None;
        let mut count: usize = 0;
        for agent in &self.agents {
            if agent.allowed_uid == Some(uid) {
                matched = Some(agent);
                count += 1;
            }
        }
        match (count, matched) {
            (1, Some(agent)) => Ok(AgentIdentity {
                agent_id: agent.agent_id.clone(),
                trusted_harness: agent.trusted_harness,
            }),
            (0, _) => Err(AuthError::PeerUidUnauthorized { uid: Some(uid) }),
            _ => Err(AuthError::AmbiguousPeerUid { uid }),
        }
    }
}

/// Computes the raw 32-byte SHA-256 digest of a bearer token (matching SQLite `agent_tokens`).
#[must_use]
pub fn sha256_token_bytes(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Computes the canonical lowercase 64-character hex SHA-256 digest of a bearer token
/// (matching the format required by `[agents.<id>].token_sha256`).
#[must_use]
pub fn sha256_token_hex(token: &str) -> String {
    hex_encode_32(&sha256_token_bytes(token))
}

fn parse_bearer_token(headers: &HeaderMap) -> Result<&str, AuthError> {
    let raw = headers
        .get(http::header::AUTHORIZATION)
        .ok_or(AuthError::MissingCredentials)?
        .to_str()
        .map_err(|_| AuthError::MalformedAuthorizationHeader)?;

    let token = raw
        .strip_prefix("Bearer ")
        .ok_or(AuthError::MalformedAuthorizationHeader)?;

    if token.is_empty()
        || token.len() > 4096
        || token.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AuthError::MalformedAuthorizationHeader);
    }

    Ok(token)
}

fn verify_no_spoofed_agent_headers(
    headers: &HeaderMap,
    authenticated_agent_id: &str,
) -> Result<(), AuthError> {
    for header_name in [HEADER_ICY_AGENT_ID, HEADER_ICY_AGENT] {
        for raw_val in headers.get_all(header_name) {
            let Ok(s) = raw_val.to_str() else {
                return Err(AuthError::SpoofedAgentHeader);
            };
            let trimmed = s.trim();
            if trimmed != authenticated_agent_id {
                return Err(AuthError::SpoofedAgentHeader);
            }
        }
    }
    Ok(())
}

fn extract_valid_header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty() && s.len() <= MAX_AGENT_HEADER_LEN && !s.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn sample_agents() -> BTreeMap<String, AgentAuthConfig> {
        let mut map = BTreeMap::new();
        map.insert(
            "alice".to_owned(),
            AgentAuthConfig {
                token_sha256: sha256_token_hex("alice-token-secret-123"),
                allowed_uid: Some(1000),
                trusted_harness: false,
                allowed_upstreams: None,
                parent: None,
                watch_only: false,
                read_tools: Vec::new(),
                user_id: None,
                team: None,
            },
        );
        map.insert(
            "bob".to_owned(),
            AgentAuthConfig {
                token_sha256: sha256_token_hex("bob-token-secret-456"),
                allowed_uid: Some(2000),
                trusted_harness: false,
                allowed_upstreams: None,
                parent: None,
                watch_only: false,
                read_tools: Vec::new(),
                user_id: None,
                team: None,
            },
        );
        map
    }

    #[test]
    fn valid_bearer_token_resolves_server_side_agent_id() {
        let auth = AgentAuthenticator::from_config(&sample_agents()).expect("valid config");
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer alice-token-secret-123"),
        );

        let identity = auth
            .authenticate(&headers, None, "default-agent")
            .expect("valid bearer should authenticate");
        assert_eq!(identity.agent_id, "alice");
        assert_eq!(identity.method, AuthMethod::BearerToken);
    }

    #[test]
    fn missing_or_wrong_bearer_token_returns_401() {
        let auth = AgentAuthenticator::from_config(&sample_agents()).expect("valid config");

        let err = auth
            .authenticate(&HeaderMap::new(), None, "default-agent")
            .expect_err("missing token must fail");
        assert_eq!(err, AuthError::MissingCredentials);
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token"),
        );
        let err = auth
            .authenticate(&bad_headers, None, "default-agent")
            .expect_err("wrong token must fail");
        assert_eq!(err, AuthError::InvalidBearerToken);
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

        let mut malformed = HeaderMap::new();
        malformed.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        let err = auth
            .authenticate(&malformed, None, "default-agent")
            .expect_err("non-Bearer scheme must fail");
        assert_eq!(err, AuthError::MalformedAuthorizationHeader);
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn spoofed_agent_headers_rejected_with_403_even_with_valid_token() {
        let auth = AgentAuthenticator::from_config(&sample_agents()).expect("valid config");

        for hdr in [HEADER_ICY_AGENT, HEADER_ICY_AGENT_ID] {
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::AUTHORIZATION,
                HeaderValue::from_static("Bearer alice-token-secret-123"),
            );
            headers.insert(hdr, HeaderValue::from_static("bob"));

            let err = auth
                .authenticate(&headers, None, "default-agent")
                .expect_err("spoofed header must be rejected");
            assert_eq!(err, AuthError::SpoofedAgentHeader);
            assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn only_the_config_or_a_trusted_harness_names_the_user() {
        let mut agents = sample_agents();
        agents.get_mut("bob").unwrap().user_id = Some("owner@example.com".to_owned());
        let mut harness = agents["alice"].clone();
        harness.token_sha256 = sha256_token_hex("harness-token-secret-789");
        harness.trusted_harness = true;
        agents.insert("harness".to_owned(), harness);
        let auth = AgentAuthenticator::from_config(&agents).expect("valid config");

        let user = |token: &str, named: &[&'static str]| {
            let mut headers = HeaderMap::new();
            let bearer = format!("Bearer {token}");
            headers.insert(http::header::AUTHORIZATION, bearer.parse().unwrap());
            for name in named {
                headers.append(HEADER_ICY_USER_ID, HeaderValue::from_static(name));
            }
            let agent = auth.authenticate(&headers, None, "default-agent").unwrap();
            auth.resolve_user_id(&agent, &headers)
        };
        let owner = Some("owner@example.com".to_owned());

        let bob = "bob-token-secret-456";
        assert_eq!(user(bob, &[]), Ok(owner.clone()));
        assert_eq!(user(bob, &["owner@example.com"]), Ok(owner.clone()));
        for named in [&["fresh"][..], &[""], &["owner@example.com", "fresh"]] {
            assert_eq!(user(bob, named), Err(AuthError::SpoofedUserHeader));
        }
        assert_eq!(user("alice-token-secret-123", &["fresh"]), Ok(None));
        assert_eq!(
            user("harness-token-secret-789", &["owner@example.com"]),
            Ok(owner)
        );
    }

    #[test]
    fn unix_peer_cred_authenticates_unique_uid_and_rejects_unknown_or_ambiguous() {
        let auth = AgentAuthenticator::from_config(&sample_agents()).expect("valid config");
        let cred = UnixPeerCred {
            uid: 1000,
            gid: 1000,
            pid: Some(4242),
        };
        let identity = auth
            .authenticate(&HeaderMap::new(), Some(Some(cred)), "default-agent")
            .expect("matching UID should authenticate");
        assert_eq!(identity.agent_id, "alice");
        assert_eq!(identity.method, AuthMethod::UnixPeerCred(cred));

        let unknown_cred = UnixPeerCred {
            uid: 9999,
            gid: 9999,
            pid: Some(4243),
        };
        let err = auth
            .authenticate(&HeaderMap::new(), Some(Some(unknown_cred)), "default-agent")
            .expect_err("unknown UID must be rejected");
        assert_eq!(err, AuthError::PeerUidUnauthorized { uid: Some(9999) });
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

        // Ambiguous UID matching two agents must fail closed without a bearer token.
        let mut ambig = sample_agents();
        ambig.get_mut("bob").expect("bob").allowed_uid = Some(1000);
        let ambig_auth = AgentAuthenticator::from_config(&ambig).expect("valid config");
        let err = ambig_auth
            .authenticate(&HeaderMap::new(), Some(Some(cred)), "default-agent")
            .expect_err("ambiguous UID must fail closed");
        assert_eq!(err, AuthError::AmbiguousPeerUid { uid: 1000 });
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);

        // Explicit bad Authorization header must NEVER fall back to valid UDS UID.
        let mut bad_auth_hdr = HeaderMap::new();
        bad_auth_hdr.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer invalid-token"),
        );
        let err = auth
            .authenticate(&bad_auth_hdr, Some(Some(cred)), "default-agent")
            .expect_err("explicit bad bearer must not fall back to UDS");
        assert_eq!(err, AuthError::InvalidBearerToken);
    }

    #[test]
    fn empty_agents_preserves_legacy_compatibility() {
        let auth = AgentAuthenticator::empty();
        assert!(!auth.is_enabled());

        let mut headers = HeaderMap::new();
        headers.insert(HEADER_ICY_AGENT_ID, HeaderValue::from_static("legacy-bot"));
        let identity = auth
            .authenticate(&headers, None, "default-agent")
            .expect("legacy mode should succeed");
        assert_eq!(identity.agent_id, "legacy-bot");
        assert!(!identity.trusted_harness);
        assert_eq!(identity.method, AuthMethod::LegacyUnconfigured);
    }

    #[tokio::test]
    async fn sqlite_agent_tokens_lookup_enforces_mandatory_auth_and_trusted_harness() {
        let store = SqliteStore::open_in_memory().await.expect("sqlite");
        let untrusted_tok = "icy_agt_untrusted_secret_001";
        let harness_tok = "icy_agt_trusted_harness_002";

        store
            .upsert_agent_token(
                "db-agent",
                sha256_token_bytes(untrusted_tok),
                false,
                chrono::Utc::now(),
            )
            .await
            .expect("insert untrusted");
        store
            .upsert_agent_token(
                "icy-harness",
                sha256_token_bytes(harness_tok),
                true,
                chrono::Utc::now(),
            )
            .await
            .expect("insert harness");

        // Even with empty `[agents.*]`, SQLite `agent_tokens` activates mandatory loopback auth.
        let auth = AgentAuthenticator::empty().with_store(store.clone());
        assert!(auth.is_enabled_async().await.expect("enabled"));

        let missing = auth
            .authenticate_async(&HeaderMap::new(), None, "default-agent")
            .await
            .expect_err("unauthenticated request must be rejected");
        assert_eq!(missing, AuthError::MissingCredentials);

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {untrusted_tok}")).expect("hdr"),
        );
        let id = auth
            .authenticate_async(&hdrs, None, "default-agent")
            .await
            .expect("db agent auth");
        assert_eq!(
            id.identity(),
            AgentIdentity {
                agent_id: "db-agent".to_owned(),
                trusted_harness: false,
            }
        );

        let mut harness_hdrs = HeaderMap::new();
        harness_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {harness_tok}")).expect("hdr"),
        );
        let harness_id = auth
            .authenticate_async(&harness_hdrs, None, "default-agent")
            .await
            .expect("harness auth");
        assert_eq!(
            harness_id.identity(),
            AgentIdentity {
                agent_id: "icy-harness".to_owned(),
                trusted_harness: true,
            }
        );

        // Revoked token must be rejected fail-closed.
        store
            .revoke_agent_token("db-agent", chrono::Utc::now())
            .await
            .expect("revoke");
        let revoked_err = auth
            .authenticate_async(&hdrs, None, "default-agent")
            .await
            .expect_err("revoked token must fail");
        assert_eq!(revoked_err, AuthError::InvalidBearerToken);

        // Same agent present in BOTH `[agents.*]` and SQLite deduplicates cleanly.
        let mut cfg = sample_agents();
        cfg.get_mut("alice").expect("alice").trusted_harness = true;
        store
            .upsert_agent_token(
                "alice",
                sha256_token_bytes("alice-token-secret-123"),
                true,
                chrono::Utc::now(),
            )
            .await
            .expect("upsert alice");
        let combined = AgentAuthenticator::from_config(&cfg)
            .expect("cfg")
            .with_store(store);
        let mut alice_hdrs = HeaderMap::new();
        alice_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer alice-token-secret-123"),
        );
        let alice = combined
            .authenticate_async(&alice_hdrs, None, "default-agent")
            .await
            .expect("deduplicated alice should authenticate");
        assert_eq!(
            alice.identity(),
            AgentIdentity {
                agent_id: "alice".to_owned(),
                trusted_harness: true,
            }
        );
    }
}
