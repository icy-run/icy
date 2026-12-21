//! Hardened ingress layer for `icy-local`:
//! - [`origin`]: Strict loopback `Origin` header validation (DNS-rebinding & CSRF defense)
//! - [`auth`]: Per-agent constant-time bearer token (`SHA-256` + `ct_eq_32`) and UDS UID identity binding
//! - [`uds`]: Safe `0600` Unix domain socket listener with `SO_PEERCRED` / `LOCAL_PEERCRED` inspection

pub mod auth;
pub mod origin;
pub mod uds;

pub use crate::ingress::auth::{
    AgentAuthenticator, AuthError, AuthMethod, AuthenticatedAgent, HEADER_ICY_AGENT,
    HEADER_ICY_AGENT_ID, HEADER_ICY_TASK, sha256_token_bytes, sha256_token_hex,
};
pub use crate::ingress::origin::{
    OriginError, check_origin_headers, origin_guard_middleware, validate_loopback_origin,
};
#[cfg(unix)]
pub use crate::ingress::uds::bind_unix_listener;
pub use crate::ingress::uds::{
    DEFAULT_UNIX_SOCKET_FILENAME, UnixConnectInfo, UnixPeerCred, UnixSocketCleanup,
    default_xdg_socket_path,
};
