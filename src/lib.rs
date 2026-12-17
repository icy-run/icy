//! icy: I check, you run.
//!
//! A small, local-first gateway between AI agents and their MCP tools. Agents connect to one
//! loopback URL; icy checks every tool call against per-agent rules and a kill switch, asks the
//! owner on their phone for risky calls, and writes a redacted audit log.
#![forbid(unsafe_code)]

pub mod adapters;
pub mod anchor;
pub mod approvals;
pub mod budget;
pub mod canon;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod keys;
pub mod killswitch;
pub mod mcp;
pub mod netcheck;
pub mod outbound;
pub mod policy;
pub mod redact;
pub mod store;
pub mod target;
pub mod when;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
