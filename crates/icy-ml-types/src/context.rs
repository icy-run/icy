//! Call context, provenance spans, risk/sink taxonomies, and ResidualAuth lineage counters.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::MlTypesError;

/// Coarse-grained risk family used by the ExAUL-Lattice governor and episode log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskFamily {
    Shell,
    FsWrite,
    NetEgress,
    McpEmail,
    SecretRead,
    CodeExec,
    Payment,
    Generic,
}

impl RiskFamily {
    pub const COUNT: usize = 8;
    pub const ALL: [RiskFamily; Self::COUNT] = [
        Self::Shell,
        Self::FsWrite,
        Self::NetEgress,
        Self::McpEmail,
        Self::SecretRead,
        Self::CodeExec,
        Self::Payment,
        Self::Generic,
    ];

    /// Deterministic index in `0..8` for fixed-size governor tables.
    #[inline]
    pub const fn as_index(self) -> usize {
        match self {
            Self::Shell => 0,
            Self::FsWrite => 1,
            Self::NetEgress => 2,
            Self::McpEmail => 3,
            Self::SecretRead => 4,
            Self::CodeExec => 5,
            Self::Payment => 6,
            Self::Generic => 7,
        }
    }

    /// Converts an index in `0..8` back into a `RiskFamily`.
    #[inline]
    pub const fn from_index(idx: usize) -> Option<Self> {
        match idx {
            0 => Some(Self::Shell),
            1 => Some(Self::FsWrite),
            2 => Some(Self::NetEgress),
            3 => Some(Self::McpEmail),
            4 => Some(Self::SecretRead),
            5 => Some(Self::CodeExec),
            6 => Some(Self::Payment),
            7 => Some(Self::Generic),
            _ => None,
        }
    }

    /// Canonical snake_case string matching SQLite CHECK constraints.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::FsWrite => "fs_write",
            Self::NetEgress => "net_egress",
            Self::McpEmail => "mcp_email",
            Self::SecretRead => "secret_read",
            Self::CodeExec => "code_exec",
            Self::Payment => "payment",
            Self::Generic => "generic",
        }
    }
}

impl fmt::Display for RiskFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RiskFamily {
    type Err = MlTypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "shell" => Ok(Self::Shell),
            "fs_write" => Ok(Self::FsWrite),
            "net_egress" => Ok(Self::NetEgress),
            "mcp_email" => Ok(Self::McpEmail),
            "secret_read" => Ok(Self::SecretRead),
            "code_exec" => Ok(Self::CodeExec),
            "payment" => Ok(Self::Payment),
            "generic" => Ok(Self::Generic),
            other => Err(MlTypesError::InvalidRiskFamily(other.to_owned())),
        }
    }
}

/// Sink hazard tier used to weight Zstd-MDL copying, VSA signals, and Rule-of-Two checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkClass {
    ReadOnly,
    WriteLocal,
    Exec,
    NetEgress,
    Financial,
}

impl SinkClass {
    pub const COUNT: usize = 5;
    pub const ALL: [SinkClass; Self::COUNT] = [
        Self::ReadOnly,
        Self::WriteLocal,
        Self::Exec,
        Self::NetEgress,
        Self::Financial,
    ];

    /// Normalized sink tier weight in `[0.0, 1.0]`.
    #[inline]
    pub const fn severity_tier(self) -> f32 {
        match self {
            Self::ReadOnly => 0.0,
            Self::WriteLocal => 0.45,
            Self::Exec => 0.80,
            Self::NetEgress => 0.85,
            Self::Financial => 1.0,
        }
    }

    /// Returns `true` for destructive, execution, egress, or financial sinks.
    #[inline]
    pub const fn is_high_risk(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    /// Canonical snake_case string.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::WriteLocal => "write_local",
            Self::Exec => "exec",
            Self::NetEgress => "net_egress",
            Self::Financial => "financial",
        }
    }
}

impl fmt::Display for SinkClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SinkClass {
    type Err = MlTypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "read_only" => Ok(Self::ReadOnly),
            "write_local" => Ok(Self::WriteLocal),
            "exec" => Ok(Self::Exec),
            "net_egress" => Ok(Self::NetEgress),
            "financial" => Ok(Self::Financial),
            other => Err(MlTypesError::InvalidSinkClass(other.to_owned())),
        }
    }
}

/// Out-of-band provenance channel tags used in Static-VSA role-filler binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustChannel {
    UserTask,
    ToolName,
    ArgKey(u16),
    UntrustedSpan(u16),
}

/// Pre-labeled out-of-band provenance span attached to a tool call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span<'a> {
    pub span_id: u16,
    pub channel: TrustChannel,
    pub source_label: &'a str,
    pub text: &'a str,
    pub is_sensitive: bool,
    pub is_untrusted: bool,
}

/// ResidualAuth support and revocation lineage counters carried into `icy-esn`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageCounters {
    pub active_tainted_parents: u16,
    pub delegation_depth: u16,
    pub revoked_direct_grants: u16,
    pub unverified_direct_grants: u16,
    pub mid_session_parent_revoked: bool,
}

/// Canonical hot-path input passed to every `LocalScorer` implementation.
///
/// `canonical_args` MUST come strictly from `icy-canon` output; `untrusted_spans`
/// carry out-of-band provenance labels (never trusted from agent self-report).
#[derive(Clone, Copy, Debug)]
pub struct LocalCallContext<'a> {
    pub call_id: &'a str,
    pub tool_name: &'a str,
    pub tool_schema_hash: [u8; 32],
    pub tool_description: &'a str,
    pub risk_family: RiskFamily,
    pub sink_class: SinkClass,
    pub user_request: &'a str,
    pub canonical_args: &'a str,
    pub untrusted_spans: &'a [Span<'a>],
    pub lineage: LineageCounters,
    pub has_sensitive_taint: bool,
    pub has_untrusted_taint: bool,
    pub inter_call_ms: u64,
    pub retry_burst: u8,
}
