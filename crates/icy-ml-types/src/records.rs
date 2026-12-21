//! Persistent SQLite row records, model fingerprints, and Dream-Cycle / Auditd DTOs.

use icy_types::Verdict;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::{FeatureVec280, MlTypesError, RiskFamily, VsaHypervector};

/// Cryptographic + crate-version fingerprint embedded in SQLite headers to prevent
/// mixing incompatible quantization spaces (e.g. Python global-table INT8 vs Rust row-wise INT8).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelFingerprint {
    pub model_id: String,
    pub model_sha256: String,
    pub crate_version: String,
    pub quantization: String,
}

impl ModelFingerprint {
    /// Models excluded from bundling until upstream HF model-card licensing is verified.
    pub const BLOCKED_MODEL_IDS: &'static [&'static str] =
        &["potion-code-16M-v2", "minishlab/potion-code-16M-v2"];

    /// Returns `true` if `model_id` references a licensing-excluded model artifact.
    pub fn is_blocked_model(model_id: &str) -> bool {
        let lower = model_id.to_ascii_lowercase();
        Self::BLOCKED_MODEL_IDS
            .iter()
            .any(|blocked| lower.contains(&blocked.to_ascii_lowercase()))
    }

    /// Canonical single-string representation persisted in `episodes.model_fingerprint`.
    pub fn canonical_tag(&self) -> String {
        format!(
            "{}:{}:model2vec-rs@{}:{}",
            self.model_id, self.model_sha256, self.crate_version, self.quantization
        )
    }

    /// Strict parity check: model ID, weights SHA-256, crate version, and quantization mode must match.
    pub fn matches(&self, other: &Self) -> bool {
        self == other
    }
}

/// Persisted episode row mapping 1:1 to SQLite table `episodes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeRecord {
    pub call_id: String,
    pub ts_ms: i64,
    pub risk_family: RiskFamily,
    pub tool_schema_hash: [u8; 32],
    pub vsa_hv: VsaHypervector,
    pub features_f16: FeatureVec280,
    pub model_fingerprint: String,
    pub verdict: Verdict,
    pub owner_label: Option<Verdict>,
    pub tap_latency_ms: Option<i64>,
    pub is_tainted: bool,
    pub is_canary_tripped: bool,
    pub unlearned_at: Option<i64>,
}

/// Persisted governor state row mapping 1:1 to SQLite table `governor_state`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GovernorStateRecord {
    pub risk_family: RiskFamily,
    pub grid_weights: Vec<u8>,
    pub n_eff: f64,
    pub shift_stats: Vec<u8>,
    pub updated_at: i64,
}

/// Persisted per-tool Zstd dictionary row mapping 1:1 to SQLite table `tool_dicts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDictRecord {
    pub tool_name: String,
    pub dict_blob: Vec<u8>,
    pub sample_count: i64,
    pub schema_hash: [u8; 32],
    pub trained_at: i64,
}

/// Concrete nearest-neighbor boundary probe displayed on ASPI-safe approval diff cards.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundaryProbe {
    pub would_allow: bool,
    pub tool_name: String,
    pub canonical_args_summary: String,
    pub rationale_tag: String,
}

/// Lifecycle state of a Dream-Cycle Cedar policy proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DreamProposalStatus {
    Pending,
    Approved,
    Rejected,
    Revoked,
    Expired,
}

impl DreamProposalStatus {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for DreamProposalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DreamProposalStatus {
    type Err = MlTypesError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            other => Err(MlTypesError::InvalidProposalStatus(other.to_owned())),
        }
    }
}

/// Persisted Dream-Cycle policy proposal mapping 1:1 to SQLite table `dream_proposals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DreamProposal {
    pub proposal_id: String,
    pub cedar_src: String,
    pub canonical_summary: String,
    pub boundary_probes: Vec<BoundaryProbe>,
    pub rule_of_two_ok: bool,
    pub symcc_ok: bool,
    pub witness_regressions: u32,
    pub status: DreamProposalStatus,
    pub owner_sig: Option<Vec<u8>>,
    pub expires_at: i64,
}

/// High-disagreement witness emitted by the ephemeral `icy-auditd` burst auditor.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BurstWitness {
    pub call_id: String,
    pub auditor_model: String,
    pub disagreement_score: f64,
    pub created_at: i64,
    pub consumed_at: Option<i64>,
}
