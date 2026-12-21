//! Two-axis taint lattice (`TrustLevel × SensitivityLevel`) with monotonic join.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Integrity / trust lattice ordered from most trusted (`Trusted`) to least trusted (`Untrusted`).
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    Trusted = 0,
    Sanitized = 1,
    Derived = 2,
    Untrusted = 3,
}

impl TrustLevel {
    /// Monotonic lattice join (`max`).
    #[inline]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }
}

/// Confidentiality / sensitivity lattice ordered `Public < Sensitive`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityLevel {
    Public = 0,
    Sensitive = 1,
}

impl SensitivityLevel {
    /// Monotonic lattice join (`max`).
    #[inline]
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }
}

/// Cumulative session or artifact taint state across both lattice axes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TaintState {
    pub trust: TrustLevel,
    pub sens: SensitivityLevel,
    pub tainted_sources: Vec<String>,
}

impl TaintState {
    /// Bottom element of the taint lattice (`Trusted`, `Public`, no tainted sources).
    pub fn clean() -> Self {
        Self {
            trust: TrustLevel::Trusted,
            sens: SensitivityLevel::Public,
            tainted_sources: Vec::new(),
        }
    }

    /// Monotonic join across both axes with deterministic, deduplicated source tracking.
    pub fn join(&self, other: &Self) -> Self {
        let sources: BTreeSet<&str> = self
            .tainted_sources
            .iter()
            .chain(other.tainted_sources.iter())
            .map(String::as_str)
            .collect();
        Self {
            trust: self.trust.join(other.trust),
            sens: self.sens.join(other.sens),
            tainted_sources: sources.into_iter().map(str::to_owned).collect(),
        }
    }

    /// Returns `true` when the Rule-of-Two condition holds (`Sensitive` AND `Untrusted`).
    #[inline]
    pub fn violates_rule_of_two(&self) -> bool {
        self.sens == SensitivityLevel::Sensitive && self.trust == TrustLevel::Untrusted
    }
}

impl Default for TaintState {
    fn default() -> Self {
        Self::clean()
    }
}
