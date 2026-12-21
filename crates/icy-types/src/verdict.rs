//! Monotone verdict lattice: `Allow < Ask < Deny`, defaulting fail-closed to `Ask`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Security verdict ordered from least restrictive (`Allow`) to most restrictive (`Deny`).
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow = 0,
    Ask = 1,
    Deny = 2,
}

impl Verdict {
    /// Monotone join on the verdict lattice: never downgrades `Ask` or `Deny`.
    #[inline]
    pub fn compose(self, other: Self) -> Self {
        self.max(other)
    }

    /// Composes all three pipeline stages via `max(ring0, pdp, decider)`.
    #[inline]
    pub fn compose_pipeline(ring0: Self, pdp: Self, decider: Self) -> Self {
        ring0.compose(pdp).compose(decider)
    }
}

impl Default for Verdict {
    /// Fail-closed default: never `Allow`.
    fn default() -> Self {
        Self::Ask
    }
}
