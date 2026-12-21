//! Grammar-constrained intent intermediate representation (`IntentIR`) and ROPE tiers.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::MoneyAmount;

/// ROPE authorization tier governing compiled session scope.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum RopeTier {
    #[serde(rename = "T1")]
    T1,
    #[serde(rename = "T2")]
    T2,
    #[serde(rename = "T3")]
    T3,
}

/// Structured intent representation lowered deterministically to Cedar v4.16.0 and Dogwood SQL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntentIR {
    pub allowed_tools: Vec<String>,
    pub path_scopes: Vec<String>,
    pub domain_scopes: Vec<String>,
    pub recipient_scopes: Vec<String>,
    pub spend_cap_decimal: Option<MoneyAmount>,
    pub requires_confirmation: Vec<String>,
    pub rope_tier: RopeTier,
}
