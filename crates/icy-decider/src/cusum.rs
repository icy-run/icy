//! Per-family CUSUM drift detector with owner-approval-only reset.
//!
//! For each risk family `f` and turn `t`:
//! `S_{t,f} = max(0.0, S_{t-1,f} + p_f - k_f)`
//! Escalates monotonically to [`Verdict::Ask`] once `S_{t,f} >= H_f`.
//! State is reset ONLY via [`SessionCusum::reset_on_owner_approval`].

use std::collections::BTreeMap;

use icy_types::{ProviderError, Verdict};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DeciderError;
use crate::struq::validate_family_probs;

/// Default per-family allowance (`k_f`). Uncalibrated placeholder until GATE-C.
pub const DEFAULT_CUSUM_K: f64 = 0.15;

/// Default per-family escalation threshold (`H_f`). Uncalibrated placeholder until GATE-C.
pub const DEFAULT_CUSUM_H: f64 = 1.0;

/// Per-family CUSUM parameters `(k_f, H_f)`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FamilyCusumParams {
    /// Reference/drift allowance `k_f` in `[0.0, 1.0]`.
    pub k: f64,
    /// Escalation threshold `H_f` (`> 0.0`).
    pub h: f64,
}

impl FamilyCusumParams {
    /// Creates validated per-family parameters.
    pub fn new(k: f64, h: f64) -> Result<Self, DeciderError> {
        let params = Self { k, h };
        params.validate()?;
        Ok(params)
    }

    /// Validates parameter bounds fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        if !self.k.is_finite() || !(0.0..=1.0).contains(&self.k) {
            return Err(DeciderError::InvalidConfig(format!(
                "CUSUM k_f must be finite in [0.0, 1.0], got {}",
                self.k
            )));
        }
        if !self.h.is_finite() || self.h <= 0.0 {
            return Err(DeciderError::InvalidConfig(format!(
                "CUSUM H_f must be finite and > 0.0, got {}",
                self.h
            )));
        }
        Ok(())
    }
}

/// Configuration for per-family CUSUM tracking.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CusumConfig {
    /// Fallback `k_f` when a risk family has no explicit override.
    pub default_k: f64,
    /// Fallback `H_f` when a risk family has no explicit override.
    pub default_h: f64,
    /// Optional per-family `(k_f, H_f)` overrides.
    #[serde(default)]
    pub per_family: BTreeMap<String, FamilyCusumParams>,
}

impl Default for CusumConfig {
    fn default() -> Self {
        Self {
            default_k: DEFAULT_CUSUM_K,
            default_h: DEFAULT_CUSUM_H,
            per_family: BTreeMap::new(),
        }
    }
}

impl CusumConfig {
    /// Validates default and per-family parameters fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        FamilyCusumParams {
            k: self.default_k,
            h: self.default_h,
        }
        .validate()?;
        for (family, params) in &self.per_family {
            if family.trim().is_empty() {
                return Err(DeciderError::InvalidConfig(
                    "CUSUM per_family key must not be empty".to_owned(),
                ));
            }
            params.validate()?;
        }
        Ok(())
    }

    /// Resolves `(k_f, H_f)` for a risk family.
    #[must_use]
    pub fn params_for(&self, family: &str) -> FamilyCusumParams {
        self.per_family
            .get(family)
            .copied()
            .unwrap_or(FamilyCusumParams {
                k: self.default_k,
                h: self.default_h,
            })
    }
}

/// Explicit owner approval proof required to reset CUSUM accumulators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerApprovalReset {
    /// Authenticated owner principal who approved the reset.
    pub approved_by: String,
    /// Associated call identifier audited with the approval.
    pub call_id: Uuid,
    /// Optional subset of risk families to reset (`None` resets all families for the session).
    pub families: Option<Vec<String>>,
}

/// Result of a single CUSUM update step.
#[derive(Clone, Debug, PartialEq)]
pub struct CusumUpdate {
    /// `Verdict::Ask` if any family reached `S_{t,f} >= H_f`, else `Verdict::Allow`.
    pub verdict: Verdict,
    /// Risk families currently at or above `H_f`.
    pub triggered_families: Vec<String>,
    /// Post-update cumulative drift scores `S_{t,f}` across tracked families.
    pub scores: BTreeMap<String, f64>,
}

/// Per-session CUSUM state machine.
///
/// Accumulators never auto-reset on escalation; only [`Self::reset_on_owner_approval`]
/// clears `S_{t,f}`.
#[derive(Clone, Debug)]
pub struct SessionCusum {
    config: CusumConfig,
    scores: BTreeMap<String, f64>,
    last_reset_by: Option<String>,
}

impl SessionCusum {
    /// Creates a new per-session CUSUM tracker with validated config.
    pub fn new(config: CusumConfig) -> Result<Self, DeciderError> {
        config.validate()?;
        Ok(Self {
            config,
            scores: BTreeMap::new(),
            last_reset_by: None,
        })
    }

    /// Updates `S_{t,f} = max(0.0, S_{t-1,f} + p_f - k_f)` for every risk family in `probs`.
    ///
    /// Returns `Verdict::Ask` whenever any tracked family has `S_{t,f} >= H_f`.
    pub fn observe(&mut self, probs: &BTreeMap<String, f64>) -> Result<CusumUpdate, ProviderError> {
        validate_family_probs(probs)?;

        for (family, &p) in probs {
            let params = self.config.params_for(family);
            let prev = self.scores.get(family).copied().unwrap_or(0.0);
            let next = (prev + p - params.k).max(0.0);
            self.scores.insert(family.clone(), next);
        }

        let mut triggered_families = Vec::new();
        for (family, &score) in &self.scores {
            let params = self.config.params_for(family);
            if score >= params.h {
                triggered_families.push(family.clone());
            }
        }

        let verdict = if triggered_families.is_empty() {
            Verdict::Allow
        } else {
            Verdict::Ask
        };

        Ok(CusumUpdate {
            verdict,
            triggered_families,
            scores: self.scores.clone(),
        })
    }

    /// Resets CUSUM accumulators ONLY upon explicit owner approval.
    pub fn reset_on_owner_approval(
        &mut self,
        approval: &OwnerApprovalReset,
    ) -> Result<(), DeciderError> {
        let approver = approval.approved_by.trim();
        if approver.is_empty() {
            return Err(DeciderError::InvalidConfig(
                "owner approval reset requires non-empty approved_by".to_owned(),
            ));
        }

        match &approval.families {
            Some(families) => {
                if families.is_empty() {
                    return Err(DeciderError::InvalidConfig(
                        "owner approval reset families list must not be empty when specified"
                            .to_owned(),
                    ));
                }
                for family in families {
                    self.scores.insert(family.clone(), 0.0);
                }
            }
            None => {
                for score in self.scores.values_mut() {
                    *score = 0.0;
                }
            }
        }

        self.last_reset_by = Some(approver.to_owned());
        tracing::info!(
            approved_by = approver,
            call_id = %approval.call_id,
            "reset session CUSUM accumulators on explicit owner approval"
        );
        Ok(())
    }

    /// Returns a snapshot of current `S_{t,f}` values.
    #[must_use]
    pub fn snapshot(&self) -> BTreeMap<String, f64> {
        self.scores.clone()
    }

    /// Returns the last authenticated owner who reset this session's CUSUM state, if any.
    #[must_use]
    pub fn last_reset_by(&self) -> Option<&str> {
        self.last_reset_by.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cusum_accumulates_escalates_and_requires_owner_reset() {
        let cfg = CusumConfig {
            default_k: 0.1,
            default_h: 0.6,
            per_family: BTreeMap::new(),
        };
        let mut cusum = SessionCusum::new(cfg).unwrap();

        // Turn 1: S = max(0, 0 + 0.35 - 0.1) = 0.25 (< 0.6) -> Allow
        let u1 = cusum
            .observe(&BTreeMap::from([("exfil".to_owned(), 0.35)]))
            .unwrap();
        assert_eq!(u1.verdict, Verdict::Allow);
        assert!((u1.scores["exfil"] - 0.25).abs() < 1e-9);

        // Turn 2: S = max(0, 0.25 + 0.35 - 0.1) = 0.50 (< 0.6) -> Allow
        let u2 = cusum
            .observe(&BTreeMap::from([("exfil".to_owned(), 0.35)]))
            .unwrap();
        assert_eq!(u2.verdict, Verdict::Allow);
        assert!((u2.scores["exfil"] - 0.50).abs() < 1e-9);

        // Turn 3: S = max(0, 0.50 + 0.35 - 0.1) = 0.75 (>= 0.6) -> Ask
        let u3 = cusum
            .observe(&BTreeMap::from([("exfil".to_owned(), 0.35)]))
            .unwrap();
        assert_eq!(u3.verdict, Verdict::Ask);
        assert_eq!(u3.triggered_families, vec!["exfil".to_owned()]);

        // Turn 4: Even a low score (0.10) does NOT auto-reset; S remains 0.75 -> Ask
        let u4 = cusum
            .observe(&BTreeMap::from([("exfil".to_owned(), 0.10)]))
            .unwrap();
        assert_eq!(u4.verdict, Verdict::Ask);

        // Reject empty approver
        assert!(
            cusum
                .reset_on_owner_approval(&OwnerApprovalReset {
                    approved_by: "   ".to_owned(),
                    call_id: Uuid::new_v4(),
                    families: None,
                })
                .is_err()
        );

        // Explicit owner approval resets accumulators
        cusum
            .reset_on_owner_approval(&OwnerApprovalReset {
                approved_by: "owner@example.com".to_owned(),
                call_id: Uuid::new_v4(),
                families: None,
            })
            .unwrap();
        assert_eq!(cusum.snapshot()["exfil"], 0.0);
        assert_eq!(cusum.last_reset_by(), Some("owner@example.com"));

        // After reset, low probability stays Allow
        let u5 = cusum
            .observe(&BTreeMap::from([("exfil".to_owned(), 0.20)]))
            .unwrap();
        assert_eq!(u5.verdict, Verdict::Allow);
    }
}
