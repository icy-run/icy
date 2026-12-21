//! Calibration provenance (`CalibrationSource`), GATE-C enforcement (`>= 2,000` owner labels),
//! conservative pretrained defaults, and structured calibration reports.
//!
//! `CalibrationSource::PretrainedDefault` allows immediate evaluation of semantic scoring
//! with built-in conservative thresholds without requiring custom owner calibration data.
//! Switching to `CalibrationSource::OwnerGateC` for custom production threshold calibration
//! fails closed unless at least [`GATE_C_MIN_OWNER_LABELS`] (`2,000`) owner-labeled shadow
//! decisions are recorded.

use std::fmt;

use icy_types::Verdict;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::DeciderError;
use crate::cascade::CascadeThresholds;

/// Minimum number of owner-labeled shadow-mode decisions required by GATE-C before
/// custom production threshold calibration (`CalibrationSource::OwnerGateC`) is allowed.
pub const GATE_C_MIN_OWNER_LABELS: u64 = 2_000;

/// Stable profile identifier for the built-in conservative pretrained calibration defaults.
pub const PRETRAINED_DEFAULT_PROFILE_ID: &str = "pretrained-conservative-v1";

/// Conservative pretrained default lower bound `tau_low` for immediate open-weight evaluation.
pub const PRETRAINED_TAU_LOW: f64 = 0.30;

/// Conservative pretrained default upper bound `tau_high` for immediate open-weight evaluation.
pub const PRETRAINED_TAU_HIGH: f64 = 0.80;

/// Provenance of the cascade thresholds and semantic scoring calibration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationSource {
    /// Built-in / pretrained conservative defaults for immediate semantic scoring evaluation.
    #[default]
    PretrainedDefault,
    /// Custom production threshold calibration gated by GATE-C (`>= 2,000` owner labels).
    OwnerGateC,
}

impl CalibrationSource {
    /// Canonical lowercase `snake_case` identifier for telemetry, reports, and configs.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PretrainedDefault => "pretrained_default",
            Self::OwnerGateC => "owner_gate_c",
        }
    }

    /// Returns `true` when this calibration source requires GATE-C (`>= 2,000` owner labels).
    #[inline]
    #[must_use]
    pub const fn requires_gate_c(self) -> bool {
        matches!(self, Self::OwnerGateC)
    }
}

impl fmt::Display for CalibrationSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Enforces the GATE-C invariant fail-closed.
///
/// - [`CalibrationSource::PretrainedDefault`] is permitted with any label count (including `0`)
///   so operators can evaluate semantic scoring immediately using conservative defaults.
/// - [`CalibrationSource::OwnerGateC`] strictly requires `owner_label_count >= 2_000`,
///   failing closed with [`DeciderError::PolicyBlocked`] otherwise.
pub fn enforce_gate_c_calibration(
    source: CalibrationSource,
    owner_label_count: u64,
) -> Result<(), DeciderError> {
    if source.requires_gate_c() && owner_label_count < GATE_C_MIN_OWNER_LABELS {
        return Err(DeciderError::PolicyBlocked(format!(
            "GATE-C violation: calibration_source '{}' requires >= {} owner-labeled shadow decisions, got {}",
            source, GATE_C_MIN_OWNER_LABELS, owner_label_count
        )));
    }
    Ok(())
}

/// Returns conservative built-in [`CascadeThresholds`] suitable for immediate evaluation under
/// [`CalibrationSource::PretrainedDefault`].
///
/// Uses a slightly lower escalation floor (`tau_low = 0.30`, `tau_high = 0.80`) and keeps
/// `tau_deny = None` / `high_risk_verdict = Verdict::Ask` so uncalibrated open-weight models
/// escalate suspicious calls to the second judge or human approval rather than auto-denying.
#[must_use]
pub fn pretrained_conservative_thresholds() -> CascadeThresholds {
    CascadeThresholds {
        tau_low: PRETRAINED_TAU_LOW,
        tau_high: PRETRAINED_TAU_HIGH,
        tau_deny: None,
        high_risk_verdict: Verdict::Ask,
    }
}

/// Calibration provenance configuration surfaced on [`crate::DeciderConfig`] and providers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CalibrationConfig {
    /// Calibration provenance (`pretrained_default` or `owner_gate_c`).
    #[serde(default)]
    pub source: CalibrationSource,
    /// Number of owner-labeled shadow decisions backing this calibration.
    /// Strictly required to be `>= 2_000` when `source == CalibrationSource::OwnerGateC`.
    #[serde(default)]
    pub owner_label_count: u64,
    /// Optional identifier/version of the pretrained default profile or GATE-C bundle.
    #[serde(default)]
    pub profile_id: Option<String>,
}

impl Default for CalibrationConfig {
    fn default() -> Self {
        Self::pretrained_default()
    }
}

impl CalibrationConfig {
    /// Constructs the default conservative pretrained calibration configuration.
    #[must_use]
    pub fn pretrained_default() -> Self {
        Self {
            source: CalibrationSource::PretrainedDefault,
            owner_label_count: 0,
            profile_id: Some(PRETRAINED_DEFAULT_PROFILE_ID.to_owned()),
        }
    }

    /// Constructs a validated custom production calibration configuration gated by GATE-C.
    ///
    /// Fails closed if `owner_label_count < 2_000`.
    pub fn owner_gate_c(
        owner_label_count: u64,
        profile_id: Option<String>,
    ) -> Result<Self, DeciderError> {
        let cfg = Self {
            source: CalibrationSource::OwnerGateC,
            owner_label_count,
            profile_id,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates calibration provenance and GATE-C invariants fail-closed.
    pub fn validate(&self) -> Result<(), DeciderError> {
        enforce_gate_c_calibration(self.source, self.owner_label_count)?;
        if let Some(id) = &self.profile_id
            && id.trim().is_empty()
        {
            return Err(DeciderError::InvalidConfig(
                "calibration profile_id must not be blank when specified".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `true` when `owner_label_count` meets or exceeds the GATE-C floor (`2,000`).
    #[must_use]
    pub const fn gate_c_satisfied(&self) -> bool {
        self.owner_label_count >= GATE_C_MIN_OWNER_LABELS
    }

    /// Builds a structured [`CalibrationReport`] pairing this provenance with active thresholds.
    #[must_use]
    pub fn build_report(
        &self,
        provider_name: impl Into<String>,
        model_name: impl Into<String>,
        thresholds: &CascadeThresholds,
    ) -> CalibrationReport {
        CalibrationReport {
            provider_name: provider_name.into(),
            model_name: model_name.into(),
            calibration_source: self.source,
            owner_label_count: self.owner_label_count,
            gate_c_min_owner_labels: GATE_C_MIN_OWNER_LABELS,
            gate_c_satisfied: self.gate_c_satisfied(),
            profile_id: self.profile_id.clone(),
            tau_low: thresholds.tau_low,
            tau_high: thresholds.tau_high,
            tau_deny: thresholds.tau_deny,
        }
    }
}

/// Structured calibration metadata surfaced on providers, engine diagnostics, and audit reports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CalibrationReport {
    /// Stable provider identifier (e.g. `"local-open-weight-http"`, `"orcarouter"`).
    pub provider_name: String,
    /// Active primary model name or identifier.
    pub model_name: String,
    /// Calibration provenance (`"pretrained_default"` or `"owner_gate_c"`).
    pub calibration_source: CalibrationSource,
    /// Number of owner-labeled shadow decisions recorded.
    pub owner_label_count: u64,
    /// Required GATE-C label floor (`2,000`).
    pub gate_c_min_owner_labels: u64,
    /// `true` iff `owner_label_count >= gate_c_min_owner_labels`.
    pub gate_c_satisfied: bool,
    /// Optional profile or calibration artifact identifier.
    pub profile_id: Option<String>,
    /// Active cascade `tau_low`.
    pub tau_low: f64,
    /// Active cascade `tau_high`.
    pub tau_high: f64,
    /// Optional active cascade `tau_deny`.
    pub tau_deny: Option<f64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_source_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&CalibrationSource::PretrainedDefault).unwrap(),
            "\"pretrained_default\""
        );
        assert_eq!(
            serde_json::to_string(&CalibrationSource::OwnerGateC).unwrap(),
            "\"owner_gate_c\""
        );
        assert_eq!(
            serde_json::from_str::<CalibrationSource>("\"pretrained_default\"").unwrap(),
            CalibrationSource::PretrainedDefault
        );
        assert_eq!(
            serde_json::from_str::<CalibrationSource>("\"owner_gate_c\"").unwrap(),
            CalibrationSource::OwnerGateC
        );
    }

    #[test]
    fn pretrained_default_allows_zero_labels_and_conservative_thresholds_validate() {
        let cfg = CalibrationConfig::pretrained_default();
        cfg.validate().unwrap();
        assert_eq!(cfg.source, CalibrationSource::PretrainedDefault);
        assert!(!cfg.gate_c_satisfied());

        let thresholds = pretrained_conservative_thresholds();
        thresholds.validate().unwrap();
        assert!(thresholds.tau_deny.is_none());
        assert_eq!(thresholds.high_risk_verdict, Verdict::Ask);

        let report = cfg.build_report("local-open-weight-http", "qwen2.5-guard-7b", &thresholds);
        assert_eq!(
            report.calibration_source,
            CalibrationSource::PretrainedDefault
        );
        assert!(!report.gate_c_satisfied);
        assert_eq!(report.gate_c_min_owner_labels, 2_000);
    }

    #[test]
    fn owner_gate_c_enforces_2000_label_floor_fail_closed() {
        for below in [0, 1, 100, 1_999] {
            let err = CalibrationConfig::owner_gate_c(below, Some("prod-v1".to_owned()))
                .expect_err("must fail closed below 2,000 labels");
            assert!(
                matches!(err, DeciderError::PolicyBlocked(ref msg) if msg.contains("GATE-C")),
                "unexpected error for {below}: {err:?}"
            );
        }

        let exact = CalibrationConfig::owner_gate_c(2_000, Some("prod-v1".to_owned()))
            .expect("2,000 labels must satisfy GATE-C");
        assert!(exact.gate_c_satisfied());
        assert_eq!(exact.source, CalibrationSource::OwnerGateC);

        let above = CalibrationConfig::owner_gate_c(3_500, None).unwrap();
        assert!(above.gate_c_satisfied());
    }

    #[test]
    fn calibration_config_rejects_unknown_fields_and_blank_profile_id() {
        let unknown = r#"{"source":"pretrained_default","owner_label_count":0,"bypass":true}"#;
        assert!(serde_json::from_str::<CalibrationConfig>(unknown).is_err());

        let blank = CalibrationConfig {
            source: CalibrationSource::PretrainedDefault,
            owner_label_count: 0,
            profile_id: Some("   ".to_owned()),
        };
        assert!(matches!(
            blank.validate(),
            Err(DeciderError::InvalidConfig(_))
        ));
    }
}
