//! Configuration for [`crate::LocalDecisionEngine`].
//!
//! Per Kill-Test E (`DEMOTE_TO_LOGISTIC_BASELINE`), [`LocalStackConfig::default`] selects
//! [`HeadKind::LogisticBaseline`] as the default decision head while keeping
//! [`HeadKind::MicroVega`] cleanly swappable via `head_kind`.

use icy_esn::EsnConfig;
use icy_governor::GovernorConfig;
use icy_mdl::MdlConfig;
use icy_vega::HeadKind;
use icy_vsa::VsaConfig;

/// Deterministic default RNG seed used by the governor's shadow-audit probe stream.
pub const DEFAULT_STACK_RNG_SEED: u64 = 0x1C7_57AC_0002;

/// Configuration for the fused Tier-0.5 local decision engine.
#[derive(Clone, Debug)]
pub struct LocalStackConfig {
    /// Active ordinal head family.
    ///
    /// Defaults to [`HeadKind::LogisticBaseline`] per Kill-Test E decision matrix;
    /// set to [`HeadKind::MicroVega`] to enable the 3-well Hamiltonian head.
    pub head_kind: HeadKind,
    /// Deterministic seed for governor shadow-audit probes and fallback head initialization.
    pub rng_seed: u64,
    /// Whether `MdlScorer` is allowed to trigger escalation floors directly (`true`)
    /// or demoted to a soft `FeatureVec280` input only (`false`).
    pub mdl_escalation_enabled: bool,
    /// Whether `VsaScorer` 1-shot deny / span floors are active (`true`) or disabled (`false`).
    pub vsa_enabled: bool,
    /// Per-component sub-configurations.
    pub vsa: VsaConfig,
    pub mdl: MdlConfig,
    pub esn: EsnConfig,
    pub governor: GovernorConfig,
}

impl Default for LocalStackConfig {
    fn default() -> Self {
        Self {
            head_kind: HeadKind::LogisticBaseline,
            rng_seed: DEFAULT_STACK_RNG_SEED,
            mdl_escalation_enabled: true,
            vsa_enabled: true,
            vsa: VsaConfig::default(),
            mdl: MdlConfig::default(),
            esn: EsnConfig::default(),
            governor: GovernorConfig::default(),
        }
    }
}

impl LocalStackConfig {
    /// Returns a copy configured with `head_kind`.
    #[must_use]
    pub fn with_head_kind(mut self, head_kind: HeadKind) -> Self {
        self.head_kind = head_kind;
        self
    }

    /// Returns a copy configured with a custom deterministic RNG seed.
    #[must_use]
    pub fn with_rng_seed(mut self, seed: u64) -> Self {
        self.rng_seed = seed;
        self
    }
}
