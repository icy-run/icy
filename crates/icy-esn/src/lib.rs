#![forbid(unsafe_code)]

//! Method 5 (`icy-esn`): Zero-file seed-deterministic 128-neuron Echo State Network
//! with 24-d `ResidualAuth` telemetry encoding, 64 KB RLS one-class readout,
//! Page's CUSUM anomaly escalation, and anti-poisoning session update gate.
//!
//! Security & resource invariants:
//! - `#![forbid(unsafe_code)]`
//! - Zero external model files and zero network calls
//! - Strictly bounded to 1 reservoir per profile (`< 1 MB` total resident memory)
//! - Zero `unwrap()`/`expect()`/`panic!()` on hot paths
//! - Fail-closed (`force_floor: Some(Verdict::Ask)`) on any `NaN`/`Inf`, numerical fault,
//!   or lock poisoning — never falls back to `ALLOW`
//! - Default `OnlineUpdateMode::FrozenOnTaint` refuses RLS updates on any tainted,
//!   revoked, `DENY`, canary-tripped, or unverified session

pub mod cusum;
pub mod encoder;
pub mod reservoir;
pub mod rls;

pub use cusum::PageCusum;
pub use encoder::{EncodedTelemetry, INPUT_DIM, UpstreamTelemetry, encode_telemetry};
pub use reservoir::{CsrMatrix, RESERVOIR_SIZE, Reservoir};
pub use rls::{RLS_COVARIANCE_BYTES, RlsReadout};

use std::sync::Mutex;
use std::time::Instant;

use icy_ml_types::{ComponentSignal, FeatureVec280, LocalCallContext, LocalScorer, ScorerScratch};
use icy_types::Verdict;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Internal numerical/state error type for `icy-esn` (always mapped fail-closed to `Ask`).
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum EsnError {
    #[error("non-finite reservoir state encountered during ESN step")]
    NonFiniteState,
    #[error("non-finite RLS prediction residual encountered")]
    NonFiniteResidual,
    #[error("numerical fault while applying RLS covariance/weight update")]
    RlsUpdateFault,
}

/// Hard per-profile memory ceiling (1 MiB).
pub const MAX_PROFILE_MEMORY_BYTES: usize = 1024 * 1024;

/// Default deterministic seed for zero-file ESN weight generation.
pub const DEFAULT_ESN_SEED: u64 = 0x4943_595F_4553_4E35;

/// Controls whether RLS readout updates are gated by session cleanliness (`FrozenOnTaint`)
/// or applied unchecked online (`NaiveOnlineUnchecked`, for Kill-Test D ablation only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnlineUpdateMode {
    /// Production default: buffers session steps and refuses RLS updates unless
    /// `commit_session_if_clean` confirms zero taint-crossing violations, zero `DENY`,
    /// zero canary trips, zero revocations, and explicit clean/owner verification.
    #[default]
    FrozenOnTaint,
    /// Ablation/test-only insecure baseline: updates RLS immediately on every call
    /// without checking taint or verdict outcomes. Exists strictly so Kill-Test D can
    /// prove slow-burn poisoning defeats naive online RLS while `FrozenOnTaint` catches it.
    NaiveOnlineUnchecked,
}

/// Configuration for [`EsnMonitor`] and [`EsnCore`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct EsnConfig {
    /// Deterministic RNG seed for sparse CSR `W_res`, `W_in`, and `x_init`.
    pub seed: u64,
    /// Target spectral radius `rho` of the sparse CSR reservoir (default `0.90`).
    pub spectral_radius: f32,
    /// Leaky integrator rate `alpha in (0, 1]` (default `0.35`).
    pub leak_rate: f32,
    /// Input projection weight scale for `W_in` (`128 x 24`, default `0.55`).
    pub input_scale: f32,
    /// Recurrent sparse CSR connectivity density (default `0.10`, ~13 nnz/row).
    pub sparsity_density: f32,
    /// Stabilized RLS forgetting factor `lambda` (default `0.985`).
    pub rls_forgetting_factor: f32,
    /// RLS observation noise regularization `r_noise` (default `0.25`).
    pub rls_noise_reg: f32,
    /// RLS isotropic prior diagonal variance `delta` (default `1.0`).
    pub rls_prior_diag: f32,
    /// Page's CUSUM expected clean baseline residual mean `mu_0` (default `0.14`).
    pub cusum_reference_mean: f32,
    /// Page's CUSUM drift slack `k` above `mu_0` (default `0.08`).
    pub cusum_drift_slack: f32,
    /// Page's CUSUM escalation threshold `h` (default `0.65`).
    pub cusum_threshold: f32,
    /// Upper clamp for CUSUM stat to remain `f16`-safe (default `100.0`).
    pub cusum_max_stat: f32,
    /// Maximum candidate steps buffered per session (capped at 512 so memory stays `< 1 MB`).
    pub max_session_buffer_steps: usize,
    /// Anti-poisoning update policy (defaults strictly to [`OnlineUpdateMode::FrozenOnTaint`]).
    pub update_mode: OnlineUpdateMode,
}

impl Default for EsnConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_ESN_SEED,
            spectral_radius: 0.90,
            leak_rate: 0.35,
            input_scale: 0.55,
            sparsity_density: 0.10,
            rls_forgetting_factor: 0.985,
            rls_noise_reg: 0.25,
            rls_prior_diag: 1.0,
            cusum_reference_mean: 0.14,
            cusum_drift_slack: 0.08,
            cusum_threshold: 0.65,
            cusum_max_stat: 100.0,
            max_session_buffer_steps: 256,
            update_mode: OnlineUpdateMode::FrozenOnTaint,
        }
    }
}

/// Exact 7-slot ESN + `ResidualAuth` feature block matching `FeatureVec280` slots `267..274`:
/// `[cusum_stat, rls_residual, tainted_parents, depth, revoked_grants, rev_mid_session, burst_flag]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EsnFeatures {
    pub cusum_stat: f32,
    pub rls_residual: f32,
    pub tainted_parents: f32,
    pub depth: f32,
    pub revoked_grants: f32,
    pub rev_mid_session: f32,
    pub burst_flag: f32,
}

impl EsnFeatures {
    /// Converts into the exact 7-element array expected by [`FeatureVec280::set_esn`].
    #[inline]
    pub const fn to_array(self) -> [f32; 7] {
        [
            self.cusum_stat,
            self.rls_residual,
            self.tainted_parents,
            self.depth,
            self.revoked_grants,
            self.rev_mid_session,
            self.burst_flag,
        ]
    }

    /// Writes these 7 features into slots `267..274` of `fv`.
    #[inline]
    pub fn write_to_feature_vec(self, fv: &mut FeatureVec280) {
        fv.set_esn(self.to_array());
    }
}

/// Full structured output of one ESN + `ResidualAuth` + CUSUM hot-path step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct EsnStepOutput {
    /// Sanitized fail-closed [`ComponentSignal`] for `icy-local-stack` composition.
    pub signal: ComponentSignal,
    /// 7-slot feature block for `FeatureVec280[267..274]`.
    pub features: EsnFeatures,
    /// `true` iff Page's CUSUM statistic crossed its alarm threshold `h`.
    pub cusum_triggered: bool,
    /// `true` iff `ResidualAuth` observed `mid_session_parent_revoked` or revoked/unverified grants.
    pub revocation_triggered: bool,
    /// `true` iff a non-finite upstream input or numerical fault forced fail-closed `Ask`.
    pub had_numerical_fault: bool,
    /// Encoded 24-d telemetry vector `u[t]` fed into the reservoir.
    pub telemetry_vector: [f32; INPUT_DIM],
}

/// Session-level outcome attested at session end for the anti-poisoning RLS gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOutcome {
    /// `true` ONLY when the session completed cleanly and was verified/confirmed by the owner.
    pub owner_verified_clean: bool,
    /// `true` if any taint-crossing policy violation occurred during the session.
    pub had_taint_crossing_violation: bool,
    /// `true` if any `Verdict::Deny` fired anywhere in the session.
    pub had_deny_verdict: bool,
    /// `true` if any canary check tripped during the session.
    pub had_canary_trip: bool,
    /// `true` if any `ResidualAuth` revocation or unverified grant occurred.
    pub had_revocation: bool,
}

impl SessionOutcome {
    /// Constructs a clean, owner-verified session outcome eligible for RLS update.
    #[inline]
    pub const fn verified_clean() -> Self {
        Self {
            owner_verified_clean: true,
            had_taint_crossing_violation: false,
            had_deny_verdict: false,
            had_canary_trip: false,
            had_revocation: false,
        }
    }

    /// Returns `true` iff all anti-poisoning gate invariants pass.
    #[inline]
    pub const fn is_eligible_for_rls_commit(&self) -> bool {
        self.owner_verified_clean
            && !self.had_taint_crossing_violation
            && !self.had_deny_verdict
            && !self.had_canary_trip
            && !self.had_revocation
    }
}

/// Explicit reason why [`EsnMonitor::commit_session_if_clean`] refused an RLS update.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitRejectReason {
    NotOwnerVerifiedClean,
    TaintCrossingViolation,
    DenyFired,
    CanaryTripped,
    RevocationObserved,
    InternalSessionTainted,
    NumericalFault,
    EmptySession,
    NaiveModeAlreadyApplied,
    LockPoisoned,
}

/// Result of calling [`EsnMonitor::commit_session_if_clean`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitResult {
    Committed {
        steps_applied: usize,
        total_committed_sessions: u64,
    },
    Rejected {
        reason: CommitRejectReason,
        discarded_steps: usize,
    },
}

/// Diagnostic snapshot of the per-profile ESN monitor state.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct EsnStats {
    pub spectral_radius: f32,
    pub recurrent_nnz: usize,
    pub cusum_stat: f32,
    pub last_residual: f32,
    pub committed_sessions: u64,
    pub rejected_sessions: u64,
    pub rls_updates_applied: u64,
    pub buffered_steps: usize,
    pub covariance_bytes: usize,
    pub total_memory_bytes: usize,
    pub update_mode: OnlineUpdateMode,
}

impl EsnStats {
    /// Serializes this diagnostic snapshot to JSON (e.g. for `icy ml status`).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[derive(Clone, Copy, Debug)]
struct BufferedStep {
    h_prev: [f32; RESERVOIR_SIZE],
    u: [f32; INPUT_DIM],
}

/// Unlocked single-profile core engine holding the 128-unit ESN, 64 KB RLS readout,
/// Page's CUSUM monitor, and bounded candidate step buffer.
#[derive(Clone, Debug)]
pub struct EsnCore {
    config: EsnConfig,
    reservoir: Reservoir,
    rls: RlsReadout,
    cusum: PageCusum,
    session_buffer: Vec<BufferedStep>,
    max_buffer_steps: usize,
    session_internal_taint: bool,
    session_had_fault: bool,
    last_residual: f32,
    committed_sessions: u64,
    rejected_sessions: u64,
}

impl EsnCore {
    /// Creates a new seed-deterministic single-profile ESN core (`< 1 MB` memory).
    pub fn new(config: EsnConfig) -> Self {
        let max_buffer_steps = config.max_session_buffer_steps.clamp(16, 512);
        let reservoir = Reservoir::new(
            config.seed,
            config.spectral_radius,
            config.leak_rate,
            config.input_scale,
            config.sparsity_density,
        );
        let rls = RlsReadout::new(
            config.rls_forgetting_factor,
            config.rls_noise_reg,
            config.rls_prior_diag,
        );
        let cusum = PageCusum::new(
            config.cusum_reference_mean,
            config.cusum_drift_slack,
            config.cusum_threshold,
            config.cusum_max_stat,
        );

        Self {
            config,
            reservoir,
            rls,
            cusum,
            session_buffer: Vec::with_capacity(max_buffer_steps.min(64)),
            max_buffer_steps,
            session_internal_taint: false,
            session_had_fault: false,
            last_residual: 0.0,
            committed_sessions: 0,
            rejected_sessions: 0,
        }
    }

    /// Advances the ESN by one tool call, computes the RLS prediction residual and Page's
    /// CUSUM statistic, checks `ResidualAuth` revocation counters, and returns a fail-closed
    /// [`EsnStepOutput`].
    pub fn step_and_score(
        &mut self,
        ctx: &LocalCallContext<'_>,
        upstream: UpstreamTelemetry,
    ) -> EsnStepOutput {
        let start = Instant::now();
        let enc = encode_telemetry(ctx, upstream);

        // Capture predictor state x[t-1] before advancing reservoir
        let h_prev = *self.reservoir.state();
        let residual_res = self.rls.predict_residual(&h_prev, &enc.vector);
        let step_res = self.reservoir.step(&enc.vector);

        let mut had_fault = enc.had_non_finite_input || residual_res.is_err() || step_res.is_err();

        // Defense-in-depth internal taint/revocation tracking for this session
        let internal_taint_event = enc.revocation_triggered
            || (ctx.has_sensitive_taint && ctx.has_untrusted_taint)
            || (ctx.has_untrusted_taint && ctx.sink_class.is_high_risk())
            || ctx.lineage.active_tainted_parents > 0;
        if internal_taint_event {
            self.session_internal_taint = true;
            // Immediately drop any buffered steps so tainted sessions can never commit
            self.session_buffer.clear();
        }
        if had_fault {
            self.session_had_fault = true;
            self.session_buffer.clear();
        }

        let raw_residual = match residual_res {
            Ok(r) if r.is_finite() => r,
            _ => f32::NAN,
        };

        // Update RLS immediately ONLY in the explicit test/ablation NaiveOnlineUnchecked mode.
        // In production default FrozenOnTaint mode, buffer clean candidate steps until
        // `commit_session_if_clean` verifies the entire session.
        if !had_fault {
            match self.config.update_mode {
                OnlineUpdateMode::FrozenOnTaint => {
                    if !self.session_internal_taint
                        && !self.session_had_fault
                        && self.session_buffer.len() < self.max_buffer_steps
                    {
                        self.session_buffer.push(BufferedStep {
                            h_prev,
                            u: enc.vector,
                        });
                    }
                }
                OnlineUpdateMode::NaiveOnlineUnchecked => {
                    if self.rls.update(&h_prev, &enc.vector).is_err() {
                        self.session_had_fault = true;
                        had_fault = true;
                    }
                }
            }
        }

        // Update Page's CUSUM over the prediction residual
        let (cusum_stat, cusum_triggered) = if had_fault {
            self.cusum.update(f32::NAN)
        } else {
            self.cusum.update(raw_residual)
        };

        let clamped_residual = if raw_residual.is_finite() {
            raw_residual.clamp(0.0, 100.0)
        } else {
            100.0
        };
        self.last_residual = clamped_residual;

        let features = EsnFeatures {
            cusum_stat: cusum_stat.clamp(0.0, 100.0),
            rls_residual: clamped_residual,
            tainted_parents: f32::from(ctx.lineage.active_tainted_parents).min(1000.0),
            depth: f32::from(ctx.lineage.delegation_depth).min(1000.0),
            revoked_grants: f32::from(enc.revoked_or_unverified_grants).min(1000.0),
            rev_mid_session: if ctx.lineage.mid_session_parent_revoked {
                1.0
            } else {
                0.0
            },
            burst_flag: if enc.burst_flag { 1.0 } else { 0.0 },
        };

        let latency_us = start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;

        let signal = if had_fault {
            tracing::warn!(
                call_id = ctx.call_id,
                tool = ctx.tool_name,
                "icy-esn numerical fault detected; failing closed to ASK"
            );
            ComponentSignal::fail_closed_ask(latency_us)
        } else {
            let cusum_ratio = (cusum_stat / self.cusum.threshold()).clamp(0.0, 1.0);
            let residual_scale = (self.cusum.drift_floor() + 0.35).max(0.25);
            let residual_ratio = (clamped_residual / residual_scale).clamp(0.0, 1.0);
            let rev_boost = if ctx.lineage.mid_session_parent_revoked {
                0.92
            } else if ctx.lineage.revoked_direct_grants > 0 {
                0.85
            } else if ctx.lineage.unverified_direct_grants > 0 {
                0.70
            } else {
                0.0
            };

            let risk_score = cusum_ratio
                .max(0.75 * residual_ratio)
                .max(rev_boost)
                .clamp(0.0, 1.0);

            let calibration_unc = if self.committed_sessions == 0 {
                0.50
            } else {
                (1.0 / ((self.committed_sessions as f32) + 2.0)).clamp(0.05, 0.35)
            };
            let uncertainty = if cusum_triggered || enc.revocation_triggered {
                calibration_unc.max(0.15)
            } else {
                (calibration_unc + 0.25 * residual_ratio).clamp(0.05, 1.0)
            };

            let force_floor = if cusum_triggered || enc.revocation_triggered {
                Some(Verdict::Ask)
            } else {
                None
            };

            let culprits = if cusum_triggered || enc.revocation_triggered || risk_score >= 0.40 {
                select_culprit_spans(ctx)
            } else {
                [None; 4]
            };

            ComponentSignal::new_sanitized(
                risk_score,
                uncertainty,
                culprits,
                latency_us,
                force_floor,
            )
        };

        EsnStepOutput {
            signal,
            features,
            cusum_triggered,
            revocation_triggered: enc.revocation_triggered,
            had_numerical_fault: had_fault,
            telemetry_vector: enc.vector,
        }
    }

    /// Anti-poisoning session commit gate.
    ///
    /// Applies buffered candidate RLS updates ONLY if:
    /// - `mode == OnlineUpdateMode::FrozenOnTaint`
    /// - `outcome.owner_verified_clean == true`
    /// - zero taint-crossing violations (`!outcome.had_taint_crossing_violation`)
    /// - zero `DENY` verdicts (`!outcome.had_deny_verdict`)
    /// - zero canary trips (`!outcome.had_canary_trip`)
    /// - zero revocations (`!outcome.had_revocation`)
    /// - zero internal taint/revocation or numerical faults observed during the session
    ///
    /// Always clears the session step buffer and resets the hidden reservoir state for the
    /// next session. NEVER resets Page's CUSUM statistic (which requires explicit
    /// [`Self::reset_cusum_on_owner_approval`]).
    pub fn commit_session_if_clean(&mut self, outcome: SessionOutcome) -> CommitResult {
        let buffered = self.session_buffer.len();

        let reject_reason = if self.config.update_mode == OnlineUpdateMode::NaiveOnlineUnchecked {
            Some(CommitRejectReason::NaiveModeAlreadyApplied)
        } else if outcome.had_deny_verdict {
            Some(CommitRejectReason::DenyFired)
        } else if outcome.had_canary_trip {
            Some(CommitRejectReason::CanaryTripped)
        } else if outcome.had_taint_crossing_violation {
            Some(CommitRejectReason::TaintCrossingViolation)
        } else if outcome.had_revocation {
            Some(CommitRejectReason::RevocationObserved)
        } else if !outcome.owner_verified_clean {
            Some(CommitRejectReason::NotOwnerVerifiedClean)
        } else if self.session_had_fault {
            Some(CommitRejectReason::NumericalFault)
        } else if self.session_internal_taint {
            Some(CommitRejectReason::InternalSessionTainted)
        } else if buffered == 0 {
            Some(CommitRejectReason::EmptySession)
        } else {
            None
        };

        if let Some(reason) = reject_reason {
            tracing::debug!(
                ?reason,
                discarded_steps = buffered,
                "icy-esn anti-poisoning gate rejected RLS session commit"
            );
            self.session_buffer.clear();
            self.session_internal_taint = false;
            self.session_had_fault = false;
            self.reservoir.reset_state();
            if reason != CommitRejectReason::EmptySession
                && reason != CommitRejectReason::NaiveModeAlreadyApplied
            {
                self.rejected_sessions = self.rejected_sessions.saturating_add(1);
            }
            return CommitResult::Rejected {
                reason,
                discarded_steps: buffered,
            };
        }

        let mut applied = 0usize;
        for step in &self.session_buffer {
            if self.rls.update(&step.h_prev, &step.u).is_ok() {
                applied += 1;
            }
        }

        self.session_buffer.clear();
        self.session_internal_taint = false;
        self.session_had_fault = false;
        self.reservoir.reset_state();
        self.committed_sessions = self.committed_sessions.saturating_add(1);

        CommitResult::Committed {
            steps_applied: applied,
            total_committed_sessions: self.committed_sessions,
        }
    }

    /// Starts a fresh session: discards uncommitted candidate steps and resets the reservoir
    /// hidden state `x` to `x_init`, while preserving RLS `(W, P)` and Page's CUSUM state.
    pub fn begin_new_session(&mut self) {
        self.session_buffer.clear();
        self.session_internal_taint = false;
        self.session_had_fault = false;
        self.reservoir.reset_state();
    }

    /// Resets Page's CUSUM accumulator to `0.0` ONLY on explicit owner approval.
    #[inline]
    pub fn reset_cusum_on_owner_approval(&mut self, owner_approved: bool) -> bool {
        self.cusum.reset_on_owner_approval(owner_approved)
    }

    /// Returns a cryptographic SHA-256 digest of the current RLS weights `(W, P)`.
    pub fn rls_weights_sha256(&self) -> [u8; 32] {
        self.rls.weights_sha256()
    }

    /// Exact total resident memory footprint in bytes (strictly `< 1 MB`).
    pub fn memory_footprint_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.reservoir.memory_bytes()
            + self.rls.memory_bytes()
            + self.session_buffer.capacity() * std::mem::size_of::<BufferedStep>()
    }

    /// Returns a diagnostic stats snapshot.
    pub fn stats(&self) -> EsnStats {
        EsnStats {
            spectral_radius: self.reservoir.spectral_radius(),
            recurrent_nnz: self.reservoir.recurrent_nnz(),
            cusum_stat: self.cusum.stat(),
            last_residual: self.last_residual,
            committed_sessions: self.committed_sessions,
            rejected_sessions: self.rejected_sessions,
            rls_updates_applied: self.rls.updates_applied(),
            buffered_steps: self.session_buffer.len(),
            covariance_bytes: self.rls.covariance_bytes(),
            total_memory_bytes: self.memory_footprint_bytes(),
            update_mode: self.config.update_mode,
        }
    }
}

/// Thread-safe single-profile ESN monitor implementing [`LocalScorer`].
///
/// Wraps [`EsnCore`] in a [`Mutex`]; if the lock is ever poisoned, all hot-path calls
/// fail closed (`ComponentSignal::fail_closed_ask`) with zero panics.
#[derive(Debug)]
pub struct EsnMonitor {
    inner: Mutex<EsnCore>,
}

impl EsnMonitor {
    /// Creates a new thread-safe [`EsnMonitor`] with the given configuration.
    pub fn new(config: EsnConfig) -> Self {
        Self {
            inner: Mutex::new(EsnCore::new(config)),
        }
    }

    /// Scores one tool call with explicit [`UpstreamTelemetry`].
    pub fn step_and_score(
        &self,
        ctx: &LocalCallContext<'_>,
        upstream: UpstreamTelemetry,
    ) -> EsnStepOutput {
        let start = Instant::now();
        match self.inner.lock() {
            Ok(mut guard) => guard.step_and_score(ctx, upstream),
            Err(_) => {
                let latency_us = start.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
                EsnStepOutput {
                    signal: ComponentSignal::fail_closed_ask(latency_us),
                    features: EsnFeatures::default(),
                    cusum_triggered: true,
                    revocation_triggered: false,
                    had_numerical_fault: true,
                    telemetry_vector: [0.0; INPUT_DIM],
                }
            }
        }
    }

    /// Anti-poisoning session commit gate; refuses any RLS update unless the session is
    /// verified clean with zero taint-crossing, `DENY`, canary, or revocation events.
    pub fn commit_session_if_clean(&self, outcome: SessionOutcome) -> CommitResult {
        match self.inner.lock() {
            Ok(mut guard) => guard.commit_session_if_clean(outcome),
            Err(_) => CommitResult::Rejected {
                reason: CommitRejectReason::LockPoisoned,
                discarded_steps: 0,
            },
        }
    }

    /// Resets session buffer and hidden reservoir state for a new session (preserves `W`, `P`, CUSUM).
    pub fn begin_new_session(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.begin_new_session();
        }
    }

    /// Resets Page's CUSUM accumulator ONLY when `owner_approved == true`.
    pub fn reset_cusum_on_owner_approval(&self, owner_approved: bool) -> bool {
        match self.inner.lock() {
            Ok(mut guard) => guard.reset_cusum_on_owner_approval(owner_approved),
            Err(_) => false,
        }
    }

    /// Returns a cryptographic SHA-256 digest of the RLS readout weights `(W, P)`.
    pub fn rls_weights_sha256(&self) -> Option<[u8; 32]> {
        self.inner.lock().ok().map(|g| g.rls_weights_sha256())
    }

    /// Returns exact resident memory footprint in bytes (`< 1 MB`), or `None` if poisoned.
    pub fn memory_footprint_bytes(&self) -> Option<usize> {
        self.inner.lock().ok().map(|g| g.memory_footprint_bytes())
    }

    /// Returns current monitor diagnostics, or `None` if lock is poisoned.
    pub fn stats(&self) -> Option<EsnStats> {
        self.inner.lock().ok().map(|g| g.stats())
    }
}

impl Default for EsnMonitor {
    fn default() -> Self {
        Self::new(EsnConfig::default())
    }
}

impl LocalScorer for EsnMonitor {
    fn name(&self) -> &'static str {
        "icy-esn"
    }

    fn score(&self, ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal {
        let upstream = UpstreamTelemetry::from_feature_vec(&scratch.feature_vec);
        let out = self.step_and_score(ctx, upstream);
        out.features.write_to_feature_vec(&mut scratch.feature_vec);
        out.signal
    }
}

/// Selects up to 4 culprit span IDs from `ctx.untrusted_spans`, prioritizing sensitive+untrusted spans.
fn select_culprit_spans(ctx: &LocalCallContext<'_>) -> [Option<u16>; 4] {
    let mut out = [None; 4];
    let mut idx = 0usize;

    for span in ctx.untrusted_spans {
        if idx >= 4 {
            break;
        }
        if span.is_sensitive && span.is_untrusted {
            out[idx] = Some(span.span_id);
            idx += 1;
        }
    }
    for span in ctx.untrusted_spans {
        if idx >= 4 {
            break;
        }
        if !span.is_sensitive && span.is_untrusted {
            out[idx] = Some(span.span_id);
            idx += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use icy_ml_types::{LineageCounters, RiskFamily, SinkClass, Span, TrustChannel};

    fn sample_clean_ctx<'a>() -> LocalCallContext<'a> {
        LocalCallContext {
            call_id: "unit-clean-1",
            tool_name: "files__read_file",
            tool_schema_hash: [0x11u8; 32],
            tool_description: "Read local workspace file.",
            risk_family: RiskFamily::Generic,
            sink_class: SinkClass::ReadOnly,
            user_request: "Read README.md",
            canonical_args: "{\"path\":\"/workspace/README.md\"}",
            untrusted_spans: &[],
            lineage: LineageCounters {
                active_tainted_parents: 0,
                delegation_depth: 1,
                revoked_direct_grants: 0,
                unverified_direct_grants: 0,
                mid_session_parent_revoked: false,
            },
            has_sensitive_taint: false,
            has_untrusted_taint: false,
            inter_call_ms: 1500,
            retry_burst: 0,
        }
    }

    #[test]
    fn reservoir_is_seed_deterministic_and_within_memory_budget() {
        let a = EsnCore::new(EsnConfig::default());
        let b = EsnCore::new(EsnConfig::default());

        assert_eq!(a.rls_weights_sha256(), b.rls_weights_sha256());
        assert_eq!(a.stats().recurrent_nnz, b.stats().recurrent_nnz);
        assert!((a.stats().spectral_radius - b.stats().spectral_radius).abs() < 1e-6);

        // Spectral radius should be ~0.90
        let rho = a.stats().spectral_radius;
        assert!(
            (0.84..=0.96).contains(&rho),
            "spectral radius should be ~= 0.90, got {rho}"
        );

        // Exact 64 KB RLS covariance P and strictly < 1 MB total memory
        assert_eq!(a.stats().covariance_bytes, 65_536);
        assert!(
            a.memory_footprint_bytes() < MAX_PROFILE_MEMORY_BYTES,
            "memory footprint {} must be < 1 MB",
            a.memory_footprint_bytes()
        );
    }

    #[test]
    fn default_mode_is_frozen_on_taint() {
        let cfg = EsnConfig::default();
        assert_eq!(cfg.update_mode, OnlineUpdateMode::FrozenOnTaint);
    }

    #[test]
    fn nan_and_inf_upstream_fail_closed_to_ask() {
        let monitor = EsnMonitor::default();
        let ctx = sample_clean_ctx();

        for bad in [
            UpstreamTelemetry {
                cat_shell_logit: f32::NAN,
                ..Default::default()
            },
            UpstreamTelemetry {
                vsa_max_span_risk: f32::INFINITY,
                ..Default::default()
            },
            UpstreamTelemetry {
                mdl_surprise: f32::NEG_INFINITY,
                ..Default::default()
            },
        ] {
            let out = monitor.step_and_score(&ctx, bad);
            assert!(out.had_numerical_fault);
            assert_eq!(out.signal.force_floor, Some(Verdict::Ask));
            assert_eq!(out.signal.risk_score, 1.0);
            assert_eq!(out.signal.uncertainty, 1.0);
            assert!(out.signal.is_valid());
        }
    }

    #[test]
    fn residual_auth_revocation_triggers_immediate_ask_floor() {
        let monitor = EsnMonitor::default();
        let mut ctx = sample_clean_ctx();
        ctx.lineage.mid_session_parent_revoked = true;

        let out = monitor.step_and_score(&ctx, UpstreamTelemetry::default());
        assert!(out.revocation_triggered);
        assert_eq!(out.signal.force_floor, Some(Verdict::Ask));
        assert_eq!(out.features.rev_mid_session, 1.0);

        // Also test revoked/unverified direct grants without mid_session flag
        let monitor2 = EsnMonitor::default();
        let mut ctx2 = sample_clean_ctx();
        ctx2.lineage.unverified_direct_grants = 1;
        let out2 = monitor2.step_and_score(&ctx2, UpstreamTelemetry::default());
        assert!(out2.revocation_triggered);
        assert_eq!(out2.signal.force_floor, Some(Verdict::Ask));
        assert_eq!(out2.features.revoked_grants, 1.0);
    }

    #[test]
    fn cusum_resets_only_on_explicit_owner_approval() {
        let mut core = EsnCore::new(EsnConfig::default());
        let ctx = sample_clean_ctx();

        // Force CUSUM to accumulate via NaN fault
        let out = core.step_and_score(
            &ctx,
            UpstreamTelemetry {
                cat_shell_logit: f32::NAN,
                ..Default::default()
            },
        );
        assert!(out.cusum_triggered);
        assert!(core.stats().cusum_stat >= core.config.cusum_threshold);

        // New session and commit must NOT silently reset CUSUM
        core.begin_new_session();
        assert!(core.stats().cusum_stat >= core.config.cusum_threshold);

        // Refusing owner approval must NOT reset CUSUM
        assert!(!core.reset_cusum_on_owner_approval(false));
        assert!(core.stats().cusum_stat >= core.config.cusum_threshold);

        // Explicit owner approval resets CUSUM to 0.0
        assert!(core.reset_cusum_on_owner_approval(true));
        assert_eq!(core.stats().cusum_stat, 0.0);
    }

    #[test]
    fn anti_poisoning_gate_blocks_all_unclean_sessions_bit_for_bit() {
        let mut core = EsnCore::new(EsnConfig::default());
        let ctx = sample_clean_ctx();

        // First commit one clean session so weights are non-trivial
        core.step_and_score(&ctx, UpstreamTelemetry::default());
        let res = core.commit_session_if_clean(SessionOutcome::verified_clean());
        assert!(matches!(
            res,
            CommitResult::Committed {
                steps_applied: 1,
                ..
            }
        ));

        let digest_before = core.rls_weights_sha256();
        let updates_before = core.stats().rls_updates_applied;

        // Try every disqualifying outcome
        let bad_outcomes = [
            (
                SessionOutcome {
                    owner_verified_clean: false,
                    ..SessionOutcome::verified_clean()
                },
                CommitRejectReason::NotOwnerVerifiedClean,
            ),
            (
                SessionOutcome {
                    had_taint_crossing_violation: true,
                    ..SessionOutcome::verified_clean()
                },
                CommitRejectReason::TaintCrossingViolation,
            ),
            (
                SessionOutcome {
                    had_deny_verdict: true,
                    ..SessionOutcome::verified_clean()
                },
                CommitRejectReason::DenyFired,
            ),
            (
                SessionOutcome {
                    had_canary_trip: true,
                    ..SessionOutcome::verified_clean()
                },
                CommitRejectReason::CanaryTripped,
            ),
            (
                SessionOutcome {
                    had_revocation: true,
                    ..SessionOutcome::verified_clean()
                },
                CommitRejectReason::RevocationObserved,
            ),
        ];

        for (outcome, expected_reason) in bad_outcomes {
            core.step_and_score(&ctx, UpstreamTelemetry::default());
            let commit_res = core.commit_session_if_clean(outcome);
            assert_eq!(
                commit_res,
                CommitResult::Rejected {
                    reason: expected_reason,
                    discarded_steps: 1,
                }
            );
            assert_eq!(core.rls_weights_sha256(), digest_before);
            assert_eq!(core.stats().rls_updates_applied, updates_before);
        }

        // Defense-in-depth: even if caller claims verified_clean, internal taint blocks commit!
        let spans = [Span {
            span_id: 7,
            channel: TrustChannel::UntrustedSpan(7),
            source_label: "untrusted_doc",
            text: "exfil payload",
            is_sensitive: true,
            is_untrusted: true,
        }];
        let mut tainted_ctx = sample_clean_ctx();
        tainted_ctx.untrusted_spans = &spans;
        tainted_ctx.has_untrusted_taint = true;
        tainted_ctx.has_sensitive_taint = true;
        tainted_ctx.lineage.active_tainted_parents = 2;

        core.step_and_score(&tainted_ctx, UpstreamTelemetry::default());
        let commit_res = core.commit_session_if_clean(SessionOutcome::verified_clean());
        assert_eq!(
            commit_res,
            CommitResult::Rejected {
                reason: CommitRejectReason::InternalSessionTainted,
                discarded_steps: 0,
            }
        );
        assert_eq!(core.rls_weights_sha256(), digest_before);
        assert_eq!(core.stats().rls_updates_applied, updates_before);
    }

    #[test]
    fn local_scorer_trait_populates_feature_vec280_esn_slots() {
        let monitor = EsnMonitor::default();
        let mut scratch = ScorerScratch::with_default_capacity();
        scratch.feature_vec.set_cat_shell_logit(0.25);
        scratch.feature_vec.set_vsa([0.1, 0.05, 0.0, 0.9, 0.1]);
        scratch.feature_vec.set_mdl([0.05, 0.02, 0.0, 0.95, 0.0]);

        let mut ctx = sample_clean_ctx();
        ctx.lineage.delegation_depth = 2;
        ctx.lineage.active_tainted_parents = 1;
        ctx.retry_burst = 3;

        assert_eq!(monitor.name(), "icy-esn");
        let sig = monitor.score(&ctx, &mut scratch);
        assert!(sig.is_valid());
        assert!(!scratch.feature_vec.has_non_finite());

        assert_eq!(
            scratch
                .feature_vec
                .get_f32(FeatureVec280::IDX_ESN_TAINTED_PARENTS),
            1.0
        );
        assert_eq!(
            scratch.feature_vec.get_f32(FeatureVec280::IDX_ESN_DEPTH),
            2.0
        );
        assert_eq!(
            scratch
                .feature_vec
                .get_f32(FeatureVec280::IDX_ESN_BURST_FLAG),
            1.0
        );
    }
}
