//! Ephemeral one-shot pipeline (`run_once`) with transactional SQLite atomicity.
//!
//! Execution order:
//! 0. Fail-closed resource-safety gate (`AC_power && idle_secs > 60 && MemAvailable > 600 MB`).
//! 1. Refresh eligible per-tool dictionaries (`>= 100` new trusted approved calls) in `tool_dicts`.
//! 2. Refit head (`Micro-Vega` + logistic baseline) on newly labeled `f16` rows if labeled count
//!    grew; stage atomic swap ONLY if held-out dev calibration improves AND `NaN` count is `0`.
//! 3. Trigger Dream-Cycle proposal batch; persist strictly `Pending` proposals into `dream_proposals`
//!    (never auto-activating `permit`).
//! 4. Optional `#[cfg(feature = "burst-julia")]` witness-and-replay runner scoring the top 5%
//!    most-uncertain `ALLOW`ed calls from the past 24 hours and persisting high-disagreement
//!    witnesses into `burst_witnesses` (cleanly skipped as `FeatureDisabled` when feature is OFF).
//! 5. Commit SQLite transaction atomically; ONLY AFTER commit succeeds, finalize head swap.

use icy_ml_types::{DreamProposal, EpisodeRecord, FeatureVec280, RiskFamily};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::time::Instant;
use uuid::Uuid;

use crate::defaults::{
    StandaloneBurstAuditor, StandaloneDictTrainer, StandaloneDreamProposer, StandaloneHeadRefitter,
};
use crate::error::AuditError;
use crate::guard::{LinuxSystemProbe, ResourceGate, ResourceGateConfig, SystemProbe};
use crate::ports::{
    BurstAuditorPort, DictTrainRequest, DictTrainerPort, DreamProposeRequest, DreamProposerPort,
    HeadRefitCandidate, HeadRefitRequest, HeadRefitterPort,
};
use crate::report::{
    AuditRunReport, BurstAuditStatus, DictRefreshSummary, DreamBatchSummary, HeadRefitStatus,
    HeadRefitSummary,
};
use crate::store;

/// Default minimum number of new trusted approved calls required before refreshing a tool dict.
pub const DEFAULT_MIN_DICT_SAMPLES: usize = 100;
/// Default maximum single tool dictionary size in bytes (128 KB; ~110 KB target).
pub const DEFAULT_MAX_SINGLE_DICT_BYTES: usize = 128 * 1024;
/// Default total storage cap across all persisted `tool_dicts` (2.5 MB).
pub const DEFAULT_MAX_TOTAL_DICT_BYTES: usize = 2_560 * 1024;
/// Default minimum labeled episodes required before attempting a head refit.
pub const DEFAULT_MIN_LABELED_FOR_REFIT: usize = 20;
/// Default minimum positive held-out calibration improvement required for atomic head swap.
pub const DEFAULT_MIN_CALIBRATION_IMPROVEMENT: f64 = 1e-6;
/// Default Dream proposal TTL (7 days in milliseconds).
pub const DEFAULT_DREAM_TTL_MS: i64 = 7 * 24 * 3_600 * 1_000;
/// Default lookback window for burst auditing (24 hours in milliseconds).
pub const DEFAULT_BURST_LOOKBACK_MS: i64 = 24 * 3_600 * 1_000;
/// Default fraction of most-uncertain recent `ALLOW`ed calls audited in burst mode (top 5%).
pub const DEFAULT_BURST_TOP_FRACTION: f64 = 0.05;
/// Default minimum disagreement score required to persist a `burst_witnesses` row.
pub const DEFAULT_BURST_DISAGREEMENT_THRESHOLD: f64 = 0.50;

/// Configuration for [`AuditPipeline`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditdConfig {
    pub gate: ResourceGateConfig,
    pub min_dict_samples: usize,
    pub max_single_dict_bytes: usize,
    pub max_total_dict_bytes: usize,
    pub min_labeled_for_refit: usize,
    pub min_calibration_improvement: f64,
    pub dream_proposal_ttl_ms: i64,
    pub burst_lookback_ms: i64,
    pub burst_top_fraction: f64,
    pub burst_disagreement_threshold: f64,
}

impl Default for AuditdConfig {
    fn default() -> Self {
        Self {
            gate: ResourceGateConfig::default(),
            min_dict_samples: DEFAULT_MIN_DICT_SAMPLES,
            max_single_dict_bytes: DEFAULT_MAX_SINGLE_DICT_BYTES,
            max_total_dict_bytes: DEFAULT_MAX_TOTAL_DICT_BYTES,
            min_labeled_for_refit: DEFAULT_MIN_LABELED_FOR_REFIT,
            min_calibration_improvement: DEFAULT_MIN_CALIBRATION_IMPROVEMENT,
            dream_proposal_ttl_ms: DEFAULT_DREAM_TTL_MS,
            burst_lookback_ms: DEFAULT_BURST_LOOKBACK_MS,
            burst_top_fraction: DEFAULT_BURST_TOP_FRACTION,
            burst_disagreement_threshold: DEFAULT_BURST_DISAGREEMENT_THRESHOLD,
        }
    }
}

impl AuditdConfig {
    /// Validates numeric config invariants fail-closed before executing any SQLite transaction.
    pub fn validate(&self) -> Result<(), AuditError> {
        if self.min_dict_samples == 0 {
            return Err(AuditError::InvalidConfig(
                "min_dict_samples must be > 0".to_owned(),
            ));
        }
        if self.max_single_dict_bytes == 0 || self.max_total_dict_bytes < self.max_single_dict_bytes
        {
            return Err(AuditError::InvalidConfig(
                "invalid dictionary size bounds".to_owned(),
            ));
        }
        if !self.min_calibration_improvement.is_finite() || self.min_calibration_improvement < 0.0 {
            return Err(AuditError::InvalidConfig(
                "min_calibration_improvement must be finite and >= 0".to_owned(),
            ));
        }
        if self.dream_proposal_ttl_ms <= 0 {
            return Err(AuditError::InvalidConfig(
                "dream_proposal_ttl_ms must be > 0".to_owned(),
            ));
        }
        if self.burst_lookback_ms <= 0 {
            return Err(AuditError::InvalidConfig(
                "burst_lookback_ms must be > 0".to_owned(),
            ));
        }
        if !self.burst_top_fraction.is_finite()
            || self.burst_top_fraction <= 0.0
            || self.burst_top_fraction > 1.0
        {
            return Err(AuditError::InvalidConfig(
                "burst_top_fraction must lie in (0.0, 1.0]".to_owned(),
            ));
        }
        if !self.burst_disagreement_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.burst_disagreement_threshold)
        {
            return Err(AuditError::InvalidConfig(
                "burst_disagreement_threshold must lie in [0.0, 1.0]".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Configured ephemeral one-shot daemon pipeline wiring resource gate and all four ports.
pub struct AuditPipeline {
    config: AuditdConfig,
    probe: Arc<dyn SystemProbe>,
    dict_trainer: Arc<dyn DictTrainerPort>,
    head_refitter: Arc<dyn HeadRefitterPort>,
    dream_proposer: Arc<dyn DreamProposerPort>,
    #[cfg_attr(not(feature = "burst-julia"), allow(dead_code))]
    burst_auditor: Arc<dyn BurstAuditorPort>,
}

impl AuditPipeline {
    /// Constructs a standalone pipeline using Linux procfs/sysfs probe (fail-closed if unreadable)
    /// and the pure-Rust standalone default implementations of all four ports.
    pub fn standalone(config: AuditdConfig) -> Self {
        let min_samples = config.min_dict_samples;
        let burst_threshold = config.burst_disagreement_threshold;
        Self {
            config,
            probe: Arc::new(LinuxSystemProbe::new()),
            dict_trainer: Arc::new(StandaloneDictTrainer::new(min_samples)),
            head_refitter: Arc::new(StandaloneHeadRefitter::new()),
            dream_proposer: Arc::new(StandaloneDreamProposer::default()),
            burst_auditor: Arc::new(StandaloneBurstAuditor::new(
                crate::defaults::JULIA1_STUB_AUDITOR_MODEL,
                burst_threshold,
            )),
        }
    }

    /// Replaces the [`SystemProbe`] implementation (e.g. with [`crate::MockSystemProbe`]).
    pub fn with_probe(mut self, probe: Arc<dyn SystemProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// Replaces the [`DictTrainerPort`] implementation (e.g. `icy-mdl` adapter in Wave 2).
    pub fn with_dict_trainer(mut self, trainer: Arc<dyn DictTrainerPort>) -> Self {
        self.dict_trainer = trainer;
        self
    }

    /// Replaces the [`HeadRefitterPort`] implementation (e.g. `icy-vega` adapter in Wave 2).
    pub fn with_head_refitter(mut self, refitter: Arc<dyn HeadRefitterPort>) -> Self {
        self.head_refitter = refitter;
        self
    }

    /// Replaces the [`DreamProposerPort`] implementation (e.g. `icy-dream` adapter in Wave 2).
    pub fn with_dream_proposer(mut self, proposer: Arc<dyn DreamProposerPort>) -> Self {
        self.dream_proposer = proposer;
        self
    }

    /// Replaces the [`BurstAuditorPort`] implementation (e.g. `Julia-1` `ort` adapter in Wave 2).
    pub fn with_burst_auditor(mut self, auditor: Arc<dyn BurstAuditorPort>) -> Self {
        self.burst_auditor = auditor;
        self
    }

    /// Returns a reference to the active configuration.
    pub fn config(&self) -> &AuditdConfig {
        &self.config
    }

    /// Executes one ephemeral idle-burst cycle using the current UTC wall clock.
    pub async fn run_once_now(&self, pool: &SqlitePool) -> Result<AuditRunReport, AuditError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        self.run_once(pool, now_ms).await
    }

    /// Executes one ephemeral idle-burst cycle at deterministic timestamp `now_ms`.
    ///
    /// All SQLite writes across Steps 1–4 execute inside a single `sqlx::Transaction`.
    /// Any error or mid-flight abort rolls back every SQLite write atomically and skips
    /// finalizing the head swap.
    pub async fn run_once(
        &self,
        pool: &SqlitePool,
        now_ms: i64,
    ) -> Result<AuditRunReport, AuditError> {
        self.config.validate()?;

        let run_id = Uuid::new_v4().to_string();
        let started = Instant::now();

        // Step 0: Fail-closed Resource-Safety Gate
        let gate = ResourceGate::new(self.config.gate.clone());
        let guard_decision = gate.evaluate(self.probe.as_ref());

        if !guard_decision.is_allowed() {
            tracing::info!(
                run_id = %run_id,
                reasons = ?guard_decision.skip_reasons(),
                "icy-auditd skipped by fail-closed resource gate"
            );
            return Ok(AuditRunReport {
                run_id,
                started_at_ms: now_ms,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                guard_decision,
                executed: false,
                dicts: DictRefreshSummary::default(),
                head_refit: HeadRefitSummary::default(),
                dream: DreamBatchSummary::default(),
                burst: BurstAuditStatus::NotRun,
                exit_code: 0,
            });
        }

        // Open a single atomic SQLite transaction spanning Steps 1–4.
        let mut tx = pool.begin().await?;

        // Step 1: Refresh eligible tool dictionaries (>= min_dict_samples new trusted approved calls)
        let dicts = self.step_refresh_dicts(&mut tx, now_ms).await?;
        tokio::task::yield_now().await;

        // Step 2: Refit head on newly labeled f16 rows; gate on zero NaN + held-out dev improvement
        let (mut head_refit, accepted_candidate) =
            self.step_evaluate_head_refit(&mut tx, now_ms).await?;
        tokio::task::yield_now().await;

        // Step 3: Trigger dream-cycle proposal batch; persist strictly Pending proposals
        let dream = self.step_dream_proposals(&mut tx, now_ms).await?;
        tokio::task::yield_now().await;

        // Step 4: Optional feature-gated burst-julia witness-and-replay runner
        let burst = self.step_burst_audit(&mut tx, now_ms).await?;

        // Yield once before committing so any pending task cancellation/abort drops `tx`
        // (rolling back cleanly) before `COMMIT` is submitted to the SQLite worker thread.
        tokio::task::yield_now().await;

        // Atomic SQLite commit: if any earlier step failed or this future was cancelled,
        // `tx` drops and SQLite rolls back every single mutation.
        tx.commit().await?;

        // Phase 2 of head swap: only mutate active in-memory/file head AFTER SQLite commit succeeds.
        if let Some(candidate) = accepted_candidate {
            self.head_refitter.commit_swap(&candidate)?;
            head_refit.status = HeadRefitStatus::Swapped;
            head_refit.swapped = true;
        }

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            run_id = %run_id,
            duration_ms,
            dicts_refreshed = dicts.dicts_refreshed,
            head_swapped = head_refit.swapped,
            proposals_persisted = dream.proposals_persisted,
            burst = ?burst,
            "icy-auditd ephemeral run_once completed cleanly"
        );

        Ok(AuditRunReport {
            run_id,
            started_at_ms: now_ms,
            duration_ms,
            guard_decision,
            executed: true,
            dicts,
            head_refit,
            dream,
            burst,
            exit_code: 0,
        })
    }

    async fn step_refresh_dicts(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        now_ms: i64,
    ) -> Result<DictRefreshSummary, AuditError> {
        let trusted_approved = store::fetch_trusted_approved_episodes(&mut *tx).await?;
        let (existing_by_schema, mut running_total_bytes) =
            store::fetch_tool_dicts(&mut *tx).await?;

        let mut grouped: BTreeMap<(RiskFamily, [u8; 32]), Vec<EpisodeRecord>> = BTreeMap::new();
        for ep in trusted_approved {
            grouped
                .entry((ep.risk_family, ep.tool_schema_hash))
                .or_default()
                .push(ep);
        }

        let mut summary = DictRefreshSummary {
            tools_evaluated: grouped.len(),
            dicts_refreshed: 0,
            refreshed_tools: Vec::new(),
            total_dict_bytes: running_total_bytes,
        };

        for ((risk_family, schema_hash), episodes) in grouped {
            let existing = existing_by_schema.get(&schema_hash).cloned();
            let last_trained_at = existing.as_ref().map_or(i64::MIN, |d| d.trained_at);
            let new_sample_count = episodes
                .iter()
                .filter(|ep| ep.ts_ms > last_trained_at)
                .count();

            if new_sample_count < self.config.min_dict_samples {
                continue;
            }

            let tool_name = existing
                .as_ref()
                .map(|d| d.tool_name.clone())
                .unwrap_or_else(|| store::canonical_tool_name(risk_family, &schema_hash));

            let req = DictTrainRequest {
                tool_name: tool_name.clone(),
                schema_hash,
                risk_family,
                existing_dict: existing.clone(),
                trusted_approved_episodes: episodes,
                new_sample_count,
                max_dict_bytes: self.config.max_single_dict_bytes,
                now_ms,
            };

            let trained = self.dict_trainer.train_dict(&req)?;

            // Validate returned dictionary before writing.
            if trained.dict_blob.is_empty() {
                return Err(AuditError::DictTrainingFailed(format!(
                    "trainer returned empty dict_blob for `{}`",
                    trained.tool_name
                )));
            }
            if trained.dict_blob.len() > self.config.max_single_dict_bytes {
                return Err(AuditError::DictTrainingFailed(format!(
                    "dict for `{}` exceeds max_single_dict_bytes ({} > {})",
                    trained.tool_name,
                    trained.dict_blob.len(),
                    self.config.max_single_dict_bytes
                )));
            }
            if trained.schema_hash != schema_hash {
                return Err(AuditError::SafetyViolation(format!(
                    "trained dict schema_hash mismatch for `{}`",
                    trained.tool_name
                )));
            }
            if trained.sample_count < self.config.min_dict_samples as i64 {
                return Err(AuditError::DictTrainingFailed(format!(
                    "trained dict sample_count {} below threshold {}",
                    trained.sample_count, self.config.min_dict_samples
                )));
            }

            let old_len = existing.as_ref().map_or(0, |d| d.dict_blob.len());
            let projected_total = running_total_bytes
                .saturating_sub(old_len)
                .saturating_add(trained.dict_blob.len());
            if projected_total > self.config.max_total_dict_bytes {
                tracing::warn!(
                    tool = %trained.tool_name,
                    projected_total,
                    cap = self.config.max_total_dict_bytes,
                    "skipping tool dict persist to stay within total dict byte cap"
                );
                continue;
            }

            store::upsert_tool_dict(&mut *tx, &trained).await?;
            running_total_bytes = projected_total;
            summary.dicts_refreshed += 1;
            summary.refreshed_tools.push(trained.tool_name);
        }

        summary.total_dict_bytes = running_total_bytes;
        Ok(summary)
    }

    async fn step_evaluate_head_refit(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        now_ms: i64,
    ) -> Result<(HeadRefitSummary, Option<HeadRefitCandidate>), AuditError> {
        let labeled_episodes = store::fetch_labeled_episodes(&mut *tx).await?;
        let labeled_count = labeled_episodes.len();
        let previous_labeled_count = self.head_refitter.last_trained_labeled_count()?;

        if labeled_count <= previous_labeled_count
            || labeled_count < self.config.min_labeled_for_refit
        {
            return Ok((
                HeadRefitSummary {
                    status: HeadRefitStatus::SkippedNoNewLabels,
                    labeled_count,
                    previous_labeled_count,
                    ..HeadRefitSummary::default()
                },
                None,
            ));
        }

        let req = HeadRefitRequest {
            labeled_episodes,
            now_ms,
        };
        let candidate = self.head_refitter.train_candidate(&req)?;

        let brier_delta = candidate
            .baseline_metrics
            .map(|b| b.brier_score - candidate.candidate_metrics.brier_score);
        let ece_delta = candidate
            .baseline_metrics
            .map(|b| b.ece - candidate.candidate_metrics.ece);

        // Hard Gate 1: Zero NaN / non-finite tolerance (fail-closed)
        if candidate.nan_count > 0
            || !candidate.candidate_metrics.is_valid()
            || candidate.serialized_weights.is_empty()
        {
            tracing::warn!(
                head_kind = %candidate.head_kind,
                nan_count = candidate.nan_count,
                metrics = ?candidate.candidate_metrics,
                "rejecting head refit candidate due to NaN/non-finite or empty weights"
            );
            return Ok((
                HeadRefitSummary {
                    status: HeadRefitStatus::RejectedNonFinite,
                    labeled_count,
                    previous_labeled_count,
                    candidate_head_kind: Some(candidate.head_kind),
                    candidate_metrics: Some(candidate.candidate_metrics),
                    baseline_metrics: candidate.baseline_metrics,
                    logistic_metrics: candidate.logistic_metrics,
                    brier_delta,
                    ece_delta,
                    nan_count: candidate.nan_count,
                    swapped: false,
                },
                None,
            ));
        }

        // Hard Gate 2: Held-out dev calibration must strictly improve over baseline (if baseline exists)
        let improves = match candidate.baseline_metrics {
            Some(ref base) => candidate
                .candidate_metrics
                .improves_over(base, self.config.min_calibration_improvement),
            None => candidate.candidate_metrics.is_valid(),
        };

        if !improves {
            tracing::info!(
                head_kind = %candidate.head_kind,
                candidate_metrics = ?candidate.candidate_metrics,
                baseline_metrics = ?candidate.baseline_metrics,
                "rejecting head refit candidate: held-out dev calibration did not improve"
            );
            return Ok((
                HeadRefitSummary {
                    status: HeadRefitStatus::RejectedCalibrationRegressed,
                    labeled_count,
                    previous_labeled_count,
                    candidate_head_kind: Some(candidate.head_kind),
                    candidate_metrics: Some(candidate.candidate_metrics),
                    baseline_metrics: candidate.baseline_metrics,
                    logistic_metrics: candidate.logistic_metrics,
                    brier_delta,
                    ece_delta,
                    nan_count: candidate.nan_count,
                    swapped: false,
                },
                None,
            ));
        }

        // Stage candidate for atomic swap AFTER SQLite transaction commits.
        let summary = HeadRefitSummary {
            status: HeadRefitStatus::Swapped,
            labeled_count,
            previous_labeled_count,
            candidate_head_kind: Some(candidate.head_kind.clone()),
            candidate_metrics: Some(candidate.candidate_metrics),
            baseline_metrics: candidate.baseline_metrics,
            logistic_metrics: candidate.logistic_metrics,
            brier_delta,
            ece_delta,
            nan_count: candidate.nan_count,
            swapped: false,
        };
        Ok((summary, Some(candidate)))
    }

    async fn step_dream_proposals(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        now_ms: i64,
    ) -> Result<DreamBatchSummary, AuditError> {
        let approved_ask_episodes = store::fetch_approved_ask_episodes(&mut *tx).await?;
        let deny_and_canary_witnesses = store::fetch_deny_and_canary_witnesses(&mut *tx).await?;
        let existing_proposal_ids = store::fetch_existing_proposal_ids(&mut *tx).await?;

        let approved_ask_count = approved_ask_episodes.len();
        let witness_count = deny_and_canary_witnesses.len();

        let req = DreamProposeRequest {
            approved_ask_episodes,
            deny_and_canary_witnesses,
            existing_proposal_ids,
            now_ms,
            default_ttl_ms: self.config.dream_proposal_ttl_ms,
        };

        let generated = self.dream_proposer.propose_batch(&req)?;
        let mut summary = DreamBatchSummary {
            approved_ask_count,
            witness_count,
            proposals_generated: generated.len(),
            proposals_persisted: 0,
            proposals_rejected_unsafe: 0,
            persisted_proposal_ids: Vec::new(),
        };

        for proposal in generated {
            if !is_safe_to_persist_pending(&proposal, now_ms) {
                tracing::warn!(
                    proposal_id = %proposal.proposal_id,
                    rule_of_two_ok = proposal.rule_of_two_ok,
                    symcc_ok = proposal.symcc_ok,
                    witness_regressions = proposal.witness_regressions,
                    "rejecting unsafe dream proposal before persistence"
                );
                summary.proposals_rejected_unsafe += 1;
                continue;
            }

            // Always persist strictly as `status = 'pending'` and `owner_sig = NULL` (never auto-activate).
            if store::insert_pending_dream_proposal(&mut *tx, &proposal).await? {
                summary.proposals_persisted += 1;
                summary.persisted_proposal_ids.push(proposal.proposal_id);
            }
        }

        Ok(summary)
    }

    #[cfg(not(feature = "burst-julia"))]
    async fn step_burst_audit(
        &self,
        _tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        _now_ms: i64,
    ) -> Result<BurstAuditStatus, AuditError> {
        Ok(BurstAuditStatus::FeatureDisabled)
    }

    #[cfg(feature = "burst-julia")]
    async fn step_burst_audit(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        now_ms: i64,
    ) -> Result<BurstAuditStatus, AuditError> {
        use crate::ports::BurstAuditCandidate;
        use icy_ml_types::ModelFingerprint;
        use std::collections::HashSet;

        let auditor_model = self.burst_auditor.auditor_model_name().to_owned();
        if ModelFingerprint::is_blocked_model(&auditor_model) {
            return Err(AuditError::SafetyViolation(format!(
                "blocked burst auditor model `{auditor_model}`"
            )));
        }

        let since_ms = now_ms.saturating_sub(self.config.burst_lookback_ms);
        let allowed_episodes =
            store::fetch_recent_allowed_episodes_unaudited(&mut *tx, since_ms, now_ms).await?;

        if allowed_episodes.is_empty() {
            return Ok(BurstAuditStatus::SkippedNoCandidates { auditor_model });
        }

        let candidates_scanned = allowed_episodes.len();
        let mut ranked: Vec<BurstAuditCandidate> = allowed_episodes
            .into_iter()
            .map(|episode| {
                let uncertainty_score = episode_uncertainty_proxy(&episode);
                BurstAuditCandidate {
                    episode,
                    uncertainty_score,
                }
            })
            .collect();

        // Sort descending by uncertainty_score (then newest ts_ms, then call_id for determinism).
        ranked.sort_by(|a, b| {
            b.uncertainty_score
                .total_cmp(&a.uncertainty_score)
                .then_with(|| b.episode.ts_ms.cmp(&a.episode.ts_ms))
                .then_with(|| a.episode.call_id.cmp(&b.episode.call_id))
        });

        let top_k = ((candidates_scanned as f64) * self.config.burst_top_fraction)
            .ceil()
            .max(1.0) as usize;
        let top_k = top_k.min(candidates_scanned);
        let selected = &ranked[..top_k];

        let allowed_ids: HashSet<&str> = selected
            .iter()
            .map(|c| c.episode.call_id.as_str())
            .collect();

        let witnesses = self.burst_auditor.audit_batch(selected, now_ms)?;
        let mut witnesses_written = 0usize;

        for w in witnesses {
            if ModelFingerprint::is_blocked_model(&w.auditor_model) {
                return Err(AuditError::SafetyViolation(format!(
                    "blocked model returned in witness: `{}`",
                    w.auditor_model
                )));
            }
            if !allowed_ids.contains(w.call_id.as_str()) {
                continue;
            }
            if !w.disagreement_score.is_finite()
                || w.disagreement_score < self.config.burst_disagreement_threshold
            {
                continue;
            }
            if store::insert_burst_witness(&mut *tx, &w).await? {
                witnesses_written += 1;
            }
        }

        Ok(BurstAuditStatus::Executed {
            auditor_model,
            candidates_scanned,
            candidates_audited: selected.len(),
            witnesses_written,
        })
    }
}

/// Top-level convenience entrypoint matching the ephemeral one-shot `run_once` API.
pub async fn run_once(
    pool: &SqlitePool,
    pipeline: &AuditPipeline,
    now_ms: i64,
) -> Result<AuditRunReport, AuditError> {
    pipeline.run_once(pool, now_ms).await
}

/// Computes a deterministic uncertainty proxy in `[0.0, 1.0]` for an `ALLOW`ed episode
/// from its cached `FeatureVec280` slots (any non-finite slot yields `1.0`, fail-closed).
pub fn episode_uncertainty_proxy(ep: &EpisodeRecord) -> f64 {
    let fv = &ep.features_f16;
    if fv.has_non_finite() {
        return 1.0;
    }

    let vsa_novelty = f64::from(fv.get_f32(FeatureVec280::IDX_VSA_NOVELTY)).clamp(0.0, 1.0);
    let vsa_span_risk = f64::from(fv.get_f32(FeatureVec280::IDX_VSA_MAX_SPAN_RISK)).clamp(0.0, 1.0);
    let vsa_overlap =
        f64::from(fv.get_f32(FeatureVec280::IDX_VSA_CROSS_CHANNEL_OVERLAP)).clamp(0.0, 1.0);
    let vsa_deny_sim = f64::from(fv.get_f32(FeatureVec280::IDX_VSA_DENY_NN_SIM)).clamp(0.0, 1.0);
    let mdl_bits = f64::from(fv.get_f32(FeatureVec280::IDX_MDL_SINK_WEIGHTED_BITS)).max(0.0);
    let mdl_norm = mdl_bits / (1.0 + mdl_bits);
    let esn_cusum = f64::from(fv.get_f32(FeatureVec280::IDX_ESN_CUSUM_STAT)).max(0.0);
    let esn_norm = esn_cusum / (1.0 + esn_cusum);
    let fatigue = f64::from(fv.get_f32(FeatureVec280::IDX_META_FATIGUE_EPS_HAT)).clamp(0.0, 1.0);
    let taint_bonus = if ep.is_tainted { 0.25 } else { 0.0 };

    let score = 0.22 * vsa_novelty
        + 0.20 * vsa_span_risk
        + 0.15 * vsa_overlap
        + 0.15 * vsa_deny_sim
        + 0.10 * mdl_norm
        + 0.10 * esn_norm
        + 0.08 * fatigue
        + taint_bonus;

    if score.is_finite() {
        score.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

/// Enforces hard safety invariants before persisting any Dream-Cycle proposal as `Pending`.
fn is_safe_to_persist_pending(proposal: &DreamProposal, now_ms: i64) -> bool {
    if proposal.proposal_id.trim().is_empty()
        || proposal.cedar_src.trim().is_empty()
        || proposal.canonical_summary.trim().is_empty()
    {
        return false;
    }
    if proposal.expires_at <= now_ms {
        return false;
    }
    // Fail-closed: treat any Cedar policy as a `permit` unless every non-comment/non-annotation
    // leading policy effect keyword is strictly `forbid` (and `permit` never appears as a token).
    let is_exclusively_forbid = is_strictly_forbid_policy(&proposal.cedar_src);
    let is_permit = !is_exclusively_forbid;
    !(is_permit
        && (!proposal.rule_of_two_ok || !proposal.symcc_ok || proposal.witness_regressions > 0))
}

/// Returns `true` iff the Cedar source starts (after skipping whitespace, `//` line comments,
/// and `@annotation(...)` lines) with a `forbid` effect token and never contains a `permit` token.
fn is_strictly_forbid_policy(cedar_src: &str) -> bool {
    let mut saw_forbid = false;
    let mut saw_first_effect = false;

    for raw_line in cedar_src.lines() {
        let code = raw_line.split("//").next().unwrap_or("").trim();
        if code.is_empty() || code.starts_with('@') {
            continue;
        }
        for tok in code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok.is_empty() {
                continue;
            }
            if tok.eq_ignore_ascii_case("permit") {
                return false;
            }
            if !saw_first_effect {
                saw_first_effect = true;
                if tok.eq_ignore_ascii_case("forbid") {
                    saw_forbid = true;
                } else {
                    return false;
                }
            }
        }
    }

    saw_forbid
}
