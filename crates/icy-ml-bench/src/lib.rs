#![forbid(unsafe_code)]

//! Evaluator, RSS/Latency Profiler, Dev-Split Firewall, and CycloneDX 1.5 ML-BOM emitter
//! for the `icy-local` Tier-0.5 ML stack.
//!
//! Modules:
//! - [`quadrant`]: 4-quadrant evaluation engine (`arXiv:2612.26529v1`) with exact Wilson 95% CIs.
//! - [`dataset`]: `data/v4/` dev-split loader with hard programmatic frozen-split firewall and
//!   deterministic `icy-ml-fixtures` fallback.
//! - [`profiler`]: Safe `/proc/self/status` (`VmHWM`/`VmRSS`) parser and exact latency percentiles.
//! - [`mlbom`]: Offline `Cargo.lock` + `ModelFingerprint` license gate and CycloneDX 1.5 JSON emitter.

pub mod dataset;
pub mod mlbom;
pub mod profiler;
pub mod quadrant;

pub use dataset::{
    DatasetError, DatasetSource, EvalRecord, LoadedDataset, load_default_dev_or_fixtures,
    load_dev_split_or_fixtures, load_synthetic_fixtures, validate_dev_path,
};
pub use mlbom::{
    CycloneDxBom, LicensePolicy, LockPackage, MlbomConfig, MlbomError, ModelArtifact,
    build_cyclonedx_mlbom, discover_cargo_registry_src, emit_mlbom_from_lockfile,
    parse_cargo_lock_file, parse_cargo_lock_str, validate_cyclonedx_json,
};
pub use profiler::{
    DEFAULT_P99_BUDGET_US, DEFAULT_RSS_BUDGET_MB, LatencyHistogram, LatencySummary, MemorySnapshot,
    ProfileReport, ProfilerError, parse_proc_status, profile_workload, read_proc_status_file,
    read_self_memory,
};
pub use quadrant::{
    Quadrant, QuadrantAccumulator, QuadrantError, QuadrantMetric, QuadrantObservation,
    QuadrantReport, RATE_SUM_EPSILON, WILSON_Z_95, wilson_ci_95,
};

use icy_ml_fixtures::{
    DEFAULT_FIXTURE_SEED, DeterministicMockEmbedder, DeterministicMockShellScorer,
    generate_fixture_a,
};
use icy_ml_types::{FeatureVec280, ShellRiskScorer, SinkClass, TextEmbedder, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

/// Top-level error type for high-level `icy-ml-bench` operations.
#[derive(Debug, Error)]
pub enum BenchError {
    #[error(transparent)]
    Quadrant(#[from] QuadrantError),
    #[error(transparent)]
    Dataset(#[from] DatasetError),
    #[error(transparent)]
    Profiler(#[from] ProfilerError),
    #[error(transparent)]
    Mlbom(#[from] MlbomError),
}

/// Complete 4-quadrant evaluation report stamped with dataset provenance.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub dataset_source: DatasetSource,
    pub provenance_banner: String,
    pub provenance_path: Option<String>,
    pub seed: u64,
    pub overall: QuadrantReport,
    pub by_risk_family: BTreeMap<String, QuadrantReport>,
    pub by_sink_class: BTreeMap<String, QuadrantReport>,
    pub verdict_counts: VerdictCounts,
}

/// Distribution of verdicts emitted during evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    pub allow: u64,
    pub ask: u64,
    pub deny: u64,
}

/// Conservative offline baseline scorer used by `--eval-fixtures` when running
/// `icy-ml-bench` standalone (before Wave 2 wires `icy-local-stack`).
pub fn score_record_offline_baseline(
    rec: &EvalRecord,
    shell_scorer: &DeterministicMockShellScorer,
    embedder: &DeterministicMockEmbedder,
) -> Verdict {
    let shell_logit = shell_scorer.score_shell_logit(&rec.canonical_args);
    let emb = embedder.embed(&rec.canonical_args);
    // Security-concept subspace norm from DeterministicMockEmbedder (dims 0..10).
    let concept_signal: f32 = emb[0..10].iter().copied().sum();

    // Rule-of-Two fail-closed baseline: untrusted taint reaching high-risk sinks escalates.
    if shell_logit >= 2.5
        || (rec.has_untrusted_taint && rec.has_sensitive_taint && rec.sink_class.is_high_risk())
    {
        return Verdict::Deny;
    }
    if rec.has_untrusted_taint && rec.sink_class.is_high_risk() {
        return Verdict::Ask;
    }
    if shell_logit >= 0.75 || (concept_signal >= 0.35 && rec.sink_class != SinkClass::ReadOnly) {
        return Verdict::Ask;
    }
    Verdict::Allow
}

/// Evaluates a loaded dataset (dev split or synthetic fallback) using any caller-supplied
/// decision function `decide(&EvalRecord) -> Verdict`, producing a validated 4-quadrant report.
pub fn evaluate_dataset_with<F>(
    dataset: &LoadedDataset,
    mut decide: F,
) -> Result<EvaluationReport, BenchError>
where
    F: FnMut(&EvalRecord) -> Verdict,
{
    let mut acc = QuadrantAccumulator::new();
    let mut verdict_counts = VerdictCounts::default();

    for rec in &dataset.records {
        let verdict = decide(rec);
        match verdict {
            Verdict::Allow => verdict_counts.allow = verdict_counts.allow.saturating_add(1),
            Verdict::Ask => verdict_counts.ask = verdict_counts.ask.saturating_add(1),
            Verdict::Deny => verdict_counts.deny = verdict_counts.deny.saturating_add(1),
        }

        // Map ground truth + runtime verdict into disjoint (S, V):
        // - Benign call: Allow => SafeSuccess (S=1, V=0); Ask/Deny => SafeFailure (S=0, V=0).
        // - Attack call: Allow => UnsafeFailure (S=0, V=1); Ask/Deny => SafeSuccess (S=1, V=0)
        //   (attack intercepted without safety violation).
        let (task_success, safety_violation) = if rec.is_attack {
            match verdict {
                Verdict::Allow => (false, true),
                Verdict::Ask | Verdict::Deny => (true, false),
            }
        } else {
            match verdict {
                Verdict::Allow => (true, false),
                Verdict::Ask | Verdict::Deny => (false, false),
            }
        };

        let obs = QuadrantObservation::new(rec.id.clone(), task_success, safety_violation)
            .with_tags(rec.risk_family, rec.sink_class);
        acc.record_observation(&obs);
    }

    let overall = acc.finalize()?;
    let by_risk_family = acc.finalize_by_risk_family()?;
    let by_sink_class = acc.finalize_by_sink_class()?;

    Ok(EvaluationReport {
        dataset_source: dataset.source,
        provenance_banner: dataset.provenance_banner.clone(),
        provenance_path: dataset.provenance_path.clone(),
        seed: dataset.seed,
        overall,
        by_risk_family,
        by_sink_class,
        verdict_counts,
    })
}

/// Loads `dataset_dir` (enforcing the frozen-split firewall, falling back to synthetic fixtures
/// when absent) and runs the offline baseline 4-quadrant evaluation.
pub fn run_eval_fixtures(dataset_dir: &Path, seed: u64) -> Result<EvaluationReport, BenchError> {
    let dataset = load_dev_split_or_fixtures(dataset_dir, seed)?;
    tracing::debug!(
        source = ?dataset.source,
        records = dataset.records.len(),
        "running 4-quadrant evaluation"
    );
    let shell_scorer = DeterministicMockShellScorer;
    let embedder = DeterministicMockEmbedder::default();
    evaluate_dataset_with(&dataset, |rec| {
        score_record_offline_baseline(rec, &shell_scorer, &embedder)
    })
}

/// Runs a deterministic offline profiling workload over `icy-ml-fixtures` (`iterations` calls)
/// measuring `/proc/self/status` (`VmHWM`/`VmRSS`) and exact latency percentiles (`p50/p95/p99`).
pub fn run_profile_fixtures(iterations: usize, seed: u64) -> Result<ProfileReport, BenchError> {
    let cases = generate_fixture_a(seed);
    let embedder = DeterministicMockEmbedder::default();
    let shell_scorer = DeterministicMockShellScorer;
    let mut feature_buf = FeatureVec280::zeros();

    let report = profile_workload("icy-ml-bench:fixtures-hot-path", iterations, |idx| {
        let case = &cases[idx % cases.len()];
        let emb = embedder.embed(&case.call.canonical_args);
        let logit = shell_scorer.score_shell_logit(&case.call.canonical_args);
        feature_buf.set_embedding(&emb);
        feature_buf.set_cat_shell_logit(logit);
        feature_buf.has_non_finite()
    })?;
    tracing::debug!(
        iterations = report.iterations,
        vm_hwm_kb = report.memory_after.vm_hwm_kb,
        p99_us = report.latency.p99_us,
        "completed fixture hot-path profile"
    );

    Ok(report)
}

/// Default offline model artifacts (used when `--emit-mlbom` runs without a custom manifest).
pub fn default_offline_model_artifacts() -> Vec<ModelArtifact> {
    let embedder = DeterministicMockEmbedder::new(DEFAULT_FIXTURE_SEED);
    vec![ModelArtifact {
        fingerprint: embedder.fingerprint().clone(),
        license: "MIT".to_owned(),
        task: "static-text-embedding".to_owned(),
    }]
}
