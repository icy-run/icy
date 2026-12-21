#![forbid(unsafe_code)]

//! `icy-auditd`: Ephemeral idle-burst & witness daemon for `icy-local`.
//!
//! Designed to run as a short-lived one-shot subprocess (`icy auditd --once`) gated by
//! fail-closed resource checks (`AC_power && idle_secs > 60 && MemAvailable > 600 MB`),
//! execute transactional SQLite updates across `tool_dicts`, head calibration refits,
//! `Pending` `dream_proposals`, and optional `#[cfg(feature = "burst-julia")]` witness
//! auditing (`burst_witnesses`), and exit immediately so the OS reclaims every burst page
//! returning resident RAM to `0 MB`.
//!
//! All Wave 2 ML components (`icy-mdl`, `icy-vega`, `icy-dream`, and `Julia-1` via `ort`)
//! plug cleanly into the four decoupled trait ports:
//! - [`DictTrainerPort`]
//! - [`HeadRefitterPort`]
//! - [`DreamProposerPort`]
//! - [`BurstAuditorPort`]

pub mod defaults;
pub mod error;
pub mod guard;
pub mod ports;
pub mod report;
pub mod runner;
pub mod store;

pub use defaults::{
    JULIA1_STUB_AUDITOR_MODEL, StandaloneBurstAuditor, StandaloneDictTrainer,
    StandaloneDreamProposer, StandaloneHeadRefitter,
};
pub use error::AuditError;
pub use guard::{
    ConservativeDefaultProbe, DEFAULT_MIN_IDLE_SECS, DEFAULT_MIN_MEM_AVAILABLE_MB, GuardDecision,
    GuardSkipReason, LinuxSystemProbe, MockSystemProbe, ResourceGate, ResourceGateConfig,
    SystemProbe, SystemSnapshot, VerifiedSystemMetrics,
};
pub use ports::{
    BurstAuditCandidate, BurstAuditorPort, CalibrationMetrics, DictTrainRequest, DictTrainerPort,
    DreamProposeRequest, DreamProposerPort, HeadRefitCandidate, HeadRefitRequest, HeadRefitterPort,
};
pub use report::{
    AuditRunReport, BurstAuditStatus, DictRefreshSummary, DreamBatchSummary, HeadRefitStatus,
    HeadRefitSummary,
};
pub use runner::{
    AuditPipeline, AuditdConfig, DEFAULT_BURST_DISAGREEMENT_THRESHOLD, DEFAULT_BURST_LOOKBACK_MS,
    DEFAULT_BURST_TOP_FRACTION, DEFAULT_DREAM_TTL_MS, DEFAULT_MAX_SINGLE_DICT_BYTES,
    DEFAULT_MAX_TOTAL_DICT_BYTES, DEFAULT_MIN_CALIBRATION_IMPROVEMENT, DEFAULT_MIN_DICT_SAMPLES,
    DEFAULT_MIN_LABELED_FOR_REFIT, episode_uncertainty_proxy, run_once,
};
pub use store::{canonical_tool_name, ensure_schema, fetch_burst_witnesses, insert_episode};
