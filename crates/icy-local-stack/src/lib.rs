#![forbid(unsafe_code)]

//! Wave 2 Fused Tier-0.5 Local Decision Engine (`icy-local-stack`).
//!
//! Wires all 6 pure-Rust local ML methods into one fail-closed, monotone hot path:
//! `icy-canon` -> `icy-vsa` (+ `cat-shell`) -> `icy-mdl` -> `icy-esn` -> `FeatureVec280`
//! -> `icy-vega` (`HeadKind::LogisticBaseline` default per Kill-Test E, swappable to `MicroVega`)
//! -> `icy-governor` -> `Verdict::compose_pipeline(ring0, pdp, local_stack)`.
//!
//! Also provides:
//! - [`LocalStackPlugin`]: [`icy_decider::LocalRiskPlugin`] & `ModelProvider` adapter.
//! - [`build_wired_audit_pipeline`]: wires `icy-mdl`, `icy-vega`, and `icy-dream` into `icy-auditd`.
//! - SQLite helpers for `icy ml status`, `icy ml unlearn`, `icy dream run`, and `icy dream list`.

pub mod auditd_ports;
pub mod config;
pub mod engine;
pub mod error;
pub mod plugin;
pub mod store;

pub use auditd_ports::{
    DreamProposerAdapter, MdlDictTrainerAdapter, VegaHeadRefitterAdapter,
    build_wired_audit_pipeline,
};
pub use config::{DEFAULT_STACK_RNG_SEED, LocalStackConfig};
pub use engine::{
    FaultFlags, LocalDecisionEngine, LocalStackDecision, canonicalize_json_args_strict,
    compose_with_faults,
};
pub use error::LocalStackError;
pub use plugin::{LocalStackPlugin, infer_risk_family_and_sink};
pub use store::{
    DreamRunSummary, FamilyStatus, MlStatusSnapshot, UnlearnReport,
    list_dream_proposals_from_sqlite, open_ml_sqlite_pool, persist_episode, query_ml_status,
    read_proc_self_memory_kb, run_dream_batch_from_sqlite, unlearn_episode_in_sqlite,
};
