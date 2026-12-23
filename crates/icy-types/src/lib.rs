#![forbid(unsafe_code)]

//! Frozen shared wire and domain contracts for the `icy` monorepo.
//!
//! This crate intentionally has zero internal workspace dependencies.

pub mod approval;
pub mod audit;
pub mod canonical;
pub mod codec;
pub mod hardening;
pub mod intent;
pub mod provider;
pub mod relay;
pub mod schema;
pub mod taint;
pub mod telemetry;
pub mod vault;
pub mod verdict;

pub use approval::{ApprovalEvent, ApprovalGrant, CanonicalDiff, GrantScope, ProvenanceEntry};
pub use audit::{AuditRow, DecisionStatus};
pub use canonical::{
    CanonicalCall, CanonicalPath, CanonicalUrl, MoneyAmount, split_canonical_root,
};
pub use hardening::{
    AgentIdentity, AskMode, AskTimeoutBehavior, AuthStrength, HeldAction, HeldActionDecision,
    HeldActionResult, HeldActionStatus, PinApprovalDecision, PinDiffRequest, RuleOfTwoMode,
    StagedAction, StagedActionStatus, StatePrecondition, StatePreconditionKind, ToolSchemaDiff,
};
pub use intent::{IntentIR, RopeTier};
pub use provider::{
    FastScore, FastScoreRequest, JudgeRequest, JudgeVerdict, ModelProvider, ProviderError,
};
pub use relay::{CloudToDevice, DeviceToCloud, FreezeScope, RelayFrame};
pub use taint::{SensitivityLevel, TaintState, TrustLevel};
pub use telemetry::{AgentAuthMode, PeerProcessInfo, RedactedAuditEvent};
pub use vault::{CanaryEvent, SealedHandle};
pub use verdict::Verdict;
