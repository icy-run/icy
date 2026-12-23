//! Deterministic JSON Schema registry and pretty-printer for cross-language interop.

use std::collections::BTreeMap;

use schemars::{Schema, schema_for};

use crate::{
    AgentIdentity, ApprovalEvent, ApprovalGrant, AskMode, AskTimeoutBehavior, AuditRow,
    AuthStrength, CanaryEvent, CanonicalCall, CloudToDevice, DecisionStatus, DeviceToCloud,
    FastScore, FastScoreRequest, HeldAction, HeldActionDecision, HeldActionResult, IntentIR,
    JudgeRequest, JudgeVerdict, PinApprovalDecision, PinDiffRequest, RelayFrame, RuleOfTwoMode,
    SealedHandle, StagedAction, StatePrecondition, TaintState, ToolSchemaDiff, Verdict,
};

/// Returns all frozen contract JSON Schemas keyed by snapshot stem (`<name>.schema.json`).
pub fn all_schemas() -> BTreeMap<&'static str, Schema> {
    BTreeMap::from([
        ("verdict", schema_for!(Verdict)),
        ("decision-status", schema_for!(DecisionStatus)),
        ("auth-strength", schema_for!(AuthStrength)),
        ("rule-of-two-mode", schema_for!(RuleOfTwoMode)),
        ("ask-mode", schema_for!(AskMode)),
        ("ask-timeout-behavior", schema_for!(AskTimeoutBehavior)),
        ("agent-identity", schema_for!(AgentIdentity)),
        ("state-precondition", schema_for!(StatePrecondition)),
        ("staged-action", schema_for!(StagedAction)),
        ("tool-schema-diff", schema_for!(ToolSchemaDiff)),
        ("pin-diff-request", schema_for!(PinDiffRequest)),
        ("pin-approval-decision", schema_for!(PinApprovalDecision)),
        ("held-action", schema_for!(HeldAction)),
        ("held-action-decision", schema_for!(HeldActionDecision)),
        ("held-action-result", schema_for!(HeldActionResult)),
        ("taint-state", schema_for!(TaintState)),
        ("canonical-call", schema_for!(CanonicalCall)),
        ("audit-row", schema_for!(AuditRow)),
        ("sealed-handle", schema_for!(SealedHandle)),
        ("canary-event", schema_for!(CanaryEvent)),
        ("approval-event", schema_for!(ApprovalEvent)),
        ("approval-grant", schema_for!(ApprovalGrant)),
        ("intent-ir", schema_for!(IntentIR)),
        ("fast-score-request", schema_for!(FastScoreRequest)),
        ("fast-score", schema_for!(FastScore)),
        ("judge-request", schema_for!(JudgeRequest)),
        ("judge-verdict", schema_for!(JudgeVerdict)),
        ("relay-frame", schema_for!(RelayFrame)),
        ("device-to-cloud", schema_for!(DeviceToCloud)),
        ("cloud-to-device", schema_for!(CloudToDevice)),
    ])
}

/// Renders a schema deterministically as pretty-printed JSON with a trailing newline.
pub fn render_schema_json(schema: &Schema) -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(schema)?;
    rendered.push('\n');
    Ok(rendered)
}
