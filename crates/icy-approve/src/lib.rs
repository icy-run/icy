#![forbid(unsafe_code)]

//! ASPI-safe approval controller for `icy`.
//!
//! Designed for reuse by both `bins/icy-local` (Phase 2A) and `bins/icy-cloud` (Phase 2B):
//! - [`render`]: ASPI-safe canonical diff builder, deterministic `body_sha256` computation
//!   (byte-for-byte identical to `icy_canon::canonical_json_sha256`), and structured + plain-text /
//!   Markdown card renderer (strictly zero agent prose).
//! - [`crypto`]: Domain-separated Ed25519 signing and `VerifyingKey::verify_strict` proof checks
//!   for `ApprovalDecision`, `FreezeCommand`, and WSS `AuthChallenge` frames.
//! - [`fatigue`]: Per-session rolling 15-minute escalation cap (`ℓ`) and decider storm auto-pause.
//! - [`controller`]: Fail-closed timeout → `Deny` approval state machine with monotone decision
//!   floor, single-use consumption, and instant `FREEZE` / disconnect cancellation.

pub mod controller;
pub mod crypto;
pub mod fatigue;
pub mod lease;
pub mod render;
pub mod stale_state;

use chrono::{DateTime, Utc};
pub use icy_types::{
    ApprovalEvent, ApprovalGrant, AuthStrength, CanonicalCall, CanonicalDiff, CanonicalPath,
    CanonicalUrl, CloudToDevice, DeviceToCloud, FreezeScope, GrantScope, MoneyAmount,
    PinApprovalDecision, PinDiffRequest, ProvenanceEntry, SensitivityLevel, StagedAction,
    StagedActionStatus, StatePrecondition, StatePreconditionKind, TaintState, ToolSchemaDiff,
    TrustLevel, Verdict,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub use crate::controller::{
    ApprovalController, ApprovalResolution, CoalesceKey, PendingApprovalInfo, RegisterOutcome,
    ResolutionReason, enforce_monotone_floor,
};
pub use crate::crypto::{
    DOMAIN_APPROVAL_DECISION, DOMAIN_AUTH_CHALLENGE, DOMAIN_FREEZE_COMMAND,
    DOMAIN_HELD_ACTION_DECISION, DOMAIN_PIN_APPROVAL_DECISION, DOMAIN_POLICY_SYNC, LeaseAuthPolicy,
    PinApprovalOutcome, Signature, Signer, SigningKey, VerifyingKey,
    approval_decision_signing_bytes, approval_decision_signing_bytes_with_auth,
    auth_challenge_signing_bytes, canonical_pin_approval_signing_bytes, ct_eq_32,
    freeze_command_signing_bytes, held_action_decision_signing_bytes, policy_sync_body_sha256,
    policy_sync_signing_bytes, sign_approval_decision, sign_approval_decision_frame,
    sign_approval_decision_frame_with_auth, sign_approval_decision_with_auth, sign_auth_challenge,
    sign_auth_challenge_response, sign_freeze_command, sign_freeze_command_frame,
    sign_held_action_decision, sign_pin_approval_decision, sign_pin_approval_decision_frame,
    sign_policy_sync, sign_policy_sync_frame, validate_approval_grant,
    validate_approval_grant_with_policy, verify_approval_decision, verify_approval_decision_frame,
    verify_approval_decision_frame_with_policy, verify_approval_decision_with_policy,
    verify_auth_challenge, verify_auth_challenge_response, verify_freeze_command,
    verify_freeze_command_frame, verify_held_action_decision, verify_pin_approval,
    verify_pin_approval_frame, verify_policy_sync, verify_policy_sync_frame,
    verifying_key_from_bytes,
};
pub use crate::fatigue::{FATIGUE_WINDOW_SECS, FatigueOutcome, FatigueTracker};
pub use crate::lease::{ApprovalLease, DEFAULT_MAX_LEASES, LeaseMatch, LeaseStore};
pub use crate::render::{
    RenderedApprovalCard, RenderedMoney, RenderedPathTarget, RenderedProvenance,
    RenderedTaintSummary, RenderedUrlTarget, SHORT_FINGERPRINT_HEX_LEN, build_approval_event,
    build_canonical_diff, canonical_json_bytes, canonical_json_sha256, canonicalize_json_value,
    compute_approval_body_sha256, held_action_body_sha256, hex_encode_32, hides_text,
    render_aspi_safe_card, short_fingerprint, verify_approval_event_integrity,
};
pub use crate::stale_state::{
    StatePreconditionVerifier, ThreadCountOracle, canonical_thread_count_hash,
    capture_file_sha256_precondition, capture_git_head_precondition, compute_file_sha256,
    mark_rejected_by_stale_state, resolve_git_head_oid, verify_and_transition_staged_action,
    verify_staged_precondition,
};

/// Errors produced by the approval controller, canonical renderer, and Ed25519 proof verifier.
#[derive(Debug, thiserror::Error)]
pub enum ApproveError {
    /// Invalid Ed25519 public key, signature bytes, or strict verification failure.
    #[error("ed25519 signature verification failed: {0}")]
    Signature(#[from] ed25519_dalek::SignatureError),
    /// Approval `body_sha256` mismatch against expected canonical diff/provenance/taint digest.
    #[error("approval body_sha256 mismatch: expected {expected}, got {actual}")]
    BodySha256Mismatch { expected: String, actual: String },
    /// Unexpected relay frame variant supplied to a typed verifier.
    #[error("unexpected relay frame kind: expected {expected}, got {actual}")]
    UnexpectedFrame {
        expected: &'static str,
        actual: &'static str,
    },
    /// Non-terminal approval decision verdict (e.g. `Verdict::Ask`).
    #[error("invalid approval decision verdict '{verdict:?}': expected allow or deny")]
    InvalidDecisionVerdict { verdict: Verdict },
    /// Authentication channel strength insufficient for lease minting, frame-vs-grant binding,
    /// or remote MCP pin approval.
    #[error("insufficient auth_strength '{actual}' for {operation}: {detail}")]
    InsufficientAuthStrength {
        actual: AuthStrength,
        operation: &'static str,
        detail: String,
    },
    /// Staged action precondition drifted or could not be verified before `ReleaseStaged`.
    #[error("staged action rejected by stale state ({kind:?} on '{target}'): {detail}")]
    RejectedByStaleState {
        kind: StatePreconditionKind,
        target: String,
        expected_hash: String,
        actual_hash: Option<String>,
        detail: String,
    },
    /// Missing or invalid metadata field (empty `decided_by`, `session_id`, `device_id`, etc.).
    #[error("invalid approval input: {0}")]
    InvalidInput(String),
    /// Non-positive or overflowing approval TTL.
    #[error("invalid approval TTL: {0}")]
    InvalidTtl(String),
    /// Duplicate `call_id` registration rejected (replay defense).
    #[error("duplicate approval call_id: {0}")]
    DuplicateCallId(Uuid),
    /// Decision submitted for an unknown or already-consumed `call_id`.
    #[error("unknown or already-resolved approval call_id: {0}")]
    UnknownOrResolvedCallId(Uuid),
    /// Approval expired before a valid decision was received.
    #[error("approval expired for call_id {call_id}: at {now}, expired at {expires_at}")]
    Expired {
        call_id: Uuid,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    },
    /// Attempted to downgrade an already-terminal `Verdict::Deny` (monotone floor).
    #[error("cannot downgrade terminal Deny verdict for call_id {0}")]
    MonotoneViolation(Uuid),
    /// Approval wait timed out and failed closed to `Deny`.
    #[error("approval timed out: {0}")]
    Timeout(#[from] tokio::time::error::Elapsed),
    /// Canonical JSON serialization failure.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Internal controller lock poisoned (fail-closed).
    #[error("approval controller lock poisoned in {0}")]
    LockPoisoned(&'static str),
}

/// Backward-compatible alias for [`ApproveError`].
pub type ApprovalError = ApproveError;

/// Computes a raw SHA-256 digest over canonical bytes for approval proof binding.
#[must_use]
pub fn sha256_body(bytes: &[u8]) -> [u8; 32] {
    tracing::trace!(len = bytes.len(), "hashing canonical approval body");
    Sha256::digest(bytes).into()
}
