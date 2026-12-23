//! Domain-separated Ed25519 signing and strict verification for relay control frames.
//!
//! Security invariants:
//! - Every signed message type has a distinct null-terminated ASCII domain separation prefix so
//!   a signature produced for one protocol message can never verify as another.
//! - Variable-length strings are explicitly length-prefixed (`u64` big-endian byte length) and
//!   timestamps encode exact `(secs: i64, nanos: u32)` in big-endian bytes so encodings are
//!   injective and unambiguous across JSON round-trips.
//! - Verification exclusively uses `ed25519_dalek::VerifyingKey::verify_strict` (rejecting
//!   small-order and malleable signatures) plus constant-time `[u8; 32]` proof checks.
//! - Never logs private key material.

use chrono::{DateTime, Utc};
pub use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use icy_types::{
    ApprovalGrant, AuthStrength, CloudToDevice, DeviceToCloud, FreezeScope, GrantScope, HeldAction,
    HeldActionDecision, PinApprovalDecision, PinDiffRequest, Verdict,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::ApproveError;
use crate::render::hex_encode_32;

/// Domain separation prefix for signed `ApprovalDecision` frames.
pub const DOMAIN_APPROVAL_DECISION: &[u8] = b"icy.v1.approval_decision\0";
/// Domain separation prefix for signed `FreezeCommand` frames.
pub const DOMAIN_FREEZE_COMMAND: &[u8] = b"icy.v1.freeze_command\0";
/// Domain separation prefix for signed `AuthChallengeResponse` frames.
pub const DOMAIN_AUTH_CHALLENGE: &[u8] = b"icy.v1.auth_challenge\0";
/// Domain separation prefix for signed `PolicySync` frames.
pub const DOMAIN_POLICY_SYNC: &[u8] = b"icy.v1.policy_sync\0";
/// Domain separation prefix for signed `PinApprovalDecision` frames.
pub const DOMAIN_PIN_APPROVAL_DECISION: &[u8] = b"icy.v1.pin_approval_decision\0";

/// Domain separation prefix for signed [`HeldActionDecision`] frames.
pub const DOMAIN_HELD_ACTION_DECISION: &[u8] = b"icy.v1.held_action_decision\0";

/// Policy governing which verified [`AuthStrength`] channels may mint multi-use
/// [`ApprovalGrant`] leases.
///
/// Security invariants:
/// - [`AuthStrength::Sms`] is **UNCONDITIONALLY rejected** regardless of policy flags.
/// - When `require_passkey_for_leases == true` (the default), [`AuthStrength::Discord`] is
///   rejected and [`AuthStrength::Totp`] is rejected unless `allow_totp_for_leases == true`.
/// - Derivable directly from `GatewayConfig` via
///   `LeaseAuthPolicy::new(gateway.require_passkey_for_leases, gateway.allow_totp_for_leases)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseAuthPolicy {
    /// Require Passkey (or TOTP if `allow_totp_for_leases == true`) for multi-use leases.
    pub require_passkey_for_leases: bool,
    /// Permit TOTP (`AuthStrength::Totp`) to mint leases even when `require_passkey_for_leases == true`.
    pub allow_totp_for_leases: bool,
}

impl Default for LeaseAuthPolicy {
    fn default() -> Self {
        Self::strict()
    }
}

impl LeaseAuthPolicy {
    /// Strict default policy: Passkey only (`require_passkey_for_leases = true`,
    /// `allow_totp_for_leases = false`).
    #[inline]
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            require_passkey_for_leases: true,
            allow_totp_for_leases: false,
        }
    }

    /// Constructs a [`LeaseAuthPolicy`] from `GatewayConfig` boolean flags.
    #[inline]
    #[must_use]
    pub const fn new(require_passkey_for_leases: bool, allow_totp_for_leases: bool) -> Self {
        Self {
            require_passkey_for_leases,
            allow_totp_for_leases,
        }
    }

    /// Returns `true` iff `auth_strength` is permitted to mint a multi-use [`ApprovalGrant`] lease.
    ///
    /// [`AuthStrength::Sms`] ALWAYS returns `false`.
    #[inline]
    #[must_use]
    pub const fn allows(self, auth_strength: AuthStrength) -> bool {
        let allow_discord = !self.require_passkey_for_leases;
        let allow_totp = !self.require_passkey_for_leases || self.allow_totp_for_leases;
        auth_strength.can_mint_lease(allow_totp, allow_discord)
    }

    /// Enforces this policy against `auth_strength`, returning
    /// [`ApproveError::InsufficientAuthStrength`] on rejection.
    pub fn check(self, auth_strength: AuthStrength) -> Result<(), ApproveError> {
        if self.allows(auth_strength) {
            return Ok(());
        }
        let detail = match auth_strength {
            AuthStrength::Sms => {
                "SMS auth_strength is unconditionally forbidden from minting multi-use leases"
                    .to_owned()
            }
            AuthStrength::Discord => {
                "Discord auth_strength is forbidden from minting leases when require_passkey_for_leases = true"
                    .to_owned()
            }
            AuthStrength::Totp => {
                "TOTP auth_strength requires allow_totp_for_leases = true when require_passkey_for_leases = true"
                    .to_owned()
            }
            AuthStrength::Passkey => unreachable!("Passkey is always allowed to mint leases"),
        };
        Err(ApproveError::InsufficientAuthStrength {
            actual: auth_strength,
            operation: "approval_grant",
            detail,
        })
    }
}

/// Constant-time equality comparison for 32-byte digests and nonces.
#[must_use]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Parses a 32-byte compressed Edwards-Y public key into a [`VerifyingKey`].
pub fn verifying_key_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, ApproveError> {
    Ok(VerifyingKey::from_bytes(bytes)?)
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_optional_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        None => buf.push(0),
        Some(s) => {
            buf.push(1);
            push_len_prefixed_str(buf, s);
        }
    }
}

fn push_optional_u32(buf: &mut Vec<u8>, value: Option<u32>) {
    match value {
        None => buf.push(0),
        Some(n) => {
            buf.push(1);
            buf.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn push_timestamp(buf: &mut Vec<u8>, dt: DateTime<Utc>) {
    buf.extend_from_slice(&dt.timestamp().to_be_bytes());
    buf.extend_from_slice(&dt.timestamp_subsec_nanos().to_be_bytes());
}

fn verdict_tag(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 2,
    }
}

fn auth_strength_tag(auth_strength: AuthStrength) -> u8 {
    match auth_strength {
        AuthStrength::Sms => 0,
        AuthStrength::Discord => 1,
        AuthStrength::Totp => 2,
        AuthStrength::Passkey => 3,
    }
}

fn grant_scope_tag(scope: GrantScope) -> u8 {
    match scope {
        GrantScope::Tool => 0,
        GrantScope::ToolAndTarget => 1,
        GrantScope::Task => 2,
        GrantScope::Session => 3,
    }
}

fn push_optional_grant(buf: &mut Vec<u8>, grant: Option<&ApprovalGrant>) {
    match grant {
        None => buf.push(0),
        Some(g) => {
            buf.push(1);
            buf.extend_from_slice(g.grant_id.as_bytes());
            buf.push(grant_scope_tag(g.scope));
            push_len_prefixed_str(buf, &g.namespaced_tool);
            push_optional_str(buf, g.task_id.as_deref());
            push_optional_str(buf, g.target_pattern.as_deref());
            push_optional_u32(buf, g.max_uses);
            buf.push(auth_strength_tag(g.auth_strength));
            push_timestamp(buf, g.expires_at);
        }
    }
}

fn push_freeze_scope(buf: &mut Vec<u8>, scope: &FreezeScope) {
    match scope {
        FreezeScope::Global => buf.push(0),
        FreezeScope::Device { device_id } => {
            buf.push(1);
            push_len_prefixed_str(buf, device_id);
        }
        FreezeScope::Agent { agent_id } => {
            buf.push(2);
            push_len_prefixed_str(buf, agent_id);
        }
        FreezeScope::Session { session_id } => {
            buf.push(3);
            push_len_prefixed_str(buf, session_id);
        }
    }
}

/// Constructs domain-separated canonical signing bytes for an `ApprovalDecision` with an explicit
/// [`AuthStrength`].
///
/// The canonical transcript commits to `call_id`, `verdict`, `body_sha256`, `auth_strength`,
/// `decided_by`, `decided_at`, and the optional `grant` (including `grant.auth_strength`) so
/// tampering with auth strength or any grant field fails Ed25519 verification.
#[must_use]
pub fn approval_decision_signing_bytes_with_auth(
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: &[u8; 32],
    auth_strength: AuthStrength,
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_APPROVAL_DECISION.len() + 16 + 1 + 32 + 1 + 8 + decided_by.len() + 12 + 1,
    );
    buf.extend_from_slice(DOMAIN_APPROVAL_DECISION);
    buf.extend_from_slice(call_id.as_bytes());
    buf.push(verdict_tag(verdict));
    buf.extend_from_slice(body_sha256);
    buf.push(auth_strength_tag(auth_strength));
    push_len_prefixed_str(&mut buf, decided_by);
    push_timestamp(&mut buf, decided_at);
    push_optional_grant(&mut buf, grant);
    buf
}

/// Backward-compatible wrapper around [`approval_decision_signing_bytes_with_auth`] defaulting
/// `auth_strength` to `grant.auth_strength` when a grant is present, or [`AuthStrength::Passkey`]
/// otherwise.
#[must_use]
pub fn approval_decision_signing_bytes(
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: &[u8; 32],
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
) -> Vec<u8> {
    let auth_strength = grant.map_or(AuthStrength::Passkey, |g| g.auth_strength);
    approval_decision_signing_bytes_with_auth(
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
    )
}

/// Signs an `ApprovalDecision` payload with an explicit [`AuthStrength`] bound into the Ed25519
/// transcript.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_approval_decision_with_auth(
    signing_key: &SigningKey,
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: &[u8; 32],
    auth_strength: AuthStrength,
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
) -> [u8; 64] {
    let msg = approval_decision_signing_bytes_with_auth(
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
    );
    signing_key.sign(&msg).to_bytes()
}

/// Backward-compatible wrapper around [`sign_approval_decision_with_auth`] defaulting
/// `auth_strength` to `grant.auth_strength` when a grant is present, or [`AuthStrength::Passkey`]
/// otherwise.
#[must_use]
pub fn sign_approval_decision(
    signing_key: &SigningKey,
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: &[u8; 32],
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
) -> [u8; 64] {
    let auth_strength = grant.map_or(AuthStrength::Passkey, |g| g.auth_strength);
    sign_approval_decision_with_auth(
        signing_key,
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
    )
}

/// Builds and signs a complete [`CloudToDevice::ApprovalDecision`] relay frame with an explicit
/// verified [`AuthStrength`] cryptographically bound into `cloud_sig`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_approval_decision_frame_with_auth(
    signing_key: &SigningKey,
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: [u8; 32],
    auth_strength: AuthStrength,
    decided_by: impl Into<String>,
    decided_at: DateTime<Utc>,
    grant: Option<ApprovalGrant>,
) -> CloudToDevice {
    let decided_by = decided_by.into();
    let cloud_sig = sign_approval_decision_with_auth(
        signing_key,
        call_id,
        verdict,
        &body_sha256,
        auth_strength,
        &decided_by,
        decided_at,
        grant.as_ref(),
    );
    CloudToDevice::ApprovalDecision {
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
        cloud_sig,
    }
}

/// Backward-compatible wrapper around [`sign_approval_decision_frame_with_auth`] defaulting
/// `auth_strength` to `grant.auth_strength` when a grant is present, or [`AuthStrength::Passkey`]
/// otherwise.
#[must_use]
pub fn sign_approval_decision_frame(
    signing_key: &SigningKey,
    call_id: Uuid,
    verdict: Verdict,
    body_sha256: [u8; 32],
    decided_by: impl Into<String>,
    decided_at: DateTime<Utc>,
    grant: Option<ApprovalGrant>,
) -> CloudToDevice {
    let auth_strength = grant
        .as_ref()
        .map_or(AuthStrength::Passkey, |g| g.auth_strength);
    sign_approval_decision_frame_with_auth(
        signing_key,
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
    )
}

/// Strictly verifies the Ed25519 signature (`VerifyingKey::verify_strict`), constant-time
/// `body_sha256 == expected_body_sha256`, frame-vs-grant `auth_strength` equality, and
/// [`LeaseAuthPolicy`] on an `ApprovalDecision`.
///
/// Rejects:
/// - Invalid, malleable, or wrong-key Ed25519 signatures (including any tampered `auth_strength`
///   or `grant.auth_strength`)
/// - Decisions replayed for a different `call_id`, `verdict`, `auth_strength`, `decided_by`,
///   `decided_at`, or `grant`
/// - Tampered approval diffs/provenance/taint (`body_sha256 != expected_body_sha256`)
/// - Non-terminal `Verdict::Ask` decisions
/// - Grants where `auth_strength != grant.auth_strength` (preventing frame/grant spoofing)
/// - Grants failing [`LeaseAuthPolicy`] (unconditionally rejecting `AuthStrength::Sms`, rejecting
///   `AuthStrength::Discord` when `require_passkey_for_leases == true`, and rejecting
///   `AuthStrength::Totp` unless `allow_totp_for_leases == true`)
/// - Empty `decided_by` identity or malformed `grant`
#[allow(clippy::too_many_arguments)]
pub fn verify_approval_decision_with_policy(
    pubkey: &VerifyingKey,
    call_id: Uuid,
    expected_body_sha256: &[u8; 32],
    verdict: Verdict,
    body_sha256: &[u8; 32],
    auth_strength: AuthStrength,
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
    cloud_sig: &[u8; 64],
    policy: LeaseAuthPolicy,
) -> Result<(), ApproveError> {
    if decided_by.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "approval decision 'decided_by' must be non-empty".to_owned(),
        ));
    }

    let msg = approval_decision_signing_bytes_with_auth(
        call_id,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
    );
    let sig = Signature::from_bytes(cloud_sig);
    pubkey.verify_strict(&msg, &sig)?;

    if !ct_eq_32(body_sha256, expected_body_sha256) {
        tracing::warn!(
            %call_id,
            "approval decision rejected: body_sha256 mismatch against expected canonical diff"
        );
        return Err(ApproveError::BodySha256Mismatch {
            expected: hex_encode_32(expected_body_sha256),
            actual: hex_encode_32(body_sha256),
        });
    }

    if verdict == Verdict::Ask {
        return Err(ApproveError::InvalidDecisionVerdict { verdict });
    }

    if let Some(grant) = grant {
        if verdict != Verdict::Allow {
            return Err(ApproveError::InvalidInput(
                "approval grant is only permitted on Verdict::Allow decisions".to_owned(),
            ));
        }
        if auth_strength != grant.auth_strength {
            return Err(ApproveError::InsufficientAuthStrength {
                actual: auth_strength.min(grant.auth_strength),
                operation: "approval_grant",
                detail: format!(
                    "approval decision auth_strength '{auth_strength}' does not match embedded grant auth_strength '{}'",
                    grant.auth_strength
                ),
            });
        }
        validate_approval_grant_with_policy(grant, policy)?;
    }

    Ok(())
}

/// Backward-compatible wrapper around [`verify_approval_decision_with_policy`] using the strict
/// default [`LeaseAuthPolicy`] (`require_passkey_for_leases = true`, `allow_totp_for_leases = false`).
#[allow(clippy::too_many_arguments)]
pub fn verify_approval_decision(
    pubkey: &VerifyingKey,
    call_id: Uuid,
    expected_body_sha256: &[u8; 32],
    verdict: Verdict,
    body_sha256: &[u8; 32],
    decided_by: &str,
    decided_at: DateTime<Utc>,
    grant: Option<&ApprovalGrant>,
    cloud_sig: &[u8; 64],
) -> Result<(), ApproveError> {
    let auth_strength = grant.map_or(AuthStrength::Passkey, |g| g.auth_strength);
    verify_approval_decision_with_policy(
        pubkey,
        call_id,
        expected_body_sha256,
        verdict,
        body_sha256,
        auth_strength,
        decided_by,
        decided_at,
        grant,
        cloud_sig,
        LeaseAuthPolicy::default(),
    )
}

/// Validates structural, scope-binding, and [`LeaseAuthPolicy`] invariants on an [`ApprovalGrant`].
///
/// Enforces fail-closed rules so weak auth channels can never mint leases and missing scope
/// parameters can never act as wildcards:
/// - `grant.auth_strength` must satisfy `policy` (`AuthStrength::Sms` is unconditionally rejected).
/// - `namespaced_tool` must be non-empty.
/// - `max_uses`, when specified, must be `>= 1`.
/// - `GrantScope::ToolAndTarget` requires a non-empty `target_pattern`.
/// - `GrantScope::Task` requires a non-empty `task_id`.
/// - Optional `task_id` / `target_pattern`, when specified, must be non-empty.
pub fn validate_approval_grant_with_policy(
    grant: &ApprovalGrant,
    policy: LeaseAuthPolicy,
) -> Result<(), ApproveError> {
    policy.check(grant.auth_strength)?;

    if grant.namespaced_tool.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "approval grant 'namespaced_tool' must be non-empty".to_owned(),
        ));
    }
    if grant.max_uses == Some(0) {
        return Err(ApproveError::InvalidInput(
            "approval grant 'max_uses' must be >= 1 when specified".to_owned(),
        ));
    }
    if grant
        .task_id
        .as_deref()
        .is_some_and(|id| id.trim().is_empty())
    {
        return Err(ApproveError::InvalidInput(
            "approval grant 'task_id' must be non-empty when specified".to_owned(),
        ));
    }
    if grant
        .target_pattern
        .as_deref()
        .is_some_and(|pat| pat.trim().is_empty())
    {
        return Err(ApproveError::InvalidInput(
            "approval grant 'target_pattern' must be non-empty when specified".to_owned(),
        ));
    }
    match grant.scope {
        GrantScope::ToolAndTarget => {
            if grant
                .target_pattern
                .as_deref()
                .is_none_or(|pat| pat.trim().is_empty())
            {
                return Err(ApproveError::InvalidInput(
                    "approval grant with scope 'tool_and_target' requires a non-empty 'target_pattern'"
                        .to_owned(),
                ));
            }
        }
        GrantScope::Task => {
            if grant
                .task_id
                .as_deref()
                .is_none_or(|id| id.trim().is_empty())
            {
                return Err(ApproveError::InvalidInput(
                    "approval grant with scope 'task' requires a non-empty 'task_id'".to_owned(),
                ));
            }
        }
        GrantScope::Tool | GrantScope::Session => {}
    }
    Ok(())
}

/// Validates an [`ApprovalGrant`] against the strict default [`LeaseAuthPolicy`].
pub fn validate_approval_grant(grant: &ApprovalGrant) -> Result<(), ApproveError> {
    validate_approval_grant_with_policy(grant, LeaseAuthPolicy::default())
}

/// Convenience verifier for a [`CloudToDevice::ApprovalDecision`] relay frame enforcing an
/// explicit [`LeaseAuthPolicy`].
pub fn verify_approval_decision_frame_with_policy(
    pubkey: &VerifyingKey,
    expected_call_id: Uuid,
    expected_body_sha256: &[u8; 32],
    frame: &CloudToDevice,
    policy: LeaseAuthPolicy,
) -> Result<(), ApproveError> {
    match frame {
        CloudToDevice::ApprovalDecision {
            call_id,
            verdict,
            body_sha256,
            auth_strength,
            decided_by,
            decided_at,
            grant,
            cloud_sig,
        } => {
            if *call_id != expected_call_id {
                return Err(ApproveError::UnknownOrResolvedCallId(*call_id));
            }
            verify_approval_decision_with_policy(
                pubkey,
                *call_id,
                expected_body_sha256,
                *verdict,
                body_sha256,
                *auth_strength,
                decided_by,
                *decided_at,
                grant.as_ref(),
                cloud_sig,
                policy,
            )
        }
        other => Err(ApproveError::UnexpectedFrame {
            expected: "approval_decision",
            actual: cloud_frame_kind(other),
        }),
    }
}

/// Convenience verifier for a [`CloudToDevice::ApprovalDecision`] relay frame using the strict
/// default [`LeaseAuthPolicy`].
pub fn verify_approval_decision_frame(
    pubkey: &VerifyingKey,
    expected_call_id: Uuid,
    expected_body_sha256: &[u8; 32],
    frame: &CloudToDevice,
) -> Result<(), ApproveError> {
    verify_approval_decision_frame_with_policy(
        pubkey,
        expected_call_id,
        expected_body_sha256,
        frame,
        LeaseAuthPolicy::default(),
    )
}

/// Constructs domain-separated canonical signing bytes for a `FreezeCommand`.
#[must_use]
pub fn freeze_command_signing_bytes(
    scope: &FreezeScope,
    active: bool,
    issued_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_FREEZE_COMMAND.len() + 32 + 1 + 12);
    buf.extend_from_slice(DOMAIN_FREEZE_COMMAND);
    push_freeze_scope(&mut buf, scope);
    buf.push(u8::from(active));
    push_timestamp(&mut buf, issued_at);
    buf
}

/// Signs a `FreezeCommand` payload with the cloud's Ed25519 [`SigningKey`].
#[must_use]
pub fn sign_freeze_command(
    signing_key: &SigningKey,
    scope: &FreezeScope,
    active: bool,
    issued_at: DateTime<Utc>,
) -> [u8; 64] {
    let msg = freeze_command_signing_bytes(scope, active, issued_at);
    signing_key.sign(&msg).to_bytes()
}

/// Builds and signs a complete [`CloudToDevice::FreezeCommand`] relay frame.
#[must_use]
pub fn sign_freeze_command_frame(
    signing_key: &SigningKey,
    scope: FreezeScope,
    active: bool,
    issued_at: DateTime<Utc>,
) -> CloudToDevice {
    let cloud_sig = sign_freeze_command(signing_key, &scope, active, issued_at);
    CloudToDevice::FreezeCommand {
        scope,
        active,
        issued_at,
        cloud_sig,
    }
}

/// Strictly verifies an Ed25519 signature (`VerifyingKey::verify_strict`) on a `FreezeCommand`.
pub fn verify_freeze_command(
    pubkey: &VerifyingKey,
    scope: &FreezeScope,
    active: bool,
    issued_at: DateTime<Utc>,
    cloud_sig: &[u8; 64],
) -> Result<(), ApproveError> {
    validate_freeze_scope(scope)?;
    let msg = freeze_command_signing_bytes(scope, active, issued_at);
    let sig = Signature::from_bytes(cloud_sig);
    pubkey.verify_strict(&msg, &sig)?;
    Ok(())
}

/// Convenience verifier for a [`CloudToDevice::FreezeCommand`] relay frame.
pub fn verify_freeze_command_frame(
    pubkey: &VerifyingKey,
    frame: &CloudToDevice,
) -> Result<(FreezeScope, bool, DateTime<Utc>), ApproveError> {
    match frame {
        CloudToDevice::FreezeCommand {
            scope,
            active,
            issued_at,
            cloud_sig,
        } => {
            verify_freeze_command(pubkey, scope, *active, *issued_at, cloud_sig)?;
            Ok((scope.clone(), *active, *issued_at))
        }
        other => Err(ApproveError::UnexpectedFrame {
            expected: "freeze_command",
            actual: cloud_frame_kind(other),
        }),
    }
}

/// Constructs domain-separated canonical signing bytes for a device WSS `AuthChallenge`.
#[must_use]
pub fn auth_challenge_signing_bytes(device_id: &str, nonce: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_AUTH_CHALLENGE.len() + 8 + device_id.len() + 32);
    buf.extend_from_slice(DOMAIN_AUTH_CHALLENGE);
    push_len_prefixed_str(&mut buf, device_id);
    buf.extend_from_slice(nonce);
    buf
}

/// Signs a WSS `AuthChallenge` with the local device's Ed25519 [`SigningKey`].
#[must_use]
pub fn sign_auth_challenge(
    signing_key: &SigningKey,
    device_id: &str,
    nonce: &[u8; 32],
) -> [u8; 64] {
    let msg = auth_challenge_signing_bytes(device_id, nonce);
    signing_key.sign(&msg).to_bytes()
}

/// Builds and signs a complete [`DeviceToCloud::AuthChallengeResponse`] relay frame.
#[must_use]
pub fn sign_auth_challenge_response(
    signing_key: &SigningKey,
    device_id: impl Into<String>,
    nonce: [u8; 32],
) -> DeviceToCloud {
    let device_id = device_id.into();
    let device_sig = sign_auth_challenge(signing_key, &device_id, &nonce);
    DeviceToCloud::AuthChallengeResponse {
        device_id,
        nonce,
        device_sig,
    }
}

/// Strictly verifies a device's Ed25519 signature (`VerifyingKey::verify_strict`) over a WSS
/// authentication challenge `(device_id, nonce)`.
pub fn verify_auth_challenge(
    pubkey: &VerifyingKey,
    device_id: &str,
    nonce: &[u8; 32],
    device_sig: &[u8; 64],
) -> Result<(), ApproveError> {
    if device_id.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "auth challenge 'device_id' must be non-empty".to_owned(),
        ));
    }
    let msg = auth_challenge_signing_bytes(device_id, nonce);
    let sig = Signature::from_bytes(device_sig);
    pubkey.verify_strict(&msg, &sig)?;
    Ok(())
}

/// Strictly verifies a [`DeviceToCloud::AuthChallengeResponse`] frame against the server's
/// expected challenge `expected_nonce` (constant-time comparison + `verify_strict`).
///
/// Returns the authenticated `device_id` on success.
pub fn verify_auth_challenge_response(
    pubkey: &VerifyingKey,
    expected_nonce: &[u8; 32],
    frame: &DeviceToCloud,
) -> Result<String, ApproveError> {
    match frame {
        DeviceToCloud::AuthChallengeResponse {
            device_id,
            nonce,
            device_sig,
        } => {
            verify_auth_challenge(pubkey, device_id, nonce, device_sig)?;
            if !ct_eq_32(nonce, expected_nonce) {
                return Err(ApproveError::InvalidInput(
                    "auth challenge nonce mismatch".to_owned(),
                ));
            }
            Ok(device_id.clone())
        }
        other => Err(ApproveError::UnexpectedFrame {
            expected: "auth_challenge_response",
            actual: device_frame_kind(other),
        }),
    }
}

fn validate_freeze_scope(scope: &FreezeScope) -> Result<(), ApproveError> {
    match scope {
        FreezeScope::Global => Ok(()),
        FreezeScope::Device { device_id } if device_id.trim().is_empty() => Err(
            ApproveError::InvalidInput("freeze scope 'device_id' must be non-empty".to_owned()),
        ),
        FreezeScope::Agent { agent_id } if agent_id.trim().is_empty() => Err(
            ApproveError::InvalidInput("freeze scope 'agent_id' must be non-empty".to_owned()),
        ),
        FreezeScope::Session { session_id } if session_id.trim().is_empty() => Err(
            ApproveError::InvalidInput("freeze scope 'session_id' must be non-empty".to_owned()),
        ),
        _ => Ok(()),
    }
}

/// Computes the canonical SHA-256 digest of a `PolicySync` TOML patch payload.
#[must_use]
pub fn policy_sync_body_sha256(toml_patch: &str) -> [u8; 32] {
    Sha256::digest(toml_patch.as_bytes()).into()
}

/// Constructs domain-separated canonical signing bytes for a `CloudToDevice::PolicySync` frame.
#[must_use]
pub fn policy_sync_signing_bytes(
    policy_id: Uuid,
    body_sha256: &[u8; 32],
    issued_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DOMAIN_POLICY_SYNC.len() + 16 + 32 + 12);
    buf.extend_from_slice(DOMAIN_POLICY_SYNC);
    buf.extend_from_slice(policy_id.as_bytes());
    buf.extend_from_slice(body_sha256);
    buf.extend_from_slice(&issued_at.timestamp().to_be_bytes());
    buf.extend_from_slice(&issued_at.timestamp_subsec_nanos().to_be_bytes());
    buf
}

/// Signs a `PolicySync` payload with the cloud's Ed25519 [`SigningKey`].
#[must_use]
pub fn sign_policy_sync(
    signing_key: &SigningKey,
    policy_id: Uuid,
    body_sha256: &[u8; 32],
    issued_at: DateTime<Utc>,
) -> [u8; 64] {
    let msg = policy_sync_signing_bytes(policy_id, body_sha256, issued_at);
    signing_key.sign(&msg).to_bytes()
}

/// Builds and signs a complete [`CloudToDevice::PolicySync`] relay frame.
#[must_use]
pub fn sign_policy_sync_frame(
    signing_key: &SigningKey,
    policy_id: Uuid,
    toml_patch: impl Into<String>,
    issued_at: DateTime<Utc>,
) -> CloudToDevice {
    let toml_patch = toml_patch.into();
    let body_sha256 = policy_sync_body_sha256(&toml_patch);
    let cloud_sig = sign_policy_sync(signing_key, policy_id, &body_sha256, issued_at);
    CloudToDevice::PolicySync {
        policy_id,
        toml_patch,
        body_sha256,
        issued_at,
        cloud_sig,
    }
}

/// Strictly verifies both `body_sha256` (constant-time) and the Ed25519 signature
/// (`VerifyingKey::verify_strict`) on a `PolicySync` payload.
pub fn verify_policy_sync(
    pubkey: &VerifyingKey,
    policy_id: Uuid,
    toml_patch: &str,
    body_sha256: &[u8; 32],
    issued_at: DateTime<Utc>,
    cloud_sig: &[u8; 64],
) -> Result<(), ApproveError> {
    let computed = policy_sync_body_sha256(toml_patch);
    if !ct_eq_32(&computed, body_sha256) {
        return Err(ApproveError::BodySha256Mismatch {
            expected: hex_encode_32(&computed),
            actual: hex_encode_32(body_sha256),
        });
    }
    let msg = policy_sync_signing_bytes(policy_id, body_sha256, issued_at);
    let sig = Signature::from_bytes(cloud_sig);
    pubkey.verify_strict(&msg, &sig)?;
    Ok(())
}

/// Convenience verifier for a [`CloudToDevice::PolicySync`] relay frame.
pub fn verify_policy_sync_frame(
    pubkey: &VerifyingKey,
    frame: &CloudToDevice,
) -> Result<(Uuid, String, [u8; 32], DateTime<Utc>), ApproveError> {
    match frame {
        CloudToDevice::PolicySync {
            policy_id,
            toml_patch,
            body_sha256,
            issued_at,
            cloud_sig,
        } => {
            verify_policy_sync(
                pubkey,
                *policy_id,
                toml_patch,
                body_sha256,
                *issued_at,
                cloud_sig,
            )?;
            Ok((*policy_id, toml_patch.clone(), *body_sha256, *issued_at))
        }
        other => Err(ApproveError::UnexpectedFrame {
            expected: "policy_sync",
            actual: cloud_frame_kind(other),
        }),
    }
}

/// The bytes the service signs for a [`HeldActionDecision`]: every field but the signature.
#[must_use]
pub fn held_action_decision_signing_bytes(decision: &HeldActionDecision) -> Vec<u8> {
    let mut buf = DOMAIN_HELD_ACTION_DECISION.to_vec();
    buf.extend_from_slice(decision.stage_id.as_bytes());
    buf.extend_from_slice(&decision.body_sha256);
    buf.push(u8::from(decision.approved));
    buf.push(auth_strength_tag(decision.auth_strength));
    push_len_prefixed_str(&mut buf, &decision.decided_by);
    push_timestamp(&mut buf, decision.decided_at);
    push_timestamp(&mut buf, decision.expires_at);
    buf
}

/// Fills in `decision.cloud_sig`.
#[must_use]
pub fn sign_held_action_decision(
    signing_key: &SigningKey,
    mut decision: HeldActionDecision,
) -> HeldActionDecision {
    decision.cloud_sig = signing_key
        .sign(&held_action_decision_signing_bytes(&decision))
        .to_bytes();
    decision
}

/// Checks that `decision` is signed by the service and answers exactly `held`. The caller checks
/// the times and that `held` is still waiting.
pub fn verify_held_action_decision(
    held: &HeldAction,
    decision: &HeldActionDecision,
    cloud_pubkey: &VerifyingKey,
) -> Result<(), ApproveError> {
    let signature = Signature::from_bytes(&decision.cloud_sig);
    cloud_pubkey.verify_strict(&held_action_decision_signing_bytes(decision), &signature)?;
    if decision.decided_by.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "held action decision 'decided_by' must be non-empty".to_owned(),
        ));
    }
    if decision.stage_id != held.stage_id {
        return Err(ApproveError::InvalidInput(
            "held action decision is for another action".to_owned(),
        ));
    }
    let shown = crate::render::held_action_body_sha256(held)?;
    if !ct_eq_32(&shown, &held.body_sha256) || !ct_eq_32(&shown, &decision.body_sha256) {
        return Err(ApproveError::InvalidInput(
            "held action decision is for a different request".to_owned(),
        ));
    }
    Ok(())
}

/// Verified outcome of a signed [`PinApprovalDecision`] checked against its [`PinDiffRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinApprovalOutcome {
    /// Owner approved the remote MCP tool-schema pin update via Passkey or TOTP.
    Approved {
        pin_request_id: Uuid,
        upstream: String,
        new_bundle_sha256: [u8; 32],
        auth_strength: AuthStrength,
        decided_by: String,
        decided_at: DateTime<Utc>,
    },
    /// Owner explicitly denied the remote MCP tool-schema pin update via Passkey or TOTP.
    Denied {
        pin_request_id: Uuid,
        upstream: String,
        auth_strength: AuthStrength,
        decided_by: String,
        decided_at: DateTime<Utc>,
    },
}

impl PinApprovalOutcome {
    /// Returns `true` iff the verified pin decision approved updating the tool-schema pin.
    #[inline]
    #[must_use]
    pub const fn is_approved(&self) -> bool {
        matches!(self, Self::Approved { .. })
    }
}

/// Constructs domain-separated canonical signing bytes for a [`PinApprovalDecision`].
///
/// The transcript commits to `pin_request_id`, `upstream`, `approved`, `new_bundle_sha256`,
/// `auth_strength`, `decided_by`, and `decided_at`.
#[must_use]
pub fn canonical_pin_approval_signing_bytes(
    pin_request_id: Uuid,
    upstream: &str,
    approved: bool,
    new_bundle_sha256: &[u8; 32],
    auth_strength: AuthStrength,
    decided_by: &str,
    decided_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        DOMAIN_PIN_APPROVAL_DECISION.len()
            + 16
            + 8
            + upstream.len()
            + 1
            + 32
            + 1
            + 8
            + decided_by.len()
            + 12,
    );
    buf.extend_from_slice(DOMAIN_PIN_APPROVAL_DECISION);
    buf.extend_from_slice(pin_request_id.as_bytes());
    push_len_prefixed_str(&mut buf, upstream);
    buf.push(u8::from(approved));
    buf.extend_from_slice(new_bundle_sha256);
    buf.push(auth_strength_tag(auth_strength));
    push_len_prefixed_str(&mut buf, decided_by);
    push_timestamp(&mut buf, decided_at);
    buf
}

/// Builds and signs a [`PinApprovalDecision`] with the cloud's Ed25519 [`SigningKey`].
///
/// [`verify_pin_approval`] independently enforces strict Ed25519 verification, bundle hash
/// equality, expiration, and `auth_strength.can_approve_pin()` fail-closed on the local device.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_pin_approval_decision(
    signing_key: &SigningKey,
    pin_request_id: Uuid,
    upstream: impl Into<String>,
    approved: bool,
    new_bundle_sha256: [u8; 32],
    auth_strength: AuthStrength,
    decided_by: impl Into<String>,
    decided_at: DateTime<Utc>,
) -> PinApprovalDecision {
    let upstream = upstream.into();
    let decided_by = decided_by.into();
    let msg = canonical_pin_approval_signing_bytes(
        pin_request_id,
        &upstream,
        approved,
        &new_bundle_sha256,
        auth_strength,
        &decided_by,
        decided_at,
    );
    let cloud_sig = signing_key.sign(&msg).to_bytes();
    PinApprovalDecision {
        pin_request_id,
        upstream,
        approved,
        new_bundle_sha256,
        auth_strength,
        decided_by,
        decided_at,
        cloud_sig,
    }
}

/// Builds and signs a complete [`CloudToDevice::PinApprovalDecision`] relay frame.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_pin_approval_decision_frame(
    signing_key: &SigningKey,
    pin_request_id: Uuid,
    upstream: impl Into<String>,
    approved: bool,
    new_bundle_sha256: [u8; 32],
    auth_strength: AuthStrength,
    decided_by: impl Into<String>,
    decided_at: DateTime<Utc>,
) -> CloudToDevice {
    CloudToDevice::PinApprovalDecision(sign_pin_approval_decision(
        signing_key,
        pin_request_id,
        upstream,
        approved,
        new_bundle_sha256,
        auth_strength,
        decided_by,
        decided_at,
    ))
}

/// Strictly verifies a signed [`PinApprovalDecision`] against its pending [`PinDiffRequest`].
///
/// Enforces fail-closed:
/// 1. Non-empty `upstream` and `decided_by` metadata.
/// 2. Strict Ed25519 signature verification (`VerifyingKey::verify_strict`) over
///    [`canonical_pin_approval_signing_bytes`].
/// 3. Exact `pin_request_id` and `upstream` match against `pin_req`.
/// 4. Constant-time `new_bundle_sha256` match against `pin_req.new_bundle_sha256`.
/// 5. TTL validity (`now <= pin_req.expires_at` and `decision.decided_at <= pin_req.expires_at`).
/// 6. Strong authentication channel (`decision.auth_strength.can_approve_pin()`, unconditionally
///    rejecting `AuthStrength::Sms` and `AuthStrength::Discord`).
pub fn verify_pin_approval(
    pin_req: &PinDiffRequest,
    decision: &PinApprovalDecision,
    cloud_pubkey: &VerifyingKey,
    now: DateTime<Utc>,
) -> Result<PinApprovalOutcome, ApproveError> {
    if pin_req.upstream.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "pin diff request 'upstream' must be non-empty".to_owned(),
        ));
    }
    if decision.upstream.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "pin approval decision 'upstream' must be non-empty".to_owned(),
        ));
    }
    if decision.decided_by.trim().is_empty() {
        return Err(ApproveError::InvalidInput(
            "pin approval decision 'decided_by' must be non-empty".to_owned(),
        ));
    }

    // 1. Strict Ed25519 signature verification first so forged/tampered frames never pass.
    let msg = canonical_pin_approval_signing_bytes(
        decision.pin_request_id,
        &decision.upstream,
        decision.approved,
        &decision.new_bundle_sha256,
        decision.auth_strength,
        &decision.decided_by,
        decision.decided_at,
    );
    let sig = Signature::from_bytes(&decision.cloud_sig);
    cloud_pubkey.verify_strict(&msg, &sig)?;

    // 2. Request identity & upstream binding.
    if decision.pin_request_id != pin_req.pin_request_id {
        return Err(ApproveError::InvalidInput(format!(
            "pin approval pin_request_id mismatch: expected {}, got {}",
            pin_req.pin_request_id, decision.pin_request_id
        )));
    }
    if decision.upstream != pin_req.upstream {
        return Err(ApproveError::InvalidInput(format!(
            "pin approval upstream mismatch: expected '{}', got '{}'",
            pin_req.upstream, decision.upstream
        )));
    }

    // 3. Constant-time bundle SHA-256 verification.
    if !ct_eq_32(&decision.new_bundle_sha256, &pin_req.new_bundle_sha256) {
        return Err(ApproveError::BodySha256Mismatch {
            expected: hex_encode_32(&pin_req.new_bundle_sha256),
            actual: hex_encode_32(&decision.new_bundle_sha256),
        });
    }

    // 4. Expiry enforcement.
    if now > pin_req.expires_at {
        return Err(ApproveError::Expired {
            call_id: pin_req.pin_request_id,
            now,
            expires_at: pin_req.expires_at,
        });
    }
    if decision.decided_at > pin_req.expires_at {
        return Err(ApproveError::Expired {
            call_id: pin_req.pin_request_id,
            now: decision.decided_at,
            expires_at: pin_req.expires_at,
        });
    }

    // 5. Fail-closed auth_strength gate: only Passkey and TOTP may approve/decide remote pins.
    if !decision.auth_strength.can_approve_pin() {
        return Err(ApproveError::InsufficientAuthStrength {
            actual: decision.auth_strength,
            operation: "pin_approval",
            detail: "remote MCP pin updates require Passkey or TOTP (Sms and Discord are rejected)"
                .to_owned(),
        });
    }

    if decision.approved {
        Ok(PinApprovalOutcome::Approved {
            pin_request_id: decision.pin_request_id,
            upstream: decision.upstream.clone(),
            new_bundle_sha256: decision.new_bundle_sha256,
            auth_strength: decision.auth_strength,
            decided_by: decision.decided_by.clone(),
            decided_at: decision.decided_at,
        })
    } else {
        Ok(PinApprovalOutcome::Denied {
            pin_request_id: decision.pin_request_id,
            upstream: decision.upstream.clone(),
            auth_strength: decision.auth_strength,
            decided_by: decision.decided_by.clone(),
            decided_at: decision.decided_at,
        })
    }
}

/// Convenience verifier for a [`CloudToDevice::PinApprovalDecision`] relay frame.
pub fn verify_pin_approval_frame(
    pin_req: &PinDiffRequest,
    frame: &CloudToDevice,
    cloud_pubkey: &VerifyingKey,
    now: DateTime<Utc>,
) -> Result<PinApprovalOutcome, ApproveError> {
    match frame {
        CloudToDevice::PinApprovalDecision(decision) => {
            verify_pin_approval(pin_req, decision, cloud_pubkey, now)
        }
        other => Err(ApproveError::UnexpectedFrame {
            expected: "pin_approval_decision",
            actual: cloud_frame_kind(other),
        }),
    }
}

pub(crate) fn cloud_frame_kind(frame: &CloudToDevice) -> &'static str {
    match frame {
        CloudToDevice::AuthChallenge { .. } => "auth_challenge",
        CloudToDevice::ApprovalDecision { .. } => "approval_decision",
        CloudToDevice::FreezeCommand { .. } => "freeze_command",
        CloudToDevice::PolicySync { .. } => "policy_sync",
        CloudToDevice::PinApprovalDecision(_) => "pin_approval_decision",
        CloudToDevice::HeldActionDecision(_) => "held_action_decision",
    }
}

fn device_frame_kind(frame: &DeviceToCloud) -> &'static str {
    match frame {
        DeviceToCloud::AuthChallengeResponse { .. } => "auth_challenge_response",
        DeviceToCloud::Heartbeat { .. } => "heartbeat",
        DeviceToCloud::ApprovalRequest(_) => "approval_request",
        DeviceToCloud::AuditBatch(_) => "audit_batch",
        DeviceToCloud::SessionPaused { .. } => "session_paused",
        DeviceToCloud::PinDiffRequest(_) => "pin_diff_request",
        DeviceToCloud::HeldAction(_) => "held_action",
        DeviceToCloud::HeldActionResult(_) => "held_action_result",
    }
}
