//! Remote MCP tool-schema pin-update verification and pending-diff tracking.
//!
//! Security invariants:
//! - Canonical Ed25519 signing transcript delegates to `icy_approve::DOMAIN_PIN_APPROVAL_DECISION`
//!   (`b"icy.v1.pin_approval_decision\0"`) and strict verification (`VerifyingKey::verify_strict`).
//! - Only `AuthStrength::Passkey` or `AuthStrength::Totp` (`auth_strength.can_approve_pin()`)
//!   may approve a remote pin update; `Sms` and `Discord` fail closed immediately.
//! - Rejects expired `PinDiffRequest`s (`now > pin_req.expires_at` or `decided_at > expires_at`),
//!   wrong `upstream`, empty `decided_by`, or mismatched `new_bundle_sha256` (constant-time).
//! - All `ToolSchemaDiff` entries contain strictly canonical `(description, inputSchema)` JSON
//!   with zero agent-authored prose (ASPI-safe).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use icy_approve::{
    DOMAIN_PIN_APPROVAL_DECISION as APPROVE_DOMAIN_PIN_APPROVAL_DECISION,
    canonical_pin_approval_signing_bytes, ct_eq_32,
    sign_pin_approval_decision as approve_sign_pin_approval_decision, verify_pin_approval,
};
use icy_canon::{ToolDefinition, canonical_json_sha256, canonicalize_json_value, hex_encode_32};
use icy_store_sqlite::ToolSchemaPin;
use icy_types::{AuthStrength, PinApprovalDecision, PinDiffRequest, ToolSchemaDiff};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};

/// Domain separation prefix for signed `PinApprovalDecision` relay frames (shared with `icy-approve`).
pub const DOMAIN_PIN_APPROVAL_DECISION: &[u8] = APPROVE_DOMAIN_PIN_APPROVAL_DECISION;

/// Default TTL (15 minutes) for pending remote pin-update requests.
pub const DEFAULT_PIN_DIFF_TTL_SECS: i64 = 900;

/// Constructs domain-separated canonical signing bytes for a [`PinApprovalDecision`] via
/// [`icy_approve::canonical_pin_approval_signing_bytes`].
#[must_use]
pub fn pin_approval_decision_signing_bytes(
    pin_request_id: Uuid,
    upstream: &str,
    approved: bool,
    new_bundle_sha256: &[u8; 32],
    auth_strength: AuthStrength,
    decided_by: &str,
    decided_at: DateTime<Utc>,
) -> Vec<u8> {
    canonical_pin_approval_signing_bytes(
        pin_request_id,
        upstream,
        approved,
        new_bundle_sha256,
        auth_strength,
        decided_by,
        decided_at,
    )
}

/// Signs a [`PinApprovalDecision`] using [`icy_approve::sign_pin_approval_decision`].
#[allow(clippy::too_many_arguments)]
#[must_use]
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
    approve_sign_pin_approval_decision(
        signing_key,
        pin_request_id,
        upstream,
        approved,
        new_bundle_sha256,
        auth_strength,
        decided_by,
        decided_at,
    )
}

/// Strictly verifies a [`PinApprovalDecision`] against its pending [`PinDiffRequest`],
/// the configured cloud [`VerifyingKey`], and current UTC time `now` via
/// [`icy_approve::verify_pin_approval`].
pub fn verify_pin_approval_decision(
    pin_req: &PinDiffRequest,
    decision: &PinApprovalDecision,
    cloud_pubkey: &VerifyingKey,
    now: DateTime<Utc>,
) -> LocalResult<()> {
    verify_pin_approval(pin_req, decision, cloud_pubkey, now)
        .map(|_| ())
        .map_err(|err| LocalError::Denied(err.to_string()))
}

/// Computes the deterministic bundle SHA-256 over all canonical tool definitions for an upstream.
pub fn compute_tool_bundle_sha256(defs: &[ToolDefinition]) -> LocalResult<[u8; 32]> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for def in defs {
        let (_, sha) = def.canonical_pin_digest()?;
        entries.insert(def.namespaced_tool(), hex_encode_32(&sha));
    }
    let val = serde_json::to_value(entries)?;
    Ok(canonical_json_sha256(&val)?)
}

/// Pending remote pin-update bundle waiting for a signed [`PinApprovalDecision`] from `icy-cloud`.
#[derive(Clone, Debug)]
pub struct PendingPinUpdate {
    /// Wire frame sent to `icy-cloud`.
    pub request: PinDiffRequest,
    /// Exact observed v2 tool definitions matching `request.new_bundle_sha256`.
    pub candidate_definitions: Vec<ToolDefinition>,
}

/// Builds a canonical, ASPI-safe [`PendingPinUpdate`] comparing persisted SQLite pins for
/// `upstream` against the newly observed `observed_defs`.
///
/// Returns `Ok(None)` if no tools were added, removed, or changed.
pub fn build_pin_diff_request(
    upstream: &str,
    previous_pins: &BTreeMap<String, ToolSchemaPin>,
    observed_defs: &[ToolDefinition],
    ttl_secs: i64,
    now: DateTime<Utc>,
) -> LocalResult<Option<PendingPinUpdate>> {
    let mut observed_by_name: BTreeMap<String, (&ToolDefinition, [u8; 32])> = BTreeMap::new();
    for def in observed_defs {
        if def.upstream != upstream {
            continue;
        }
        let (_, sha) = def.canonical_pin_digest()?;
        observed_by_name.insert(def.namespaced_tool(), (def, sha));
    }

    let mut added_tools = Vec::new();
    let mut changed_schemas = Vec::new();
    let mut removed_tools = Vec::new();

    for (namespaced, (def, new_sha)) in &observed_by_name {
        let proposed_canonical = canonicalize_json_value(&json!({
            "description": def.description,
            "inputSchema": def.input_schema,
        }));

        match previous_pins.get(namespaced) {
            None => {
                added_tools.push(ToolSchemaDiff {
                    namespaced_tool: namespaced.clone(),
                    previous_sha256: None,
                    new_sha256: *new_sha,
                    canonical_schema_diff: json!({
                        "change": "added",
                        "proposed": proposed_canonical,
                    }),
                });
            }
            Some(prev) if prev.schema_sha256 != *new_sha => {
                let prev_schema = parse_prev_schema(&prev.schema_json);
                changed_schemas.push(ToolSchemaDiff {
                    namespaced_tool: namespaced.clone(),
                    previous_sha256: Some(prev.schema_sha256),
                    new_sha256: *new_sha,
                    canonical_schema_diff: json!({
                        "change": "modified",
                        "previous": prev_schema,
                        "proposed": proposed_canonical,
                    }),
                });
            }
            Some(_) => {}
        }
    }

    for prev_name in previous_pins.keys() {
        if !observed_by_name.contains_key(prev_name) {
            removed_tools.push(prev_name.clone());
        }
    }

    if added_tools.is_empty() && changed_schemas.is_empty() && removed_tools.is_empty() {
        return Ok(None);
    }

    let candidate_definitions: Vec<ToolDefinition> = observed_by_name
        .values()
        .map(|(def, _)| (*def).clone())
        .collect();
    let new_bundle_sha256 = compute_tool_bundle_sha256(&candidate_definitions)?;
    let expires_at = now + ChronoDuration::seconds(ttl_secs.max(1));

    let request = PinDiffRequest {
        pin_request_id: Uuid::now_v7(),
        upstream: upstream.to_owned(),
        added_tools,
        removed_tools,
        changed_schemas,
        new_bundle_sha256,
        expires_at,
    };

    Ok(Some(PendingPinUpdate {
        request,
        candidate_definitions,
    }))
}

fn parse_prev_schema(schema_json: &str) -> Value {
    match serde_json::from_str::<Value>(schema_json) {
        Ok(val) => {
            let desc = val
                .get("description")
                .cloned()
                .unwrap_or_else(|| Value::String(String::new()));
            let input_schema = val
                .get("inputSchema")
                .or_else(|| val.get("input_schema"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            canonicalize_json_value(&json!({
                "description": desc,
                "inputSchema": input_schema,
            }))
        }
        Err(_) => json!({}),
    }
}

/// Thread-safe registry of in-flight remote [`PendingPinUpdate`] requests awaiting signed
/// [`PinApprovalDecision`] frames from `icy-cloud`.
#[derive(Debug, Default)]
pub struct PinUpdateRegistry {
    pending: Mutex<HashMap<Uuid, PendingPinUpdate>>,
}

impl PinUpdateRegistry {
    /// Registers a pending pin-update request (replacing any superseded pending request for the
    /// same upstream with an older bundle hash).
    pub fn register(&self, update: PendingPinUpdate) -> PinDiffRequest {
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let upstream = update.request.upstream.clone();
        // If an identical unexpired request for this upstream & bundle is already pending,
        // reuse it rather than spamming duplicate PinDiffRequest frames.
        let now = Utc::now();
        if let Some(existing) = guard.values().find(|p| {
            p.request.upstream == upstream
                && ct_eq_32(
                    &p.request.new_bundle_sha256,
                    &update.request.new_bundle_sha256,
                )
                && p.request.expires_at > now
        }) {
            return existing.request.clone();
        }
        guard.retain(|_, p| p.request.upstream != upstream);
        let req = update.request.clone();
        guard.insert(req.pin_request_id, update);
        req
    }

    /// Clones a pending pin-update entry by `pin_request_id` without removing it.
    #[must_use]
    pub fn get(&self, pin_request_id: Uuid) -> Option<PendingPinUpdate> {
        let guard = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(&pin_request_id).cloned()
    }

    /// Removes and returns a pending pin-update entry by `pin_request_id` (single-use consumption).
    #[must_use]
    pub fn remove(&self, pin_request_id: Uuid) -> Option<PendingPinUpdate> {
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&pin_request_id)
    }

    /// Lists all currently pending [`PinDiffRequest`] entries.
    #[must_use]
    pub fn list(&self) -> Vec<PinDiffRequest> {
        let guard = self
            .pending
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.values().map(|p| p.request.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    fn random_signing_key() -> SigningKey {
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    fn sample_pin_req(now: DateTime<Utc>) -> PinDiffRequest {
        PinDiffRequest {
            pin_request_id: Uuid::now_v7(),
            upstream: "gmail".to_owned(),
            added_tools: Vec::new(),
            removed_tools: Vec::new(),
            changed_schemas: vec![ToolSchemaDiff {
                namespaced_tool: "gmail__send".to_owned(),
                previous_sha256: Some([0x11; 32]),
                new_sha256: [0x22; 32],
                canonical_schema_diff: json!({ "change": "modified" }),
            }],
            new_bundle_sha256: [0x33; 32],
            expires_at: now + ChronoDuration::seconds(300),
        }
    }

    #[test]
    fn passkey_and_totp_signed_decisions_verify_while_sms_discord_tampered_expired_fail_closed() {
        let sk = random_signing_key();
        let vk = sk.verifying_key();
        let now = Utc::now();
        let req = sample_pin_req(now);

        // Passkey succeeds.
        let passkey_dec = sign_pin_approval_decision(
            &sk,
            req.pin_request_id,
            &req.upstream,
            true,
            req.new_bundle_sha256,
            AuthStrength::Passkey,
            "owner@example.com",
            now,
        );
        verify_pin_approval_decision(&req, &passkey_dec, &vk, now)
            .expect("Passkey decision must verify");

        // TOTP succeeds.
        let totp_dec = sign_pin_approval_decision(
            &sk,
            req.pin_request_id,
            &req.upstream,
            true,
            req.new_bundle_sha256,
            AuthStrength::Totp,
            "owner@example.com",
            now,
        );
        verify_pin_approval_decision(&req, &totp_dec, &vk, now).expect("TOTP decision must verify");

        // SMS and Discord fail closed even with a valid cloud signature.
        for weak in [AuthStrength::Sms, AuthStrength::Discord] {
            let weak_dec = sign_pin_approval_decision(
                &sk,
                req.pin_request_id,
                &req.upstream,
                true,
                req.new_bundle_sha256,
                weak,
                "owner@example.com",
                now,
            );
            assert!(
                verify_pin_approval_decision(&req, &weak_dec, &vk, now).is_err(),
                "{weak:?} must fail closed for remote pin approval"
            );
        }

        // Tampered signature / wrong bundle hash / expired request all fail closed.
        let mut tampered_sig = passkey_dec.clone();
        tampered_sig.cloud_sig[0] ^= 0xff;
        assert!(verify_pin_approval_decision(&req, &tampered_sig, &vk, now).is_err());

        let wrong_bundle = sign_pin_approval_decision(
            &sk,
            req.pin_request_id,
            &req.upstream,
            true,
            [0x99; 32],
            AuthStrength::Passkey,
            "owner@example.com",
            now,
        );
        assert!(verify_pin_approval_decision(&req, &wrong_bundle, &vk, now).is_err());

        let after_expiry = req.expires_at + ChronoDuration::seconds(1);
        assert!(verify_pin_approval_decision(&req, &passkey_dec, &vk, after_expiry).is_err());
    }
}
