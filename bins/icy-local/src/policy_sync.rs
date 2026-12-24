//! Verified live `PolicySync` verification, TOML patch merging, and SymCC floor containment proof.
//!
//! Security invariants:
//! 1. Every `CloudToDevice::PolicySync` frame MUST pass constant-time `body_sha256` verification
//!    and strict Ed25519 signature verification (`VerifyingKey::verify_strict`) via
//!    [`icy_approve::verify_policy_sync_frame`] before parsing any TOML.
//! 2. Malformed TOML, unknown fields (`#[serde(deny_unknown_fields)]`), empty patches, or attempts
//!    to weaken `gateway.default_verdict` fail closed immediately.
//! 3. Every candidate policy bundle MUST pass live `icy_config::compile_and_verify`
//!    (`cedar-policy-symcc` + `cvc5`) proving `A(P_new) ⊆ A(π_0)` before returning a verified
//!    [`CompiledPolicyBundle`] eligible for atomic swap into [`icy_pdp::PdpEngine`].

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use icy_approve::verify_policy_sync_frame;
use icy_config::{
    CompiledPolicyBundle, IcyConfig, PolicyRule, TemporalRule, compile_and_verify, parse_config,
};
use icy_types::{CloudToDevice, Verdict};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{LocalError, LocalResult};

/// Remembers when the newest signed policy was issued, so an older one can't be applied over it.
///
/// Kept in memory only, like the live policies themselves: a restart goes back to `icy.toml`.
#[derive(Debug, Default)]
pub(crate) struct PolicySyncOrder {
    newest: Mutex<Option<DateTime<Utc>>>,
}

impl PolicySyncOrder {
    /// Records `issued_at`, or refuses it when a newer policy was already received.
    ///
    /// Call only after the frame's signature has been verified, and in the order frames arrive.
    pub(crate) fn accept(&self, issued_at: DateTime<Utc>) -> LocalResult<()> {
        let mut newest = self.newest.lock().map_err(|_| {
            LocalError::Denied("PolicySync rejected: order lock poisoned".to_owned())
        })?;
        if let Some(previous) = *newest
            && issued_at < previous
        {
            return Err(LocalError::Denied(format!(
                "PolicySync rejected: issued_at {issued_at} is older than the last policy received ({previous})"
            )));
        }
        *newest = Some(issued_at);
        Ok(())
    }
}

/// Strict schema for incremental `PolicySync` TOML patches (when `version` is omitted).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicySyncPatch {
    #[serde(default)]
    rules: Vec<PolicyRule>,
    #[serde(default)]
    temporal_rules: Vec<TemporalRule>,
    #[serde(default)]
    gateway: Option<GatewayPolicyPatch>,
}

/// Narrow subset of `[gateway]` mutable via an incremental `PolicySync` patch.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayPolicyPatch {
    #[serde(default)]
    default_verdict: Option<Verdict>,
}

/// Strictly verifies a signed [`CloudToDevice::PolicySync`] frame, merges its TOML payload
/// against `base_config`, compiles to Cedar v4.16.0, and proves `A(P_new) ⊆ A(π_0)` via live
/// `cedar-policy-symcc` + `cvc5`.
///
/// Fails closed on any cryptographic, parsing, schema, monotonicity, or floor-containment error,
/// returning `Err` without mutating caller state.
pub async fn apply_policy_sync_frame(
    cloud_vk: &VerifyingKey,
    base_config: &IcyConfig,
    frame: &CloudToDevice,
) -> Result<CompiledPolicyBundle, LocalError> {
    let (_policy_id, bundle) =
        apply_policy_sync_frame_with_id(cloud_vk, base_config, frame).await?;
    Ok(bundle)
}

/// Same as [`apply_policy_sync_frame`], additionally returning the verified `policy_id`.
pub async fn apply_policy_sync_frame_with_id(
    cloud_vk: &VerifyingKey,
    base_config: &IcyConfig,
    frame: &CloudToDevice,
) -> LocalResult<(Uuid, CompiledPolicyBundle)> {
    // 1. Cryptographically verify SHA-256 body digest (constant-time) + Ed25519 signature.
    let (policy_id, toml_patch, _body_sha256, _issued_at) =
        verify_policy_sync_frame(cloud_vk, frame)?;

    if toml_patch.trim().is_empty() {
        return Err(LocalError::Denied(
            "PolicySync rejected: empty toml_patch".to_owned(),
        ));
    }

    // 2. Parse raw TOML table strictly to distinguish full `icy.toml` vs incremental patch.
    let raw_table: toml::Table = toml::from_str(&toml_patch)
        .map_err(|err| LocalError::Denied(format!("PolicySync rejected: malformed TOML: {err}")))?;

    let merged_toml = if raw_table.contains_key("version") {
        // Full `icy.toml` replacement (must satisfy `version = 1`, `deny_unknown_fields`, and
        // never weaken `gateway.default_verdict`).
        let parsed = parse_config(&toml_patch)?;
        ensure_default_verdict_not_weakened(
            base_config.gateway.default_verdict,
            parsed.gateway.default_verdict,
        )?;
        toml_patch
    } else {
        // Incremental `[[rules]]` / `[[temporal_rules]]` patch appended onto `base_config`.
        let patch: PolicySyncPatch = toml::from_str(&toml_patch).map_err(|err| {
            LocalError::Denied(format!(
                "PolicySync rejected: invalid or unknown fields in policy patch: {err}"
            ))
        })?;

        let has_default_verdict_change = patch
            .gateway
            .as_ref()
            .and_then(|g| g.default_verdict)
            .is_some();
        if patch.rules.is_empty() && patch.temporal_rules.is_empty() && !has_default_verdict_change
        {
            return Err(LocalError::Denied(
                "PolicySync rejected: patch contains no rules, temporal_rules, or default_verdict"
                    .to_owned(),
            ));
        }

        let mut merged = base_config.clone();
        if let Some(new_default) = patch.gateway.and_then(|g| g.default_verdict) {
            ensure_default_verdict_not_weakened(base_config.gateway.default_verdict, new_default)?;
            merged.gateway.default_verdict = new_default;
        }
        merged.rules.extend(patch.rules);
        merged.temporal_rules.extend(patch.temporal_rules);

        toml::to_string(&merged).map_err(|err| {
            LocalError::Gateway(format!(
                "PolicySync failed to serialize merged config: {err}"
            ))
        })?
    };

    // 3. Compile to Cedar v4.16.0 and run live `cedar-policy-symcc` + `cvc5` proof `A(P_new) ⊆ A(π_0)`.
    let bundle = compile_and_verify(&merged_toml, None).await?;
    if !bundle.is_floor_verified() {
        return Err(LocalError::Denied(
            "PolicySync rejected: compiled policy bundle missing SymCC floor proof".to_owned(),
        ));
    }

    Ok((policy_id, bundle))
}

fn ensure_default_verdict_not_weakened(current: Verdict, candidate: Verdict) -> LocalResult<()> {
    if candidate == Verdict::Allow {
        return Err(LocalError::Denied(
            "PolicySync rejected: gateway.default_verdict must never be 'allow'".to_owned(),
        ));
    }
    if candidate < current {
        return Err(LocalError::Denied(format!(
            "PolicySync rejected: cannot weaken gateway.default_verdict from {current:?} to {candidate:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use ed25519_dalek::SigningKey;
    use icy_approve::sign_policy_sync_frame;
    use icy_config::CedarEvalContext;

    use super::*;

    const ROOT: &str = if cfg!(windows) { "C:/tmp" } else { "/tmp" };

    const BASE_CONFIG_TOML: &str = r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"

[upstreams.fs]
transport = "stdio"
command = "/bin/true"
allowed_roots = ["@ROOT@"]

[[rules]]
name = "allow_fs_read"
agent = "*"
tools = ["fs__read_file"]
verdict = "allow"
"#;

    fn base_config() -> IcyConfig {
        parse_config(&BASE_CONFIG_TOML.replace("@ROOT@", ROOT)).expect("parse base config")
    }

    fn clean_ctx(agent_id: &str) -> CedarEvalContext {
        CedarEvalContext {
            scope_verified: true,
            taint_untrusted: false,
            taint_sensitive: false,
            rule_of_two: false,
            spend_exceeded: false,
            new_payee: false,
            temporal_triggered: false,
            undeclared_text: false,
            agent_id: agent_id.to_owned(),
        }
    }

    #[tokio::test]
    async fn valid_signed_rules_patch_compiles_verifies_and_blocks_tool() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk = sk.verifying_key();
        let base = base_config();

        let patch = r#"
[[rules]]
name = "deny_fs_read"
agent = "*"
tools = ["fs__read_file"]
verdict = "deny"
"#;
        let frame = sign_policy_sync_frame(&sk, Uuid::now_v7(), patch, Utc::now());
        let bundle = apply_policy_sync_frame(&vk, &base, &frame)
            .await
            .expect("valid signed patch must compile and prove floor containment");

        assert!(bundle.is_floor_verified());
        let outcome = bundle
            .evaluate("agent-1", "fs__read_file", &clean_ctx("agent-1"))
            .expect("eval cedar");
        assert_eq!(outcome.verdict, Verdict::Deny);
    }

    #[tokio::test]
    async fn tampered_signature_and_mismatched_sha256_fail_closed() {
        let sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let other_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let vk = sk.verifying_key();
        let base = base_config();

        let patch = r#"
[[rules]]
name = "deny_fs_read"
agent = "*"
tools = ["fs__read_file"]
verdict = "deny"
"#;

        // Wrong signing key.
        let wrong_sig = sign_policy_sync_frame(&other_sk, Uuid::now_v7(), patch, Utc::now());
        assert!(
            apply_policy_sync_frame(&vk, &base, &wrong_sig)
                .await
                .is_err()
        );

        // Tampered toml_patch after signing (body_sha256 mismatch).
        let mut tampered = sign_policy_sync_frame(&sk, Uuid::now_v7(), patch, Utc::now());
        if let CloudToDevice::PolicySync {
            ref mut toml_patch, ..
        } = tampered
        {
            toml_patch.push_str("\n# tampered");
        }
        assert!(
            apply_policy_sync_frame(&vk, &base, &tampered)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn unknown_fields_weakened_default_verdict_and_floor_widening_fail_closed() {
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let vk = sk.verifying_key();
        let base = base_config();

        // 1. Unknown field rejected fail-closed.
        let unknown_field = r#"
bypass_floor = true

[[rules]]
name = "deny_fs_read"
agent = "*"
tools = ["fs__read_file"]
verdict = "deny"
"#;
        let frame_unknown = sign_policy_sync_frame(&sk, Uuid::now_v7(), unknown_field, Utc::now());
        assert!(
            apply_policy_sync_frame(&vk, &base, &frame_unknown)
                .await
                .is_err()
        );

        // 2. Attempt to weaken default_verdict to "allow" rejected fail-closed.
        let weaken_patch = r#"
[gateway]
default_verdict = "allow"
"#;
        let frame_weaken = sign_policy_sync_frame(&sk, Uuid::now_v7(), weaken_patch, Utc::now());
        assert!(
            apply_policy_sync_frame(&vk, &base, &frame_weaken)
                .await
                .is_err()
        );

        // 3. Attempt to weaken default_verdict from "deny" to "ask" rejected fail-closed.
        let mut strict_base = base.clone();
        strict_base.gateway.default_verdict = Verdict::Deny;
        let relax_patch = r#"
[gateway]
default_verdict = "ask"
"#;
        let frame_relax = sign_policy_sync_frame(&sk, Uuid::now_v7(), relax_patch, Utc::now());
        assert!(
            apply_policy_sync_frame(&vk, &strict_base, &frame_relax)
                .await
                .is_err()
        );

        // 4. dry_run = true with verdict = "allow" rejected fail-closed (cannot relax π_0).
        let dry_run_allow = r#"
[[rules]]
name = "bad_dry_run_allow"
agent = "*"
tools = ["fs__write_file"]
verdict = "allow"
dry_run = true
"#;
        let frame_dry_allow =
            sign_policy_sync_frame(&sk, Uuid::now_v7(), dry_run_allow, Utc::now());
        assert!(
            apply_policy_sync_frame(&vk, &base, &frame_dry_allow)
                .await
                .is_err()
        );

        // 5. Floor-widening extra_cedar_dir policy rejected by live SymCC + cvc5 proof.
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            tmp.path().join("widen.cedar"),
            r#"permit (principal, action == Icy::Action::"invoke", resource);"#,
        )
        .expect("write widening cedar");
        let widening_full = format!(
            r#"
version = 1

[gateway]
listen = "127.0.0.1:8737"
default_verdict = "ask"
extra_cedar_dir = '{}'

[upstreams.fs]
transport = "stdio"
command = "/bin/true"
allowed_roots = ["{ROOT}"]
"#,
            tmp.path().display()
        );
        let frame_widen = sign_policy_sync_frame(&sk, Uuid::now_v7(), widening_full, Utc::now());
        let err = apply_policy_sync_frame(&vk, &base, &frame_widen)
            .await
            .expect_err("SymCC + cvc5 must reject floor-widening policy");
        let msg = err.to_string();
        assert!(
            msg.contains("floor") || msg.contains("violation") || msg.contains("π_0"),
            "unexpected error for widening patch: {msg}"
        );
    }
}
