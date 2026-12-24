//! Two-axis taint lattice (`TrustLevel × SensitivityLevel`), persistent artifact taint
//! propagation across sessions (`ArtifactKind::File` and `ArtifactKind::Memory`), ASPI-safe
//! raw provenance assembly, and Rule-of-Two hard-gate helpers.

use chrono::{DateTime, Utc};
use icy_store_sqlite::{ArtifactKind, SqliteStore};
use icy_types::{
    CanonicalCall, ProvenanceEntry, SensitivityLevel, TaintState, TrustLevel, Verdict,
};

use crate::error::PdpError;

/// Constructs a single-source [`TaintState`] observation on the 2-axis lattice.
#[must_use]
pub fn taint_observation(
    trust: TrustLevel,
    sens: SensitivityLevel,
    source: impl Into<String>,
) -> TaintState {
    let source = source.into();
    let tainted_sources = if source.trim().is_empty() {
        Vec::new()
    } else {
        vec![source]
    };
    TaintState {
        trust,
        sens,
        tainted_sources,
    }
}

/// Constructs an `Untrusted` (public sensitivity) taint observation for an external source.
#[must_use]
pub fn untrusted_source(source: impl Into<String>) -> TaintState {
    taint_observation(TrustLevel::Untrusted, SensitivityLevel::Public, source)
}

/// Constructs a `Sensitive` (trusted integrity) taint observation for a confidential source.
#[must_use]
pub fn sensitive_source(source: impl Into<String>) -> TaintState {
    taint_observation(TrustLevel::Trusted, SensitivityLevel::Sensitive, source)
}

/// Constructs an `Untrusted + Sensitive` taint observation.
#[must_use]
pub fn untrusted_sensitive_source(source: impl Into<String>) -> TaintState {
    taint_observation(TrustLevel::Untrusted, SensitivityLevel::Sensitive, source)
}

/// Returns `true` if `state` is the bottom element of the taint lattice with no tainted sources.
#[inline]
#[must_use]
pub fn is_clean(state: &TaintState) -> bool {
    state.trust == TrustLevel::Trusted
        && state.sens == SensitivityLevel::Public
        && state.tainted_sources.is_empty()
}

/// Returns `true` when the Rule-of-Two hard gate triggers:
/// effective taint holds both `Sensitive` AND `Untrusted`, and the target tool is either an
/// external egress sink or a state-mutating sink.
#[inline]
#[must_use]
pub fn rule_of_two_triggers(taint: &TaintState, is_egress: bool, is_mutating: bool) -> bool {
    taint.violates_rule_of_two() && (is_egress || is_mutating)
}

/// Returns the minimum fail-closed verdict enforced when Rule-of-Two triggers (`Ask` or `Deny`,
/// never `Allow`).
#[inline]
#[must_use]
pub fn rule_of_two_floor_verdict(default_verdict: Verdict) -> Verdict {
    default_verdict.compose(Verdict::Ask)
}

/// Resolved taint state and raw ASPI-safe provenance entries for a single call evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTaint {
    /// Persisted session taint loaded prior to joining this call's artifacts or inputs.
    pub prior_session_taint: TaintState,
    /// Session taint joined ONLY with `incoming_taint` (excluding unread call artifacts).
    pub incoming_merged_taint: TaintState,
    /// Effective taint state after monotonically joining persisted session taint, referenced
    /// persistent file/memory artifact taints, and incoming call taint.
    pub effective_taint: TaintState,
    /// Raw provenance ledger entries describing every non-clean taint source observed.
    pub provenance: Vec<ProvenanceEntry>,
}

/// Loads persisted session taint from SQLite and monotonically joins it in memory with every
/// referenced file artifact (`call.resolved_paths`), memory artifact (`memory_keys_read`), and
/// optional `incoming_taint`, building deterministic raw [`ProvenanceEntry`] records (zero prose).
///
/// Does not mutate `taint_ledger` directly; call [`persist_post_verdict_taint`] after composing
/// `final_verdict` so blocked (`Deny`) calls never pollute `taint_ledger` with unread artifacts.
pub(crate) async fn resolve_call_taint(
    store: &SqliteStore,
    call: &CanonicalCall,
    memory_keys_read: &[String],
    incoming_taint: Option<&TaintState>,
) -> Result<ResolvedTaint, PdpError> {
    let observed_at: DateTime<Utc> = call.received_at;
    let prior_session_taint = store.get_session_taint(&call.session_id).await?;
    let mut effective = prior_session_taint.clone();
    let mut provenance = Vec::new();

    // Entries carry the time the taint was seen, not the time of this call. Identical retries then
    // describe the same question, so the owner is asked once.
    if !is_clean(&prior_session_taint) {
        let observed_at = store
            .session_taint_updated_at(&call.session_id)
            .await?
            .unwrap_or(observed_at);
        if prior_session_taint.tainted_sources.is_empty() {
            provenance.push(ProvenanceEntry {
                source_id: format!("session:{}", call.session_id),
                kind: "session_taint".to_owned(),
                trust: prior_session_taint.trust,
                sens: prior_session_taint.sens,
                observed_at,
            });
        } else {
            for src in &prior_session_taint.tainted_sources {
                provenance.push(ProvenanceEntry {
                    source_id: src.clone(),
                    kind: "session_taint".to_owned(),
                    trust: prior_session_taint.trust,
                    sens: prior_session_taint.sens,
                    observed_at,
                });
            }
        }
    }

    // Track incoming call taint independently so it can still be recorded if non-clean.
    let mut incoming_merged_taint = prior_session_taint.clone();
    if let Some(incoming) = incoming_taint
        && !is_clean(incoming)
    {
        if incoming.tainted_sources.is_empty() {
            provenance.push(ProvenanceEntry {
                source_id: call.namespaced_tool.clone(),
                kind: "incoming_call".to_owned(),
                trust: incoming.trust,
                sens: incoming.sens,
                observed_at,
            });
        } else {
            for src in &incoming.tainted_sources {
                provenance.push(ProvenanceEntry {
                    source_id: src.clone(),
                    kind: "incoming_call".to_owned(),
                    trust: incoming.trust,
                    sens: incoming.sens,
                    observed_at,
                });
            }
        }
        incoming_merged_taint = incoming_merged_taint.join(incoming);
        effective = effective.join(incoming);
    }

    // Monotonically join persistent file artifact taint for each canonical path referenced by the call.
    for path in &call.resolved_paths {
        if path.canonical.trim().is_empty() {
            return Err(PdpError::InvalidRequest(
                "resolved_paths contains an empty canonical path".to_owned(),
            ));
        }

        let artifact_taint = store
            .get_artifact_taint(&path.canonical, ArtifactKind::File)
            .await?;

        if !is_clean(&artifact_taint) {
            let observed_at = store
                .artifact_taint_updated_at(&path.canonical, ArtifactKind::File)
                .await?
                .unwrap_or(observed_at);
            provenance.push(ProvenanceEntry {
                source_id: path.canonical.clone(),
                kind: ArtifactKind::File.as_str().to_owned(),
                trust: artifact_taint.trust,
                sens: artifact_taint.sens,
                observed_at,
            });
            effective = effective.join(&artifact_taint);
            effective = effective.join(&taint_observation(
                artifact_taint.trust,
                artifact_taint.sens,
                format!("file:{}", path.canonical),
            ));
        }
    }

    // Monotonically join persistent memory artifact taint for each memory key read by the call.
    for mem_key in memory_keys_read {
        if mem_key.trim().is_empty() {
            return Err(PdpError::InvalidRequest(
                "memory_keys_read contains an empty memory key".to_owned(),
            ));
        }

        let artifact_taint = store
            .get_artifact_taint(mem_key, ArtifactKind::Memory)
            .await?;

        if !is_clean(&artifact_taint) {
            let observed_at = store
                .artifact_taint_updated_at(mem_key, ArtifactKind::Memory)
                .await?
                .unwrap_or(observed_at);
            provenance.push(ProvenanceEntry {
                source_id: mem_key.clone(),
                kind: ArtifactKind::Memory.as_str().to_owned(),
                trust: artifact_taint.trust,
                sens: artifact_taint.sens,
                observed_at,
            });
            effective = effective.join(&artifact_taint);
            effective = effective.join(&taint_observation(
                artifact_taint.trust,
                artifact_taint.sens,
                format!("memory:{mem_key}"),
            ));
        }
    }

    Ok(ResolvedTaint {
        prior_session_taint,
        incoming_merged_taint,
        effective_taint: effective,
        provenance,
    })
}

/// Persists newly absorbed taint monotonically into `taint_ledger` after `final_verdict` is known.
///
/// - When `final_verdict != Verdict::Deny`: persists `effective_taint` (including file/memory
///   artifacts read by the call) if it strictly advances beyond `prior_session_taint`.
/// - When `final_verdict == Verdict::Deny`: does NOT absorb unread file/memory artifacts from the
///   blocked call; persists only `incoming_merged_taint` if an already-observed `incoming_taint`
///   was attached to the request.
pub(crate) async fn persist_post_verdict_taint(
    store: &SqliteStore,
    session_id: &str,
    resolved: &ResolvedTaint,
    final_verdict: Verdict,
) -> Result<TaintState, PdpError> {
    let target = if final_verdict == Verdict::Deny {
        &resolved.incoming_merged_taint
    } else {
        &resolved.effective_taint
    };

    if target != &resolved.prior_session_taint {
        tracing::debug!(
            session_id,
            final_verdict = ?final_verdict,
            trust = ?target.trust,
            sens = ?target.sens,
            "persisting monotonically joined session taint"
        );
        let merged = store.merge_session_taint(session_id, target).await?;
        if final_verdict != Verdict::Deny {
            return Ok(merged);
        }
    }

    Ok(resolved.effective_taint.clone())
}

/// Propagates a session's persisted taint monotonically onto a persistent file or agent memory
/// artifact in SQLite so subsequent sessions reading the artifact inherit its taint.
pub(crate) async fn propagate_session_taint_to_artifact(
    store: &SqliteStore,
    session_id: &str,
    artifact_key: &str,
    kind: ArtifactKind,
) -> Result<TaintState, PdpError> {
    let session_taint = store.get_session_taint(session_id).await?;
    if is_clean(&session_taint) {
        // Never downgrade any pre-existing taint on the artifact and avoid empty rows.
        return Ok(store.get_artifact_taint(artifact_key, kind).await?);
    }

    tracing::debug!(
        session_id,
        artifact_key,
        kind = kind.as_str(),
        trust = ?session_taint.trust,
        sens = ?session_taint.sens,
        "propagating persistent session taint to artifact"
    );

    Ok(store
        .merge_artifact_taint(artifact_key, kind, &session_taint)
        .await?)
}
