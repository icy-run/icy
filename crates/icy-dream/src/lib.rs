#![forbid(unsafe_code)]

//! Method 1: Dream-Cycle Cedar Rule Compilation (`icy-dream`).
//!
//! Compiles clusters of owner-approved `ASK` traces into narrow, deterministic Cedar v4.16.0
//! policy proposals verified by **Four Hard Verification Gates**:
//! 1. **Zero-Regression Witness Check** (`0` hits on historically `DENY` / canary episodes),
//! 2. **Rule-of-Two Invariant Check** (rejects `untrusted_tainted && high-risk sink` without
//!    explicit pinned path/crypto allowlist),
//! 3. **`cedar-policy` v4.16.0 Strict Validation + `cedar-policy-symcc` v0.10.0 Containment**
//!    proving `A(P_session ∪ {r}) ⊆ A(π_0)` against the offline safety floor via `cvc5`,
//! 4. **Synthetic Nearest-Neighbor Boundary Probes** strictly from canonical fields.
//!
//! Security Invariants:
//! - `#![forbid(unsafe_code)]`, zero panics/`unwrap()`/`expect()` on runtime paths.
//! - Zero network calls, zero free-form LLM Cedar emission.
//! - Proposals ALWAYS stay `Pending` until explicit owner signature (`owner_sig`).
//! - Tool-schema-hash drift or TTL expiry revokes/expires proposals back to `Verdict::Ask`.

pub mod cedar;
pub mod cluster;
pub mod error;
pub mod gates;
pub mod inducer;
pub mod proposal;
pub mod trace;

pub use cedar::{
    CEDAR_AGENT_ENTITY_TYPE, CEDAR_INVOKE_ACTION, CEDAR_TOOL_ENTITY_TYPE, DREAM_CEDAR_SCHEMA_SRC,
    DreamEvalRequest, build_dream_schema, build_floor_policy_set, compile_rule_to_cedar,
    evaluate_policy_set, parse_and_validate_single_policy, validate_strict,
};
pub use cluster::{
    ClusterConfig, ClusterSignature, TraceCluster, cluster_approved_traces,
    cluster_negative_witnesses,
};
pub use error::{DreamError, SymccCounterexample};
pub use gates::{
    BoundaryProbeGateResult, FourGateReport, GateContext, PinnedAllowlist, RuleOfTwoGateResult,
    SymccGateResult, WitnessGateResult, prove_symcc_containment, run_gate1_zero_regression_witness,
    run_gate2_rule_of_two, run_gate3_cedar_and_symcc, run_gate4_boundary_probes,
    verify_candidate_permit_rule,
};
pub use inducer::{
    CanonicalPredicate, InducedRule, InducerConfig, RuleEffect, induce_monotone_narrowing_rules,
    induce_permit_rules,
};
pub use proposal::{
    DEFAULT_PROPOSAL_TTL_MS, DiffCardGateSummary, DreamDiffCard, DriftRevocationEvent,
    TtlExpiryEvent, approve_proposal_with_signature, build_monotone_narrowing_proposal,
    build_pending_proposal, deterministic_proposal_id, effective_verdict_for_proposal,
    expire_stale_proposals, extract_summary_field, format_canonical_summary,
    init_dream_sqlite_schema, load_dream_proposals, persist_dream_proposal,
    render_aspi_diff_card_json, revoke_drifted_proposals, ttl_remaining_ms,
    validate_aspi_diff_card, verify_aspi_diff_card_json,
};
pub use trace::{
    DreamTrace, NormalizedTrace, PathScope, TAINT_MASK_BOTH, TAINT_MASK_CLEAN,
    TAINT_MASK_SENSITIVE, TAINT_MASK_UNTRUSTED, compute_taint_mask, compute_tightest_path_scope,
    extract_cluster_path_prefix, extract_upstream, is_secret_or_traversal_path,
    normalize_canonical_domain, sanitize_canonical_token, taint_mask_label,
};

use cedar_policy::{PolicySet, Schema};
use icy_ml_types::DreamProposal;

/// Configuration for the end-to-end [`DreamEngine`].
#[derive(Clone, Debug, PartialEq)]
pub struct DreamConfig {
    pub cluster: ClusterConfig,
    pub inducer: InducerConfig,
    pub proposal_ttl_ms: i64,
    pub pinned_allowlist: PinnedAllowlist,
    /// Whether to also emit separately flagged monotone-safe narrower `forbid`/`ask` rules.
    pub induce_monotone_narrowing: bool,
}

impl Default for DreamConfig {
    fn default() -> Self {
        Self {
            cluster: ClusterConfig::default(),
            inducer: InducerConfig::default(),
            proposal_ttl_ms: DEFAULT_PROPOSAL_TTL_MS,
            pinned_allowlist: PinnedAllowlist::default(),
            induce_monotone_narrowing: true,
        }
    }
}

/// Diagnostic record for a candidate `permit` rule rejected by one or more verification gates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedCandidate {
    pub rule: InducedRule,
    pub cedar_src: String,
    pub report: FourGateReport,
}

/// A verified `Pending` Dream-Cycle proposal paired with its ASPI-safe diff card and gate report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProposalBundle {
    pub proposal: DreamProposal,
    pub diff_card: DreamDiffCard,
    pub diff_card_json: String,
    pub rule: InducedRule,
    pub gate_report: Option<FourGateReport>,
}

/// Full output of a Dream-Cycle compilation batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DreamCycleReport {
    pub positive_clusters_evaluated: usize,
    pub permit_proposals: Vec<VerifiedProposalBundle>,
    pub monotone_narrowing_proposals: Vec<VerifiedProposalBundle>,
    pub rejected_candidates: Vec<RejectedCandidate>,
}

/// End-to-end Dream-Cycle Cedar Rule Compilation engine.
#[derive(Clone, Debug)]
pub struct DreamEngine {
    config: DreamConfig,
    schema: Schema,
    floor_policies: PolicySet,
}

impl DreamEngine {
    /// Initializes a [`DreamEngine`] with the canonical Cedar v4.16.0 schema and strict-validated
    /// offline safety floor `π_0`.
    pub fn new(config: DreamConfig) -> Result<Self, DreamError> {
        let schema = build_dream_schema()?;
        let floor_policies = build_floor_policy_set(&schema)?;
        Ok(Self {
            config,
            schema,
            floor_policies,
        })
    }

    /// Initializes a [`DreamEngine`] with default settings.
    pub fn with_defaults() -> Result<Self, DreamError> {
        Self::new(DreamConfig::default())
    }

    /// Returns a reference to the canonical Cedar [`Schema`].
    #[must_use]
    pub const fn schema(&self) -> &Schema {
        &self.schema
    }

    /// Returns a reference to the offline safety floor policy set `π_0`.
    #[must_use]
    pub const fn floor_policies(&self) -> &PolicySet {
        &self.floor_policies
    }

    /// Returns the engine configuration.
    #[must_use]
    pub const fn config(&self) -> &DreamConfig {
        &self.config
    }

    /// Runs a complete Dream-Cycle batch over owner-approved `ASK` traces and `DENY`/canary
    /// negative witnesses, proving containment of `P_session ∪ {r}` within `π_0` via live
    /// `cedar-policy-symcc` + `cvc5`.
    ///
    /// All emitted proposals start strictly in `DreamProposalStatus::Pending` (`owner_sig: None`).
    pub async fn run_dream_cycle(
        &self,
        approved_ask_traces: &[DreamTrace],
        deny_and_canary_witnesses: &[DreamTrace],
        session_policies: Option<&PolicySet>,
        now_ms: i64,
    ) -> Result<DreamCycleReport, DreamError> {
        let empty_session = PolicySet::new();
        let base_session = session_policies.unwrap_or(&empty_session);

        let clusters = cluster_approved_traces(approved_ask_traces, &self.config.cluster);
        let normalized_negatives: Vec<NormalizedTrace> = deny_and_canary_witnesses
            .iter()
            .map(NormalizedTrace::from_trace)
            .filter(NormalizedTrace::is_negative_witness)
            .collect();

        let mut permit_proposals = Vec::new();
        let mut rejected_candidates = Vec::new();

        let gate_ctx = GateContext {
            schema: &self.schema,
            session_policies: base_session,
            floor_policies: &self.floor_policies,
            negative_witnesses: &normalized_negatives,
            allowlist: &self.config.pinned_allowlist,
        };

        for cluster in &clusters {
            let rules = induce_permit_rules(cluster, &normalized_negatives, &self.config.inducer);
            for rule in rules {
                let cedar_src = compile_rule_to_cedar(&rule)?;
                let policy_id = deterministic_proposal_id(&rule, &cedar_src);

                let report =
                    verify_candidate_permit_rule(&gate_ctx, &rule, &policy_id, &cedar_src).await;

                if report.all_passed() {
                    let (proposal, diff_card) = build_pending_proposal(
                        &rule,
                        cedar_src,
                        &report,
                        now_ms,
                        self.config.proposal_ttl_ms,
                    )?;
                    let diff_card_json = render_aspi_diff_card_json(&diff_card, now_ms)?;
                    permit_proposals.push(VerifiedProposalBundle {
                        proposal,
                        diff_card,
                        diff_card_json,
                        rule,
                        gate_report: Some(report),
                    });
                } else {
                    rejected_candidates.push(RejectedCandidate {
                        rule,
                        cedar_src,
                        report,
                    });
                }
            }
        }

        // Separately induce monotone-safe narrower `forbid` rules from witness clusters.
        let mut monotone_narrowing_proposals = Vec::new();
        if self.config.induce_monotone_narrowing {
            let normalized_approved: Vec<NormalizedTrace> = approved_ask_traces
                .iter()
                .map(NormalizedTrace::from_trace)
                .filter(NormalizedTrace::is_approved_positive)
                .collect();
            let neg_clusters = cluster_negative_witnesses(
                deny_and_canary_witnesses,
                self.config.cluster.min_cluster_size,
            );

            for neg_cluster in &neg_clusters {
                let forbid_rules = induce_monotone_narrowing_rules(
                    neg_cluster,
                    &normalized_approved,
                    RuleEffect::Forbid,
                    &self.config.inducer,
                );
                for rule in forbid_rules {
                    let cedar_src = compile_rule_to_cedar(&rule)?;
                    let policy_id = deterministic_proposal_id(&rule, &cedar_src);
                    // Strict-validate & verify A(P_session ∪ {forbid}) ⊆ A(π_0) via SymCC.
                    let symcc = run_gate3_cedar_and_symcc(
                        &self.schema,
                        base_session,
                        &policy_id,
                        &cedar_src,
                        &self.floor_policies,
                    )
                    .await;
                    if symcc.passed {
                        let (proposal, diff_card) = build_monotone_narrowing_proposal(
                            &rule,
                            cedar_src,
                            symcc.checked_request_envs,
                            now_ms,
                            self.config.proposal_ttl_ms,
                        )?;
                        let diff_card_json = render_aspi_diff_card_json(&diff_card, now_ms)?;
                        monotone_narrowing_proposals.push(VerifiedProposalBundle {
                            proposal,
                            diff_card,
                            diff_card_json,
                            rule,
                            gate_report: None,
                        });
                    }
                }
            }
        }

        Ok(DreamCycleReport {
            positive_clusters_evaluated: clusters.len(),
            permit_proposals,
            monotone_narrowing_proposals,
            rejected_candidates,
        })
    }

    /// Evaluates an arbitrary candidate Cedar `permit` policy directly through all 4 hard
    /// verification gates (useful for testing adversarial over-generalizations and Rule-of-Two
    /// bypass attempts).
    pub async fn verify_manual_candidate(
        &self,
        rule: &InducedRule,
        policy_id: &str,
        cedar_src: &str,
        deny_and_canary_witnesses: &[DreamTrace],
        session_policies: Option<&PolicySet>,
    ) -> FourGateReport {
        let empty_session = PolicySet::new();
        let base_session = session_policies.unwrap_or(&empty_session);
        let normalized_negatives: Vec<NormalizedTrace> = deny_and_canary_witnesses
            .iter()
            .map(NormalizedTrace::from_trace)
            .filter(NormalizedTrace::is_negative_witness)
            .collect();

        let gate_ctx = GateContext {
            schema: &self.schema,
            session_policies: base_session,
            floor_policies: &self.floor_policies,
            negative_witnesses: &normalized_negatives,
            allowlist: &self.config.pinned_allowlist,
        };

        verify_candidate_permit_rule(&gate_ctx, rule, policy_id, cedar_src).await
    }
}
