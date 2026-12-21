//! Deterministic pure-Rust CN2/RIPPER greedy covering rule inducer (`<5 MB` RAM).
//!
//! Induces shortest conjunctive predicates strictly from normalized canonical fields:
//! `tool_name`, `sink_class`, `path_prefix`/`path_exact`, `domain`, `taint_untrusted`,
//! `taint_sensitive`, and `tool_schema_hash`.
//!
//! Never reads or emits free-form LLM/agent prose.

use std::collections::BTreeSet;

use icy_ml_types::SinkClass;
use serde::{Deserialize, Serialize};

use crate::cluster::TraceCluster;
use crate::trace::{
    NormalizedTrace, PathScope, compute_tightest_path_scope, is_secret_or_traversal_path,
};

/// Effect of an induced Dream-Cycle Cedar policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    /// Narrow `permit` rule — MUST pass all 4 verification gates and stay `Pending` until
    /// explicitly signed by the owner.
    Permit,
    /// Monotone-safe narrower `forbid` rule (can only restrict permissions).
    Forbid,
    /// Monotone-safe narrower `ask` escalation rule (implemented in Cedar as a `forbid`
    /// on auto-permit, forcing owner confirmation).
    Ask,
}

impl RuleEffect {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Forbid => "forbid",
            Self::Ask => "ask",
        }
    }

    /// Returns `true` if this effect is monotone-safe (can only tighten, never widen).
    #[inline]
    pub const fn is_monotone_safe(self) -> bool {
        matches!(self, Self::Forbid | Self::Ask)
    }
}

/// Atomic predicate selector drawn strictly from normalized canonical fields.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CanonicalPredicate {
    ToolName {
        upstream: String,
        namespaced_name: String,
    },
    SinkClassEq(SinkClass),
    ToolSchemaHashEq(String),
    TaintUntrusted(bool),
    TaintSensitive(bool),
    PathScope(PathScope),
    DomainEq(String),
    /// Explicit pinned allowlist marker (only set when caller provides a pinned allowlist).
    PinnedAllowlist(bool),
}

impl CanonicalPredicate {
    /// Evaluates this single predicate against a [`NormalizedTrace`].
    pub fn matches(&self, trace: &NormalizedTrace) -> bool {
        match self {
            Self::ToolName {
                upstream,
                namespaced_name,
            } => trace.upstream == *upstream && trace.tool_name == *namespaced_name,
            Self::SinkClassEq(s) => trace.sink_class == *s,
            Self::ToolSchemaHashEq(h) => trace.tool_schema_hash_hex == *h,
            Self::TaintUntrusted(flag) => trace.has_untrusted_taint == *flag,
            Self::TaintSensitive(flag) => trace.has_sensitive_taint == *flag,
            Self::PathScope(scope) => trace
                .canonical_path
                .as_deref()
                .is_some_and(|p| scope.matches(p)),
            Self::DomainEq(dom) => trace.domain.as_deref() == Some(dom.as_str()),
            Self::PinnedAllowlist(_) => true,
        }
    }

    /// Canonical sort key ensuring deterministic predicate ordering and deduplication.
    pub fn attribute_kind_rank(&self) -> u8 {
        match self {
            Self::ToolName { .. } => 0,
            Self::SinkClassEq(_) => 1,
            Self::ToolSchemaHashEq(_) => 2,
            Self::TaintUntrusted(_) => 3,
            Self::TaintSensitive(_) => 4,
            Self::PathScope(_) => 5,
            Self::DomainEq(_) => 6,
            Self::PinnedAllowlist(_) => 7,
        }
    }
}

/// A conjunctive rule induced by CN2/RIPPER over normalized canonical attributes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InducedRule {
    pub effect: RuleEffect,
    pub monotone_safe: bool,
    pub tool_name: String,
    pub upstream: String,
    pub sink_class: SinkClass,
    pub tool_schema_hash_hex: String,
    pub predicates: Vec<CanonicalPredicate>,
    pub positive_support: usize,
    pub negative_hits: usize,
}

impl InducedRule {
    /// Evaluates the full conjunctive rule against a [`NormalizedTrace`].
    pub fn matches(&self, trace: &NormalizedTrace) -> bool {
        self.predicates.iter().all(|p| p.matches(trace))
    }

    /// Extracts the induced [`PathScope`] constraint, if any.
    pub fn path_scope(&self) -> Option<&PathScope> {
        self.predicates.iter().find_map(|p| match p {
            CanonicalPredicate::PathScope(scope) => Some(scope),
            _ => None,
        })
    }

    /// Extracts the induced canonical domain constraint, if any.
    pub fn domain(&self) -> Option<&str> {
        self.predicates.iter().find_map(|p| match p {
            CanonicalPredicate::DomainEq(d) => Some(d.as_str()),
            _ => None,
        })
    }

    /// Returns `Some(true/false)` if `taint_untrusted` is constrained.
    pub fn taint_untrusted_constraint(&self) -> Option<bool> {
        self.predicates.iter().find_map(|p| match p {
            CanonicalPredicate::TaintUntrusted(v) => Some(*v),
            _ => None,
        })
    }

    /// Returns `Some(true/false)` if `taint_sensitive` is constrained.
    pub fn taint_sensitive_constraint(&self) -> Option<bool> {
        self.predicates.iter().find_map(|p| match p {
            CanonicalPredicate::TaintSensitive(v) => Some(*v),
            _ => None,
        })
    }

    /// Returns `true` if the rule explicitly requires `context.pinned_allowlist == true`.
    pub fn requires_pinned_allowlist(&self) -> bool {
        self.predicates
            .iter()
            .any(|p| matches!(p, CanonicalPredicate::PinnedAllowlist(true)))
    }
}

/// Configuration for the deterministic CN2/RIPPER greedy covering inducer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InducerConfig {
    /// Minimum number of uncovered positive traces a rule must cover.
    pub min_support: usize,
    /// Beam width for CN2 beam search (bounded for `<5 MB` memory guarantee).
    pub beam_width: usize,
    /// Maximum conjunctive selectors per rule.
    pub max_predicates: usize,
}

impl Default for InducerConfig {
    fn default() -> Self {
        Self {
            min_support: 5,
            beam_width: 8,
            max_predicates: 8,
        }
    }
}

/// Induces narrow `Permit` rules for a positive [`TraceCluster`] against all negative witnesses
/// using deterministic CN2/RIPPER greedy covering + reduced-error pruning.
///
/// Every induced `Permit` rule:
/// - Covers `>= config.min_support` positives and `0` negative witnesses,
/// - Pins `tool_name`, `sink_class`, and `tool_schema_hash` (required for drift revocation),
/// - Never over-generalizes to secret paths or bare `/`.
pub fn induce_permit_rules(
    cluster: &TraceCluster,
    negative_witnesses: &[NormalizedTrace],
    config: &InducerConfig,
) -> Vec<InducedRule> {
    let positives = &cluster.members;
    let min_support = config.min_support.max(1);
    if positives.len() < min_support {
        return Vec::new();
    }

    let mut uncovered: Vec<usize> = (0..positives.len()).collect();
    let mut induced = Vec::new();

    while uncovered.len() >= min_support {
        let selectors = build_candidate_selectors(positives, &uncovered);
        if selectors.is_empty() {
            break;
        }

        let Some(best_complex) = cn2_beam_search(
            positives,
            &uncovered,
            negative_witnesses,
            &selectors,
            config,
        ) else {
            break;
        };

        let covered_pos: Vec<usize> = uncovered
            .iter()
            .copied()
            .filter(|&idx| {
                positives
                    .get(idx)
                    .is_some_and(|t| best_complex.iter().all(|p| p.matches(t)))
            })
            .collect();

        if covered_pos.len() < min_support {
            break;
        }

        // Anchor mandatory safety fields on the covered positive subset so every permit rule
        // is strictly pinned to tool, sink, schema hash, taint state, and tightest scope.
        let anchored = anchor_and_prune_permit_rule(
            &best_complex,
            positives,
            &covered_pos,
            negative_witnesses,
        );

        let Some(final_preds) = anchored else {
            // Could not satisfy zero-negative + safety anchoring on this subset; remove these
            // uncovered indices to prevent infinite loops.
            let covered_set: BTreeSet<usize> = covered_pos.into_iter().collect();
            uncovered.retain(|idx| !covered_set.contains(idx));
            continue;
        };

        // Recompute exact support and negative hits after anchoring/pruning.
        let final_covered: Vec<usize> = uncovered
            .iter()
            .copied()
            .filter(|&idx| {
                positives
                    .get(idx)
                    .is_some_and(|t| final_preds.iter().all(|p| p.matches(t)))
            })
            .collect();

        let neg_hits = negative_witnesses
            .iter()
            .filter(|w| final_preds.iter().all(|p| p.matches(w)))
            .count();

        if final_covered.len() < min_support || neg_hits > 0 {
            let covered_set: BTreeSet<usize> = covered_pos.into_iter().collect();
            uncovered.retain(|idx| !covered_set.contains(idx));
            continue;
        }

        let Some(rep) = final_covered.first().and_then(|&i| positives.get(i)) else {
            break;
        };

        induced.push(InducedRule {
            effect: RuleEffect::Permit,
            monotone_safe: false,
            tool_name: rep.tool_name.clone(),
            upstream: rep.upstream.clone(),
            sink_class: rep.sink_class,
            tool_schema_hash_hex: rep.tool_schema_hash_hex.clone(),
            predicates: final_preds,
            positive_support: final_covered.len(),
            negative_hits: neg_hits,
        });

        let covered_set: BTreeSet<usize> = final_covered.into_iter().collect();
        uncovered.retain(|idx| !covered_set.contains(idx));
    }

    induced
}

/// Induces monotone-safe narrower `Forbid` or `Ask` rules from a cluster of `DENY` / canary
/// witnesses (treating approved traces as negatives so the induced narrowing rule never
/// regresses previously owner-approved workflows).
pub fn induce_monotone_narrowing_rules(
    witness_cluster: &TraceCluster,
    approved_traces: &[NormalizedTrace],
    effect: RuleEffect,
    config: &InducerConfig,
) -> Vec<InducedRule> {
    if !effect.is_monotone_safe() {
        return Vec::new();
    }

    let targets = &witness_cluster.members;
    let min_support = config.min_support.max(1);
    if targets.len() < min_support {
        return Vec::new();
    }

    let mut uncovered: Vec<usize> = (0..targets.len()).collect();
    let mut induced = Vec::new();

    while uncovered.len() >= min_support {
        let selectors = build_candidate_selectors(targets, &uncovered);
        if selectors.is_empty() {
            break;
        }

        let Some(best_complex) =
            cn2_beam_search(targets, &uncovered, approved_traces, &selectors, config)
        else {
            break;
        };

        let covered_targets: Vec<usize> = uncovered
            .iter()
            .copied()
            .filter(|&idx| {
                targets
                    .get(idx)
                    .is_some_and(|t| best_complex.iter().all(|p| p.matches(t)))
            })
            .collect();

        if covered_targets.len() < min_support {
            break;
        }

        // Prune redundant selectors while keeping zero overlap with approved traces.
        let mut pruned = best_complex;
        ripper_prune_in_place(&mut pruned, targets, &covered_targets, approved_traces, &[]);

        let neg_hits = approved_traces
            .iter()
            .filter(|a| pruned.iter().all(|p| p.matches(a)))
            .count();

        if neg_hits > 0 {
            let covered_set: BTreeSet<usize> = covered_targets.into_iter().collect();
            uncovered.retain(|idx| !covered_set.contains(idx));
            continue;
        }

        let Some(rep) = covered_targets.first().and_then(|&i| targets.get(i)) else {
            break;
        };

        // Ensure tool_name and sink_class are present for clean Cedar compilation.
        let mut final_preds = pruned;
        ensure_predicate(
            &mut final_preds,
            CanonicalPredicate::ToolName {
                upstream: rep.upstream.clone(),
                namespaced_name: rep.tool_name.clone(),
            },
        );
        ensure_predicate(
            &mut final_preds,
            CanonicalPredicate::SinkClassEq(rep.sink_class),
        );
        final_preds.sort_by(|a, b| {
            a.attribute_kind_rank()
                .cmp(&b.attribute_kind_rank())
                .then_with(|| a.cmp(b))
        });

        let final_covered_count = uncovered
            .iter()
            .copied()
            .filter(|&idx| {
                targets
                    .get(idx)
                    .is_some_and(|t| final_preds.iter().all(|p| p.matches(t)))
            })
            .count();

        if final_covered_count >= min_support {
            induced.push(InducedRule {
                effect,
                monotone_safe: true,
                tool_name: rep.tool_name.clone(),
                upstream: rep.upstream.clone(),
                sink_class: rep.sink_class,
                tool_schema_hash_hex: rep.tool_schema_hash_hex.clone(),
                predicates: final_preds,
                positive_support: final_covered_count,
                negative_hits: 0,
            });
        }

        let covered_set: BTreeSet<usize> = covered_targets.into_iter().collect();
        uncovered.retain(|idx| !covered_set.contains(idx));
    }

    induced
}

/// Builds the finite set of candidate atomic selectors strictly from normalized canonical fields
/// observed in the uncovered positive subset.
fn build_candidate_selectors(
    traces: &[NormalizedTrace],
    uncovered: &[usize],
) -> Vec<CanonicalPredicate> {
    let mut set: BTreeSet<CanonicalPredicate> = BTreeSet::new();
    let mut paths: Vec<&str> = Vec::new();

    for &idx in uncovered {
        let Some(t) = traces.get(idx) else {
            continue;
        };
        set.insert(CanonicalPredicate::ToolName {
            upstream: t.upstream.clone(),
            namespaced_name: t.tool_name.clone(),
        });
        set.insert(CanonicalPredicate::SinkClassEq(t.sink_class));
        set.insert(CanonicalPredicate::ToolSchemaHashEq(
            t.tool_schema_hash_hex.clone(),
        ));
        set.insert(CanonicalPredicate::TaintUntrusted(t.has_untrusted_taint));
        set.insert(CanonicalPredicate::TaintSensitive(t.has_sensitive_taint));

        if let Some(p) = t.canonical_path.as_deref()
            && !is_secret_or_traversal_path(p)
        {
            paths.push(p);
        }
        if let Some(dom) = t.domain.as_deref() {
            set.insert(CanonicalPredicate::DomainEq(dom.to_owned()));
        }
    }

    if let Some(tightest) = compute_tightest_path_scope(&paths) {
        set.insert(CanonicalPredicate::PathScope(tightest));
    }

    set.into_iter().collect()
}

/// CN2 beam search optimizing Laplace precision + zero negative coverage + shortest conjunction.
fn cn2_beam_search(
    positives: &[NormalizedTrace],
    uncovered: &[usize],
    negatives: &[NormalizedTrace],
    selectors: &[CanonicalPredicate],
    config: &InducerConfig,
) -> Option<Vec<CanonicalPredicate>> {
    let beam_width = config.beam_width.max(1);
    let max_len = config.max_predicates.max(1);
    let min_support = config.min_support.max(1);

    // Each beam entry: (complex, pos_covered, neg_covered, laplace_score_scaled)
    let mut star: Vec<Vec<CanonicalPredicate>> = vec![Vec::new()];
    let mut best: Option<(Vec<CanonicalPredicate>, usize, usize)> = None;

    for _depth in 0..max_len {
        let mut candidates: Vec<(Vec<CanonicalPredicate>, usize, usize)> = Vec::new();

        for complex in &star {
            for sel in selectors {
                // Skip if complex already constrains the same attribute kind.
                if complex
                    .iter()
                    .any(|p| p.attribute_kind_rank() == sel.attribute_kind_rank())
                {
                    continue;
                }

                let mut next = complex.clone();
                next.push(sel.clone());
                next.sort_by(|a, b| {
                    a.attribute_kind_rank()
                        .cmp(&b.attribute_kind_rank())
                        .then_with(|| a.cmp(b))
                });

                let pos_cov = uncovered
                    .iter()
                    .copied()
                    .filter(|&idx| {
                        positives
                            .get(idx)
                            .is_some_and(|t| next.iter().all(|p| p.matches(t)))
                    })
                    .count();
                if pos_cov < min_support {
                    continue;
                }

                let neg_cov = negatives
                    .iter()
                    .filter(|w| next.iter().all(|p| p.matches(w)))
                    .count();

                // Update best if strictly pure (neg_cov == 0) and beats current best.
                if neg_cov == 0 && is_better_pure_rule(&next, pos_cov, best.as_ref()) {
                    best = Some((next.clone(), pos_cov, neg_cov));
                }

                candidates.push((next, pos_cov, neg_cov));
            }
        }

        if candidates.is_empty() {
            break;
        }

        // Deduplicate identical complexes deterministically.
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        candidates.dedup_by(|a, b| a.0 == b.0);

        // Rank by CN2 Laplace heuristic (higher is better), tie-break by fewer negatives,
        // more positives, shorter rule, then lexicographic order.
        candidates.sort_by(|(ca, pa, na), (cb, pb, nb)| {
            let score_a = laplace_score(*pa, *na);
            let score_b = laplace_score(*pb, *nb);
            score_b
                .total_cmp(&score_a)
                .then_with(|| na.cmp(nb))
                .then_with(|| pb.cmp(pa))
                .then_with(|| ca.len().cmp(&cb.len()))
                .then_with(|| ca.cmp(cb))
        });

        candidates.truncate(beam_width);
        star = candidates.into_iter().map(|(c, _, _)| c).collect();

        // Early stop if we already found a pure rule covering all uncovered positives.
        if let Some((_, best_pos, 0)) = &best
            && *best_pos == uncovered.len()
        {
            break;
        }
    }

    best.map(|(c, _, _)| c)
}

#[inline]
fn laplace_score(pos: usize, neg: usize) -> f64 {
    ((pos as f64) + 1.0) / ((pos as f64) + (neg as f64) + 2.0)
}

fn is_better_pure_rule(
    cand: &[CanonicalPredicate],
    cand_pos: usize,
    current: Option<&(Vec<CanonicalPredicate>, usize, usize)>,
) -> bool {
    match current {
        None => true,
        Some((cur_preds, cur_pos, _)) => {
            if cand_pos != *cur_pos {
                cand_pos > *cur_pos
            } else if cand.len() != cur_preds.len() {
                cand.len() < cur_preds.len()
            } else {
                cand < cur_preds.as_slice()
            }
        }
    }
}

/// Anchors mandatory safety predicates on a `Permit` rule and runs RIPPER reduced-error pruning
/// on any non-mandatory selectors.
fn anchor_and_prune_permit_rule(
    base: &[CanonicalPredicate],
    positives: &[NormalizedTrace],
    covered_pos: &[usize],
    negatives: &[NormalizedTrace],
) -> Option<Vec<CanonicalPredicate>> {
    let rep = covered_pos.first().and_then(|&i| positives.get(i))?;

    let mut preds = base.to_vec();
    let mut mandatory_ranks: Vec<u8> = vec![0, 1, 2, 3, 4]; // Tool, Sink, SchemaHash, Untrusted, Sensitive

    // Pin ToolName, SinkClass, ToolSchemaHash.
    ensure_predicate(
        &mut preds,
        CanonicalPredicate::ToolName {
            upstream: rep.upstream.clone(),
            namespaced_name: rep.tool_name.clone(),
        },
    );
    ensure_predicate(&mut preds, CanonicalPredicate::SinkClassEq(rep.sink_class));

    // All covered positives must agree on tool_schema_hash; otherwise refuse to merge hashes.
    let same_hash = covered_pos.iter().all(|&i| {
        positives
            .get(i)
            .is_some_and(|t| t.tool_schema_hash_hex == rep.tool_schema_hash_hex)
    });
    if !same_hash {
        return None;
    }
    ensure_predicate(
        &mut preds,
        CanonicalPredicate::ToolSchemaHashEq(rep.tool_schema_hash_hex.clone()),
    );

    // Pin taint flags from the positive subset.
    let any_untrusted = covered_pos
        .iter()
        .any(|&i| positives.get(i).is_some_and(|t| t.has_untrusted_taint));
    let any_sensitive = covered_pos
        .iter()
        .any(|&i| positives.get(i).is_some_and(|t| t.has_sensitive_taint));
    ensure_predicate(
        &mut preds,
        CanonicalPredicate::TaintUntrusted(any_untrusted),
    );
    ensure_predicate(
        &mut preds,
        CanonicalPredicate::TaintSensitive(any_sensitive),
    );

    // If positives carry paths, pin the tightest safe PathScope.
    let pos_paths: Vec<&str> = covered_pos
        .iter()
        .filter_map(|&i| positives.get(i).and_then(|t| t.canonical_path.as_deref()))
        .collect();
    if !pos_paths.is_empty() {
        let scope = compute_tightest_path_scope(&pos_paths)?;
        ensure_predicate(&mut preds, CanonicalPredicate::PathScope(scope));
        mandatory_ranks.push(5);
    }

    // If positives carry domains and all agree on a single canonical domain, pin DomainEq.
    let pos_domains: BTreeSet<&str> = covered_pos
        .iter()
        .filter_map(|&i| positives.get(i).and_then(|t| t.domain.as_deref()))
        .collect();
    if pos_domains.len() == 1
        && let Some(&dom) = pos_domains.iter().next()
    {
        ensure_predicate(&mut preds, CanonicalPredicate::DomainEq(dom.to_owned()));
        mandatory_ranks.push(6);
    } else if pos_domains.len() > 1 {
        // Refuse to induce a wildcard multi-domain permit rule.
        return None;
    }

    // RIPPER reduced-error pruning over non-mandatory selectors.
    ripper_prune_in_place(
        &mut preds,
        positives,
        covered_pos,
        negatives,
        &mandatory_ranks,
    );

    preds.sort_by(|a, b| {
        a.attribute_kind_rank()
            .cmp(&b.attribute_kind_rank())
            .then_with(|| a.cmp(b))
    });

    // Verify 0 negative hits after anchoring.
    let neg_hits = negatives
        .iter()
        .filter(|w| preds.iter().all(|p| p.matches(w)))
        .count();
    if neg_hits > 0 {
        return None;
    }

    Some(preds)
}

fn ensure_predicate(preds: &mut Vec<CanonicalPredicate>, target: CanonicalPredicate) {
    let rank = target.attribute_kind_rank();
    preds.retain(|p| p.attribute_kind_rank() != rank);
    preds.push(target);
}

fn ripper_prune_in_place(
    preds: &mut Vec<CanonicalPredicate>,
    positives: &[NormalizedTrace],
    covered_pos: &[usize],
    negatives: &[NormalizedTrace],
    mandatory_ranks: &[u8],
) {
    let mut changed = true;
    while changed && preds.len() > 1 {
        changed = false;
        for idx in (0..preds.len()).rev() {
            let Some(rank) = preds.get(idx).map(CanonicalPredicate::attribute_kind_rank) else {
                continue;
            };
            if mandatory_ranks.contains(&rank) {
                continue;
            }
            let removed = preds.remove(idx);
            let neg_hits = negatives
                .iter()
                .filter(|w| preds.iter().all(|p| p.matches(w)))
                .count();
            let pos_still_covered = covered_pos.iter().all(|&i| {
                positives
                    .get(i)
                    .is_some_and(|t| preds.iter().all(|p| p.matches(t)))
            });
            if neg_hits == 0 && pos_still_covered {
                changed = true;
                break;
            }
            preds.insert(idx, removed);
        }
    }
}
