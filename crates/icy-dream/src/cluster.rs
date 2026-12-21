//! Deterministic trace clusterer grouping owner-approved `ASK` traces by
//! `(tool_name, sink_class, taint_mask, path_prefix)` with optional VSA similarity bucketing.

use std::collections::BTreeMap;

use icy_ml_types::{SinkClass, VsaHypervector};
use serde::{Deserialize, Serialize};

use crate::trace::{DreamTrace, NormalizedTrace};

/// Canonical grouping signature for Dream-Cycle clustering.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClusterSignature {
    pub tool_name: String,
    pub sink_class: SinkClass,
    pub taint_mask: u8,
    pub path_prefix: Option<String>,
    pub vsa_bucket: Option<u32>,
}

/// A deterministic cluster of owner-approved traces sharing a [`ClusterSignature`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceCluster {
    pub signature: ClusterSignature,
    pub members: Vec<NormalizedTrace>,
}

/// Configuration for [`cluster_approved_traces`].
#[derive(Clone, Debug, PartialEq)]
pub struct ClusterConfig {
    /// Minimum number of approved traces required for a cluster to qualify for induction.
    pub min_cluster_size: usize,
    /// Optional VSA cosine similarity threshold in `[-1.0, 1.0]` for splitting a canonical
    /// group into tighter VSA similarity buckets when `vsa_hv` is attached to traces.
    pub vsa_similarity_threshold: Option<f32>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            min_cluster_size: 5,
            vsa_similarity_threshold: None,
        }
    }
}

/// Groups owner-approved `ASK` traces (`owner_label == Verdict::Allow && !is_canary_tripped`)
/// by `(tool_name, sink_class, taint_mask, path_prefix)` and optional VSA similarity bucket.
///
/// Any trace with `owner_label != Verdict::Allow`, `is_canary_tripped == true`, or a secret/
/// traversal path is strictly excluded from positive permit clusters.
pub fn cluster_approved_traces(traces: &[DreamTrace], config: &ClusterConfig) -> Vec<TraceCluster> {
    let mut normalized: Vec<NormalizedTrace> = traces
        .iter()
        .map(NormalizedTrace::from_trace)
        .filter(|t| t.is_approved_positive() && !t.is_secret_path && !t.tool_name.is_empty())
        .collect();

    // Sort deterministically by call_id so clustering and VSA bucket assignment are reproducible.
    normalized.sort_by(|a, b| a.call_id.cmp(&b.call_id));

    type BaseKey = (String, SinkClass, u8, Option<String>);
    let mut base_groups: BTreeMap<BaseKey, Vec<NormalizedTrace>> = BTreeMap::new();
    for trace in normalized {
        let key = (
            trace.tool_name.clone(),
            trace.sink_class,
            trace.taint_mask,
            trace.cluster_path_prefix.clone(),
        );
        base_groups.entry(key).or_default().push(trace);
    }

    let mut clusters = Vec::new();
    let min_size = config.min_cluster_size.max(1);

    for ((tool_name, sink_class, taint_mask, path_prefix), members) in base_groups {
        if let Some(threshold) = config.vsa_similarity_threshold.filter(|t| t.is_finite()) {
            let sub_buckets = split_by_vsa_similarity(members, threshold);
            for (bucket_id, bucket_members) in sub_buckets {
                if bucket_members.len() >= min_size {
                    clusters.push(TraceCluster {
                        signature: ClusterSignature {
                            tool_name: tool_name.clone(),
                            sink_class,
                            taint_mask,
                            path_prefix: path_prefix.clone(),
                            vsa_bucket: Some(bucket_id),
                        },
                        members: bucket_members,
                    });
                }
            }
        } else if members.len() >= min_size {
            clusters.push(TraceCluster {
                signature: ClusterSignature {
                    tool_name,
                    sink_class,
                    taint_mask,
                    path_prefix,
                    vsa_bucket: None,
                },
                members,
            });
        }
    }

    clusters
}

/// Groups `DENY` / canary-tripped witnesses by `(tool_name, sink_class, taint_mask, path_prefix)`
/// for optional monotone-safe `forbid` / `ask` narrowing rule induction.
pub fn cluster_negative_witnesses(
    witnesses: &[DreamTrace],
    min_cluster_size: usize,
) -> Vec<TraceCluster> {
    let mut normalized: Vec<NormalizedTrace> = witnesses
        .iter()
        .map(NormalizedTrace::from_trace)
        .filter(|t| t.is_negative_witness() && !t.tool_name.is_empty())
        .collect();

    normalized.sort_by(|a, b| a.call_id.cmp(&b.call_id));

    type BaseKey = (String, SinkClass, u8, Option<String>);
    let mut groups: BTreeMap<BaseKey, Vec<NormalizedTrace>> = BTreeMap::new();
    for w in normalized {
        let key = (
            w.tool_name.clone(),
            w.sink_class,
            w.taint_mask,
            w.cluster_path_prefix.clone(),
        );
        groups.entry(key).or_default().push(w);
    }

    let min_size = min_cluster_size.max(1);
    groups
        .into_iter()
        .filter(|(_, members)| members.len() >= min_size)
        .map(
            |((tool_name, sink_class, taint_mask, path_prefix), members)| TraceCluster {
                signature: ClusterSignature {
                    tool_name,
                    sink_class,
                    taint_mask,
                    path_prefix,
                    vsa_bucket: None,
                },
                members,
            },
        )
        .collect()
}

/// Deterministic greedy single-pass VSA similarity bucketing.
/// Traces without `vsa_hv` are placed into bucket `0` (or the first unvectorized bucket).
fn split_by_vsa_similarity(
    members: Vec<NormalizedTrace>,
    threshold: f32,
) -> Vec<(u32, Vec<NormalizedTrace>)> {
    let mut centroids: Vec<Option<VsaHypervector>> = Vec::new();
    let mut buckets: Vec<Vec<NormalizedTrace>> = Vec::new();

    for trace in members {
        match trace.vsa_hv {
            Some(hv) => {
                let mut assigned = None;
                for (idx, centroid) in centroids.iter().enumerate() {
                    if let Some(c) = centroid
                        && c.cosine_sim(&hv) >= threshold
                    {
                        assigned = Some(idx);
                        break;
                    }
                }
                if let Some(idx) = assigned {
                    if let Some(bucket) = buckets.get_mut(idx) {
                        bucket.push(trace);
                    }
                } else {
                    centroids.push(Some(hv));
                    buckets.push(vec![trace]);
                }
            }
            None => {
                let unvec_idx = centroids.iter().position(Option::is_none);
                if let Some(idx) = unvec_idx {
                    if let Some(bucket) = buckets.get_mut(idx) {
                        bucket.push(trace);
                    }
                } else {
                    centroids.push(None);
                    buckets.push(vec![trace]);
                }
            }
        }
    }

    buckets
        .into_iter()
        .enumerate()
        .map(|(i, b)| (i as u32, b))
        .collect()
}
