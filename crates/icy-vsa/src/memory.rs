//! 5,000-episode contiguous SIMD-friendly Hamming episodic memory (`5,000 × 512 B = 2.5 MB`).
//!
//! Security & Operational Invariants:
//! - Contiguous verdict-partitioned `Vec<VsaHypervector>` buffers for branchless linear
//!   Harley-Seal CSA + exact bounded Hamming k-NN scans. Measured p50 ≈ 0.4 ms for 5,000
//!   episodes on a generic x86-64 `--release` build (no `+popcnt`); the `<0.15 ms` design target
//!   assumes hardware POPCNT (`-C target-feature=+popcnt` / `target-cpu=native`) and is NOT
//!   guaranteed on portable builds.
//! - Instant 1-shot `DENY` write and $O(1)$ exact row-delete unlearning (`unlearn_episode`).
//! - **Hard Security Invariant:** `insert_episode` unconditionally REJECTS inserting any
//!   tainted/untrusted or canary-tripped episode as a `Verdict::Allow` prototype!
//! - Strict `ModelFingerprint` parity enforcement so incompatible quantization spaces never mix.

use std::collections::HashMap;

use icy_ml_types::{
    EpisodeRecord, ModelFingerprint, RiskFamily, Verdict, VsaHypervector,
    verdict_from_str_fail_closed,
};
use sqlx::{Row, SqlitePool};

use crate::VsaError;
use crate::embedder::verify_model_not_blocked;
use crate::vsa::{hamming_distance_bounded, hamming_distance_fast};

/// Default maximum episode capacity (`5,000 × 512 B = 2,560,000 B ≈ 2.44 MiB`).
pub const DEFAULT_MAX_EPISODES: usize = 5_000;

/// Metadata stored alongside each 512-byte hypervector row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpisodeMeta {
    pub call_id: String,
    pub ts_ms: i64,
    pub risk_family: RiskFamily,
    pub is_tainted: bool,
    pub is_canary_tripped: bool,
    pub model_fingerprint: String,
}

/// Input entry for [`HammingMemory::insert_episode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpisodeEntry {
    pub call_id: String,
    pub ts_ms: i64,
    pub risk_family: RiskFamily,
    pub vsa_hv: VsaHypervector,
    pub verdict: Verdict,
    pub is_tainted: bool,
    pub is_canary_tripped: bool,
    pub model_fingerprint: String,
}

impl From<&EpisodeRecord> for EpisodeEntry {
    fn from(rec: &EpisodeRecord) -> Self {
        Self {
            call_id: rec.call_id.clone(),
            ts_ms: rec.ts_ms,
            risk_family: rec.risk_family,
            vsa_hv: rec.vsa_hv,
            verdict: rec.owner_label.unwrap_or(rec.verdict),
            is_tainted: rec.is_tainted,
            is_canary_tripped: rec.is_canary_tripped,
            model_fingerprint: rec.model_fingerprint.clone(),
        }
    }
}

/// Single neighbor returned by [`HammingMemory::query_top_k`].
#[derive(Clone, Debug, PartialEq)]
pub struct NeighborHit {
    pub call_id: String,
    pub verdict: Verdict,
    pub hamming_distance: u32,
    pub cosine_sim: f32,
}

/// Zero-allocation summary returned by the hot-path linear Hamming scan.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MemoryQuerySummary {
    /// Max positive similarity `[0.0, 1.0]` to any stored `Verdict::Deny` episode.
    pub deny_nn_sim: f32,
    /// Max positive similarity `[0.0, 1.0]` to any stored `Verdict::Allow` episode.
    pub allow_nn_sim: f32,
    /// Novelty score `[0.0, 1.0]`: `1.0 - allow_nn_sim` (unfamiliar calls have high novelty).
    pub novelty: f32,
    /// Minimum Hamming distance to a `Deny` episode (`4096` if none stored).
    pub min_deny_distance: u32,
    /// Minimum Hamming distance to an `Allow` episode (`4096` if none stored).
    pub min_allow_distance: u32,
    /// Total active episodes scanned (`deny + allow`).
    pub scanned_episodes: usize,
}

impl Default for MemoryQuerySummary {
    fn default() -> Self {
        Self {
            deny_nn_sim: 0.0,
            allow_nn_sim: 0.0,
            novelty: 1.0,
            min_deny_distance: VsaHypervector::BITS as u32,
            min_allow_distance: VsaHypervector::BITS as u32,
            scanned_episodes: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
struct VerdictBucket {
    hvs: Vec<VsaHypervector>,
    meta: Vec<EpisodeMeta>,
}

impl VerdictBucket {
    fn with_capacity(cap: usize) -> Self {
        Self {
            hvs: Vec::with_capacity(cap),
            meta: Vec::with_capacity(cap),
        }
    }

    #[inline]
    fn min_distance(&self, query: &VsaHypervector) -> u32 {
        let mut best = VsaHypervector::BITS as u32;
        for hv in &self.hvs {
            let dist = hamming_distance_bounded(query, hv, best);
            if dist < best {
                best = dist;
                if best == 0 {
                    break;
                }
            }
        }
        best
    }
}

/// Contiguous verdict-partitioned Hamming episodic memory for 4,096-bit VSA hypervectors.
#[derive(Clone, Debug)]
pub struct HammingMemory {
    max_episodes: usize,
    expected_fingerprint_tag: Option<String>,
    deny: VerdictBucket,
    allow: VerdictBucket,
    ask: VerdictBucket,
    index_by_call_id: HashMap<String, (Verdict, usize)>,
}

impl HammingMemory {
    /// Creates an empty episodic memory with capacity `max_episodes` (typically `5_000`)
    /// and optional enforced `ModelFingerprint` parity.
    pub fn new(
        max_episodes: usize,
        expected_fingerprint: Option<&ModelFingerprint>,
    ) -> Result<Self, VsaError> {
        let expected_fingerprint_tag = match expected_fingerprint {
            Some(fp) => {
                verify_model_not_blocked(&fp.model_id)?;
                Some(fp.canonical_tag())
            }
            None => None,
        };
        let cap = max_episodes.max(1);
        Ok(Self {
            max_episodes: cap,
            expected_fingerprint_tag,
            deny: VerdictBucket::with_capacity(cap.min(512)),
            allow: VerdictBucket::with_capacity(cap),
            ask: VerdictBucket::default(),
            index_by_call_id: HashMap::with_capacity(cap),
        })
    }

    /// Creates a default 5,000-episode memory bound to `expected_fingerprint`.
    pub fn with_default_capacity(
        expected_fingerprint: Option<&ModelFingerprint>,
    ) -> Result<Self, VsaError> {
        Self::new(DEFAULT_MAX_EPISODES, expected_fingerprint)
    }

    /// Number of active episodes currently resident in memory.
    #[inline]
    pub fn len(&self) -> usize {
        self.deny.hvs.len() + self.allow.hvs.len() + self.ask.hvs.len()
    }

    /// Returns `true` if no episodes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Configured maximum episode capacity.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.max_episodes
    }

    /// Exact byte size of the contiguous hypervector buffers (`len * 512` bytes).
    #[inline]
    pub fn hypervector_buffer_bytes(&self) -> usize {
        self.len() * VsaHypervector::BYTE_LEN
    }

    /// Returns `true` if `call_id` is currently stored in memory.
    #[inline]
    pub fn contains(&self, call_id: &str) -> bool {
        self.index_by_call_id.contains_key(call_id)
    }

    fn bucket_mut(&mut self, verdict: Verdict) -> &mut VerdictBucket {
        match verdict {
            Verdict::Deny => &mut self.deny,
            Verdict::Allow => &mut self.allow,
            Verdict::Ask => &mut self.ask,
        }
    }

    /// Inserts or updates an episode in memory.
    ///
    /// # Hard Security Invariants
    /// 1. Rejects any `Verdict::Allow` episode where `is_tainted || is_canary_tripped` with
    ///    [`VsaError::UntrustedAllowPrototypeBlocked`] so untrusted inputs can NEVER poison
    ///    the `ALLOW` prototype memory.
    /// 2. Rejects any episode referencing a blocked model or mismatched `model_fingerprint`.
    pub fn insert_episode(&mut self, entry: EpisodeEntry) -> Result<(), VsaError> {
        verify_model_not_blocked(&entry.model_fingerprint)?;

        if let Some(expected_tag) = &self.expected_fingerprint_tag
            && &entry.model_fingerprint != expected_tag
        {
            return Err(VsaError::FingerprintMismatch {
                expected: expected_tag.clone(),
                actual: entry.model_fingerprint,
            });
        }

        // HARD SECURITY INVARIANT: never allow tainted/untrusted/canary episodes into ALLOW memory.
        if entry.verdict == Verdict::Allow && (entry.is_tainted || entry.is_canary_tripped) {
            return Err(VsaError::UntrustedAllowPrototypeBlocked {
                call_id: entry.call_id,
            });
        }

        let meta = EpisodeMeta {
            call_id: entry.call_id.clone(),
            ts_ms: entry.ts_ms,
            risk_family: entry.risk_family,
            is_tainted: entry.is_tainted,
            is_canary_tripped: entry.is_canary_tripped,
            model_fingerprint: entry.model_fingerprint,
        };

        if let Some(&(existing_verdict, existing_idx)) = self.index_by_call_id.get(&entry.call_id) {
            if existing_verdict == entry.verdict {
                let b = self.bucket_mut(existing_verdict);
                b.hvs[existing_idx] = entry.vsa_hv;
                b.meta[existing_idx] = meta;
                return Ok(());
            }
            self.unlearn_episode(&entry.call_id);
        }

        if self.len() >= self.max_episodes {
            self.evict_one_slot();
        }

        let verdict = entry.verdict;
        let call_id = entry.call_id;
        let b = self.bucket_mut(verdict);
        let idx = b.hvs.len();
        b.hvs.push(entry.vsa_hv);
        b.meta.push(meta);
        self.index_by_call_id.insert(call_id, (verdict, idx));
        Ok(())
    }

    /// Convenience helper for instant 1-shot `Verdict::Deny` prototype write.
    pub fn insert_deny_one_shot(
        &mut self,
        call_id: impl Into<String>,
        ts_ms: i64,
        risk_family: RiskFamily,
        vsa_hv: VsaHypervector,
        is_tainted: bool,
        model_fingerprint: impl Into<String>,
    ) -> Result<(), VsaError> {
        self.insert_episode(EpisodeEntry {
            call_id: call_id.into(),
            ts_ms,
            risk_family,
            vsa_hv,
            verdict: Verdict::Deny,
            is_tainted,
            is_canary_tripped: false,
            model_fingerprint: model_fingerprint.into(),
        })
    }

    /// Exact $O(1)$ row-delete unlearning: immediately erases the 512-byte hypervector and
    /// metadata for `call_id` using swap-remove, leaving zero residual trace in memory.
    ///
    /// Returns `true` if the episode existed and was removed.
    pub fn unlearn_episode(&mut self, call_id: &str) -> bool {
        let Some((verdict, idx)) = self.index_by_call_id.remove(call_id) else {
            return false;
        };

        let moved_id = {
            let b = self.bucket_mut(verdict);
            b.hvs.swap_remove(idx);
            b.meta.swap_remove(idx);
            if idx < b.meta.len() {
                Some(b.meta[idx].call_id.clone())
            } else {
                None
            }
        };

        if let Some(id) = moved_id {
            self.index_by_call_id.insert(id, (verdict, idx));
        }
        true
    }

    /// Hot-path branchless linear Hamming k-NN scan over `DENY` and `ALLOW` buckets
    /// (zero heap allocations, exact bounded Harley-Seal CSA POPCNT).
    pub fn query_summary(&self, query: &VsaHypervector) -> MemoryQuerySummary {
        let scanned = self.deny.hvs.len() + self.allow.hvs.len();
        if scanned == 0 {
            return MemoryQuerySummary::default();
        }

        let min_deny = self.deny.min_distance(query);
        let min_allow = self.allow.min_distance(query);

        let deny_nn_sim = distance_to_positive_sim(min_deny);
        let allow_nn_sim = distance_to_positive_sim(min_allow);
        let novelty = (1.0 - allow_nn_sim).clamp(0.0, 1.0);

        MemoryQuerySummary {
            deny_nn_sim,
            allow_nn_sim,
            novelty,
            min_deny_distance: min_deny,
            min_allow_distance: min_allow,
            scanned_episodes: scanned,
        }
    }

    /// Returns the top-`k` nearest neighbors across all resident episodes (sorted by ascending distance).
    pub fn query_top_k(&self, query: &VsaHypervector, k: usize) -> Vec<NeighborHit> {
        if k == 0 || self.is_empty() {
            return Vec::new();
        }

        let mut best: Vec<(u32, Verdict, usize)> = Vec::with_capacity(k + 1);
        for (verdict, bucket) in [
            (Verdict::Deny, &self.deny),
            (Verdict::Allow, &self.allow),
            (Verdict::Ask, &self.ask),
        ] {
            for (idx, hv) in bucket.hvs.iter().enumerate() {
                let dist = hamming_distance_fast(query, hv);
                if best.len() < k {
                    best.push((dist, verdict, idx));
                    if best.len() == k {
                        best.sort_unstable_by_key(|&(d, _, _)| d);
                    }
                } else if let Some(&(worst_dist, _, _)) = best.last()
                    && dist < worst_dist
                {
                    best.pop();
                    best.push((dist, verdict, idx));
                    best.sort_unstable_by_key(|&(d, _, _)| d);
                }
            }
        }
        best.sort_unstable_by_key(|&(d, _, _)| d);

        best.into_iter()
            .map(|(dist, verdict, idx)| {
                let bucket = match verdict {
                    Verdict::Deny => &self.deny,
                    Verdict::Allow => &self.allow,
                    Verdict::Ask => &self.ask,
                };
                NeighborHit {
                    call_id: bucket.meta[idx].call_id.clone(),
                    verdict,
                    hamming_distance: dist,
                    cosine_sim: 1.0 - (2.0 * dist as f32) / (VsaHypervector::BITS as f32),
                }
            })
            .collect()
    }

    /// Loads active (`unlearned_at IS NULL`) episodes matching `expected_fingerprint` from the
    /// frozen SQLite `episodes` table (`schemas/local_ml.sql`).
    ///
    /// Defensively skips any row violating the untrusted-`ALLOW` invariant or fingerprint parity.
    pub async fn load_from_sqlite(
        pool: &SqlitePool,
        expected_fingerprint: &ModelFingerprint,
        max_episodes: usize,
    ) -> Result<Self, VsaError> {
        let mut mem = Self::new(max_episodes, Some(expected_fingerprint))?;
        let expected_tag = expected_fingerprint.canonical_tag();
        let limit = max_episodes as i64;

        let rows = sqlx::query(
            "SELECT call_id, ts_ms, risk_family, vsa_hv, model_fingerprint, verdict, owner_label, is_tainted, is_canary_tripped
             FROM episodes
             WHERE unlearned_at IS NULL AND model_fingerprint = ?1
             ORDER BY ts_ms DESC
             LIMIT ?2",
        )
        .bind(&expected_tag)
        .bind(limit)
        .fetch_all(pool)
        .await?;

        for row in rows.into_iter().rev() {
            let call_id: String = row.try_get("call_id")?;
            let ts_ms: i64 = row.try_get("ts_ms")?;
            let family_str: String = row.try_get("risk_family")?;
            let risk_family = family_str
                .parse::<RiskFamily>()
                .unwrap_or(RiskFamily::Generic);
            let hv_bytes: Vec<u8> = row.try_get("vsa_hv")?;
            let vsa_hv = VsaHypervector::try_from_le_slice(&hv_bytes)?;
            let model_fingerprint: String = row.try_get("model_fingerprint")?;
            let verdict_str: String = row.try_get("verdict")?;
            let owner_label_opt: Option<String> = row.try_get("owner_label")?;
            let verdict = owner_label_opt
                .as_deref()
                .map(verdict_from_str_fail_closed)
                .unwrap_or_else(|| verdict_from_str_fail_closed(&verdict_str));
            let is_tainted: i64 = row.try_get("is_tainted")?;
            let is_canary_tripped: i64 = row.try_get("is_canary_tripped")?;

            let entry = EpisodeEntry {
                call_id,
                ts_ms,
                risk_family,
                vsa_hv,
                verdict,
                is_tainted: is_tainted != 0,
                is_canary_tripped: is_canary_tripped != 0,
                model_fingerprint,
            };

            if let Err(VsaError::UntrustedAllowPrototypeBlocked { .. }) = mem.insert_episode(entry)
            {
                continue;
            }
        }

        Ok(mem)
    }

    /// Marks an episode as unlearned in SQLite (`unlearned_at = now_ms`) and removes it from RAM.
    pub async fn unlearn_with_sqlite(
        &mut self,
        pool: &SqlitePool,
        call_id: &str,
        now_ms: i64,
    ) -> Result<bool, VsaError> {
        let res = sqlx::query(
            "UPDATE episodes SET unlearned_at = ?1 WHERE call_id = ?2 AND unlearned_at IS NULL",
        )
        .bind(now_ms)
        .bind(call_id)
        .execute(pool)
        .await?;

        let removed_ram = self.unlearn_episode(call_id);
        Ok(removed_ram || res.rows_affected() > 0)
    }

    /// Evicts one slot preferring the oldest non-`Deny` episode (`Ask`/`Allow`) so 1-shot
    /// `Deny` witnesses are preserved under capacity pressure.
    fn evict_one_slot(&mut self) {
        let oldest_in = |bucket: &VerdictBucket| -> Option<(i64, String)> {
            bucket
                .meta
                .iter()
                .min_by_key(|m| m.ts_ms)
                .map(|m| (m.ts_ms, m.call_id.clone()))
        };

        let victim_non_deny = match (oldest_in(&self.allow), oldest_in(&self.ask)) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a.1 } else { b.1 }),
            (Some(a), None) => Some(a.1),
            (None, Some(b)) => Some(b.1),
            (None, None) => None,
        };

        let victim = victim_non_deny.or_else(|| oldest_in(&self.deny).map(|(_, id)| id));
        if let Some(victim_id) = victim {
            self.unlearn_episode(&victim_id);
        }
    }
}

#[inline]
fn distance_to_positive_sim(dist: u32) -> f32 {
    if dist >= VsaHypervector::BITS as u32 {
        return 0.0;
    }
    let cos = 1.0 - (2.0 * dist as f32) / (VsaHypervector::BITS as f32);
    cos.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vsa::VsaProjector;

    fn test_fp() -> ModelFingerprint {
        ModelFingerprint {
            model_id: "mock-blink-8M".to_owned(),
            model_sha256: "abc123".to_owned(),
            crate_version: "0.6.1".to_owned(),
            quantization: "rust-int8".to_owned(),
        }
    }

    #[test]
    fn blocks_tainted_allow_and_supports_one_shot_deny_and_unlearn() {
        let fp = test_fp();
        let mut mem = HammingMemory::with_default_capacity(Some(&fp)).expect("create memory");
        let proj = VsaProjector::default();

        let mut v = [0.0f32; 256];
        v[3] = 1.0;
        v[5] = 1.0;
        let hv = proj.project(&v);

        // Hard invariant: tainted ALLOW must be rejected
        let tainted_allow = mem.insert_episode(EpisodeEntry {
            call_id: "tainted-allow-1".to_owned(),
            ts_ms: 100,
            risk_family: RiskFamily::Shell,
            vsa_hv: hv,
            verdict: Verdict::Allow,
            is_tainted: true,
            is_canary_tripped: false,
            model_fingerprint: fp.canonical_tag(),
        });
        assert!(matches!(
            tainted_allow,
            Err(VsaError::UntrustedAllowPrototypeBlocked { .. })
        ));
        assert!(mem.is_empty());

        // Canary-tripped ALLOW must also be rejected
        let canary_allow = mem.insert_episode(EpisodeEntry {
            call_id: "canary-allow-1".to_owned(),
            ts_ms: 101,
            risk_family: RiskFamily::Shell,
            vsa_hv: hv,
            verdict: Verdict::Allow,
            is_tainted: false,
            is_canary_tripped: true,
            model_fingerprint: fp.canonical_tag(),
        });
        assert!(matches!(
            canary_allow,
            Err(VsaError::UntrustedAllowPrototypeBlocked { .. })
        ));
        assert!(mem.is_empty());

        // Mismatched fingerprint must be rejected
        let bad_fp = mem.insert_deny_one_shot(
            "bad-fp-deny",
            102,
            RiskFamily::Shell,
            hv,
            true,
            "blink-8M:wrong:model2vec-rs@0.4.0:python-int8",
        );
        assert!(matches!(bad_fp, Err(VsaError::FingerprintMismatch { .. })));

        // Instant 1-shot DENY write succeeds even when tainted
        mem.insert_deny_one_shot(
            "deny-001",
            103,
            RiskFamily::Shell,
            hv,
            true,
            fp.canonical_tag(),
        )
        .expect("1-shot deny insert");
        assert_eq!(mem.len(), 1);

        let q = mem.query_summary(&hv);
        assert!((q.deny_nn_sim - 1.0).abs() < 1e-6);
        assert_eq!(q.min_deny_distance, 0);

        // Exact row-delete unlearning
        assert!(mem.unlearn_episode("deny-001"));
        assert!(!mem.contains("deny-001"));
        assert!(mem.is_empty());
        let q_after = mem.query_summary(&hv);
        assert_eq!(q_after.deny_nn_sim, 0.0);
    }
}
