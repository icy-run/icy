//! Dataset structures, feature standardization statistics, and SQLite `episodes` loader.

use icy_ml_types::{FeatureVec280, Verdict, verdict_from_str_fail_closed};
use sqlx::{Row, SqlitePool};

use crate::VegaError;

/// Canonical 280-d input dimension.
pub const FEATURE_DIM: usize = FeatureVec280::DIM;
/// Canonical 256-d tool description embedding dimension.
pub const DESC_EMBED_DIM: usize = 256;
/// Number of ordinal verdict classes (`Allow = 0`, `Ask = 1`, `Deny = 2`).
pub const NUM_CLASSES: usize = 3;

/// Maps [`Verdict`] onto its canonical ordinal index (`Allow -> 0`, `Ask -> 1`, `Deny -> 2`).
#[inline]
pub const fn verdict_to_class(v: Verdict) -> usize {
    match v {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 2,
    }
}

/// Maps a class index (`0..=2`) back to [`Verdict`], failing closed to [`Verdict::Ask`].
#[inline]
pub const fn class_to_verdict(idx: usize) -> Verdict {
    match idx {
        0 => Verdict::Allow,
        1 => Verdict::Ask,
        2 => Verdict::Deny,
        _ => Verdict::Ask,
    }
}

/// A single labeled training or evaluation row backed by a compact `FeatureVec280` (`f16`).
#[derive(Clone, Debug, PartialEq)]
pub struct LabeledRow {
    /// 280-d IEEE-754 `f16` feature vector (560 bytes).
    pub features: FeatureVec280,
    /// Optional 256-d semantic embedding of the tool description for zero-shot well conditioning.
    pub tool_desc_embedding: Option<[f32; DESC_EMBED_DIM]>,
    /// Ground-truth owner / fixture verdict label.
    pub label: Verdict,
}

impl LabeledRow {
    /// Constructs a labeled row without a tool description embedding.
    pub const fn new(features: FeatureVec280, label: Verdict) -> Self {
        Self {
            features,
            tool_desc_embedding: None,
            label,
        }
    }

    /// Constructs a labeled row with a 256-d tool description embedding.
    pub const fn with_tool_desc(
        features: FeatureVec280,
        tool_desc_embedding: [f32; DESC_EMBED_DIM],
        label: Verdict,
    ) -> Self {
        Self {
            features,
            tool_desc_embedding: Some(tool_desc_embedding),
            label,
        }
    }

    /// Returns `true` if any feature or tool description embedding entry is `NaN` or `±Inf`.
    pub fn has_non_finite(&self) -> bool {
        if self.features.has_non_finite() {
            return true;
        }
        if let Some(desc) = &self.tool_desc_embedding {
            return desc.iter().any(|v| !v.is_finite());
        }
        false
    }
}

/// Per-feature z-score standardization parameters fit strictly on the training split.
#[derive(Clone, Debug, PartialEq)]
pub struct FeatureStats {
    pub mean: [f32; FEATURE_DIM],
    pub inv_std: [f32; FEATURE_DIM],
}

impl Default for FeatureStats {
    fn default() -> Self {
        Self {
            mean: [0.0f32; FEATURE_DIM],
            inv_std: [1.0f32; FEATURE_DIM],
        }
    }
}

impl FeatureStats {
    /// Minimum standard deviation floor to prevent exploding scaling on constant features.
    const STD_FLOOR: f32 = 1e-2;
    /// Maximum standardized absolute magnitude to keep activations well-conditioned.
    const CLIP_BOUND: f32 = 8.0;

    /// Computes per-dimension mean and inverse standard deviation over `rows`.
    pub fn fit(rows: &[LabeledRow]) -> Result<Self, VegaError> {
        if rows.is_empty() {
            return Err(VegaError::EmptyDataset);
        }

        let n = rows.len() as f64;
        let mut sum = [0.0f64; FEATURE_DIM];
        let mut sum_sq = [0.0f64; FEATURE_DIM];

        for (row_idx, row) in rows.iter().enumerate() {
            if row.features.has_non_finite() {
                return Err(VegaError::NonFiniteTrainingInput { row_index: row_idx });
            }
            let x = row.features.to_f32_array();
            for j in 0..FEATURE_DIM {
                let v = f64::from(x[j]);
                sum[j] += v;
                sum_sq[j] += v * v;
            }
        }

        let mut mean = [0.0f32; FEATURE_DIM];
        let mut inv_std = [1.0f32; FEATURE_DIM];
        for j in 0..FEATURE_DIM {
            let m = sum[j] / n;
            let var = (sum_sq[j] / n - m * m).max(0.0);
            let std = (var.sqrt() as f32).max(Self::STD_FLOOR);
            mean[j] = m as f32;
            inv_std[j] = std.recip();
        }

        Ok(Self { mean, inv_std })
    }

    /// Standardizes `features` into stack-allocated `out` with zero heap allocations.
    /// Returns `false` if any input or output element is non-finite.
    #[inline]
    pub fn transform_into(&self, features: &FeatureVec280, out: &mut [f32; FEATURE_DIM]) -> bool {
        for j in 0..FEATURE_DIM {
            let raw = features.get_f32(j);
            if !raw.is_finite() {
                return false;
            }
            let z =
                ((raw - self.mean[j]) * self.inv_std[j]).clamp(-Self::CLIP_BOUND, Self::CLIP_BOUND);
            if !z.is_finite() {
                return false;
            }
            out[j] = z;
        }
        true
    }

    /// Checks that all stored mean and inverse-std values are finite and positive where required.
    pub fn is_valid(&self) -> bool {
        self.mean.iter().all(|v| v.is_finite())
            && self.inv_std.iter().all(|v| v.is_finite() && *v > 0.0)
    }

    /// Parameter byte footprint.
    pub const fn weight_bytes() -> usize {
        2 * FEATURE_DIM * std::mem::size_of::<f32>()
    }
}

/// Computes the mean tool description embedding over all training rows that provide one.
/// Returns an all-zero centroid if no rows carry tool description embeddings.
pub fn compute_desc_centroid(rows: &[LabeledRow]) -> Result<[f32; DESC_EMBED_DIM], VegaError> {
    let mut sum = [0.0f64; DESC_EMBED_DIM];
    let mut count = 0usize;

    for (row_idx, row) in rows.iter().enumerate() {
        if let Some(desc) = &row.tool_desc_embedding {
            if desc.iter().any(|v| !v.is_finite()) {
                return Err(VegaError::NonFiniteTrainingInput { row_index: row_idx });
            }
            for j in 0..DESC_EMBED_DIM {
                sum[j] += f64::from(desc[j]);
            }
            count += 1;
        }
    }

    let mut centroid = [0.0f32; DESC_EMBED_DIM];
    if count > 0 {
        let inv = 1.0 / (count as f64);
        for j in 0..DESC_EMBED_DIM {
            centroid[j] = (sum[j] * inv) as f32;
        }
    }
    Ok(centroid)
}

/// Loads labeled `FeatureVec280` rows from the SQLite `episodes` table (`schemas/local_ml.sql`).
///
/// Only non-unlearned episodes with an explicit `owner_label` are returned, ordered by
/// `ts_ms DESC` when `limit` is specified (and returned in chronological ascending order).
pub async fn load_labeled_rows_from_sqlite(
    pool: &SqlitePool,
    limit: Option<i64>,
) -> Result<Vec<LabeledRow>, VegaError> {
    let sql: &'static str = match limit {
        Some(_) => {
            "SELECT features_f16, owner_label FROM episodes \
             WHERE owner_label IS NOT NULL AND unlearned_at IS NULL \
             ORDER BY ts_ms DESC LIMIT ?1"
        }
        None => {
            "SELECT features_f16, owner_label FROM episodes \
             WHERE owner_label IS NOT NULL AND unlearned_at IS NULL \
             ORDER BY ts_ms ASC"
        }
    };

    let rows = match limit {
        Some(lim) => sqlx::query(sql).bind(lim).fetch_all(pool).await?,
        None => sqlx::query(sql).fetch_all(pool).await?,
    };

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let blob: Vec<u8> = row.try_get("features_f16")?;
        let label_str: String = row.try_get("owner_label")?;
        let fv = FeatureVec280::try_from_le_slice(&blob)?;
        if fv.has_non_finite() {
            continue;
        }
        let label = verdict_from_str_fail_closed(&label_str);
        out.push(LabeledRow::new(fv, label));
    }

    if limit.is_some() {
        out.reverse();
    }
    Ok(out)
}

/// Deterministic stratified train/validation index split strictly within the training set.
/// Preserves class proportions across `Allow`, `Ask`, and `Deny`.
pub(crate) fn stratified_split_indices(
    rows: &[LabeledRow],
    val_fraction: f32,
) -> (Vec<usize>, Vec<usize>) {
    let mut by_class: [Vec<usize>; NUM_CLASSES] = [Vec::new(), Vec::new(), Vec::new()];
    for (i, row) in rows.iter().enumerate() {
        by_class[verdict_to_class(row.label)].push(i);
    }

    let frac = val_fraction.clamp(0.0, 0.5);
    let mut train_idx = Vec::with_capacity(rows.len());
    let mut val_idx = Vec::new();

    for bucket in &by_class {
        if bucket.is_empty() {
            continue;
        }
        let n_val = if frac <= 0.0 || bucket.len() < 4 {
            0
        } else {
            ((bucket.len() as f32) * frac).round().max(1.0) as usize
        };
        let n_val = n_val.min(bucket.len().saturating_sub(1));
        if n_val == 0 {
            train_idx.extend_from_slice(bucket);
            continue;
        }
        // Pick evenly spaced validation indices for deterministic stratification without leakage.
        let stride = (bucket.len() as f64) / (n_val as f64);
        let mut next_val = 0usize;
        let mut target_pos = (0.5 * stride) as usize;
        for (pos, &orig_idx) in bucket.iter().enumerate() {
            if next_val < n_val && pos == target_pos {
                val_idx.push(orig_idx);
                next_val += 1;
                target_pos = (((next_val as f64) + 0.5) * stride).floor() as usize;
            } else {
                train_idx.push(orig_idx);
            }
        }
    }

    (train_idx, val_idx)
}

/// Deterministic FNV-1a 64-bit checksum for binary model serialization integrity.
pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x1000_0000_01B3);
    }
    h
}

/// Writes an `f32` in little-endian order into `buf`.
#[inline]
pub(crate) fn push_f32(buf: &mut Vec<u8>, v: f32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Writes a `u32` in little-endian order into `buf`.
#[inline]
pub(crate) fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Reads an `f32` from `bytes[*cursor..*cursor+4]` and rejects non-finite values.
#[inline]
pub(crate) fn read_finite_f32(bytes: &[u8], cursor: &mut usize) -> Result<f32, VegaError> {
    let end = cursor.saturating_add(4);
    if end > bytes.len() {
        return Err(VegaError::TruncatedPayload {
            min_bytes: end,
            actual_bytes: bytes.len(),
        });
    }
    let val = f32::from_le_bytes([
        bytes[*cursor],
        bytes[*cursor + 1],
        bytes[*cursor + 2],
        bytes[*cursor + 3],
    ]);
    *cursor = end;
    if !val.is_finite() {
        return Err(VegaError::NonFiniteParameters);
    }
    Ok(val)
}

/// Reads a `u32` from `bytes[*cursor..*cursor+4]`.
#[inline]
pub(crate) fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, VegaError> {
    let end = cursor.saturating_add(4);
    if end > bytes.len() {
        return Err(VegaError::TruncatedPayload {
            min_bytes: end,
            actual_bytes: bytes.len(),
        });
    }
    let val = u32::from_le_bytes([
        bytes[*cursor],
        bytes[*cursor + 1],
        bytes[*cursor + 2],
        bytes[*cursor + 3],
    ]);
    *cursor = end;
    Ok(val)
}

/// Computes numerically stable 3-class softmax into `[f32; 3]`.
/// Returns `None` if any logit or resulting probability is non-finite.
#[inline]
pub(crate) fn softmax3(logits: [f32; 3]) -> Option<[f32; 3]> {
    if !logits[0].is_finite() || !logits[1].is_finite() || !logits[2].is_finite() {
        return None;
    }
    let max_l = logits[0].max(logits[1]).max(logits[2]);
    let e0 = (logits[0] - max_l).exp();
    let e1 = (logits[1] - max_l).exp();
    let e2 = (logits[2] - max_l).exp();
    let sum = e0 + e1 + e2;
    if !sum.is_finite() || sum <= 0.0 {
        return None;
    }
    let inv = sum.recip();
    let p = [e0 * inv, e1 * inv, e2 * inv];
    if p[0].is_finite() && p[1].is_finite() && p[2].is_finite() {
        Some(p)
    } else {
        None
    }
}

/// Fits a positive scalar post-hoc temperature `T` in `[0.85, 4.0]` on validation logits
/// minimizing validation NLL plus a mild log-normal prior around `T = 1.0` so separable
/// splits do not collapse `T` into overconfident out-of-distribution probabilities.
pub(crate) fn fit_temperature(val_logits: &[[f32; 3]], val_labels: &[usize]) -> f32 {
    if val_logits.is_empty() || val_logits.len() != val_labels.len() {
        return 1.0;
    }

    let obj_at = |temp: f32| -> f64 {
        let inv_t = 1.0 / temp;
        let mut total = 0.0f64;
        for (logits, &y) in val_logits.iter().zip(val_labels.iter()) {
            let scaled = [logits[0] * inv_t, logits[1] * inv_t, logits[2] * inv_t];
            let max_l = scaled[0].max(scaled[1]).max(scaled[2]);
            let lse = f64::from(max_l)
                + (f64::from(scaled[0] - max_l).exp()
                    + f64::from(scaled[1] - max_l).exp()
                    + f64::from(scaled[2] - max_l).exp())
                .ln();
            total += lse - f64::from(scaled[y]);
        }
        let log_t = f64::from(temp.ln());
        total / (val_logits.len() as f64) + 0.02 * log_t * log_t
    };

    // Coarse-to-fine 1D log-space search over T in [0.85, 4.0].
    let mut best_t = 1.0f32;
    let mut best_loss = obj_at(1.0);
    let lo = 0.85f32.ln();
    let hi = 4.0f32.ln();
    for step in 0..=40 {
        let log_t = lo + (step as f32) * ((hi - lo) / 40.0);
        let t = log_t.exp();
        let loss = obj_at(t);
        if loss.is_finite() && loss < best_loss {
            best_loss = loss;
            best_t = t;
        }
    }
    let center = best_t.ln();
    for step in -10..=10 {
        let t = (center + (step as f32) * 0.008).exp().clamp(0.85, 4.0);
        let loss = obj_at(t);
        if loss.is_finite() && loss < best_loss {
            best_loss = loss;
            best_t = t;
        }
    }
    best_t
}
