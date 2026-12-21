//! Mandatory Fair Baseline: Pure-Rust 3-class L2-regularized multinomial Logistic Regression.
//!
//! Trained on the exact same `FeatureVec280` rows using full-batch L-BFGS with Armijo
//! backtracking line search, internal stratified validation L2 selection (when `l2_reg` is
//! `None`), and optional post-hoc scalar temperature scaling on the internal validation split.

use icy_ml_types::{ComponentSignal, FeatureVec280, LocalCallContext, LocalScorer, ScorerScratch};
use serde::{Deserialize, Serialize};

use crate::VegaError;
use crate::dataset::{
    DESC_EMBED_DIM, FEATURE_DIM, FeatureStats, LabeledRow, NUM_CLASSES, fit_temperature, fnv1a_64,
    push_f32, push_u32, read_finite_f32, read_u32, softmax3, stratified_split_indices,
    verdict_to_class,
};
use crate::head::{DecisionHead, HeadKind, HeadPrediction, scratch_desc_embedding};

const BINARY_MAGIC: [u8; 8] = *b"ICYLOGR1";
const BINARY_VERSION: u32 = 1;
const PARAMS_PER_CLASS: usize = FEATURE_DIM + 1; // 280 weights + 1 bias
const TOTAL_PARAMS: usize = NUM_CLASSES * PARAMS_PER_CLASS; // 843
const LBFGS_HISTORY: usize = 10;

/// Training hyperparameters for [`LogisticBaselineHead`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogisticTrainConfig {
    /// Explicit L2 regularization strength (`lambda`). When `None`, automatically selects
    /// the best `lambda` on the internal stratified validation split (strictly inside `train`).
    pub l2_reg: Option<f32>,
    /// Maximum L-BFGS iterations per fit.
    pub max_iters: usize,
    /// Gradient infinity-norm stopping tolerance.
    pub grad_tol: f64,
    /// Fraction of `train` held out internally for L2 tuning / temperature calibration.
    pub val_fraction: f32,
    /// Whether to apply post-hoc scalar temperature scaling on the internal validation split.
    pub calibrate_temperature: bool,
}

impl Default for LogisticTrainConfig {
    fn default() -> Self {
        Self {
            l2_reg: None,
            max_iters: 120,
            grad_tol: 1e-5,
            val_fraction: 0.15,
            calibrate_temperature: true,
        }
    }
}

/// Diagnostics returned alongside a trained [`LogisticBaselineHead`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct LogisticTrainReport {
    pub selected_l2_reg: f32,
    pub iterations: usize,
    pub final_train_loss: f32,
    pub best_val_loss: f32,
    pub temperature: f32,
    pub weight_bytes: usize,
}

/// 3-class L2-regularized multinomial Logistic Regression head over `FeatureVec280`.
#[derive(Clone, Debug, PartialEq)]
pub struct LogisticBaselineHead {
    stats: FeatureStats,
    weights: [[f32; FEATURE_DIM]; NUM_CLASSES],
    bias: [f32; NUM_CLASSES],
    temperature: f32,
}

impl LogisticBaselineHead {
    /// Returns the calibrated scalar temperature.
    #[inline]
    pub const fn temperature(&self) -> f32 {
        self.temperature
    }

    /// Trains a 3-class L2-regularized multinomial logistic regression model via L-BFGS
    /// on the exact same `LabeledRow` training split as `Micro-Vega`.
    pub fn train(
        rows: &[LabeledRow],
        config: &LogisticTrainConfig,
    ) -> Result<(Self, LogisticTrainReport), VegaError> {
        if rows.is_empty() {
            return Err(VegaError::EmptyDataset);
        }
        if config.max_iters == 0 || !config.grad_tol.is_finite() || config.grad_tol <= 0.0 {
            return Err(VegaError::InvalidConfig(
                "max_iters and grad_tol must be positive and finite".to_owned(),
            ));
        }
        if let Some(l2) = config.l2_reg
            && (!l2.is_finite() || l2 < 0.0)
        {
            return Err(VegaError::InvalidConfig(format!(
                "l2_reg must be finite and >= 0.0, got {l2}"
            )));
        }

        for (i, r) in rows.iter().enumerate() {
            if r.has_non_finite() {
                return Err(VegaError::NonFiniteTrainingInput { row_index: i });
            }
        }

        let (train_idx, val_idx) = stratified_split_indices(rows, config.val_fraction);
        let fit_rows: Vec<LabeledRow> = train_idx.iter().map(|&i| rows[i].clone()).collect();
        let stats = FeatureStats::fit(&fit_rows)?;

        let mut x_train = Vec::with_capacity(train_idx.len());
        let mut y_train = Vec::with_capacity(train_idx.len());
        for &idx in &train_idx {
            let mut x = [0.0f32; FEATURE_DIM];
            if !stats.transform_into(&rows[idx].features, &mut x) {
                return Err(VegaError::NonFiniteTrainingInput { row_index: idx });
            }
            x_train.push(x);
            y_train.push(verdict_to_class(rows[idx].label));
        }

        let mut x_val = Vec::with_capacity(val_idx.len());
        let mut y_val = Vec::with_capacity(val_idx.len());
        for &idx in &val_idx {
            let mut x = [0.0f32; FEATURE_DIM];
            if !stats.transform_into(&rows[idx].features, &mut x) {
                return Err(VegaError::NonFiniteTrainingInput { row_index: idx });
            }
            x_val.push(x);
            y_val.push(verdict_to_class(rows[idx].label));
        }

        let candidates: &[f64] = match config.l2_reg {
            Some(l2) => &[f64::from(l2)],
            None => {
                if x_val.is_empty() {
                    &[1e-2]
                } else {
                    &[1e-4, 1e-3, 1e-2, 1e-1, 1.0]
                }
            }
        };

        let mut best_theta = vec![0.0f64; TOTAL_PARAMS];
        let mut best_val_loss = f64::INFINITY;
        let mut best_train_loss = f64::INFINITY;
        let mut best_lambda = candidates[0];
        let mut best_iters = 0usize;

        for &lambda in candidates {
            let (theta, iters, train_loss) = fit_lbfgs(
                &x_train,
                &y_train,
                lambda,
                config.max_iters,
                config.grad_tol,
            );
            let val_loss = if x_val.is_empty() {
                train_loss
            } else {
                eval_nll(&theta, &x_val, &y_val)
            };
            if val_loss.is_finite() && val_loss < best_val_loss {
                best_val_loss = val_loss;
                best_train_loss = train_loss;
                best_lambda = lambda;
                best_iters = iters;
                best_theta = theta;
            }
        }

        if best_theta.iter().any(|v| !v.is_finite()) {
            return Err(VegaError::NonFiniteParameters);
        }

        let mut weights = [[0.0f32; FEATURE_DIM]; NUM_CLASSES];
        let mut bias = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let off = k * PARAMS_PER_CLASS;
            for j in 0..FEATURE_DIM {
                weights[k][j] = best_theta[off + j] as f32;
            }
            bias[k] = best_theta[off + FEATURE_DIM] as f32;
        }

        let temperature = if config.calibrate_temperature && !x_val.is_empty() {
            let mut val_logits = Vec::with_capacity(x_val.len());
            for x in &x_val {
                let mut l = [0.0f32; NUM_CLASSES];
                for k in 0..NUM_CLASSES {
                    let mut acc = bias[k];
                    for j in 0..FEATURE_DIM {
                        acc += weights[k][j] * x[j];
                    }
                    l[k] = acc;
                }
                val_logits.push(l);
            }
            fit_temperature(&val_logits, &y_val)
        } else {
            1.0
        };

        let head = Self {
            stats,
            weights,
            bias,
            temperature,
        };
        let report = LogisticTrainReport {
            selected_l2_reg: best_lambda as f32,
            iterations: best_iters,
            final_train_loss: best_train_loss as f32,
            best_val_loss: best_val_loss as f32,
            temperature,
            weight_bytes: head.weight_bytes(),
        };
        Ok((head, report))
    }

    /// Deserializes a [`LogisticBaselineHead`] from deterministic little-endian bytes,
    /// validating magic header, version, checksum, length, and parameter finiteness.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VegaError> {
        if bytes.len() < 20 {
            return Err(VegaError::TruncatedPayload {
                min_bytes: 20,
                actual_bytes: bytes.len(),
            });
        }
        let magic: [u8; 8] = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ];
        if magic != BINARY_MAGIC {
            return Err(VegaError::InvalidMagic {
                expected: BINARY_MAGIC,
                actual: magic,
            });
        }

        let payload_end = bytes.len() - 8;
        let expected_sum = fnv1a_64(&bytes[..payload_end]);
        let stored_sum = u64::from_le_bytes([
            bytes[payload_end],
            bytes[payload_end + 1],
            bytes[payload_end + 2],
            bytes[payload_end + 3],
            bytes[payload_end + 4],
            bytes[payload_end + 5],
            bytes[payload_end + 6],
            bytes[payload_end + 7],
        ]);
        if expected_sum != stored_sum {
            return Err(VegaError::ChecksumMismatch {
                expected: expected_sum,
                actual: stored_sum,
            });
        }

        let payload = &bytes[..payload_end];
        let mut cur = 8usize;
        let version = read_u32(payload, &mut cur)?;
        if version != BINARY_VERSION {
            return Err(VegaError::UnsupportedVersion { version });
        }

        let temperature = read_finite_f32(payload, &mut cur)?;
        if temperature <= 0.0 {
            return Err(VegaError::NonFiniteParameters);
        }

        let mut mean = [0.0f32; FEATURE_DIM];
        let mut inv_std = [0.0f32; FEATURE_DIM];
        for v in &mut mean {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut inv_std {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        let stats = FeatureStats { mean, inv_std };
        if !stats.is_valid() {
            return Err(VegaError::NonFiniteParameters);
        }

        let mut weights = [[0.0f32; FEATURE_DIM]; NUM_CLASSES];
        for row in &mut weights {
            for v in row {
                *v = read_finite_f32(payload, &mut cur)?;
            }
        }
        let mut bias = [0.0f32; NUM_CLASSES];
        for v in &mut bias {
            *v = read_finite_f32(payload, &mut cur)?;
        }

        if cur != payload.len() {
            return Err(VegaError::TruncatedPayload {
                min_bytes: cur + 8,
                actual_bytes: bytes.len(),
            });
        }

        Ok(Self {
            stats,
            weights,
            bias,
            temperature,
        })
    }
}

impl DecisionHead for LogisticBaselineHead {
    #[inline]
    fn kind(&self) -> HeadKind {
        HeadKind::LogisticBaseline
    }

    #[inline]
    fn name(&self) -> &'static str {
        "logistic_baseline"
    }

    fn predict(
        &self,
        features: &FeatureVec280,
        tool_desc_embedding: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> HeadPrediction {
        // Consistent fail-closed guard even if caller supplies a non-finite optional embedding.
        if let Some(desc) = tool_desc_embedding
            && desc.iter().any(|v| !v.is_finite())
        {
            return HeadPrediction::fail_closed_ask();
        }

        let mut x = [0.0f32; FEATURE_DIM];
        if !self.stats.transform_into(features, &mut x) {
            return HeadPrediction::fail_closed_ask();
        }
        if !self.temperature.is_finite() || self.temperature <= 0.0 {
            return HeadPrediction::fail_closed_ask();
        }

        let inv_t = self.temperature.recip();
        let mut logits = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let mut acc = self.bias[k];
            let w_row = &self.weights[k];
            for j in 0..FEATURE_DIM {
                acc += w_row[j] * x[j];
            }
            logits[k] = acc * inv_t;
        }
        let Some(probs) = softmax3(logits) else {
            return HeadPrediction::fail_closed_ask();
        };
        HeadPrediction::from_probs(probs, None)
    }

    #[inline]
    fn weight_bytes(&self) -> usize {
        FeatureStats::weight_bytes()
            + NUM_CLASSES * FEATURE_DIM * std::mem::size_of::<f32>()
            + NUM_CLASSES * std::mem::size_of::<f32>()
            + std::mem::size_of::<f32>()
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.weight_bytes() + 32);
        buf.extend_from_slice(&BINARY_MAGIC);
        push_u32(&mut buf, BINARY_VERSION);
        push_f32(&mut buf, self.temperature);
        for &v in &self.stats.mean {
            push_f32(&mut buf, v);
        }
        for &v in &self.stats.inv_std {
            push_f32(&mut buf, v);
        }
        for row in &self.weights {
            for &v in row {
                push_f32(&mut buf, v);
            }
        }
        for &v in &self.bias {
            push_f32(&mut buf, v);
        }
        let checksum = fnv1a_64(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf
    }
}

impl LocalScorer for LogisticBaselineHead {
    fn name(&self) -> &'static str {
        DecisionHead::name(self)
    }

    fn score(&self, _ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal {
        let desc = scratch_desc_embedding(&scratch.embed_buf);
        self.score_features(&scratch.feature_vec, desc)
    }
}

/// Evaluates regularized multinomial negative log-likelihood and exact gradient in `f64`.
fn eval_obj_and_grad(
    theta: &[f64],
    xs: &[[f32; FEATURE_DIM]],
    ys: &[usize],
    lambda: f64,
    grad: &mut [f64],
) -> f64 {
    grad.fill(0.0);
    let n = xs.len().max(1) as f64;
    let inv_n = 1.0 / n;
    let mut loss = 0.0f64;

    for (x, &y) in xs.iter().zip(ys.iter()) {
        let mut logits = [0.0f64; NUM_CLASSES];
        for (k, logit) in logits.iter_mut().enumerate() {
            let off = k * PARAMS_PER_CLASS;
            let mut acc = theta[off + FEATURE_DIM];
            for j in 0..FEATURE_DIM {
                acc += theta[off + j] * f64::from(x[j]);
            }
            *logit = acc;
        }
        let max_l = logits[0].max(logits[1]).max(logits[2]);
        let e0 = (logits[0] - max_l).exp();
        let e1 = (logits[1] - max_l).exp();
        let e2 = (logits[2] - max_l).exp();
        let sum = e0 + e1 + e2;
        let inv_sum = 1.0 / sum;
        let probs = [e0 * inv_sum, e1 * inv_sum, e2 * inv_sum];

        loss += (max_l + sum.ln()) - logits[y];

        for (k, &pk) in probs.iter().enumerate() {
            let diff = (pk - if k == y { 1.0 } else { 0.0 }) * inv_n;
            let off = k * PARAMS_PER_CLASS;
            for j in 0..FEATURE_DIM {
                grad[off + j] += diff * f64::from(x[j]);
            }
            grad[off + FEATURE_DIM] += diff;
        }
    }

    loss *= inv_n;

    // L2 regularization on weights only (biases unpenalized)
    if lambda > 0.0 {
        let mut reg = 0.0f64;
        for k in 0..NUM_CLASSES {
            let off = k * PARAMS_PER_CLASS;
            for j in 0..FEATURE_DIM {
                let w = theta[off + j];
                reg += w * w;
                grad[off + j] += lambda * w;
            }
        }
        loss += 0.5 * lambda * reg;
    }

    loss
}

/// Evaluates unregularized validation NLL in `f64`.
fn eval_nll(theta: &[f64], xs: &[[f32; FEATURE_DIM]], ys: &[usize]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    let mut loss = 0.0f64;
    for (x, &y) in xs.iter().zip(ys.iter()) {
        let mut logits = [0.0f64; NUM_CLASSES];
        for (k, logit) in logits.iter_mut().enumerate() {
            let off = k * PARAMS_PER_CLASS;
            let mut acc = theta[off + FEATURE_DIM];
            for j in 0..FEATURE_DIM {
                acc += theta[off + j] * f64::from(x[j]);
            }
            *logit = acc;
        }
        let max_l = logits[0].max(logits[1]).max(logits[2]);
        let lse = max_l
            + ((logits[0] - max_l).exp() + (logits[1] - max_l).exp() + (logits[2] - max_l).exp())
                .ln();
        loss += lse - logits[y];
    }
    loss / (xs.len() as f64)
}

#[inline]
fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum()
}

/// Full-batch L-BFGS solver (history `m = 10`) with Armijo backtracking line search.
fn fit_lbfgs(
    xs: &[[f32; FEATURE_DIM]],
    ys: &[usize],
    lambda: f64,
    max_iters: usize,
    grad_tol: f64,
) -> (Vec<f64>, usize, f64) {
    let mut theta = vec![0.0f64; TOTAL_PARAMS];
    let mut grad = vec![0.0f64; TOTAL_PARAMS];
    let mut next_theta = vec![0.0f64; TOTAL_PARAMS];
    let mut next_grad = vec![0.0f64; TOTAL_PARAMS];
    let mut dir = vec![0.0f64; TOTAL_PARAMS];
    let mut q_vec = vec![0.0f64; TOTAL_PARAMS];

    let mut s_hist: Vec<Vec<f64>> = Vec::with_capacity(LBFGS_HISTORY);
    let mut y_hist: Vec<Vec<f64>> = Vec::with_capacity(LBFGS_HISTORY);
    let mut rho_hist: Vec<f64> = Vec::with_capacity(LBFGS_HISTORY);
    let mut alpha_buf = [0.0f64; LBFGS_HISTORY];

    let mut loss = eval_obj_and_grad(&theta, xs, ys, lambda, &mut grad);
    let mut iters = 0usize;

    for iter in 0..max_iters {
        iters = iter + 1;
        let g_inf = grad.iter().fold(0.0f64, |acc, &v| acc.max(v.abs()));
        if g_inf <= grad_tol {
            break;
        }

        // L-BFGS two-loop recursion
        q_vec.copy_from_slice(&grad);
        let m = s_hist.len();
        for i in (0..m).rev() {
            let a = rho_hist[i] * dot(&s_hist[i], &q_vec);
            alpha_buf[i] = a;
            for j in 0..TOTAL_PARAMS {
                q_vec[j] -= a * y_hist[i][j];
            }
        }

        let gamma = if m > 0 {
            let yy = dot(&y_hist[m - 1], &y_hist[m - 1]);
            let sy = dot(&s_hist[m - 1], &y_hist[m - 1]);
            if yy > 1e-18 && sy > 0.0 { sy / yy } else { 1.0 }
        } else {
            1.0
        };

        for j in 0..TOTAL_PARAMS {
            dir[j] = gamma * q_vec[j];
        }
        for i in 0..m {
            let b = rho_hist[i] * dot(&y_hist[i], &dir);
            let scale = alpha_buf[i] - b;
            for j in 0..TOTAL_PARAMS {
                dir[j] += s_hist[i][j] * scale;
            }
        }
        for v in &mut dir {
            *v = -*v;
        }

        // Ensure strict descent direction
        let mut dg = dot(&dir, &grad);
        if !dg.is_finite() || dg >= 0.0 {
            for j in 0..TOTAL_PARAMS {
                dir[j] = -grad[j];
            }
            dg = dot(&dir, &grad);
            s_hist.clear();
            y_hist.clear();
            rho_hist.clear();
        }

        // Armijo backtracking line search
        let mut step = 1.0f64;
        let c1 = 1e-4f64;
        let mut accepted = false;
        let mut next_loss = loss;
        for _ in 0..25 {
            for j in 0..TOTAL_PARAMS {
                next_theta[j] = theta[j] + step * dir[j];
            }
            next_loss = eval_obj_and_grad(&next_theta, xs, ys, lambda, &mut next_grad);
            if next_loss.is_finite() && next_loss <= loss + c1 * step * dg {
                accepted = true;
                break;
            }
            step *= 0.5;
        }
        if !accepted {
            break;
        }

        let mut s = vec![0.0f64; TOTAL_PARAMS];
        let mut y = vec![0.0f64; TOTAL_PARAMS];
        for j in 0..TOTAL_PARAMS {
            s[j] = next_theta[j] - theta[j];
            y[j] = next_grad[j] - grad[j];
        }
        let sy = dot(&s, &y);
        if sy > 1e-12 {
            if s_hist.len() == LBFGS_HISTORY {
                s_hist.remove(0);
                y_hist.remove(0);
                rho_hist.remove(0);
            }
            s_hist.push(s);
            y_hist.push(y);
            rho_hist.push(1.0 / sy);
        }

        let prev_loss = loss;
        theta.copy_from_slice(&next_theta);
        grad.copy_from_slice(&next_grad);
        loss = next_loss;

        if (prev_loss - loss).abs() <= 1e-10 * (1.0 + prev_loss.abs()) {
            break;
        }
    }

    (theta, iters, loss)
}
