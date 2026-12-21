//! Zero-file seed-deterministic 128-neuron sparse CSR Echo State Network reservoir.
//!
//! All weights are generated deterministically from `StdRng::seed_from_u64` at init time
//! with zero external model files. The sparse CSR recurrent adjacency matrix is scaled
//! via power iteration to the configured spectral radius (`rho ~= 0.90`).

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::encoder::INPUT_DIM;

/// Fixed reservoir neuron count (128 units).
pub const RESERVOIR_SIZE: usize = 128;

/// Compact sparse CSR matrix for `128 x 128` recurrent reservoir weights.
#[derive(Clone, Debug)]
pub struct CsrMatrix {
    /// Row pointers of length `RESERVOIR_SIZE + 1`.
    row_ptr: Vec<usize>,
    /// Column indices in `0..RESERVOIR_SIZE` per nonzero entry.
    col_idx: Vec<u16>,
    /// Nonzero recurrent weights.
    values: Vec<f32>,
}

impl CsrMatrix {
    /// Generates a deterministic sparse `128 x 128` CSR matrix from `rng`.
    fn generate_sparse(rng: &mut StdRng, density: f32) -> Self {
        let clamped_density = density.clamp(0.02, 0.50);
        let nnz_per_row = ((RESERVOIR_SIZE as f32) * clamped_density)
            .round()
            .clamp(2.0, (RESERVOIR_SIZE / 2) as f32) as usize;

        let total_nnz = RESERVOIR_SIZE * nnz_per_row;
        let mut row_ptr = Vec::with_capacity(RESERVOIR_SIZE + 1);
        let mut col_idx = Vec::with_capacity(total_nnz);
        let mut values = Vec::with_capacity(total_nnz);
        row_ptr.push(0);

        let mut cols = [0u16; RESERVOIR_SIZE];
        for (i, slot) in cols.iter_mut().enumerate() {
            *slot = i as u16;
        }

        for _row in 0..RESERVOIR_SIZE {
            // Partial deterministic Fisher-Yates for `nnz_per_row` distinct columns
            for k in 0..nnz_per_row {
                let swap_idx = rng.random_range(k..RESERVOIR_SIZE);
                cols.swap(k, swap_idx);
            }
            let mut chosen = cols[..nnz_per_row].to_vec();
            chosen.sort_unstable();

            for col in chosen {
                // Draw non-zero weight in [-1.0, 1.0]
                let mut w: f32 = rng.random_range(-1.0f32..=1.0f32);
                if w.abs() < 0.05 {
                    w = if w < 0.0 { -0.05 } else { 0.05 };
                }
                col_idx.push(col);
                values.push(w);
            }
            row_ptr.push(col_idx.len());
        }

        Self {
            row_ptr,
            col_idx,
            values,
        }
    }

    /// Computes `out = self * x` in `O(nnz)` time with zero heap allocations.
    #[inline]
    pub fn matvec(&self, x: &[f32; RESERVOIR_SIZE], out: &mut [f32; RESERVOIR_SIZE]) {
        for (row, dst) in out.iter_mut().enumerate() {
            let start = self.row_ptr[row];
            let end = self.row_ptr[row + 1];
            let mut acc = 0.0f32;
            for idx in start..end {
                let col = usize::from(self.col_idx[idx]);
                acc += self.values[idx] * x[col];
            }
            *dst = acc;
        }
    }

    /// Multiplies every nonzero entry by `scale`.
    fn scale_all(&mut self, scale: f32) {
        for v in &mut self.values {
            *v *= scale;
        }
    }

    /// Estimates spectral radius `rho(W)` via multi-start power iteration using
    /// geometric mean step-norm convergence (handles both real and complex-conjugate
    /// dominant eigenpairs deterministically).
    pub fn estimate_spectral_radius(&self, seed: u64) -> f32 {
        const TRIALS: usize = 3;
        const WARMUP_ITERS: usize = 80;
        const MEASURE_ITERS: usize = 48;

        let mut rng = StdRng::seed_from_u64(seed ^ 0x5EED_5BEC_7A10);
        let mut max_rho = 0.0f32;

        for _ in 0..TRIALS {
            let mut v = [0.0f32; RESERVOIR_SIZE];
            let mut w = [0.0f32; RESERVOIR_SIZE];
            for slot in &mut v {
                *slot = rng.random_range(-1.0f32..=1.0f32);
            }
            let init_norm = l2_norm(&v);
            if init_norm <= 1e-12 || !init_norm.is_finite() {
                continue;
            }
            for slot in &mut v {
                *slot /= init_norm;
            }

            let mut collapsed = false;
            for _ in 0..WARMUP_ITERS {
                self.matvec(&v, &mut w);
                let norm = l2_norm(&w);
                if norm <= 1e-12 || !norm.is_finite() {
                    collapsed = true;
                    break;
                }
                for i in 0..RESERVOIR_SIZE {
                    v[i] = w[i] / norm;
                }
            }
            if collapsed {
                continue;
            }

            let mut log_sum = 0.0f64;
            let mut valid_steps = 0usize;
            for _ in 0..MEASURE_ITERS {
                self.matvec(&v, &mut w);
                let norm = l2_norm(&w);
                if norm <= 1e-12 || !norm.is_finite() {
                    break;
                }
                log_sum += f64::from(norm).ln();
                valid_steps += 1;
                for i in 0..RESERVOIR_SIZE {
                    v[i] = w[i] / norm;
                }
            }

            if valid_steps > 0 {
                let est = (log_sum / (valid_steps as f64)).exp() as f32;
                if est.is_finite() && est > max_rho {
                    max_rho = est;
                }
            }
        }

        max_rho
    }

    /// Number of stored nonzero weights.
    #[inline]
    pub fn nnz(&self) -> usize {
        self.values.len()
    }

    /// Heap + struct memory footprint in bytes.
    pub fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.row_ptr.capacity() * std::mem::size_of::<usize>()
            + self.col_idx.capacity() * std::mem::size_of::<u16>()
            + self.values.capacity() * std::mem::size_of::<f32>()
    }
}

/// 128-neuron leaky-integrator Echo State Network reservoir.
#[derive(Clone, Debug)]
pub struct Reservoir {
    /// Sparse CSR recurrent weight matrix (`128 x 128`), scaled to `rho ~= 0.90`.
    w_res: CsrMatrix,
    /// Dense input projection matrix (`128 x 24`, row-major).
    w_in: Box<[[f32; INPUT_DIM]; RESERVOIR_SIZE]>,
    /// Deterministic non-zero initial state used at the start of every session so step 0
    /// produces a well-conditioned prediction vector.
    x_init: [f32; RESERVOIR_SIZE],
    /// Current hidden reservoir state `x[t]`.
    state: [f32; RESERVOIR_SIZE],
    /// Leaky integrator rate `alpha in (0, 1]`.
    leak_rate: f32,
    /// Measured spectral radius after power-iteration scaling.
    spectral_radius: f32,
}

impl Reservoir {
    /// Builds a zero-file seed-deterministic 128-neuron ESN reservoir.
    pub fn new(
        seed: u64,
        target_spectral_radius: f32,
        leak_rate: f32,
        input_scale: f32,
        density: f32,
    ) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let target_rho = target_spectral_radius.clamp(0.10, 0.99);
        let alpha = leak_rate.clamp(0.05, 1.0);
        let in_scale = input_scale.clamp(0.05, 2.0);

        // 1. Build sparse CSR recurrent matrix and scale via power iteration
        let mut w_res = CsrMatrix::generate_sparse(&mut rng, density);
        let raw_rho = w_res.estimate_spectral_radius(seed);
        if raw_rho > 1e-6 && raw_rho.is_finite() {
            w_res.scale_all(target_rho / raw_rho);
        }
        let spectral_radius = w_res.estimate_spectral_radius(seed ^ 0xA5A5_5A5A);

        // 2. Build 128 x 24 input projection matrix
        let mut w_in = Box::new([[0.0f32; INPUT_DIM]; RESERVOIR_SIZE]);
        for row in w_in.iter_mut() {
            for val in row.iter_mut() {
                *val = rng.random_range(-in_scale..=in_scale);
            }
        }

        // 3. Deterministic unit-scaled initial session state (||x_init||_2 = 0.5)
        let mut x_init = [0.0f32; RESERVOIR_SIZE];
        for slot in &mut x_init {
            *slot = rng.random_range(-1.0f32..=1.0f32);
        }
        let norm = l2_norm(&x_init);
        if norm > 1e-9 && norm.is_finite() {
            let scale = 0.5 / norm;
            for slot in &mut x_init {
                *slot *= scale;
            }
        } else {
            x_init[0] = 0.5;
        }

        Self {
            w_res,
            w_in,
            x_init,
            state: x_init,
            leak_rate: alpha,
            spectral_radius,
        }
    }

    /// Returns the current reservoir state `x[t-1]` before advancing.
    #[inline]
    pub fn state(&self) -> &[f32; RESERVOIR_SIZE] {
        &self.state
    }

    /// Returns the measured spectral radius of `W_res`.
    #[inline]
    pub fn spectral_radius(&self) -> f32 {
        self.spectral_radius
    }

    /// Returns the number of nonzero entries in `W_res`.
    #[inline]
    pub fn recurrent_nnz(&self) -> usize {
        self.w_res.nnz()
    }

    /// Resets the hidden reservoir state back to `x_init` for a new session.
    #[inline]
    pub fn reset_state(&mut self) {
        self.state = self.x_init;
    }

    /// Advances the leaky-integrator reservoir state by one telemetry step:
    /// `x[t] = (1 - alpha) * x[t-1] + alpha * tanh(W_in * u[t] + W_res * x[t-1])`.
    ///
    /// Returns `Err(EsnError::NonFiniteState)` if any non-finite intermediate is detected,
    /// leaving `self.state` untouched (fail-safe).
    pub fn step(&mut self, u: &[f32; INPUT_DIM]) -> Result<[f32; RESERVOIR_SIZE], crate::EsnError> {
        let mut rec = [0.0f32; RESERVOIR_SIZE];
        self.w_res.matvec(&self.state, &mut rec);

        let one_minus_alpha = 1.0 - self.leak_rate;
        let mut next = [0.0f32; RESERVOIR_SIZE];

        for (i, dst) in next.iter_mut().enumerate() {
            let mut in_acc = 0.0f32;
            let row = &self.w_in[i];
            for (w_ij, u_j) in row.iter().zip(u.iter()) {
                in_acc += w_ij * u_j;
            }
            let pre = in_acc + rec[i];
            if !pre.is_finite() {
                return Err(crate::EsnError::NonFiniteState);
            }
            let val = one_minus_alpha * self.state[i] + self.leak_rate * pre.tanh();
            if !val.is_finite() {
                return Err(crate::EsnError::NonFiniteState);
            }
            *dst = val;
        }

        self.state = next;
        Ok(next)
    }

    /// Exact resident memory footprint in bytes for this reservoir.
    pub fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.w_res.memory_bytes()
            + std::mem::size_of::<[[f32; INPUT_DIM]; RESERVOIR_SIZE]>()
    }
}

#[inline]
fn l2_norm(v: &[f32; RESERVOIR_SIZE]) -> f32 {
    let mut sq = 0.0f32;
    for &x in v {
        sq += x * x;
    }
    sq.sqrt()
}
