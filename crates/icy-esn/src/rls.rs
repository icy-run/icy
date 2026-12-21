//! 64 KB Stabilized-Forgetting Recursive Least Squares (RLS) one-class readout.
//!
//! Predicts expected next-step 24-d telemetry `y_hat[t] = W * x[t-1]` from the 128-d
//! reservoir state `x[t-1]`, maintaining an exact `128 x 128 x f32` (65,536 bytes = 64 KB)
//! inverse covariance matrix `P`.
//!
//! Uses stabilized exponential forgetting toward the isotropic prior `delta * I`:
//! `P_next = lambda * (P - k * p_h^T) + (1 - lambda) * delta * I`,
//! which mathematically guarantees `P` stays symmetric positive-definite and strictly
//! bounded in `[(1 - lambda) * delta, delta]` forever (zero covariance windup in `f32`).

use sha2::{Digest, Sha256};

use crate::encoder::INPUT_DIM;
use crate::reservoir::RESERVOIR_SIZE;

/// Exact byte size of the `128 x 128 x f32` inverse covariance matrix `P` (64 KB).
pub const RLS_COVARIANCE_BYTES: usize =
    RESERVOIR_SIZE * RESERVOIR_SIZE * std::mem::size_of::<f32>();

/// One-class RLS readout predicting 24-d next-step telemetry from 128-d reservoir state.
#[derive(Clone, Debug)]
pub struct RlsReadout {
    /// Inverse covariance matrix `P` (`128 x 128 x f32` = exact 65,536 bytes = 64 KB).
    p: Box<[f32; RESERVOIR_SIZE * RESERVOIR_SIZE]>,
    /// Linear readout weights `W` (`24 x 128 x f32` = 12,288 bytes).
    w: Box<[[f32; RESERVOIR_SIZE]; INPUT_DIM]>,
    /// Stabilized forgetting factor `lambda in [0.85, 0.9999]`.
    lambda: f32,
    /// Measurement noise regularization `r_noise > 0`.
    r_noise: f32,
    /// Isotropic prior diagonal variance `delta > 0`.
    prior_diag: f32,
    /// Total number of RLS updates applied.
    updates_applied: u64,
}

impl RlsReadout {
    /// Initializes `W = 0` and `P = prior_diag * I`.
    pub fn new(lambda: f32, r_noise: f32, prior_diag: f32) -> Self {
        let lambda = lambda.clamp(0.85, 0.9999);
        let r_noise = r_noise.clamp(1e-3, 10.0);
        let prior_diag = prior_diag.clamp(0.1, 100.0);

        let mut p = Box::new([0.0f32; RESERVOIR_SIZE * RESERVOIR_SIZE]);
        for i in 0..RESERVOIR_SIZE {
            p[i * RESERVOIR_SIZE + i] = prior_diag;
        }
        let w = Box::new([[0.0f32; RESERVOIR_SIZE]; INPUT_DIM]);

        Self {
            p,
            w,
            lambda,
            r_noise,
            prior_diag,
            updates_applied: 0,
        }
    }

    /// Predicts `y_hat = W * h` and returns the RMS prediction residual
    /// `||y - y_hat||_2 / sqrt(INPUT_DIM)`.
    ///
    /// Returns `Err(EsnError::NonFiniteResidual)` if any non-finite value is encountered.
    pub fn predict_residual(
        &self,
        h: &[f32; RESERVOIR_SIZE],
        y: &[f32; INPUT_DIM],
    ) -> Result<f32, crate::EsnError> {
        let mut sq_err = 0.0f32;
        for (row, &y_j) in self.w.iter().zip(y.iter()) {
            let mut y_hat = 0.0f32;
            for (&w_ji, &h_i) in row.iter().zip(h.iter()) {
                y_hat += w_ji * h_i;
            }
            let e = y_j - y_hat;
            if !e.is_finite() {
                return Err(crate::EsnError::NonFiniteResidual);
            }
            sq_err += e * e;
        }
        let rms = (sq_err / (INPUT_DIM as f32)).sqrt();
        if !rms.is_finite() {
            return Err(crate::EsnError::NonFiniteResidual);
        }
        Ok(rms)
    }

    /// Applies one stabilized-forgetting RLS update on `(h, y)`.
    ///
    /// Atomic numerical guard: validates all intermediate vectors before mutating `W` or `P`.
    /// Returns `Ok(residual_before_update)` on success or `Err(EsnError::RlsUpdateFault)` on non-finite math.
    pub fn update(
        &mut self,
        h: &[f32; RESERVOIR_SIZE],
        y: &[f32; INPUT_DIM],
    ) -> Result<f32, crate::EsnError> {
        // 1. Compute prediction errors e = y - W * h
        let mut err = [0.0f32; INPUT_DIM];
        let mut sq_err = 0.0f32;
        for ((row, &y_j), e_dst) in self.w.iter().zip(y.iter()).zip(err.iter_mut()) {
            let mut y_hat = 0.0f32;
            for (&w_ji, &h_i) in row.iter().zip(h.iter()) {
                y_hat += w_ji * h_i;
            }
            let e = y_j - y_hat;
            if !e.is_finite() {
                return Err(crate::EsnError::RlsUpdateFault);
            }
            *e_dst = e;
            sq_err += e * e;
        }
        let rms = (sq_err / (INPUT_DIM as f32)).sqrt();
        if !rms.is_finite() {
            return Err(crate::EsnError::RlsUpdateFault);
        }

        // 2. Compute p_h = P * h
        let mut p_h = [0.0f32; RESERVOIR_SIZE];
        for (i, dst) in p_h.iter_mut().enumerate() {
            let row_off = i * RESERVOIR_SIZE;
            let mut acc = 0.0f32;
            for (&p_ik, &h_k) in self.p[row_off..row_off + RESERVOIR_SIZE]
                .iter()
                .zip(h.iter())
            {
                acc += p_ik * h_k;
            }
            if !acc.is_finite() {
                return Err(crate::EsnError::RlsUpdateFault);
            }
            *dst = acc;
        }

        // 3. Scalar innovation denominator r_noise + h^T P h
        let mut h_p_h = 0.0f32;
        for (&h_i, &ph_i) in h.iter().zip(p_h.iter()) {
            h_p_h += h_i * ph_i;
        }
        if !h_p_h.is_finite() {
            return Err(crate::EsnError::RlsUpdateFault);
        }
        let denom = self.r_noise + h_p_h.max(0.0);
        if denom <= 1e-9 || !denom.is_finite() {
            return Err(crate::EsnError::RlsUpdateFault);
        }

        // 4. Kalman gain k = p_h / denom
        let mut gain = [0.0f32; RESERVOIR_SIZE];
        for (&ph_i, g_dst) in p_h.iter().zip(gain.iter_mut()) {
            let g = ph_i / denom;
            if !g.is_finite() {
                return Err(crate::EsnError::RlsUpdateFault);
            }
            *g_dst = g;
        }

        // 5. Commit weight update W += e * k^T
        for (row, &ej) in self.w.iter_mut().zip(err.iter()) {
            for (w_ji, &g_i) in row.iter_mut().zip(gain.iter()) {
                *w_ji += ej * g_i;
            }
        }

        // 6. Stabilized symmetric covariance update:
        //    P_post = P - k * p_h^T
        //    P_next = lambda * P_post + (1 - lambda) * prior_diag * I
        let lambda = self.lambda;
        let prior_term = (1.0 - lambda) * self.prior_diag;
        for i in 0..RESERVOIR_SIZE {
            let row_i = i * RESERVOIR_SIZE;
            let gi = gain[i];
            // Diagonal entry
            let diag_post = self.p[row_i + i] - gi * p_h[i];
            let diag_next = (lambda * diag_post + prior_term).clamp(1e-5, self.prior_diag);
            self.p[row_i + i] = diag_next;

            // Upper/lower triangular off-diagonal entries (exact symmetry)
            for j in (i + 1)..RESERVOIR_SIZE {
                let off_post = self.p[row_i + j] - gi * p_h[j];
                let off_next = lambda * off_post;
                self.p[row_i + j] = off_next;
                self.p[j * RESERVOIR_SIZE + i] = off_next;
            }
        }

        self.updates_applied = self.updates_applied.saturating_add(1);
        Ok(rms)
    }

    /// Total number of RLS updates applied so far.
    #[inline]
    pub fn updates_applied(&self) -> u64 {
        self.updates_applied
    }

    /// Computes a deterministic SHA-256 digest over `(W, P)` so tests can cryptographically
    /// prove zero bit-level weight mutation on tainted/rejected sessions.
    pub fn weights_sha256(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"icy-esn-rls-v1:");
        for row in self.w.iter() {
            for &val in row {
                h.update(val.to_le_bytes());
            }
        }
        for &val in self.p.iter() {
            h.update(val.to_le_bytes());
        }
        h.finalize().into()
    }

    /// Exact byte size of `P` (always 65,536 bytes = 64 KB).
    #[inline]
    pub const fn covariance_bytes(&self) -> usize {
        RLS_COVARIANCE_BYTES
    }

    /// Exact total memory footprint of `RlsReadout` in bytes.
    pub fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + RLS_COVARIANCE_BYTES
            + std::mem::size_of::<[[f32; RESERVOIR_SIZE]; INPUT_DIM]>()
    }
}
