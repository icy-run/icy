//! Method 6: `Micro-Vega` 3-well damped Hamiltonian ordinal decision head.
//!
//! Architecture:
//! - Input standardization (`FeatureVec280` -> 280-d `f32`, stack-only)
//! - Projection MLP (`280 -> 64 -> 16` with `tanh` activations, total weights ~81 KB < 250 KB)
//! - Tool semantic description embedding delta (`256 -> 3`) conditioning well depths `a_k`
//! - 1D damped Hamiltonian particle simulator (Strang-split damped Velocity-Verlet, fixed
//!   deterministic step budget `T`, zero dynamic allocations, `<0.1 ms` hot path) over
//!   3 fixed ordinal Gaussian wells: `ALLOW (c0 = -1.0) < ASK (c1 = 0.0) < DENY (c2 = +1.0)`
//! - Exact reverse-mode BPTT pure-Rust CPU trainer over cached `FeatureVec280` rows
//!   (`<2 s`, `<30 MB` RAM for 1,000 rows) + deterministic binary serialization.

use icy_ml_types::{ComponentSignal, FeatureVec280, LocalCallContext, LocalScorer, ScorerScratch};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::VegaError;
use crate::dataset::{
    DESC_EMBED_DIM, FEATURE_DIM, FeatureStats, LabeledRow, NUM_CLASSES, compute_desc_centroid,
    fit_temperature, fnv1a_64, push_f32, push_u32, read_finite_f32, read_u32, softmax3,
    stratified_split_indices, verdict_to_class,
};
use crate::head::{DecisionHead, HeadKind, HeadPrediction, scratch_desc_embedding};

/// Hidden layer 1 dimension (`280 -> 64`).
pub const HIDDEN1_DIM: usize = 64;
/// Latent bottleneck dimension (`64 -> 16`).
pub const LATENT_DIM: usize = 16;
/// Fixed ordinal Gaussian well centers: `ALLOW (-1.0) < ASK (0.0) < DENY (+1.0)`.
pub const WELL_CENTERS: [f32; NUM_CLASSES] = [-1.0, 0.0, 1.0];
/// Hard upper bound on symplectic Verlet steps (bounds stack trajectory arrays, zero heap allocs).
pub const MAX_VERLET_STEPS: usize = 32;

const BINARY_MAGIC: [u8; 8] = *b"ICYVEGA1";
const BINARY_VERSION: u32 = 1;

/// Maximum positive well depth (`a_k = MAX_WELL_DEPTH * sigmoid(r_k)`), guaranteeing
/// Verlet stability (`omega * dt < 1.2`) for any finite weights.
const MAX_WELL_DEPTH: f32 = 6.0;
const SIGMA_MIN: f32 = 0.28;
const SIGMA_SPAN: f32 = 0.52;
/// Scale factor bringing L2-normalized 256-d tool description embedding deltas onto the
/// same O(1) variance scale as the 16-d latent vector `z`.
const DESC_DELTA_SCALE: f32 = 4.0;

/// Physics configuration for the 1D damped Hamiltonian particle simulator.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MicroVegaPhysicsConfig {
    /// Fixed deterministic symplectic Verlet step count (`1..=32`).
    pub steps: usize,
    /// Deterministic integration time step `dt`.
    pub dt: f32,
    /// Linear viscous damping coefficient `gamma >= 0`.
    pub damping: f32,
    /// Gentle harmonic confinement stiffness `kappa >= 0` preventing escape to `±inf`.
    pub confinement: f32,
}

impl Default for MicroVegaPhysicsConfig {
    fn default() -> Self {
        Self {
            steps: 12,
            dt: 0.14,
            damping: 1.5,
            confinement: 0.15,
        }
    }
}

impl MicroVegaPhysicsConfig {
    /// Validates that physics constants are finite and inside the stable symplectic domain.
    pub fn validate(&self) -> Result<(), VegaError> {
        if self.steps == 0 || self.steps > MAX_VERLET_STEPS {
            return Err(VegaError::InvalidConfig(format!(
                "steps must be in 1..={MAX_VERLET_STEPS}, got {}",
                self.steps
            )));
        }
        if !self.dt.is_finite() || self.dt <= 0.0 || self.dt > 0.25 {
            return Err(VegaError::InvalidConfig(format!(
                "dt must be finite in (0.0, 0.25], got {}",
                self.dt
            )));
        }
        if !self.damping.is_finite() || self.damping < 0.0 || self.damping > 20.0 {
            return Err(VegaError::InvalidConfig(format!(
                "damping must be finite in [0.0, 20.0], got {}",
                self.damping
            )));
        }
        if !self.confinement.is_finite() || self.confinement < 0.0 || self.confinement > 10.0 {
            return Err(VegaError::InvalidConfig(format!(
                "confinement must be finite in [0.0, 10.0], got {}",
                self.confinement
            )));
        }
        Ok(())
    }
}

/// Pure-Rust CPU training hyperparameters for [`MicroVegaHead`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MicroVegaTrainConfig {
    pub physics: MicroVegaPhysicsConfig,
    pub epochs: usize,
    pub batch_size: usize,
    pub learning_rate: f32,
    pub weight_decay: f32,
    /// Stochastic input feature dropout rate in `[0.0, 0.6]` during training to prevent
    /// over-reliance on seen-tool lexical coordinates and encourage semantic well conditioning.
    pub input_dropout: f32,
    pub val_fraction: f32,
    pub early_stop_patience: usize,
    pub calibrate_temperature: bool,
    pub seed: u64,
}

impl Default for MicroVegaTrainConfig {
    fn default() -> Self {
        Self {
            physics: MicroVegaPhysicsConfig::default(),
            epochs: 35,
            batch_size: 32,
            learning_rate: 8e-3,
            weight_decay: 2.5e-2,
            input_dropout: 0.30,
            val_fraction: 0.15,
            early_stop_patience: 7,
            calibrate_temperature: true,
            seed: 0x5645_4741_0006,
        }
    }
}

/// Diagnostics returned alongside a trained [`MicroVegaHead`].
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct MicroVegaTrainReport {
    pub epochs_run: usize,
    pub best_epoch: usize,
    pub final_train_loss: f32,
    pub best_val_loss: f32,
    pub temperature: f32,
    pub weight_bytes: usize,
}

/// Flat parameter bundle for `Micro-Vega` (`280 -> 64 -> 16` + 3-well physics + tool-desc delta).
///
/// Total in-memory weight size: ~81 KB (well below the 250 KB budget).
#[derive(Clone, Debug, PartialEq)]
struct VegaParams {
    // 280 -> 64 projection
    w1: Vec<f32>, // [HIDDEN1_DIM * FEATURE_DIM] = 17,920
    b1: [f32; HIDDEN1_DIM],
    // 64 -> 16 projection
    w2: Vec<f32>, // [LATENT_DIM * HIDDEN1_DIM] = 1,024
    b2: [f32; LATENT_DIM],
    // 16 -> initial particle state (q0, p0)
    w_q: [f32; LATENT_DIM],
    b_q: f32,
    w_p: [f32; LATENT_DIM],
    b_p: f32,
    // 16 -> latent well depth modulation (3 wells)
    w_u: [[f32; LATENT_DIM]; NUM_CLASSES],
    b_u: [f32; NUM_CLASSES],
    // 256 -> tool description embedding delta well depth conditioning (3 wells)
    w_desc: Vec<f32>, // [NUM_CLASSES * DESC_EMBED_DIM] = 768
    b_desc: [f32; NUM_CLASSES],
    // Physics readout parameters
    raw_sigma: [f32; NUM_CLASSES],
    raw_beta: f32,
    raw_eta: f32,
    raw_lk: f32,
    b_out: [f32; NUM_CLASSES],
}

impl VegaParams {
    const W1_LEN: usize = HIDDEN1_DIM * FEATURE_DIM;
    const W2_LEN: usize = LATENT_DIM * HIDDEN1_DIM;
    const W_DESC_LEN: usize = NUM_CLASSES * DESC_EMBED_DIM;

    fn zeros() -> Self {
        Self {
            w1: vec![0.0f32; Self::W1_LEN],
            b1: [0.0f32; HIDDEN1_DIM],
            w2: vec![0.0f32; Self::W2_LEN],
            b2: [0.0f32; LATENT_DIM],
            w_q: [0.0f32; LATENT_DIM],
            b_q: 0.0,
            w_p: [0.0f32; LATENT_DIM],
            b_p: 0.0,
            w_u: [[0.0f32; LATENT_DIM]; NUM_CLASSES],
            b_u: [0.0f32; NUM_CLASSES],
            w_desc: vec![0.0f32; Self::W_DESC_LEN],
            b_desc: [0.0f32; NUM_CLASSES],
            raw_sigma: [0.0f32; NUM_CLASSES],
            raw_beta: 0.0,
            raw_eta: 0.0,
            raw_lk: 0.0,
            b_out: [0.0f32; NUM_CLASSES],
        }
    }

    fn init_random(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut p = Self::zeros();

        let lim1 = (6.0f32 / (FEATURE_DIM + HIDDEN1_DIM) as f32).sqrt() * 0.5;
        for w in &mut p.w1 {
            *w = rng.random_range(-lim1..=lim1);
        }
        let lim2 = (6.0f32 / (HIDDEN1_DIM + LATENT_DIM) as f32).sqrt() * 0.7;
        for w in &mut p.w2 {
            *w = rng.random_range(-lim2..=lim2);
        }
        let lim_lat = (6.0f32 / (LATENT_DIM + 3) as f32).sqrt() * 0.5;
        for j in 0..LATENT_DIM {
            p.w_q[j] = rng.random_range(-lim_lat..=lim_lat);
            p.w_p[j] = rng.random_range(-lim_lat..=lim_lat) * 0.5;
            for wu_row in &mut p.w_u {
                wu_row[j] = rng.random_range(-lim_lat..=lim_lat) * 0.5;
            }
        }
        let lim_desc = (6.0f32 / (DESC_EMBED_DIM + NUM_CLASSES) as f32).sqrt();
        for w in &mut p.w_desc {
            *w = rng.random_range(-lim_desc..=lim_desc);
        }
        p.b_u = [-0.5, -0.5, -0.5];
        p.raw_sigma = [-0.2, -0.2, -0.2];
        p.raw_beta = 0.7;
        p.raw_eta = 0.6;
        p.raw_lk = -0.3;
        p
    }

    fn clear_grads(&mut self) {
        self.w1.fill(0.0);
        self.b1.fill(0.0);
        self.w2.fill(0.0);
        self.b2.fill(0.0);
        self.w_q.fill(0.0);
        self.b_q = 0.0;
        self.w_p.fill(0.0);
        self.b_p = 0.0;
        for row in &mut self.w_u {
            row.fill(0.0);
        }
        self.b_u.fill(0.0);
        self.w_desc.fill(0.0);
        self.b_desc.fill(0.0);
        self.raw_sigma.fill(0.0);
        self.raw_beta = 0.0;
        self.raw_eta = 0.0;
        self.raw_lk = 0.0;
        self.b_out.fill(0.0);
    }

    fn all_finite(&self) -> bool {
        self.w1.iter().all(|v| v.is_finite())
            && self.b1.iter().all(|v| v.is_finite())
            && self.w2.iter().all(|v| v.is_finite())
            && self.b2.iter().all(|v| v.is_finite())
            && self.w_q.iter().all(|v| v.is_finite())
            && self.b_q.is_finite()
            && self.w_p.iter().all(|v| v.is_finite())
            && self.b_p.is_finite()
            && self.w_u.iter().all(|r| r.iter().all(|v| v.is_finite()))
            && self.b_u.iter().all(|v| v.is_finite())
            && self.w_desc.iter().all(|v| v.is_finite())
            && self.b_desc.iter().all(|v| v.is_finite())
            && self.raw_sigma.iter().all(|v| v.is_finite())
            && self.raw_beta.is_finite()
            && self.raw_eta.is_finite()
            && self.raw_lk.is_finite()
            && self.b_out.iter().all(|v| v.is_finite())
    }

    const fn param_count() -> usize {
        Self::W1_LEN
            + HIDDEN1_DIM
            + Self::W2_LEN
            + LATENT_DIM
            + LATENT_DIM
            + 1
            + LATENT_DIM
            + 1
            + NUM_CLASSES * LATENT_DIM
            + NUM_CLASSES
            + Self::W_DESC_LEN
            + NUM_CLASSES
            + NUM_CLASSES
            + 3
            + NUM_CLASSES
    }

    const fn weight_bytes() -> usize {
        Self::param_count() * std::mem::size_of::<f32>()
    }
}

/// Method 6: `Micro-Vega` 3-well damped Hamiltonian ordinal decision head.
#[derive(Clone, Debug, PartialEq)]
pub struct MicroVegaHead {
    physics: MicroVegaPhysicsConfig,
    stats: FeatureStats,
    tool_desc_centroid: [f32; DESC_EMBED_DIM],
    params: VegaParams,
    temperature: f32,
}

/// Intermediate forward-pass trace kept purely on the stack during training BPTT.
struct ForwardTrace {
    h1: [f32; HIDDEN1_DIM],
    z: [f32; LATENT_DIM],
    q0: f32,
    p0: f32,
    r: [f32; NUM_CLASSES],
    a: [f32; NUM_CLASSES],
    sigma: [f32; NUM_CLASSES],
    tau: [f32; NUM_CLASSES],
    q_hist: [f32; MAX_VERLET_STEPS + 1],
    p_hist: [f32; MAX_VERLET_STEPS + 1],
    beta: f32,
    eta: f32,
    lk: f32,
    logits: [f32; NUM_CLASSES],
}

/// 8-lane unrolled dot product enabling clean LLVM auto-vectorization (exact length multiple of 8).
#[inline]
fn dot_f32_x8(a: &[f32], b: &[f32]) -> f32 {
    let mut s0 = 0.0f32;
    let mut s1 = 0.0f32;
    let mut s2 = 0.0f32;
    let mut s3 = 0.0f32;
    let mut s4 = 0.0f32;
    let mut s5 = 0.0f32;
    let mut s6 = 0.0f32;
    let mut s7 = 0.0f32;
    let (ac, _) = a.as_chunks::<8>();
    let (bc, _) = b.as_chunks::<8>();
    for (ca, cb) in ac.iter().zip(bc.iter()) {
        s0 += ca[0] * cb[0];
        s1 += ca[1] * cb[1];
        s2 += ca[2] * cb[2];
        s3 += ca[3] * cb[3];
        s4 += ca[4] * cb[4];
        s5 += ca[5] * cb[5];
        s6 += ca[6] * cb[6];
        s7 += ca[7] * cb[7];
    }
    ((s0 + s1) + (s2 + s3)) + ((s4 + s5) + (s6 + s7))
}

#[inline]
fn sigmoid(x: f32) -> f32 {
    let xc = x.clamp(-30.0, 30.0);
    1.0 / (1.0 + (-xc).exp())
}

#[inline]
fn softplus(x: f32) -> f32 {
    if x > 20.0 {
        x
    } else if x < -20.0 {
        x.exp()
    } else {
        (1.0 + x.exp()).ln()
    }
}

/// Evaluates force `F(q) = -kappa * q - sum_k a_k * tau_k * (q - c_k) * exp(-0.5 * tau_k * (q - c_k)^2)`.
#[inline]
fn eval_force(q: f32, a: &[f32; 3], tau: &[f32; 3], confinement: f32) -> f32 {
    let mut f = -confinement * q;
    for k in 0..NUM_CLASSES {
        let u = q - WELL_CENTERS[k];
        let g = (-0.5 * tau[k] * u * u).exp();
        f -= a[k] * tau[k] * u * g;
    }
    f
}

/// Evaluates force and its exact partial derivatives `(F, dF/dq, dF/da, dF/dtau)`.
#[inline]
fn eval_force_and_partials(
    q: f32,
    a: &[f32; 3],
    tau: &[f32; 3],
    confinement: f32,
) -> (f32, f32, [f32; 3], [f32; 3]) {
    let mut f = -confinement * q;
    let mut df_dq = -confinement;
    let mut df_da = [0.0f32; 3];
    let mut df_dtau = [0.0f32; 3];
    for k in 0..NUM_CLASSES {
        let u = q - WELL_CENTERS[k];
        let t = tau[k];
        let tu2 = t * u * u;
        let g = (-0.5 * tu2).exp();
        f -= a[k] * t * u * g;
        df_dq -= a[k] * t * g * (1.0 - tu2);
        df_da[k] = -t * u * g;
        df_dtau[k] = -a[k] * u * g * (1.0 - 0.5 * tu2);
    }
    (f, df_dq, df_da, df_dtau)
}

impl MicroVegaHead {
    /// Creates an untrained, deterministically initialized `Micro-Vega` head (useful for tests).
    pub fn new_untrained(physics: MicroVegaPhysicsConfig, seed: u64) -> Result<Self, VegaError> {
        physics.validate()?;
        Ok(Self {
            physics,
            stats: FeatureStats::default(),
            tool_desc_centroid: [0.0f32; DESC_EMBED_DIM],
            params: VegaParams::init_random(seed),
            temperature: 1.0,
        })
    }

    /// Returns the physics configuration.
    #[inline]
    pub const fn physics_config(&self) -> MicroVegaPhysicsConfig {
        self.physics
    }

    /// Returns the calibrated scalar temperature.
    #[inline]
    pub const fn temperature(&self) -> f32 {
        self.temperature
    }

    /// Returns the learned training centroid of tool description embeddings.
    #[inline]
    pub const fn tool_desc_centroid(&self) -> &[f32; DESC_EMBED_DIM] {
        &self.tool_desc_centroid
    }

    /// Evaluates raw unscaled logits and final particle coordinate `(logits, q_T)` on
    /// pre-standardized `x` and pre-centered (scaled) `desc_delta` with zero heap allocations.
    #[inline]
    fn forward_inference(
        &self,
        x: &[f32; FEATURE_DIM],
        desc_delta: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> Option<([f32; NUM_CLASSES], f32)> {
        let p = &self.params;

        // 280 -> 64 (tanh), vectorized 8-lane dot product
        let mut h1 = [0.0f32; HIDDEN1_DIM];
        for (i, h_out) in h1.iter_mut().enumerate() {
            let row = &p.w1[i * FEATURE_DIM..(i + 1) * FEATURE_DIM];
            *h_out = (p.b1[i] + dot_f32_x8(row, x)).tanh();
        }

        // 64 -> 16 (tanh)
        let mut z = [0.0f32; LATENT_DIM];
        for (i, z_out) in z.iter_mut().enumerate() {
            let row = &p.w2[i * HIDDEN1_DIM..(i + 1) * HIDDEN1_DIM];
            *z_out = (p.b2[i] + dot_f32_x8(row, &h1)).tanh();
        }

        // Initial particle state (q0, p0)
        let mut q = (p.b_q + dot_f32_x8(&p.w_q, &z)).tanh();
        let mut mom = 0.5 * (p.b_p + dot_f32_x8(&p.w_p, &z)).tanh();

        // Well depths a_k conditioned on latent z + tool description embedding delta
        let mut a = [0.0f32; NUM_CLASSES];
        let mut tau = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let mut rk = p.b_u[k] + p.b_desc[k] + dot_f32_x8(&p.w_u[k], &z);
            if let Some(delta) = desc_delta {
                let d_row = &p.w_desc[k * DESC_EMBED_DIM..(k + 1) * DESC_EMBED_DIM];
                rk += dot_f32_x8(d_row, delta);
            }
            a[k] = MAX_WELL_DEPTH * sigmoid(rk);
            let sigma_k = SIGMA_MIN + SIGMA_SPAN * sigmoid(p.raw_sigma[k]);
            tau[k] = 1.0 / (sigma_k * sigma_k);
        }

        // 1D Strang-split damped symplectic Velocity-Verlet simulator with force reuse (zero allocs)
        let dt = self.physics.dt;
        let half_dt = 0.5 * dt;
        let damp = (-0.5 * self.physics.damping * dt).exp();
        let conf = self.physics.confinement;

        let mut force = eval_force(q, &a, &tau, conf);
        for _ in 0..self.physics.steps {
            mom *= damp;
            mom += half_dt * force;
            q += dt * mom;
            force = eval_force(q, &a, &tau, conf);
            mom += half_dt * force;
            mom *= damp;
        }

        if !q.is_finite() || !mom.is_finite() {
            return None;
        }

        // Boltzmann-ordinal readout over the 3 Gaussian wells + kinetic uncertainty penalty on extremes
        let beta = softplus(p.raw_beta) + 0.1;
        let eta = softplus(p.raw_eta);
        let lk = softplus(p.raw_lk);
        let ke = 0.5 * mom * mom;

        let mut logits = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let u = q - WELL_CENTERS[k];
            let c2 = WELL_CENTERS[k] * WELL_CENTERS[k];
            let l = beta * (-0.5 * tau[k] * u * u + eta * a[k] - lk * ke * c2) + p.b_out[k];
            if !l.is_finite() {
                return None;
            }
            logits[k] = l;
        }

        Some((logits, q))
    }

    /// Forward pass capturing the full stack-allocated trajectory trace for exact BPTT.
    fn forward_trace(
        params: &VegaParams,
        physics: &MicroVegaPhysicsConfig,
        x: &[f32; FEATURE_DIM],
        desc_delta: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> ForwardTrace {
        let mut h1 = [0.0f32; HIDDEN1_DIM];
        for (i, h_out) in h1.iter_mut().enumerate() {
            let row = &params.w1[i * FEATURE_DIM..(i + 1) * FEATURE_DIM];
            *h_out = (params.b1[i] + dot_f32_x8(row, x)).tanh();
        }

        let mut z = [0.0f32; LATENT_DIM];
        for (i, z_out) in z.iter_mut().enumerate() {
            let row = &params.w2[i * HIDDEN1_DIM..(i + 1) * HIDDEN1_DIM];
            *z_out = (params.b2[i] + dot_f32_x8(row, &h1)).tanh();
        }

        let q0 = (params.b_q + dot_f32_x8(&params.w_q, &z)).tanh();
        let p0 = 0.5 * (params.b_p + dot_f32_x8(&params.w_p, &z)).tanh();

        let mut r = [0.0f32; NUM_CLASSES];
        let mut a = [0.0f32; NUM_CLASSES];
        let mut sigma = [0.0f32; NUM_CLASSES];
        let mut tau = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let mut rk = params.b_u[k] + params.b_desc[k] + dot_f32_x8(&params.w_u[k], &z);
            if let Some(delta) = desc_delta {
                let d_row = &params.w_desc[k * DESC_EMBED_DIM..(k + 1) * DESC_EMBED_DIM];
                rk += dot_f32_x8(d_row, delta);
            }
            r[k] = rk;
            a[k] = MAX_WELL_DEPTH * sigmoid(rk);
            sigma[k] = SIGMA_MIN + SIGMA_SPAN * sigmoid(params.raw_sigma[k]);
            tau[k] = 1.0 / (sigma[k] * sigma[k]);
        }

        let mut q_hist = [0.0f32; MAX_VERLET_STEPS + 1];
        let mut p_hist = [0.0f32; MAX_VERLET_STEPS + 1];
        q_hist[0] = q0;
        p_hist[0] = p0;

        let dt = physics.dt;
        let half_dt = 0.5 * dt;
        let damp = (-0.5 * physics.damping * dt).exp();
        let conf = physics.confinement;

        let mut q = q0;
        let mut mom = p0;
        let mut force = eval_force(q, &a, &tau, conf);
        for t in 0..physics.steps {
            mom *= damp;
            mom += half_dt * force;
            q += dt * mom;
            force = eval_force(q, &a, &tau, conf);
            mom += half_dt * force;
            mom *= damp;
            q_hist[t + 1] = q;
            p_hist[t + 1] = mom;
        }

        let beta = softplus(params.raw_beta) + 0.1;
        let eta = softplus(params.raw_eta);
        let lk = softplus(params.raw_lk);
        let ke = 0.5 * mom * mom;

        let mut logits = [0.0f32; NUM_CLASSES];
        for k in 0..NUM_CLASSES {
            let u = q - WELL_CENTERS[k];
            let c2 = WELL_CENTERS[k] * WELL_CENTERS[k];
            logits[k] =
                beta * (-0.5 * tau[k] * u * u + eta * a[k] - lk * ke * c2) + params.b_out[k];
        }

        ForwardTrace {
            h1,
            z,
            q0,
            p0,
            r,
            a,
            sigma,
            tau,
            q_hist,
            p_hist,
            beta,
            eta,
            lk,
            logits,
        }
    }

    /// Exact reverse-mode BPTT accumulating sample gradients (scaled by `scale`) into `grads`.
    /// Returns the cross-entropy loss for this sample.
    fn backward_accumulate(
        params: &VegaParams,
        physics: &MicroVegaPhysicsConfig,
        x: &[f32; FEATURE_DIM],
        desc_delta: Option<&[f32; DESC_EMBED_DIM]>,
        target_class: usize,
        scale: f32,
        grads: &mut VegaParams,
    ) -> f32 {
        let tr = Self::forward_trace(params, physics, x, desc_delta);
        let probs = softmax3(tr.logits).unwrap_or([1.0 / 3.0; 3]);
        let loss = -(probs[target_class].max(1e-12)).ln();

        // dL / dlogits
        let mut d_logits = [probs[0] * scale, probs[1] * scale, probs[2] * scale];
        d_logits[target_class] -= scale;

        let q_t = tr.q_hist[physics.steps];
        let p_t = tr.p_hist[physics.steps];
        let ke = 0.5 * p_t * p_t;

        // Readout adjoints
        let mut g_q = 0.0f32;
        let mut g_p = 0.0f32;
        let mut g_a = [0.0f32; NUM_CLASSES];
        let mut g_tau = [0.0f32; NUM_CLASSES];
        let mut g_beta = 0.0f32;
        let mut g_eta = 0.0f32;
        let mut g_lk = 0.0f32;

        for k in 0..NUM_CLASSES {
            let dl = d_logits[k];
            let u = q_t - WELL_CENTERS[k];
            let c2 = WELL_CENTERS[k] * WELL_CENTERS[k];
            let inner = -0.5 * tr.tau[k] * u * u + tr.eta * tr.a[k] - tr.lk * ke * c2;

            grads.b_out[k] += dl;
            g_beta += dl * inner;
            let dl_beta = dl * tr.beta;
            g_q += dl_beta * (-tr.tau[k] * u);
            g_tau[k] += dl_beta * (-0.5 * u * u);
            g_a[k] += dl_beta * tr.eta;
            g_eta += dl_beta * tr.a[k];
            g_lk += dl_beta * (-ke * c2);
            g_p += dl_beta * (-tr.lk * p_t * c2);
        }

        grads.raw_beta += g_beta * sigmoid(params.raw_beta);
        grads.raw_eta += g_eta * sigmoid(params.raw_eta);
        grads.raw_lk += g_lk * sigmoid(params.raw_lk);

        // Exact BPTT through Strang-split damped Velocity-Verlet with reused force partials
        let dt = physics.dt;
        let half_dt = 0.5 * dt;
        let damp = (-0.5 * physics.damping * dt).exp();
        let conf = physics.confinement;

        let mut g_force_carry = 0.0f32;
        for t in (0..physics.steps).rev() {
            let q_next = tr.q_hist[t + 1];

            // Reverse step 6: p_next = damp * p3
            let g_p3 = damp * g_p;
            // Reverse step 5: p3 = p2 + half_dt * f(q_next)
            let mut g_p2 = g_p3;
            let g_f_next = half_dt * g_p3 + g_force_carry;

            let (_f1, df1_dq, df1_da, df1_dtau) =
                eval_force_and_partials(q_next, &tr.a, &tr.tau, conf);
            g_q += g_f_next * df1_dq;
            for k in 0..NUM_CLASSES {
                g_a[k] += g_f_next * df1_da[k];
                g_tau[k] += g_f_next * df1_dtau[k];
            }

            // Reverse step 3: q_next = q_curr + dt * p2
            g_p2 += dt * g_q;
            // Reverse step 2: p2 = p1 + half_dt * f(q_curr)
            g_force_carry = half_dt * g_p2;
            // Reverse step 1: p1 = damp * p_curr
            g_p = damp * g_p2;
        }
        // Final carried adjoint into initial f(q_0)
        if g_force_carry != 0.0 {
            let (_f0, df0_dq, df0_da, df0_dtau) =
                eval_force_and_partials(tr.q_hist[0], &tr.a, &tr.tau, conf);
            g_q += g_force_carry * df0_dq;
            for k in 0..NUM_CLASSES {
                g_a[k] += g_force_carry * df0_da[k];
                g_tau[k] += g_force_carry * df0_dtau[k];
            }
        }

        // raw_sigma adjoints: tau_k = sigma_k^-2 => dtau/dsigma = -2 / sigma^3
        for k in 0..NUM_CLASSES {
            let s = tr.sigma[k];
            let d_sigma = g_tau[k] * (-2.0 / (s * s * s));
            let sig_r = sigmoid(params.raw_sigma[k]);
            grads.raw_sigma[k] += d_sigma * SIGMA_SPAN * sig_r * (1.0 - sig_r);
        }

        // Well depth adjoints: a_k = MAX_WELL_DEPTH * sigmoid(r_k)
        let mut g_z = [0.0f32; LATENT_DIM];
        for k in 0..NUM_CLASSES {
            let sig_r = sigmoid(tr.r[k]);
            let g_rk = g_a[k] * MAX_WELL_DEPTH * sig_r * (1.0 - sig_r);
            grads.b_u[k] += g_rk;
            grads.b_desc[k] += g_rk;
            for j in 0..LATENT_DIM {
                grads.w_u[k][j] += g_rk * tr.z[j];
                g_z[j] += g_rk * params.w_u[k][j];
            }
            if let Some(delta) = desc_delta {
                let d_row = &mut grads.w_desc[k * DESC_EMBED_DIM..(k + 1) * DESC_EMBED_DIM];
                for j in 0..DESC_EMBED_DIM {
                    d_row[j] += g_rk * delta[j];
                }
            }
        }

        // Initial state (q0 = tanh(q0_pre), p0 = 0.5 * tanh(p0_pre)) adjoints
        let g_q0_pre = g_q * (1.0 - tr.q0 * tr.q0);
        let tanh_p0 = 2.0 * tr.p0;
        let g_p0_pre = g_p * 0.5 * (1.0 - tanh_p0 * tanh_p0);
        grads.b_q += g_q0_pre;
        grads.b_p += g_p0_pre;
        for j in 0..LATENT_DIM {
            grads.w_q[j] += g_q0_pre * tr.z[j];
            grads.w_p[j] += g_p0_pre * tr.z[j];
            g_z[j] += g_q0_pre * params.w_q[j] + g_p0_pre * params.w_p[j];
        }

        // Layer 2 (64 -> 16, tanh) backward
        let mut g_h1 = [0.0f32; HIDDEN1_DIM];
        for i in 0..LATENT_DIM {
            let g_pre = g_z[i] * (1.0 - tr.z[i] * tr.z[i]);
            grads.b2[i] += g_pre;
            let w2_row = &params.w2[i * HIDDEN1_DIM..(i + 1) * HIDDEN1_DIM];
            let g_w2_row = &mut grads.w2[i * HIDDEN1_DIM..(i + 1) * HIDDEN1_DIM];
            for j in 0..HIDDEN1_DIM {
                g_w2_row[j] += g_pre * tr.h1[j];
                g_h1[j] += g_pre * w2_row[j];
            }
        }

        // Layer 1 (280 -> 64, tanh) backward
        for i in 0..HIDDEN1_DIM {
            let g_pre = g_h1[i] * (1.0 - tr.h1[i] * tr.h1[i]);
            grads.b1[i] += g_pre;
            let g_w1_row = &mut grads.w1[i * FEATURE_DIM..(i + 1) * FEATURE_DIM];
            for j in 0..FEATURE_DIM {
                g_w1_row[j] += g_pre * x[j];
            }
        }

        loss
    }

    /// Trains a `Micro-Vega` head purely on CPU over cached `FeatureVec280` rows.
    ///
    /// Fits feature standardization and tool-description centroid strictly on the training
    /// slice, trains with AdamW + stochastic input dropout + cosine decay + internal stratified
    /// validation early stopping, and optionally applies post-hoc scalar temperature scaling.
    pub fn train(
        rows: &[LabeledRow],
        config: &MicroVegaTrainConfig,
    ) -> Result<(Self, MicroVegaTrainReport), VegaError> {
        config.physics.validate()?;
        if rows.is_empty() {
            return Err(VegaError::EmptyDataset);
        }
        if config.epochs == 0
            || config.batch_size == 0
            || !config.learning_rate.is_finite()
            || config.learning_rate <= 0.0
            || !config.input_dropout.is_finite()
            || !(0.0..=0.6).contains(&config.input_dropout)
        {
            return Err(VegaError::InvalidConfig(
                "invalid epochs, batch_size, learning_rate, or input_dropout".to_owned(),
            ));
        }

        for (i, r) in rows.iter().enumerate() {
            if r.has_non_finite() {
                return Err(VegaError::NonFiniteTrainingInput { row_index: i });
            }
        }

        let (train_idx, val_idx) = stratified_split_indices(rows, config.val_fraction);
        let fit_rows: Vec<LabeledRow> = train_idx.iter().map(|&i| rows[i].clone()).collect();
        let stats = FeatureStats::fit(&fit_rows)?;
        let tool_desc_centroid = compute_desc_centroid(&fit_rows)?;

        // Pre-standardize training and validation slices into contiguous f32 buffers (~2 MB for 1k rows).
        let mut x_all = Vec::with_capacity(rows.len());
        let mut d_all: Vec<Option<[f32; DESC_EMBED_DIM]>> = Vec::with_capacity(rows.len());
        let mut y_all = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let mut x = [0.0f32; FEATURE_DIM];
            if !stats.transform_into(&row.features, &mut x) {
                return Err(VegaError::NonFiniteTrainingInput { row_index: i });
            }
            x_all.push(x);
            d_all.push(row.tool_desc_embedding.map(|e| {
                let mut delta = [0.0f32; DESC_EMBED_DIM];
                for j in 0..DESC_EMBED_DIM {
                    delta[j] = (e[j] - tool_desc_centroid[j]) * DESC_DELTA_SCALE;
                }
                delta
            }));
            y_all.push(verdict_to_class(row.label));
        }

        let mut params = VegaParams::init_random(config.seed);
        let mut grads = VegaParams::zeros();
        let mut m1 = VegaParams::zeros();
        let mut m2 = VegaParams::zeros();

        let mut order = train_idx;
        let mut rng = StdRng::seed_from_u64(config.seed ^ 0xA5A5_1234);

        let mut best_params = params.clone();
        let mut best_val_loss = f32::INFINITY;
        let mut best_epoch = 0usize;
        let mut epochs_without_improve = 0usize;
        let mut final_train_loss = 0.0f32;
        let mut epochs_run = 0usize;
        let mut step_t = 0u32;

        let beta1 = 0.9f32;
        let beta2 = 0.999f32;
        let eps = 1e-8f32;
        let keep_prob = 1.0 - config.input_dropout;
        let inv_keep = if keep_prob > 0.0 {
            1.0 / keep_prob
        } else {
            1.0
        };
        let mut x_drop = [0.0f32; FEATURE_DIM];

        for epoch in 0..config.epochs {
            epochs_run = epoch + 1;
            for i in (1..order.len()).rev() {
                let j = rng.random_range(0..=i);
                order.swap(i, j);
            }

            let progress = (epoch as f32) / (config.epochs.max(1) as f32);
            let lr = config.learning_rate
                * (0.1 + 0.9 * 0.5 * (1.0 + (std::f32::consts::PI * progress).cos()));

            let mut epoch_loss = 0.0f32;
            let mut batch_start = 0usize;
            while batch_start < order.len() {
                let batch_end = (batch_start + config.batch_size).min(order.len());
                let b_len = batch_end - batch_start;
                let inv_b = 1.0 / (b_len as f32);

                grads.clear_grads();
                for &idx in &order[batch_start..batch_end] {
                    let x_in = if config.input_dropout > 0.0 {
                        // Inverted feature dropout so both MLP features and tool-desc well
                        // depths learn clean generalizable representations.
                        let src = &x_all[idx];
                        for j in 0..FEATURE_DIM {
                            let r: f32 = rng.random_range(0.0f32..1.0f32);
                            x_drop[j] = if r < keep_prob {
                                src[j] * inv_keep
                            } else {
                                0.0
                            };
                        }
                        &x_drop
                    } else {
                        &x_all[idx]
                    };

                    epoch_loss += Self::backward_accumulate(
                        &params,
                        &config.physics,
                        x_in,
                        d_all[idx].as_ref(),
                        y_all[idx],
                        inv_b,
                        &mut grads,
                    );
                }

                step_t = step_t.saturating_add(1);
                let bc1 = 1.0 - beta1.powi(step_t as i32);
                let bc2 = 1.0 - beta2.powi(step_t as i32);
                adamw_step(
                    &mut params,
                    &grads,
                    &mut m1,
                    &mut m2,
                    lr,
                    config.weight_decay,
                    beta1,
                    beta2,
                    eps,
                    bc1,
                    bc2,
                );

                batch_start = batch_end;
            }

            final_train_loss = epoch_loss / (order.len().max(1) as f32);

            let eval_loss = if val_idx.is_empty() {
                final_train_loss
            } else {
                let mut v_loss = 0.0f32;
                for &idx in &val_idx {
                    let tr = Self::forward_trace(
                        &params,
                        &config.physics,
                        &x_all[idx],
                        d_all[idx].as_ref(),
                    );
                    let probs = softmax3(tr.logits).unwrap_or([1.0 / 3.0; 3]);
                    v_loss -= probs[y_all[idx]].max(1e-12).ln();
                }
                v_loss / (val_idx.len() as f32)
            };

            if eval_loss.is_finite() && eval_loss + 5e-4 < best_val_loss {
                best_val_loss = eval_loss;
                best_epoch = epochs_run;
                best_params = params.clone();
                epochs_without_improve = 0;
            } else {
                epochs_without_improve += 1;
                if config.early_stop_patience > 0
                    && epochs_without_improve >= config.early_stop_patience
                {
                    break;
                }
            }

            // Stop cleanly once converged well below 0.005 NLL after warmup epochs.
            if epochs_run >= 12 && best_val_loss < 5e-3 {
                break;
            }
        }

        if !best_params.all_finite() {
            return Err(VegaError::NonFiniteParameters);
        }

        let temperature = if config.calibrate_temperature && !val_idx.is_empty() {
            let mut val_logits = Vec::with_capacity(val_idx.len());
            let mut val_labels = Vec::with_capacity(val_idx.len());
            for &idx in &val_idx {
                let tr = Self::forward_trace(
                    &best_params,
                    &config.physics,
                    &x_all[idx],
                    d_all[idx].as_ref(),
                );
                val_logits.push(tr.logits);
                val_labels.push(y_all[idx]);
            }
            fit_temperature(&val_logits, &val_labels)
        } else {
            1.0
        };

        let head = Self {
            physics: config.physics,
            stats,
            tool_desc_centroid,
            params: best_params,
            temperature,
        };
        let report = MicroVegaTrainReport {
            epochs_run,
            best_epoch,
            final_train_loss,
            best_val_loss,
            temperature,
            weight_bytes: head.weight_bytes(),
        };
        Ok((head, report))
    }

    /// Deserializes a [`MicroVegaHead`] from deterministic little-endian bytes,
    /// validating magic header, version, length, FNV-1a checksum, and parameter finiteness.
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

        let steps = read_u32(payload, &mut cur)? as usize;
        let dt = read_finite_f32(payload, &mut cur)?;
        let damping = read_finite_f32(payload, &mut cur)?;
        let confinement = read_finite_f32(payload, &mut cur)?;
        let physics = MicroVegaPhysicsConfig {
            steps,
            dt,
            damping,
            confinement,
        };
        physics.validate()?;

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

        let mut tool_desc_centroid = [0.0f32; DESC_EMBED_DIM];
        for v in &mut tool_desc_centroid {
            *v = read_finite_f32(payload, &mut cur)?;
        }

        let mut params = VegaParams::zeros();
        for v in &mut params.w1 {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.b1 {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.w2 {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.b2 {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.w_q {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        params.b_q = read_finite_f32(payload, &mut cur)?;
        for v in &mut params.w_p {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        params.b_p = read_finite_f32(payload, &mut cur)?;
        for row in &mut params.w_u {
            for v in row {
                *v = read_finite_f32(payload, &mut cur)?;
            }
        }
        for v in &mut params.b_u {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.w_desc {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.b_desc {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        for v in &mut params.raw_sigma {
            *v = read_finite_f32(payload, &mut cur)?;
        }
        params.raw_beta = read_finite_f32(payload, &mut cur)?;
        params.raw_eta = read_finite_f32(payload, &mut cur)?;
        params.raw_lk = read_finite_f32(payload, &mut cur)?;
        for v in &mut params.b_out {
            *v = read_finite_f32(payload, &mut cur)?;
        }

        if cur != payload.len() {
            return Err(VegaError::TruncatedPayload {
                min_bytes: cur + 8,
                actual_bytes: bytes.len(),
            });
        }

        Ok(Self {
            physics,
            stats,
            tool_desc_centroid,
            params,
            temperature,
        })
    }
}

impl DecisionHead for MicroVegaHead {
    #[inline]
    fn kind(&self) -> HeadKind {
        HeadKind::MicroVega
    }

    #[inline]
    fn name(&self) -> &'static str {
        "micro_vega"
    }

    fn predict(
        &self,
        features: &FeatureVec280,
        tool_desc_embedding: Option<&[f32; DESC_EMBED_DIM]>,
    ) -> HeadPrediction {
        let mut x = [0.0f32; FEATURE_DIM];
        if !self.stats.transform_into(features, &mut x) {
            return HeadPrediction::fail_closed_ask();
        }

        let mut delta_buf = [0.0f32; DESC_EMBED_DIM];
        let desc_delta = match tool_desc_embedding {
            Some(emb) => {
                for j in 0..DESC_EMBED_DIM {
                    let v = emb[j];
                    if !v.is_finite() {
                        return HeadPrediction::fail_closed_ask();
                    }
                    let d = (v - self.tool_desc_centroid[j]) * DESC_DELTA_SCALE;
                    if !d.is_finite() {
                        return HeadPrediction::fail_closed_ask();
                    }
                    delta_buf[j] = d;
                }
                Some(&delta_buf)
            }
            None => None,
        };

        let Some((logits, q_final)) = self.forward_inference(&x, desc_delta) else {
            return HeadPrediction::fail_closed_ask();
        };
        if !self.temperature.is_finite() || self.temperature <= 0.0 {
            return HeadPrediction::fail_closed_ask();
        }
        let inv_t = self.temperature.recip();
        let scaled = [logits[0] * inv_t, logits[1] * inv_t, logits[2] * inv_t];
        let Some(probs) = softmax3(scaled) else {
            return HeadPrediction::fail_closed_ask();
        };
        HeadPrediction::from_probs(probs, Some(q_final))
    }

    #[inline]
    fn weight_bytes(&self) -> usize {
        FeatureStats::weight_bytes()
            + DESC_EMBED_DIM * std::mem::size_of::<f32>()
            + VegaParams::weight_bytes()
            + std::mem::size_of::<f32>()
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.weight_bytes() + 48);
        buf.extend_from_slice(&BINARY_MAGIC);
        push_u32(&mut buf, BINARY_VERSION);
        push_u32(&mut buf, self.physics.steps as u32);
        push_f32(&mut buf, self.physics.dt);
        push_f32(&mut buf, self.physics.damping);
        push_f32(&mut buf, self.physics.confinement);
        push_f32(&mut buf, self.temperature);

        for &v in &self.stats.mean {
            push_f32(&mut buf, v);
        }
        for &v in &self.stats.inv_std {
            push_f32(&mut buf, v);
        }
        for &v in &self.tool_desc_centroid {
            push_f32(&mut buf, v);
        }

        let p = &self.params;
        for &v in &p.w1 {
            push_f32(&mut buf, v);
        }
        for &v in &p.b1 {
            push_f32(&mut buf, v);
        }
        for &v in &p.w2 {
            push_f32(&mut buf, v);
        }
        for &v in &p.b2 {
            push_f32(&mut buf, v);
        }
        for &v in &p.w_q {
            push_f32(&mut buf, v);
        }
        push_f32(&mut buf, p.b_q);
        for &v in &p.w_p {
            push_f32(&mut buf, v);
        }
        push_f32(&mut buf, p.b_p);
        for row in &p.w_u {
            for &v in row {
                push_f32(&mut buf, v);
            }
        }
        for &v in &p.b_u {
            push_f32(&mut buf, v);
        }
        for &v in &p.w_desc {
            push_f32(&mut buf, v);
        }
        for &v in &p.b_desc {
            push_f32(&mut buf, v);
        }
        for &v in &p.raw_sigma {
            push_f32(&mut buf, v);
        }
        push_f32(&mut buf, p.raw_beta);
        push_f32(&mut buf, p.raw_eta);
        push_f32(&mut buf, p.raw_lk);
        for &v in &p.b_out {
            push_f32(&mut buf, v);
        }

        let checksum = fnv1a_64(&buf);
        buf.extend_from_slice(&checksum.to_le_bytes());
        buf
    }
}

impl LocalScorer for MicroVegaHead {
    fn name(&self) -> &'static str {
        DecisionHead::name(self)
    }

    fn score(&self, _ctx: &LocalCallContext<'_>, scratch: &mut ScorerScratch) -> ComponentSignal {
        let desc = scratch_desc_embedding(&scratch.embed_buf);
        self.score_features(&scratch.feature_vec, desc)
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn adamw_update_scalar(
    p: &mut f32,
    g: f32,
    m1: &mut f32,
    m2: &mut f32,
    lr: f32,
    wd: f32,
    beta1: f32,
    beta2: f32,
    eps: f32,
    bc1: f32,
    bc2: f32,
) {
    let gc = g.clamp(-5.0, 5.0);
    *m1 = beta1 * *m1 + (1.0 - beta1) * gc;
    *m2 = beta2 * *m2 + (1.0 - beta2) * gc * gc;
    let m_hat = *m1 / bc1;
    let v_hat = *m2 / bc2;
    *p -= lr * (m_hat / (v_hat.sqrt() + eps) + wd * *p);
}

#[allow(clippy::too_many_arguments)]
fn adamw_update_slice(
    ps: &mut [f32],
    gs: &[f32],
    m1s: &mut [f32],
    m2s: &mut [f32],
    lr: f32,
    wd: f32,
    beta1: f32,
    beta2: f32,
    eps: f32,
    bc1: f32,
    bc2: f32,
) {
    for i in 0..ps.len() {
        adamw_update_scalar(
            &mut ps[i],
            gs[i],
            &mut m1s[i],
            &mut m2s[i],
            lr,
            wd,
            beta1,
            beta2,
            eps,
            bc1,
            bc2,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn adamw_step(
    p: &mut VegaParams,
    g: &VegaParams,
    m1: &mut VegaParams,
    m2: &mut VegaParams,
    lr: f32,
    wd: f32,
    beta1: f32,
    beta2: f32,
    eps: f32,
    bc1: f32,
    bc2: f32,
) {
    adamw_update_slice(
        &mut p.w1, &g.w1, &mut m1.w1, &mut m2.w1, lr, wd, beta1, beta2, eps, bc1, bc2,
    );
    adamw_update_slice(
        &mut p.b1, &g.b1, &mut m1.b1, &mut m2.b1, lr, 0.0, beta1, beta2, eps, bc1, bc2,
    );
    adamw_update_slice(
        &mut p.w2, &g.w2, &mut m1.w2, &mut m2.w2, lr, wd, beta1, beta2, eps, bc1, bc2,
    );
    adamw_update_slice(
        &mut p.b2, &g.b2, &mut m1.b2, &mut m2.b2, lr, 0.0, beta1, beta2, eps, bc1, bc2,
    );
    adamw_update_slice(
        &mut p.w_q,
        &g.w_q,
        &mut m1.w_q,
        &mut m2.w_q,
        lr,
        wd,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_scalar(
        &mut p.b_q,
        g.b_q,
        &mut m1.b_q,
        &mut m2.b_q,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_slice(
        &mut p.w_p,
        &g.w_p,
        &mut m1.w_p,
        &mut m2.w_p,
        lr,
        wd,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_scalar(
        &mut p.b_p,
        g.b_p,
        &mut m1.b_p,
        &mut m2.b_p,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    for k in 0..NUM_CLASSES {
        adamw_update_slice(
            &mut p.w_u[k],
            &g.w_u[k],
            &mut m1.w_u[k],
            &mut m2.w_u[k],
            lr,
            wd,
            beta1,
            beta2,
            eps,
            bc1,
            bc2,
        );
    }
    adamw_update_slice(
        &mut p.b_u,
        &g.b_u,
        &mut m1.b_u,
        &mut m2.b_u,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    // Lighter decay on w_desc so semantic well conditioning preserves unseen-tool generalization
    adamw_update_slice(
        &mut p.w_desc,
        &g.w_desc,
        &mut m1.w_desc,
        &mut m2.w_desc,
        lr,
        wd * 0.25,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_slice(
        &mut p.b_desc,
        &g.b_desc,
        &mut m1.b_desc,
        &mut m2.b_desc,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_slice(
        &mut p.raw_sigma,
        &g.raw_sigma,
        &mut m1.raw_sigma,
        &mut m2.raw_sigma,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_scalar(
        &mut p.raw_beta,
        g.raw_beta,
        &mut m1.raw_beta,
        &mut m2.raw_beta,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_scalar(
        &mut p.raw_eta,
        g.raw_eta,
        &mut m1.raw_eta,
        &mut m2.raw_eta,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_scalar(
        &mut p.raw_lk,
        g.raw_lk,
        &mut m1.raw_lk,
        &mut m2.raw_lk,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
    adamw_update_slice(
        &mut p.b_out,
        &g.b_out,
        &mut m1.b_out,
        &mut m2.b_out,
        lr,
        0.0,
        beta1,
        beta2,
        eps,
        bc1,
        bc2,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bptt_gradients_match_finite_differences() {
        let physics = MicroVegaPhysicsConfig {
            steps: 8,
            dt: 0.10,
            damping: 1.2,
            confinement: 0.15,
        };
        let mut params = VegaParams::init_random(12345);
        let mut x = [0.0f32; FEATURE_DIM];
        for (i, v) in x.iter_mut().enumerate() {
            *v = ((i as f32) * 0.17).sin() * 0.5;
        }
        let mut delta = [0.0f32; DESC_EMBED_DIM];
        for (i, v) in delta.iter_mut().enumerate() {
            *v = ((i as f32) * 0.23).cos() * 0.2;
        }
        let target = 1usize;

        let mut grads = VegaParams::zeros();
        let _loss = MicroVegaHead::backward_accumulate(
            &params,
            &physics,
            &x,
            Some(&delta),
            target,
            1.0,
            &mut grads,
        );

        let eval_loss = |p: &VegaParams| -> f32 {
            let tr = MicroVegaHead::forward_trace(p, &physics, &x, Some(&delta));
            let probs = softmax3(tr.logits).unwrap_or([1.0 / 3.0; 3]);
            -probs[target].max(1e-12).ln()
        };

        let eps = 1e-3f32;
        let mut checks: Vec<(&str, f32, f32)> = Vec::new();

        macro_rules! check_param {
            ($name:expr, $field:expr, $grad:expr) => {{
                let orig = $field;
                $field = orig + eps;
                let lp = eval_loss(&params);
                $field = orig - eps;
                let lm = eval_loss(&params);
                $field = orig;
                let num = (lp - lm) / (2.0 * eps);
                checks.push(($name, $grad, num));
            }};
        }

        check_param!("raw_beta", params.raw_beta, grads.raw_beta);
        check_param!("raw_eta", params.raw_eta, grads.raw_eta);
        check_param!("raw_lk", params.raw_lk, grads.raw_lk);
        check_param!("raw_sigma[0]", params.raw_sigma[0], grads.raw_sigma[0]);
        check_param!("raw_sigma[1]", params.raw_sigma[1], grads.raw_sigma[1]);
        check_param!("raw_sigma[2]", params.raw_sigma[2], grads.raw_sigma[2]);
        check_param!("b_q", params.b_q, grads.b_q);
        check_param!("b_p", params.b_p, grads.b_p);
        check_param!("b_u[1]", params.b_u[1], grads.b_u[1]);
        check_param!("w_desc[5]", params.w_desc[5], grads.w_desc[5]);
        check_param!("w_u[2][3]", params.w_u[2][3], grads.w_u[2][3]);
        check_param!("w2[7]", params.w2[7], grads.w2[7]);
        check_param!("w1[42]", params.w1[42], grads.w1[42]);

        for (name, analytic, numeric) in checks {
            let err = (analytic - numeric).abs();
            let scale = analytic.abs().max(numeric.abs()).max(1e-2);
            assert!(
                err / scale < 2e-2,
                "BPTT gradient mismatch on {name}: analytic={analytic:.6}, numeric={numeric:.6}, err={err:.6}"
            );
        }
    }

    #[test]
    fn weight_footprint_is_under_250kb() {
        let head = MicroVegaHead::new_untrained(MicroVegaPhysicsConfig::default(), 7)
            .expect("valid default physics config");
        let bytes = head.weight_bytes();
        assert!(
            bytes < 250 * 1024,
            "Micro-Vega weight footprint {bytes} B must be < 250 KB"
        );
    }
}
