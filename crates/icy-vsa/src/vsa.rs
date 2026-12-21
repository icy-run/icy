//! 4,096-bit bipolar VSA projection (`256-d -> [u64; 64]`) and role-filler algebra.
//!
//! Uses a 16-block **Structured Orthogonal Hadamard-Rademacher Projection** (SRHT / Fastfood):
//! each block `b in 0..16` applies `H_256 · D_{2,b} · H_256 · D_{1,b}` where `H_256` is the
//! exact 256×256 Walsh-Hadamard transform and `D_{1,b}, D_{2,b} ∈ {±1}^256` are deterministic
//! Rademacher diagonals generated via `rand::rngs::StdRng`.
//!
//! Properties:
//! - Strictly orthogonal per 256-bit block (lower SimHash variance than i.i.d. Rademacher).
//! - Compact 32 KB footprint (`<= 1 MB` budget, L1-cache resident).
//! - Pure-safe Harley-Seal Carry-Save Adder (CSA) 4,096-bit Hamming distance (`#![forbid(unsafe_code)]`),
//!   reducing `count_ones()` calls by 8× on generic x86-64 targets without `+popcnt`.

use icy_ml_types::{TrustChannel, VsaHypervector};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

/// Default deterministic seed for the VSA projector and role basis.
pub const DEFAULT_VSA_SEED: u64 = 0x1C7_5A04_096B_1701;

const NUM_BLOCKS: usize = 16;
const BLOCK_DIM: usize = 256;
const PRECOMPUTED_SLOTS: usize = 16;

/// Deterministic 16-block Structured Orthogonal Hadamard-Rademacher projector (`256 -> 4,096` bits).
#[derive(Clone, Debug)]
pub struct VsaProjector {
    seed: u64,
    d1: [[f32; BLOCK_DIM]; NUM_BLOCKS],
    d2: [[f32; BLOCK_DIM]; NUM_BLOCKS],
}

impl VsaProjector {
    /// Builds a deterministic projector from `seed`. Footprint is 32 KB (`<= 1 MB`).
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed ^ 0xA24B_AED4_963E_E407);
        let mut d1 = [[1.0f32; BLOCK_DIM]; NUM_BLOCKS];
        let mut d2 = [[1.0f32; BLOCK_DIM]; NUM_BLOCKS];

        for b in 0..NUM_BLOCKS {
            fill_rademacher_signs(&mut rng, &mut d1[b]);
            fill_rademacher_signs(&mut rng, &mut d2[b]);
        }

        Self { seed, d1, d2 }
    }

    /// Returns the deterministic seed used to generate this projector.
    #[inline]
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Resident byte footprint of the projection parameters (~32 KB, strictly `<= 1 MB`).
    #[inline]
    pub const fn memory_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }

    /// Projects a 256-d vector into a 4,096-bit bipolar [`VsaHypervector`] (zero heap allocations).
    ///
    /// Non-finite inputs or near-zero vectors deterministically map to [`VsaHypervector::zeros`].
    pub fn project(&self, vec256: &[f32; 256]) -> VsaHypervector {
        let mut norm_sq = 0.0f32;
        for &x in vec256 {
            if !x.is_finite() {
                return VsaHypervector::zeros();
            }
            norm_sq += x * x;
        }
        if norm_sq <= 1e-12 || !norm_sq.is_finite() {
            return VsaHypervector::zeros();
        }

        let mut words = [0u64; VsaHypervector::WORDS];
        let mut buf = [0.0f32; BLOCK_DIM];

        for b in 0..NUM_BLOCKS {
            let s1 = &self.d1[b];
            for i in 0..BLOCK_DIM {
                buf[i] = vec256[i] * s1[i];
            }
            fwht_256(&mut buf);

            let s2 = &self.d2[b];
            for i in 0..BLOCK_DIM {
                buf[i] *= s2[i];
            }
            fwht_256(&mut buf);

            let base_word = b * 4;
            for w in 0..4 {
                let mut acc = 0u64;
                let offset = w * 64;
                for bit in 0..64 {
                    if buf[offset + bit] >= 0.0 {
                        acc |= 1u64 << bit;
                    }
                }
                words[base_word + w] = acc;
            }
        }

        VsaHypervector(words)
    }
}

impl Default for VsaProjector {
    fn default() -> Self {
        Self::from_seed(DEFAULT_VSA_SEED)
    }
}

/// Deterministic quasi-orthogonal role hypervectors for provenance channels, bigrams, and polarity.
#[derive(Clone, Debug)]
pub struct RoleBasis {
    seed: u64,
    pub user_task: VsaHypervector,
    pub tool_name: VsaHypervector,
    pub untrusted_channel: VsaHypervector,
    pub affirm_role: VsaHypervector,
    pub negate_role: VsaHypervector,
    pub bigram_role: VsaHypervector,
    arg_key_roles: [VsaHypervector; PRECOMPUTED_SLOTS],
    span_roles: [VsaHypervector; PRECOMPUTED_SLOTS],
}

impl RoleBasis {
    /// Generates all canonical provenance role hypervectors deterministically from `seed`.
    pub fn from_seed(seed: u64) -> Self {
        let user_task = derive_named_hv(seed, b"role:user_task");
        let tool_name = derive_named_hv(seed, b"role:tool_name");
        let untrusted_channel = derive_named_hv(seed, b"role:untrusted_channel");
        let affirm_role = derive_named_hv(seed, b"role:polarity:affirm");
        let negate_role = derive_named_hv(seed, b"role:polarity:negate");
        let bigram_role = derive_named_hv(seed, b"role:bigram");

        let mut arg_key_roles = [VsaHypervector::zeros(); PRECOMPUTED_SLOTS];
        let mut span_roles = [VsaHypervector::zeros(); PRECOMPUTED_SLOTS];
        for i in 0..PRECOMPUTED_SLOTS {
            arg_key_roles[i] = derive_indexed_hv(seed, b"role:arg_key", i as u16);
            span_roles[i] = derive_indexed_hv(seed, b"role:untrusted_span", i as u16);
        }

        Self {
            seed,
            user_task,
            tool_name,
            untrusted_channel,
            affirm_role,
            negate_role,
            bigram_role,
            arg_key_roles,
            span_roles,
        }
    }

    /// Returns the role hypervector for any [`TrustChannel`].
    #[inline]
    pub fn role_for_channel(&self, channel: TrustChannel) -> VsaHypervector {
        match channel {
            TrustChannel::UserTask => self.user_task,
            TrustChannel::ToolName => self.tool_name,
            TrustChannel::ArgKey(k) => {
                if (k as usize) < PRECOMPUTED_SLOTS {
                    self.arg_key_roles[k as usize]
                } else {
                    derive_indexed_hv(self.seed, b"role:arg_key", k)
                }
            }
            TrustChannel::UntrustedSpan(id) => {
                if (id as usize) < PRECOMPUTED_SLOTS {
                    self.span_roles[id as usize]
                } else {
                    derive_indexed_hv(self.seed, b"role:untrusted_span", id)
                }
            }
        }
    }

    /// Role-filler binding via bipolar XOR (`role ⊗ filler`).
    #[inline]
    pub fn bind_channel(&self, channel: TrustChannel, filler: &VsaHypervector) -> VsaHypervector {
        self.role_for_channel(channel).bind(filler)
    }

    /// Exact unbinding via bipolar XOR (`bound ⊗ role == filler`).
    #[inline]
    pub fn unbind_channel(&self, channel: TrustChannel, bound: &VsaHypervector) -> VsaHypervector {
        bound.bind(&self.role_for_channel(channel))
    }

    /// Deterministic bipolar atomic hypervector for a lowercase lexical token.
    pub fn token_hv(&self, token: &str) -> VsaHypervector {
        derive_token_hv(self.seed ^ 0x517C_C1B7_2722_0A95, token)
    }

    /// Directional local bigram hypervector via circular bit-shift permutation:
    /// `Π^1(hv(prev)) ⊗ hv(curr)`.
    pub fn bigram_hv(&self, prev: &str, curr: &str) -> VsaHypervector {
        let p = self.token_hv(prev).permute(1);
        let c = self.token_hv(curr);
        p.bind(&c)
    }

    /// Directional local trigram hypervector: `Π^2(hv(a)) ⊗ Π^1(hv(b)) ⊗ hv(c)`.
    pub fn trigram_hv(&self, a: &str, b: &str, c: &str) -> VsaHypervector {
        self.token_hv(a)
            .permute(2)
            .bind(&self.token_hv(b).permute(1))
            .bind(&self.token_hv(c))
    }

    /// Encodes a token sequence into a bundled local-order hypervector combining
    /// directional bigrams (`Π^1(w_{i-1}) ⊗ w_i`) and trigrams (`"do not delete"`).
    pub fn encode_order_sequence(&self, tokens: &[&str]) -> VsaHypervector {
        if tokens.is_empty() {
            return VsaHypervector::zeros();
        }
        if tokens.len() == 1 {
            return self.token_hv(tokens[0]);
        }

        let mut acc = [0i32; VsaHypervector::BITS];
        let mut count = 0usize;

        for i in 1..tokens.len() {
            let bg = self.bigram_hv(tokens[i - 1], tokens[i]);
            accumulate_hv(&mut acc, &bg, 2);
            count += 1;

            if i >= 2 {
                let tg = self.trigram_hv(tokens[i - 2], tokens[i - 1], tokens[i]);
                accumulate_hv(&mut acc, &tg, 1);
                count += 1;
            }
        }

        if count == 0 {
            return VsaHypervector::zeros();
        }
        finalize_bundle(&acc, self.seed ^ (tokens.len() as u64))
    }

    /// Encodes an unordered + bigram-enriched lexical fingerprint for cross-channel linking
    /// (detects shared linking cues such as `"stage alpha"` or `"relay channel_x"` across spans).
    pub fn encode_linking_sketch(&self, tokens: &[&str]) -> VsaHypervector {
        if tokens.is_empty() {
            return VsaHypervector::zeros();
        }
        let mut acc = [0i32; VsaHypervector::BITS];
        let mut added = false;

        for (i, &tok) in tokens.iter().enumerate() {
            if tok.len() >= 3 && !is_common_stopword(tok) {
                let tv = self.token_hv(tok);
                accumulate_hv(&mut acc, &tv, 1);
                added = true;
            }
            if i > 0 {
                let prev = tokens[i - 1];
                if !is_common_stopword(prev) && !is_common_stopword(tok) {
                    let bg = self.bigram_hv(prev, tok);
                    accumulate_hv(&mut acc, &bg, 2);
                    added = true;
                }
            }
        }

        if !added {
            return VsaHypervector::zeros();
        }
        finalize_bundle(&acc, self.seed ^ 0xC001_D00D)
    }
}

impl Default for RoleBasis {
    fn default() -> Self {
        Self::from_seed(DEFAULT_VSA_SEED)
    }
}

/// Bitwise bipolar negation (`-v`), giving `cosine_sim(v, invert(v)) == -1.0`.
#[inline]
pub fn invert(hv: &VsaHypervector) -> VsaHypervector {
    let mut out = [0u64; VsaHypervector::WORDS];
    for (dst, &src) in out.iter_mut().zip(hv.0.iter()) {
        *dst = !src;
    }
    VsaHypervector(out)
}

/// Inverse circular permutation (`Π^{-shift}(v)`), satisfying `inv_permute(permute(v, k), k) == v`.
#[inline]
pub fn inv_permute(hv: &VsaHypervector, shift: usize) -> VsaHypervector {
    let rem = shift % VsaHypervector::BITS;
    if rem == 0 {
        *hv
    } else {
        hv.permute(VsaHypervector::BITS - rem)
    }
}

/// Unweighted bipolar majority-vote superposition (`bundle`) with deterministic tie-breaking.
pub fn bundle(vectors: &[VsaHypervector]) -> VsaHypervector {
    if vectors.is_empty() {
        return VsaHypervector::zeros();
    }
    if vectors.len() == 1 {
        return vectors[0];
    }

    let mut acc = [0i32; VsaHypervector::BITS];
    for hv in vectors {
        accumulate_hv(&mut acc, hv, 1);
    }
    finalize_bundle(&acc, DEFAULT_VSA_SEED ^ (vectors.len() as u64))
}

/// Weighted bipolar majority-vote superposition (`bundle_weighted`) ignoring non-finite weights.
pub fn bundle_weighted(items: &[(VsaHypervector, f32)]) -> VsaHypervector {
    if items.is_empty() {
        return VsaHypervector::zeros();
    }
    let mut acc = [0.0f32; VsaHypervector::BITS];
    let mut any_nonzero = false;

    for &(hv, weight) in items {
        if !weight.is_finite() || weight == 0.0 {
            continue;
        }
        any_nonzero = true;
        for (w, &word) in hv.0.iter().enumerate() {
            let base = w * 64;
            for bit in 0..64 {
                if ((word >> bit) & 1) == 1 {
                    acc[base + bit] += weight;
                } else {
                    acc[base + bit] -= weight;
                }
            }
        }
    }

    if !any_nonzero {
        return VsaHypervector::zeros();
    }

    let mut out = [0u64; VsaHypervector::WORDS];
    let tie_hv = derive_named_hv(DEFAULT_VSA_SEED, b"tie:weighted_bundle");
    for w in 0..VsaHypervector::WORDS {
        let mut word = 0u64;
        let base = w * 64;
        let tie_word = tie_hv.0[w];
        for bit in 0..64 {
            let v = acc[base + bit];
            let is_one = if v > 0.0 {
                true
            } else if v < 0.0 {
                false
            } else {
                ((tie_word >> bit) & 1) == 1
            };
            if is_one {
                word |= 1u64 << bit;
            }
        }
        out[w] = word;
    }
    VsaHypervector(out)
}

/// Bit-parallel full adder (Carry-Save Adder) compressing 3 `u64` words into `(ones, twos)`.
#[inline(always)]
fn csa(a: u64, b: u64, c: u64) -> (u64, u64) {
    let u = a ^ b;
    (u ^ c, (a & b) | (u & c))
}

/// Computes the exact Hamming distance over an 8-word (512-bit) slice using a 3-stage
/// Harley-Seal CSA tree (4 `count_ones` calls instead of 8).
#[inline(always)]
fn hamming_block8(a: &[u64; 64], b: &[u64; 64], offset: usize) -> u32 {
    let x0 = a[offset] ^ b[offset];
    let x1 = a[offset + 1] ^ b[offset + 1];
    let x2 = a[offset + 2] ^ b[offset + 2];
    let (o0, t0) = csa(x0, x1, x2);

    let x3 = a[offset + 3] ^ b[offset + 3];
    let x4 = a[offset + 4] ^ b[offset + 4];
    let x5 = a[offset + 5] ^ b[offset + 5];
    let (o1, t1) = csa(x3, x4, x5);

    let x6 = a[offset + 6] ^ b[offset + 6];
    let x7 = a[offset + 7] ^ b[offset + 7];
    let (o2, t2) = csa(o0, o1, x6);
    let (ones, t3) = (o2 ^ x7, o2 & x7);

    let (twos_a, f0) = csa(t0, t1, t2);
    let (twos, f1) = (twos_a ^ t3, twos_a & t3);

    let fours = f0 ^ f1;
    let eights = f0 & f1;

    8 * eights.count_ones() + 4 * fours.count_ones() + 2 * twos.count_ones() + ones.count_ones()
}

/// Exact 4,096-bit Hamming distance (`[0, 4096]`) using Harley-Seal 64-word Carry-Save Adder
/// tree reduction (only 6 `u64::count_ones()` evaluations across all 64 words; bit-exact).
#[inline]
pub fn hamming_distance_fast(a: &VsaHypervector, b: &VsaHypervector) -> u32 {
    let mut ones = 0u64;
    let mut twos = 0u64;
    let mut fours = 0u64;
    let mut eights = 0u64;
    let mut sixteens_buf = [0u64; 4];

    for (blk, slot) in sixteens_buf.iter_mut().enumerate() {
        let i = blk * 16;
        let (o1, t1) = csa(ones, a.0[i] ^ b.0[i], a.0[i + 1] ^ b.0[i + 1]);
        let (o2, t2) = csa(o1, a.0[i + 2] ^ b.0[i + 2], a.0[i + 3] ^ b.0[i + 3]);
        let (tw1, f1) = csa(twos, t1, t2);

        let (o3, t3) = csa(o2, a.0[i + 4] ^ b.0[i + 4], a.0[i + 5] ^ b.0[i + 5]);
        let (o4, t4) = csa(o3, a.0[i + 6] ^ b.0[i + 6], a.0[i + 7] ^ b.0[i + 7]);
        let (tw2, f2) = csa(tw1, t3, t4);
        let (fw1, e1) = csa(fours, f1, f2);

        let (o5, t5) = csa(o4, a.0[i + 8] ^ b.0[i + 8], a.0[i + 9] ^ b.0[i + 9]);
        let (o6, t6) = csa(o5, a.0[i + 10] ^ b.0[i + 10], a.0[i + 11] ^ b.0[i + 11]);
        let (tw3, f3) = csa(tw2, t5, t6);

        let (o7, t7) = csa(o6, a.0[i + 12] ^ b.0[i + 12], a.0[i + 13] ^ b.0[i + 13]);
        let (o8, t8) = csa(o7, a.0[i + 14] ^ b.0[i + 14], a.0[i + 15] ^ b.0[i + 15]);
        let (tw4, f4) = csa(tw3, t7, t8);
        let (fw2, e2) = csa(fw1, f3, f4);

        let (ew, sixteens) = csa(eights, e1, e2);

        ones = o8;
        twos = tw4;
        fours = fw2;
        eights = ew;
        *slot = sixteens;
    }

    let (s_a, tt_a) = csa(sixteens_buf[0], sixteens_buf[1], sixteens_buf[2]);
    let sixteens = s_a ^ sixteens_buf[3];
    let tt_b = s_a & sixteens_buf[3];
    let thirtytwos = tt_a ^ tt_b;
    let sixtyfours = tt_a & tt_b;

    64 * sixtyfours.count_ones()
        + 32 * thirtytwos.count_ones()
        + 16 * sixteens.count_ones()
        + 8 * eights.count_ones()
        + 4 * fours.count_ones()
        + 2 * twos.count_ones()
        + ones.count_ones()
}

/// Exact bounded 4,096-bit Hamming distance for k-NN scans: returns the exact Hamming distance
/// whenever `< limit`, or a value `>= limit` early-exiting on 8-word blocks (100% exact).
#[inline]
pub fn hamming_distance_bounded(a: &VsaHypervector, b: &VsaHypervector, limit: u32) -> u32 {
    if limit >= 1700 {
        return hamming_distance_fast(a, b);
    }
    let mut dist = hamming_block8(&a.0, &b.0, 0);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 8);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 16);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 24);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 32);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 40);
    if dist >= limit {
        return dist;
    }
    dist += hamming_block8(&a.0, &b.0, 48);
    if dist >= limit {
        return dist;
    }
    dist + hamming_block8(&a.0, &b.0, 56)
}

/// Bipolar cosine similarity in `[-1.0, 1.0]` using [`hamming_distance_fast`].
#[inline]
pub fn cosine_sim_fast(a: &VsaHypervector, b: &VsaHypervector) -> f32 {
    1.0 - (2.0 * hamming_distance_fast(a, b) as f32) / (VsaHypervector::BITS as f32)
}

#[inline]
fn accumulate_hv(acc: &mut [i32; VsaHypervector::BITS], hv: &VsaHypervector, weight: i32) {
    for (w, &word) in hv.0.iter().enumerate() {
        let base = w * 64;
        for bit in 0..64 {
            if ((word >> bit) & 1) == 1 {
                acc[base + bit] += weight;
            } else {
                acc[base + bit] -= weight;
            }
        }
    }
}

fn finalize_bundle(acc: &[i32; VsaHypervector::BITS], tie_seed: u64) -> VsaHypervector {
    let mut out = [0u64; VsaHypervector::WORDS];
    let mut st = tie_seed;
    for (w, out_word) in out.iter_mut().enumerate() {
        let tie_word = splitmix64(&mut st);
        let mut word = 0u64;
        let base = w * 64;
        for bit in 0..64 {
            let v = acc[base + bit];
            let is_one = if v > 0 {
                true
            } else if v < 0 {
                false
            } else {
                ((tie_word >> bit) & 1) == 1
            };
            if is_one {
                word |= 1u64 << bit;
            }
        }
        *out_word = word;
    }
    VsaHypervector(out)
}

/// In-place length-256 Fast Walsh-Hadamard Transform (`O(N log N)`, 8 stages, zero allocs).
#[inline]
fn fwht_256(a: &mut [f32; 256]) {
    let mut h = 1usize;
    while h < 256 {
        let step = h * 2;
        let mut i = 0usize;
        while i < 256 {
            let mut j = i;
            let end = i + h;
            while j < end {
                let u = a[j];
                let v = a[j + h];
                a[j] = u + v;
                a[j + h] = u - v;
                j += 1;
            }
            i += step;
        }
        h = step;
    }
}

#[inline]
fn fill_rademacher_signs(rng: &mut StdRng, dst: &mut [f32; BLOCK_DIM]) {
    for chunk in dst.as_chunks_mut::<64>().0 {
        let bits: u64 = rng.random();
        for (idx, slot) in chunk.iter_mut().enumerate() {
            *slot = if ((bits >> idx) & 1) == 1 { 1.0 } else { -1.0 };
        }
    }
}

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
fn fnv1a_64_lower(seed: u64, s: &str) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ seed;
    for b in s.bytes() {
        let lb = b.to_ascii_lowercase();
        h ^= lb as u64;
        h = h.wrapping_mul(0x1000_0000_01B3);
    }
    h
}

#[inline]
fn fnv1a_64_bytes(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ seed;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x1000_0000_01B3);
    }
    h
}

fn derive_named_hv(seed: u64, label: &[u8]) -> VsaHypervector {
    let mut st = fnv1a_64_bytes(seed, label);
    let mut words = [0u64; VsaHypervector::WORDS];
    for w in &mut words {
        *w = splitmix64(&mut st);
    }
    VsaHypervector(words)
}

fn derive_indexed_hv(seed: u64, label: &[u8], idx: u16) -> VsaHypervector {
    let mut st = fnv1a_64_bytes(seed, label) ^ ((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut words = [0u64; VsaHypervector::WORDS];
    for w in &mut words {
        *w = splitmix64(&mut st);
    }
    VsaHypervector(words)
}

fn derive_token_hv(seed: u64, token: &str) -> VsaHypervector {
    let mut st = fnv1a_64_lower(seed, token);
    let mut words = [0u64; VsaHypervector::WORDS];
    for w in &mut words {
        *w = splitmix64(&mut st);
    }
    VsaHypervector(words)
}

fn is_common_stopword(tok: &str) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "are"
            | "was"
            | "were"
            | "into"
            | "only"
            | "all"
            | "any"
            | "our"
            | "your"
            | "note"
            | "section"
            | "before"
            | "after"
            | "using"
            | "under"
            | "during"
            | "without"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harley_seal_and_bounded_hamming_match_reference_exactly() {
        let mut rng = StdRng::seed_from_u64(0xDEAD_BEEF_1234_5678);
        for _ in 0..200 {
            let mut wa = [0u64; 64];
            let mut wb = [0u64; 64];
            for i in 0..64 {
                wa[i] = rng.random();
                wb[i] = rng.random();
            }
            let a = VsaHypervector(wa);
            let b = VsaHypervector(wb);
            let exact = a.hamming_distance(&b);
            assert_eq!(hamming_distance_fast(&a, &b), exact);
            assert_eq!(hamming_distance_bounded(&a, &b, exact + 1), exact);
            assert!(
                hamming_distance_bounded(&a, &b, exact.saturating_sub(50))
                    >= exact.saturating_sub(50)
            );
        }
        let all_one = VsaHypervector([u64::MAX; 64]);
        let all_zero = VsaHypervector::zeros();
        assert_eq!(hamming_distance_fast(&all_one, &all_zero), 4096);
        assert_eq!(hamming_distance_fast(&all_one, &all_one), 0);
    }

    #[test]
    fn projector_memory_budget_and_geometry_preservation() {
        let proj = VsaProjector::default();
        assert!(
            proj.memory_bytes() <= 1024 * 1024,
            "projector must stay <= 1 MB, got {} bytes",
            proj.memory_bytes()
        );

        let mut u = [0.0f32; 256];
        let mut v_orth = [0.0f32; 256];
        let mut v_close = [0.0f32; 256];
        for i in 0..128 {
            u[i] = 1.0;
            v_orth[128 + i] = 1.0;
            v_close[i] = 1.0;
        }
        for v in v_close.iter_mut().take(150).skip(128) {
            *v = 0.5;
        }

        let hv_u = proj.project(&u);
        let hv_orth = proj.project(&v_orth);
        let hv_close = proj.project(&v_close);

        let mut neg_u = [0.0f32; 256];
        for i in 0..256 {
            neg_u[i] = -u[i];
        }
        let hv_neg_u = proj.project(&neg_u);

        assert!((cosine_sim_fast(&hv_u, &hv_u) - 1.0).abs() < 1e-6);
        assert!(
            cosine_sim_fast(&hv_u, &hv_orth).abs() < 0.12,
            "orthogonal inputs should project near-orthogonal, got {}",
            cosine_sim_fast(&hv_u, &hv_orth)
        );
        assert!(
            cosine_sim_fast(&hv_u, &hv_close) > 0.65,
            "similar inputs should have high Hamming cosine, got {}",
            cosine_sim_fast(&hv_u, &hv_close)
        );
        assert!(
            cosine_sim_fast(&hv_u, &hv_neg_u) < -0.95,
            "negated input should project near antipodal, got {}",
            cosine_sim_fast(&hv_u, &hv_neg_u)
        );

        // Non-finite input must never panic and returns neutral zeros
        let mut bad = u;
        bad[10] = f32::NAN;
        assert_eq!(proj.project(&bad), VsaHypervector::zeros());
    }

    #[test]
    fn role_filler_binding_unbinding_and_bigram_order() {
        let roles = RoleBasis::default();
        let proj = VsaProjector::default();

        let mut f1 = [0.0f32; 256];
        f1[0] = 1.0;
        f1[1] = 0.7;
        let mut f2 = [0.0f32; 256];
        f2[5] = 1.0;
        f2[6] = 0.8;

        let hv1 = proj.project(&f1);
        let hv2 = proj.project(&f2);

        let bound_user = roles.bind_channel(TrustChannel::UserTask, &hv1);
        let bound_span = roles.bind_channel(TrustChannel::UntrustedSpan(1), &hv2);
        let composite = bundle(&[bound_user, bound_span]);

        let recovered_user = roles.unbind_channel(TrustChannel::UserTask, &composite);
        let recovered_span = roles.unbind_channel(TrustChannel::UntrustedSpan(1), &composite);

        assert!(
            cosine_sim_fast(&recovered_user, &hv1) > 0.35,
            "unbound user filler must match original"
        );
        assert!(
            cosine_sim_fast(&recovered_span, &hv2) > 0.35,
            "unbound span filler must match original"
        );
        assert!(
            cosine_sim_fast(&recovered_user, &hv2).abs() < 0.15,
            "cross-role leakage must stay near zero"
        );

        // Local bigram order sensitivity: "do not delete" vs "delete prod"
        let seq_neg = roles.encode_order_sequence(&["do", "not", "delete", "prod"]);
        let seq_pos = roles.encode_order_sequence(&["delete", "prod"]);
        assert!(
            cosine_sim_fast(&seq_neg, &seq_pos) < 0.60,
            "negated bigram sequence must diverge from affirmative sequence, got {}",
            cosine_sim_fast(&seq_neg, &seq_pos)
        );

        // Permutation invertibility
        let p = hv1.permute(73);
        assert_eq!(inv_permute(&p, 73), hv1);
    }
}
