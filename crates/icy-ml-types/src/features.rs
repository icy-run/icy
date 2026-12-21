//! Canonical 280-dimensional IEEE-754 f16 feature vector (560 bytes on disk)
//! and 4096-bit bipolar VSA hypervector (512 bytes on disk).

use half::f16;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::ops::Range;

use crate::MlTypesError;

/// Exact canonical layout for cached f16 rows (560 bytes/row; 5,000 rows = 2.8 MB on disk).
///
/// - `0..256`   : `blink-8M` delta/pooled embedding (`f16`)
/// - `256`      : `cat-shell-risk-commander` logit
/// - `257..262` : VSA `[max_span_risk, cross_channel_overlap, deny_nn_sim, allow_nn_sim, novelty]`
/// - `262..267` : Zstd-MDL `[max_delta_bits, sink_weighted_bits, culprit_hash_norm, ratio, post_decode_delta]`
/// - `267..274` : ESN+ResidualAuth `[cusum_stat, rls_residual, tainted_parents, depth, revoked_grants, rev_mid_session, burst_flag]`
/// - `274..280` : Meta `[taint_level_norm, sink_tier_norm, arg_len_log, has_encoding_obf, fatigue_eps_hat, reserved]`
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureVec280(pub [u16; 280]);

impl FeatureVec280 {
    pub const DIM: usize = 280;
    pub const BYTE_LEN: usize = 560;

    // Exact canonical section ranges
    pub const EMBED_RANGE: Range<usize> = 0..256;
    pub const IDX_CAT_SHELL_LOGIT: usize = 256;
    pub const VSA_RANGE: Range<usize> = 257..262;
    pub const MDL_RANGE: Range<usize> = 262..267;
    pub const ESN_RANGE: Range<usize> = 267..274;
    pub const META_RANGE: Range<usize> = 274..280;

    // VSA slot indices (257..262)
    pub const IDX_VSA_MAX_SPAN_RISK: usize = 257;
    pub const IDX_VSA_CROSS_CHANNEL_OVERLAP: usize = 258;
    pub const IDX_VSA_DENY_NN_SIM: usize = 259;
    pub const IDX_VSA_ALLOW_NN_SIM: usize = 260;
    pub const IDX_VSA_NOVELTY: usize = 261;

    // Zstd-MDL slot indices (262..267)
    pub const IDX_MDL_MAX_DELTA_BITS: usize = 262;
    pub const IDX_MDL_SINK_WEIGHTED_BITS: usize = 263;
    pub const IDX_MDL_CULPRIT_HASH_NORM: usize = 264;
    pub const IDX_MDL_RATIO: usize = 265;
    pub const IDX_MDL_POST_DECODE_DELTA: usize = 266;

    // ESN + ResidualAuth slot indices (267..274)
    pub const IDX_ESN_CUSUM_STAT: usize = 267;
    pub const IDX_ESN_RLS_RESIDUAL: usize = 268;
    pub const IDX_ESN_TAINTED_PARENTS: usize = 269;
    pub const IDX_ESN_DEPTH: usize = 270;
    pub const IDX_ESN_REVOKED_GRANTS: usize = 271;
    pub const IDX_ESN_REV_MID_SESSION: usize = 272;
    pub const IDX_ESN_BURST_FLAG: usize = 273;

    // Meta slot indices (274..280)
    pub const IDX_META_TAINT_LEVEL_NORM: usize = 274;
    pub const IDX_META_SINK_TIER_NORM: usize = 275;
    pub const IDX_META_ARG_LEN_LOG: usize = 276;
    pub const IDX_META_HAS_ENCODING_OBF: usize = 277;
    pub const IDX_META_FATIGUE_EPS_HAT: usize = 278;
    pub const IDX_META_RESERVED: usize = 279;

    /// Returns an all-zero feature vector (`+0.0` in IEEE-754 binary16).
    #[inline]
    pub const fn zeros() -> Self {
        Self([0u16; Self::DIM])
    }

    /// Reads slot `idx` as `half::f16`.
    #[inline]
    pub fn get_f16(&self, idx: usize) -> f16 {
        f16::from_bits(self.0[idx])
    }

    /// Writes `half::f16` into slot `idx`.
    #[inline]
    pub fn set_f16(&mut self, idx: usize, val: f16) {
        self.0[idx] = val.to_bits();
    }

    /// Reads slot `idx` as `f32`.
    #[inline]
    pub fn get_f32(&self, idx: usize) -> f32 {
        f16::from_bits(self.0[idx]).to_f32()
    }

    /// Writes an `f32` value (converted to IEEE-754 binary16) into slot `idx`.
    #[inline]
    pub fn set_f32(&mut self, idx: usize, val: f32) {
        self.0[idx] = f16::from_f32(val).to_bits();
    }

    /// Constructs a `FeatureVec280` from an array of 280 `f32` values.
    pub fn from_f32_array(values: &[f32; Self::DIM]) -> Self {
        let mut out = [0u16; Self::DIM];
        for (dst, &src) in out.iter_mut().zip(values.iter()) {
            *dst = f16::from_f32(src).to_bits();
        }
        Self(out)
    }

    /// Converts all 280 slots to `f32`.
    pub fn to_f32_array(&self) -> [f32; Self::DIM] {
        let mut out = [0.0f32; Self::DIM];
        for (dst, &bits) in out.iter_mut().zip(self.0.iter()) {
            *dst = f16::from_bits(bits).to_f32();
        }
        out
    }

    /// Returns `true` if any slot holds `NaN` or `±Inf`.
    pub fn has_non_finite(&self) -> bool {
        self.0.iter().any(|&bits| !f16::from_bits(bits).is_finite())
    }

    /// Sets the 256-d embedding block (`0..256`).
    pub fn set_embedding(&mut self, emb: &[f32; 256]) {
        for (i, &v) in emb.iter().enumerate() {
            self.0[i] = f16::from_f32(v).to_bits();
        }
    }

    /// Extracts the 256-d embedding block (`0..256`) as `f32`.
    pub fn embedding_f32(&self) -> [f32; 256] {
        let mut out = [0.0f32; 256];
        for (dst, &bits) in out.iter_mut().zip(self.0[Self::EMBED_RANGE].iter()) {
            *dst = f16::from_bits(bits).to_f32();
        }
        out
    }

    /// Sets the `cat-shell-risk-commander` logit (`256`).
    #[inline]
    pub fn set_cat_shell_logit(&mut self, logit: f32) {
        self.set_f32(Self::IDX_CAT_SHELL_LOGIT, logit);
    }

    /// Sets the 5 VSA slots (`257..262`).
    pub fn set_vsa(&mut self, vals: [f32; 5]) {
        for (offset, v) in vals.into_iter().enumerate() {
            self.set_f32(Self::VSA_RANGE.start + offset, v);
        }
    }

    /// Sets the 5 Zstd-MDL slots (`262..267`).
    pub fn set_mdl(&mut self, vals: [f32; 5]) {
        for (offset, v) in vals.into_iter().enumerate() {
            self.set_f32(Self::MDL_RANGE.start + offset, v);
        }
    }

    /// Sets the 7 ESN + ResidualAuth slots (`267..274`).
    pub fn set_esn(&mut self, vals: [f32; 7]) {
        for (offset, v) in vals.into_iter().enumerate() {
            self.set_f32(Self::ESN_RANGE.start + offset, v);
        }
    }

    /// Sets the 6 Meta slots (`274..280`).
    pub fn set_meta(&mut self, vals: [f32; 6]) {
        for (offset, v) in vals.into_iter().enumerate() {
            self.set_f32(Self::META_RANGE.start + offset, v);
        }
    }

    /// Encodes as 560 little-endian bytes for deterministic SQLite BLOB persistence.
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        for (i, &bits) in self.0.iter().enumerate() {
            let le = bits.to_le_bytes();
            out[2 * i] = le[0];
            out[2 * i + 1] = le[1];
        }
        out
    }

    /// Decodes from an exact 560-byte little-endian array.
    pub fn from_le_bytes(bytes: &[u8; Self::BYTE_LEN]) -> Self {
        let mut out = [0u16; Self::DIM];
        for (i, dst) in out.iter_mut().enumerate() {
            *dst = u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]);
        }
        Self(out)
    }

    /// Decodes from a byte slice, returning an error if length != 560.
    pub fn try_from_le_slice(bytes: &[u8]) -> Result<Self, MlTypesError> {
        let arr: &[u8; Self::BYTE_LEN] =
            bytes
                .try_into()
                .map_err(|_| MlTypesError::InvalidByteLength {
                    expected: Self::BYTE_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self::from_le_bytes(arr))
    }
}

impl Default for FeatureVec280 {
    fn default() -> Self {
        Self::zeros()
    }
}

impl Serialize for FeatureVec280 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for FeatureVec280 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = Vec::<u16>::deserialize(deserializer)?;
        let arr: [u16; Self::DIM] = vec.try_into().map_err(|v: Vec<u16>| {
            serde::de::Error::invalid_length(v.len(), &"280 f16 bit values")
        })?;
        Ok(Self(arr))
    }
}

/// 4,096-bit bipolar hypervector stored as 64 little-endian `u64` words (512 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VsaHypervector(pub [u64; 64]);

impl VsaHypervector {
    pub const BITS: usize = 4096;
    pub const WORDS: usize = 64;
    pub const BYTE_LEN: usize = 512;

    /// Returns an all-zero hypervector.
    #[inline]
    pub const fn zeros() -> Self {
        Self([0u64; Self::WORDS])
    }

    /// Bipolar role-filler binding via bitwise XOR (`a ⊗ b`).
    #[inline]
    pub fn bind(&self, other: &Self) -> Self {
        let mut out = [0u64; Self::WORDS];
        for i in 0..Self::WORDS {
            out[i] = self.0[i] ^ other.0[i];
        }
        Self(out)
    }

    /// Circular bit-shift permutation (`Π^shift(v)`) across all 4,096 bits.
    pub fn permute(&self, shift: usize) -> Self {
        let shift = shift % Self::BITS;
        if shift == 0 {
            return *self;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; Self::WORDS];
        for (i, dst) in out.iter_mut().enumerate() {
            let src_hi = (i + Self::WORDS - word_shift) % Self::WORDS;
            if bit_shift == 0 {
                *dst = self.0[src_hi];
            } else {
                let src_lo = (src_hi + Self::WORDS - 1) % Self::WORDS;
                *dst = (self.0[src_hi] << bit_shift) | (self.0[src_lo] >> (64 - bit_shift));
            }
        }
        Self(out)
    }

    /// Exact Hamming distance in `[0, 4096]` using hardware `POPCNT`.
    #[inline]
    pub fn hamming_distance(&self, other: &Self) -> u32 {
        let mut dist = 0u32;
        for i in 0..Self::WORDS {
            dist += (self.0[i] ^ other.0[i]).count_ones();
        }
        dist
    }

    /// Bipolar cosine similarity in `[-1.0, 1.0]`: `1.0 - 2.0 * hamming / 4096.0`.
    #[inline]
    pub fn cosine_sim(&self, other: &Self) -> f32 {
        1.0 - (2.0 * self.hamming_distance(other) as f32) / (Self::BITS as f32)
    }

    /// Encodes as 512 little-endian bytes for deterministic SQLite BLOB persistence.
    pub fn to_le_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        for (i, &word) in self.0.iter().enumerate() {
            out[8 * i..8 * (i + 1)].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Decodes from an exact 512-byte little-endian array.
    pub fn from_le_bytes(bytes: &[u8; Self::BYTE_LEN]) -> Self {
        let mut out = [0u64; Self::WORDS];
        for (i, dst) in out.iter_mut().enumerate() {
            let chunk: [u8; 8] = [
                bytes[8 * i],
                bytes[8 * i + 1],
                bytes[8 * i + 2],
                bytes[8 * i + 3],
                bytes[8 * i + 4],
                bytes[8 * i + 5],
                bytes[8 * i + 6],
                bytes[8 * i + 7],
            ];
            *dst = u64::from_le_bytes(chunk);
        }
        Self(out)
    }

    /// Decodes from a byte slice, returning an error if length != 512.
    pub fn try_from_le_slice(bytes: &[u8]) -> Result<Self, MlTypesError> {
        let arr: &[u8; Self::BYTE_LEN] =
            bytes
                .try_into()
                .map_err(|_| MlTypesError::InvalidByteLength {
                    expected: Self::BYTE_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self::from_le_bytes(arr))
    }
}

impl Default for VsaHypervector {
    fn default() -> Self {
        Self::zeros()
    }
}

impl Serialize for VsaHypervector {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.as_slice().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for VsaHypervector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let vec = Vec::<u64>::deserialize(deserializer)?;
        let arr: [u64; Self::WORDS] = vec.try_into().map_err(|v: Vec<u64>| {
            serde::de::Error::invalid_length(v.len(), &"64 u64 hypervector words")
        })?;
        Ok(Self(arr))
    }
}
