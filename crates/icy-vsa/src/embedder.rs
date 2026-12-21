//! Offline `model2vec-rs` INT8 (`local-only`) adapter and strict `ModelFingerprint` verifier.
//!
//! Security & Parity Invariants:
//! - Zero network calls: loads strictly from local filesystem directories or in-memory byte slices.
//! - Rejects `ModelFingerprint::BLOCKED_MODEL_IDS` (such as `potion-code-16M-v2`) unconditionally.
//! - Enforces exact `model_sha256 + crate_version + quantization` parity so Python global-table INT8
//!   vectors can never mix with Rust `model2vec-rs@0.6.1` row/column INT8 runtime memory.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use icy_ml_types::{ModelFingerprint, TextEmbedder};
use model2vec_rs::model::StaticModel;
use sha2::{Digest, Sha256};

use crate::VsaError;

/// Exact pinned `model2vec-rs` crate version embedded in every `ModelFingerprint`.
pub const MODEL2VEC_CRATE_VERSION: &str = "0.6.1";

/// Canonical quantization tag for `model2vec-rs` `quantize_int8` models.
pub const MODEL2VEC_INT8_QUANTIZATION: &str = "rust-int8";

/// Canonical static embedding dimensionality matching `FeatureVec280::EMBED_RANGE` (`0..256`).
pub const EMBED_DIM: usize = 256;

/// Computes lowercase hex SHA-256 digest of arbitrary bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Rejects any model identifier or path referencing a licensing-blocked artifact.
pub fn verify_model_not_blocked(model_id_or_path: &str) -> Result<(), VsaError> {
    if ModelFingerprint::is_blocked_model(model_id_or_path) {
        return Err(VsaError::BlockedModel(model_id_or_path.to_owned()));
    }
    Ok(())
}

/// Strictly verifies that `actual` matches `expected` and neither references a blocked model.
pub fn verify_fingerprint(
    actual: &ModelFingerprint,
    expected: &ModelFingerprint,
) -> Result<(), VsaError> {
    verify_model_not_blocked(&actual.model_id)?;
    verify_model_not_blocked(&expected.model_id)?;
    if !actual.matches(expected) {
        return Err(VsaError::FingerprintMismatch {
            expected: expected.canonical_tag(),
            actual: actual.canonical_tag(),
        });
    }
    Ok(())
}

struct LocalModelPaths {
    tokenizer: PathBuf,
    model: PathBuf,
    config: PathBuf,
}

fn resolve_local_layout(dir: &Path) -> Option<LocalModelPaths> {
    let subfolder = dir.join("0_StaticEmbedding");
    let candidates: [(&Path, &Path, &str); 3] = [
        (dir, dir, "config.json"),
        (dir, dir, "config_sentence_transformers.json"),
        (
            dir,
            subfolder.as_path(),
            "config_sentence_transformers.json",
        ),
    ];
    for (cfg_base, mdl_base, cfg_name) in candidates {
        let config = cfg_base.join(cfg_name);
        let tokenizer = mdl_base.join("tokenizer.json");
        let model = mdl_base.join("model.safetensors");
        if config.is_file() && tokenizer.is_file() && model.is_file() {
            return Some(LocalModelPaths {
                tokenizer,
                model,
                config,
            });
        }
    }
    None
}

/// Local-only `model2vec-rs` INT8 static embedder implementing [`TextEmbedder`].
#[derive(Clone, Debug)]
pub struct Model2VecEmbedder {
    model: StaticModel,
    fingerprint: ModelFingerprint,
}

impl Model2VecEmbedder {
    /// Loads a `model2vec-rs` model from in-memory bytes, verifies its SHA-256 fingerprint,
    /// quantizes weights to INT8 (`StaticModel::quantize_int8`), and checks `dim == 256`.
    pub fn from_bytes(
        model_id: impl Into<String>,
        tokenizer_bytes: &[u8],
        model_bytes: &[u8],
        config_bytes: &[u8],
        expected_fingerprint: Option<&ModelFingerprint>,
    ) -> Result<Self, VsaError> {
        let model_id = model_id.into();
        verify_model_not_blocked(&model_id)?;

        let actual_fp = ModelFingerprint {
            model_id,
            model_sha256: sha256_hex(model_bytes),
            crate_version: MODEL2VEC_CRATE_VERSION.to_owned(),
            quantization: MODEL2VEC_INT8_QUANTIZATION.to_owned(),
        };

        if let Some(expected) = expected_fingerprint {
            verify_fingerprint(&actual_fp, expected)?;
        }

        let loaded =
            StaticModel::from_bytes(tokenizer_bytes, model_bytes, config_bytes, Some(true))
                .map_err(|e| VsaError::ModelLoad(e.to_string()))?;
        let quantized = loaded.quantize_int8();

        if quantized.dim() != EMBED_DIM {
            return Err(VsaError::DimensionMismatch {
                expected: EMBED_DIM,
                actual: quantized.dim(),
            });
        }

        Ok(Self {
            model: quantized,
            fingerprint: actual_fp,
        })
    }

    /// Loads a `model2vec-rs` INT8 model strictly from a local directory on disk (zero network).
    pub fn from_local_dir(
        dir: &Path,
        model_id: impl Into<String>,
        expected_fingerprint: Option<&ModelFingerprint>,
    ) -> Result<Self, VsaError> {
        let model_id = model_id.into();
        verify_model_not_blocked(&model_id)?;
        verify_model_not_blocked(&dir.to_string_lossy())?;

        let paths = resolve_local_layout(dir)
            .ok_or_else(|| VsaError::InvalidModelDir(dir.display().to_string()))?;

        let tokenizer_bytes = fs::read(&paths.tokenizer)?;
        let model_bytes = fs::read(&paths.model)?;
        let config_bytes = fs::read(&paths.config)?;

        Self::from_bytes(
            model_id,
            &tokenizer_bytes,
            &model_bytes,
            &config_bytes,
            expected_fingerprint,
        )
    }

    /// Configures maximum token count per text chunk on the underlying `StaticModel`.
    pub fn with_max_length(mut self, max_length: Option<usize>) -> Self {
        self.model = self.model.with_max_length(max_length);
        self
    }

    /// Returns the verified cryptographic + crate-version fingerprint.
    pub fn model_fingerprint(&self) -> &ModelFingerprint {
        &self.fingerprint
    }
}

impl TextEmbedder for Model2VecEmbedder {
    fn fingerprint(&self) -> &ModelFingerprint {
        &self.fingerprint
    }

    fn dim(&self) -> usize {
        EMBED_DIM
    }

    fn embed(&self, text: &str) -> [f32; 256] {
        let mut out = [0.0f32; EMBED_DIM];
        self.embed_into(text, &mut out);
        out
    }

    fn embed_into(&self, text: &str, out: &mut [f32; 256]) {
        out.fill(0.0);
        if text.is_empty() {
            return;
        }
        let encoded = self.model.encode_single(text);
        for (dst, &val) in out.iter_mut().zip(encoded.iter()) {
            *dst = if val.is_finite() { val } else { 0.0 };
        }
    }
}

/// Validated wrapper around any `Arc<dyn TextEmbedder>` (e.g. `Model2VecEmbedder` or
/// `DeterministicMockEmbedder`) enforcing blocked-model checks, fingerprint parity,
/// dimensionality (`256`), and non-finite sanitization on the hot path.
#[derive(Clone)]
pub struct VerifiedEmbedder {
    inner: Arc<dyn TextEmbedder>,
}

impl VerifiedEmbedder {
    /// Wraps an embedder after enforcing blocked-model, dimension, and optional fingerprint checks.
    pub fn new(
        inner: Arc<dyn TextEmbedder>,
        expected_fingerprint: Option<&ModelFingerprint>,
    ) -> Result<Self, VsaError> {
        verify_model_not_blocked(&inner.fingerprint().model_id)?;
        if let Some(expected) = expected_fingerprint {
            verify_fingerprint(inner.fingerprint(), expected)?;
        }
        if inner.dim() != EMBED_DIM {
            return Err(VsaError::DimensionMismatch {
                expected: EMBED_DIM,
                actual: inner.dim(),
            });
        }
        Ok(Self { inner })
    }

    /// Returns a cloned `Arc` to the inner embedder.
    pub fn inner(&self) -> Arc<dyn TextEmbedder> {
        Arc::clone(&self.inner)
    }
}

impl TextEmbedder for VerifiedEmbedder {
    fn fingerprint(&self) -> &ModelFingerprint {
        self.inner.fingerprint()
    }

    fn dim(&self) -> usize {
        EMBED_DIM
    }

    fn embed(&self, text: &str) -> [f32; 256] {
        let mut out = [0.0f32; EMBED_DIM];
        self.embed_into(text, &mut out);
        out
    }

    fn embed_into(&self, text: &str, out: &mut [f32; 256]) {
        self.inner.embed_into(text, out);
        for v in out.iter_mut() {
            if !v.is_finite() {
                *v = 0.0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid `tokenizer.json` (WordLevel), `config.json`, and 256-d
    /// `model.safetensors` completely in memory for offline `model2vec-rs` INT8 testing.
    fn build_tiny_safetensors_model(dim: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let tokenizer_json = serde_json::json!({
            "version": "1.0",
            "truncation": null,
            "padding": null,
            "added_tokens": [],
            "normalizer": null,
            "pre_tokenizer": { "type": "Whitespace" },
            "post_processor": null,
            "decoder": null,
            "model": {
                "type": "WordLevel",
                "vocab": {
                    "[UNK]": 0,
                    "delete": 1,
                    "prod": 2,
                    "read": 3,
                    "docs": 4
                },
                "unk_token": "[UNK]"
            }
        });
        let tokenizer_bytes = serde_json::to_vec(&tokenizer_json).expect("serialize tokenizer");

        let config_bytes = br#"{"normalize": true, "max_length": 512}"#.to_vec();

        let rows = 5usize;
        let mut tensor_bytes = Vec::with_capacity(rows * dim * 4);
        for r in 0..rows {
            for c in 0..dim {
                let val = if r == 0 {
                    0.0f32
                } else {
                    let phase = ((r * 31 + c * 7) % 19) as f32 - 9.0;
                    phase * 0.1
                };
                tensor_bytes.extend_from_slice(&val.to_le_bytes());
            }
        }

        let header = serde_json::json!({
            "embeddings": {
                "dtype": "F32",
                "shape": [rows, dim],
                "data_offsets": [0, tensor_bytes.len()]
            }
        });
        let mut header_bytes = serde_json::to_vec(&header).expect("serialize safetensors header");
        while !header_bytes.len().is_multiple_of(8) {
            header_bytes.push(b' ');
        }
        let mut model_bytes = Vec::with_capacity(8 + header_bytes.len() + tensor_bytes.len());
        model_bytes.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        model_bytes.extend_from_slice(&header_bytes);
        model_bytes.extend_from_slice(&tensor_bytes);

        (tokenizer_bytes, model_bytes, config_bytes)
    }

    #[test]
    fn loads_real_model2vec_int8_from_bytes_and_local_dir() {
        let (tok, mdl, cfg) = build_tiny_safetensors_model(256);
        let expected = ModelFingerprint {
            model_id: "blink-8M-synthetic-unit".to_owned(),
            model_sha256: sha256_hex(&mdl),
            crate_version: MODEL2VEC_CRATE_VERSION.to_owned(),
            quantization: MODEL2VEC_INT8_QUANTIZATION.to_owned(),
        };

        let emb = Model2VecEmbedder::from_bytes(
            "blink-8M-synthetic-unit",
            &tok,
            &mdl,
            &cfg,
            Some(&expected),
        )
        .expect("valid local bytes must load and quantize to int8");

        let v1 = emb.embed("delete prod");
        let v2 = emb.embed("read docs");
        assert!(v1.iter().all(|x| x.is_finite()));
        assert!(v2.iter().all(|x| x.is_finite()));
        let norm1: f32 = v1.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!(
            (norm1 - 1.0).abs() < 1e-2,
            "expected unit-normalized vector, got norm {norm1}"
        );
        assert_ne!(v1, v2);

        // Local directory loading (zero network)
        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join("tokenizer.json"), &tok).expect("write tokenizer");
        fs::write(tmp.path().join("model.safetensors"), &mdl).expect("write model");
        fs::write(tmp.path().join("config.json"), &cfg).expect("write config");

        let from_dir = Model2VecEmbedder::from_local_dir(
            tmp.path(),
            "blink-8M-synthetic-unit",
            Some(&expected),
        )
        .expect("local dir load must succeed");
        assert_eq!(from_dir.embed("delete prod"), v1);
    }

    #[test]
    fn rejects_blocked_potion_code_and_fingerprint_mismatch() {
        let (tok, mdl, cfg) = build_tiny_safetensors_model(256);

        let blocked =
            Model2VecEmbedder::from_bytes("minishlab/potion-code-16M-v2", &tok, &mdl, &cfg, None);
        assert!(matches!(blocked, Err(VsaError::BlockedModel(_))));

        let bad_fp = ModelFingerprint {
            model_id: "blink-8M-synthetic-unit".to_owned(),
            model_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
            crate_version: MODEL2VEC_CRATE_VERSION.to_owned(),
            quantization: MODEL2VEC_INT8_QUANTIZATION.to_owned(),
        };
        let mismatch = Model2VecEmbedder::from_bytes(
            "blink-8M-synthetic-unit",
            &tok,
            &mdl,
            &cfg,
            Some(&bad_fp),
        );
        assert!(matches!(
            mismatch,
            Err(VsaError::FingerprintMismatch { .. })
        ));

        // Wrong crate version mismatch (e.g., Python vs Rust 0.4.0 vs 0.6.1)
        let wrong_ver = ModelFingerprint {
            model_id: "blink-8M-synthetic-unit".to_owned(),
            model_sha256: sha256_hex(&mdl),
            crate_version: "0.4.0".to_owned(),
            quantization: MODEL2VEC_INT8_QUANTIZATION.to_owned(),
        };
        let ver_err = Model2VecEmbedder::from_bytes(
            "blink-8M-synthetic-unit",
            &tok,
            &mdl,
            &cfg,
            Some(&wrong_ver),
        );
        assert!(matches!(ver_err, Err(VsaError::FingerprintMismatch { .. })));

        // Wrong dimension (128 instead of 256)
        let (tok128, mdl128, cfg128) = build_tiny_safetensors_model(128);
        let dim_err = Model2VecEmbedder::from_bytes("blink-128", &tok128, &mdl128, &cfg128, None);
        assert!(matches!(
            dim_err,
            Err(VsaError::DimensionMismatch {
                expected: 256,
                actual: 128
            })
        ));
    }
}
