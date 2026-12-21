//! Per-tool Zstd dictionary trainer, validation, bounded store, and SQLite persistence.
//!
//! Security invariants:
//! - Training requires `>= 100` trusted-provenance, owner-approved, untainted samples.
//! - Total dictionary store is strictly capped at `<= 20` tools and `<= 2.5 MB`.
//! - Every loaded dictionary is verified for Zstd dictionary magic (`0xEC30A437`), valid
//!   `EncoderDictionary` + `DecoderDictionary` tables, and a compress/decompress roundtrip.
//! - Corrupted dictionaries are never silently ignored; they are either rejected at load time
//!   or marked [`ToolDictEntry::Corrupt`] so hot-path scoring fails closed with `Verdict::Ask`.

use std::collections::BTreeMap;

use icy_ml_types::ToolDictRecord;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use zstd::bulk::{Compressor, Decompressor};
use zstd::dict::{DecoderDictionary, EncoderDictionary};

use crate::MdlError;

/// Minimum trusted-provenance, owner-approved samples required to train a tool dictionary.
pub const MIN_TRAINING_SAMPLES: usize = 100;

/// Default target size for a trained per-tool Zstd dictionary (~110 KB).
pub const DEFAULT_TARGET_DICT_BYTES: usize = 110 * 1024;

/// Minimum valid Zstd dictionary size (bytes).
pub const MIN_DICT_BYTES: usize = 256;

/// Maximum number of distinct tool dictionaries kept in the store.
pub const MAX_TOOLS: usize = 20;

/// Hard cap on total serialized dictionary bytes across all stored tools (`<= 2.5 MB`).
pub const MAX_TOTAL_DICT_BYTES: usize = 2_500_000;

/// Default Zstd compression level for prepared tool dictionaries and hot-path scoring.
pub const DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// Little-endian magic bytes for a trained Zstd dictionary (`0xEC30A437`).
pub const ZSTD_DICT_MAGIC: [u8; 4] = 0xEC30_A437u32.to_le_bytes();

/// Self-test probe payload used during dictionary integrity verification.
const DICT_PROBE_PAYLOAD: &[u8] = b"{\"icy_dict_probe\":true,\"v\":1}";

/// A single candidate sample submitted to [`train_tool_dict`].
#[derive(Clone, Copy, Debug)]
pub struct TrainingSample<'a> {
    pub payload: &'a [u8],
    pub is_trusted_provenance: bool,
    pub is_owner_approved: bool,
    pub is_tainted: bool,
}

impl<'a> TrainingSample<'a> {
    /// Constructs a sample tagged as trusted-provenance, owner-approved, and untainted.
    #[inline]
    pub const fn trusted_approved(payload: &'a [u8]) -> Self {
        Self {
            payload,
            is_trusted_provenance: true,
            is_owner_approved: true,
            is_tainted: false,
        }
    }

    /// Returns `true` iff this sample is eligible for dictionary training.
    #[inline]
    pub const fn is_eligible(&self) -> bool {
        self.is_trusted_provenance && self.is_owner_approved && !self.is_tainted
    }
}

/// Validates raw Zstd dictionary bytes and builds a prepared [`EncoderDictionary`].
///
/// Rejects empty, truncated, oversized, non-Zstd-magic, or header-corrupt dictionaries
/// so corrupted blobs are never silently treated as raw-content dictionaries.
pub fn validate_dict_blob(
    dict_blob: &[u8],
    compression_level: i32,
) -> Result<EncoderDictionary<'static>, MdlError> {
    if dict_blob.len() < MIN_DICT_BYTES {
        return Err(MdlError::CorruptDictionary {
            reason: format!(
                "dictionary too small: {} bytes (min {})",
                dict_blob.len(),
                MIN_DICT_BYTES
            ),
        });
    }
    if dict_blob.len() > MAX_TOTAL_DICT_BYTES {
        return Err(MdlError::CorruptDictionary {
            reason: format!(
                "dictionary exceeds store cap: {} bytes (max {})",
                dict_blob.len(),
                MAX_TOTAL_DICT_BYTES
            ),
        });
    }
    if dict_blob.get(..4) != Some(ZSTD_DICT_MAGIC.as_slice()) {
        return Err(MdlError::CorruptDictionary {
            reason: "invalid Zstd dictionary magic header".to_owned(),
        });
    }

    let encoder = EncoderDictionary::try_copy(dict_blob, compression_level).map_err(|e| {
        MdlError::CorruptDictionary {
            reason: format!("failed to load Zstd encoder dictionary: {e}"),
        }
    })?;

    let decoder =
        DecoderDictionary::try_copy(dict_blob).map_err(|e| MdlError::CorruptDictionary {
            reason: format!("failed to load Zstd decoder dictionary: {e}"),
        })?;

    // Roundtrip self-test catches subtle corruption in entropy or content tables.
    let mut comp = Compressor::with_prepared_dictionary(&encoder).map_err(|e| {
        MdlError::CorruptDictionary {
            reason: format!("failed to bind compressor to dictionary: {e}"),
        }
    })?;
    let compressed =
        comp.compress(DICT_PROBE_PAYLOAD)
            .map_err(|e| MdlError::CorruptDictionary {
                reason: format!("dictionary self-test compression failed: {e}"),
            })?;

    let mut decomp = Decompressor::with_prepared_dictionary(&decoder).map_err(|e| {
        MdlError::CorruptDictionary {
            reason: format!("failed to bind decompressor to dictionary: {e}"),
        }
    })?;
    let roundtrip = decomp
        .decompress(&compressed, DICT_PROBE_PAYLOAD.len() + 64)
        .map_err(|e| MdlError::CorruptDictionary {
            reason: format!("dictionary self-test decompression failed: {e}"),
        })?;

    if roundtrip.as_slice() != DICT_PROBE_PAYLOAD {
        return Err(MdlError::CorruptDictionary {
            reason: "dictionary self-test roundtrip mismatch".to_owned(),
        });
    }

    Ok(encoder)
}

/// Trains a per-tool Zstd dictionary using real `zstd::dict::from_samples`.
///
/// Fails cleanly if:
/// - `tool_name` is empty,
/// - fewer than [`MIN_TRAINING_SAMPLES`] (100) samples are supplied,
/// - any sample is tainted, untrusted, or not owner-approved, or
/// - `zstd::dict::from_samples` cannot build a valid dictionary from the corpus.
pub fn train_tool_dict(
    tool_name: &str,
    schema_hash: [u8; 32],
    samples: &[TrainingSample<'_>],
    target_dict_bytes: usize,
    trained_at: i64,
) -> Result<ToolDictRecord, MdlError> {
    if tool_name.trim().is_empty() {
        return Err(MdlError::InvalidInput(
            "tool_name must not be empty".to_owned(),
        ));
    }
    if samples.len() < MIN_TRAINING_SAMPLES {
        return Err(MdlError::InsufficientSamples {
            required: MIN_TRAINING_SAMPLES,
            provided: samples.len(),
        });
    }
    if !(MIN_DICT_BYTES..=MAX_TOTAL_DICT_BYTES).contains(&target_dict_bytes) {
        return Err(MdlError::InvalidInput(format!(
            "target_dict_bytes {} outside [{}, {}]",
            target_dict_bytes, MIN_DICT_BYTES, MAX_TOTAL_DICT_BYTES
        )));
    }

    let mut raw_slices: Vec<&[u8]> = Vec::with_capacity(samples.len());
    let mut total_sample_bytes: usize = 0;

    for (idx, sample) in samples.iter().enumerate() {
        if !sample.is_eligible() {
            return Err(MdlError::UntrustedOrTaintedSample { index: idx });
        }
        if !sample.payload.is_empty() {
            total_sample_bytes = total_sample_bytes.saturating_add(sample.payload.len());
            raw_slices.push(sample.payload);
        }
    }

    if raw_slices.len() < MIN_TRAINING_SAMPLES {
        return Err(MdlError::InsufficientSamples {
            required: MIN_TRAINING_SAMPLES,
            provided: raw_slices.len(),
        });
    }

    // libzstd's fastCover trainer requires total sample volume to exceed the dictionary
    // target meaningfully; cap effective size when training on compact corpora while
    // preserving the ~110 KB target whenever sample volume supports it.
    let effective_max = target_dict_bytes
        .min(total_sample_bytes.max(MIN_DICT_BYTES))
        .max(MIN_DICT_BYTES);

    let dict_blob = zstd::dict::from_samples(&raw_slices, effective_max).map_err(|e| {
        MdlError::DictTrainingFailed(format!(
            "zstd::dict::from_samples failed for '{tool_name}' ({} samples, {} bytes, target {}): {e}",
            raw_slices.len(),
            total_sample_bytes,
            effective_max
        ))
    })?;

    // Verify trained dictionary immediately before persisting or caching.
    let _ = validate_dict_blob(&dict_blob, DEFAULT_COMPRESSION_LEVEL)?;

    let sample_count = i64::try_from(raw_slices.len()).unwrap_or(i64::MAX);
    Ok(ToolDictRecord {
        tool_name: tool_name.to_owned(),
        dict_blob,
        sample_count,
        schema_hash,
        trained_at,
    })
}

/// Validated, pre-digested per-tool Zstd dictionary ready for zero-copy hot-path reuse.
#[derive(Clone)]
pub struct PreparedToolDict {
    record: ToolDictRecord,
    encoder: EncoderDictionary<'static>,
    dict_sha256: [u8; 32],
}

impl std::fmt::Debug for PreparedToolDict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedToolDict")
            .field("tool_name", &self.record.tool_name)
            .field("dict_bytes", &self.record.dict_blob.len())
            .field("sample_count", &self.record.sample_count)
            .field("trained_at", &self.record.trained_at)
            .finish()
    }
}

impl PreparedToolDict {
    /// Returns the underlying [`ToolDictRecord`].
    #[inline]
    pub fn record(&self) -> &ToolDictRecord {
        &self.record
    }

    /// Returns the pre-digested Zstd [`EncoderDictionary`].
    #[inline]
    pub fn encoder(&self) -> &EncoderDictionary<'static> {
        &self.encoder
    }

    /// Returns the SHA-256 digest of the serialized dictionary bytes.
    #[inline]
    pub fn dict_sha256(&self) -> [u8; 32] {
        self.dict_sha256
    }

    /// Returns the serialized dictionary size in bytes.
    #[inline]
    pub fn byte_len(&self) -> usize {
        self.record.dict_blob.len()
    }
}

/// Entry stored for a tool in [`ToolDictStore`].
#[derive(Clone, Debug)]
pub enum ToolDictEntry {
    Valid(PreparedToolDict),
    Corrupt { tool_name: String, reason: String },
}

/// Bounded in-memory store for up to [`MAX_TOOLS`] (20) per-tool Zstd dictionaries
/// capped at [`MAX_TOTAL_DICT_BYTES`] (`<= 2.5 MB`).
#[derive(Clone, Debug)]
pub struct ToolDictStore {
    entries: BTreeMap<String, ToolDictEntry>,
    total_bytes: usize,
    compression_level: i32,
}

impl Default for ToolDictStore {
    fn default() -> Self {
        Self::new(DEFAULT_COMPRESSION_LEVEL)
    }
}

impl ToolDictStore {
    /// Creates an empty store configured for `compression_level`.
    pub fn new(compression_level: i32) -> Self {
        Self {
            entries: BTreeMap::new(),
            total_bytes: 0,
            compression_level,
        }
    }

    /// Configured compression level for prepared dictionaries.
    #[inline]
    pub fn compression_level(&self) -> i32 {
        self.compression_level
    }

    /// Number of tools currently tracked in the store (including corrupt markers).
    #[inline]
    pub fn tool_count(&self) -> usize {
        self.entries.len()
    }

    /// Total serialized bytes across all valid dictionaries in the store.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Validates and inserts (or replaces) a tool dictionary while enforcing store caps.
    ///
    /// On error (corrupt dictionary or store cap exceeded), leaves the store unmodified.
    pub fn insert_record(&mut self, record: ToolDictRecord) -> Result<(), MdlError> {
        if record.tool_name.trim().is_empty() {
            return Err(MdlError::InvalidInput(
                "tool_name must not be empty".to_owned(),
            ));
        }

        let is_existing = self.entries.contains_key(&record.tool_name);
        if !is_existing && self.entries.len() >= MAX_TOOLS {
            return Err(MdlError::StoreToolCapExceeded {
                max_tools: MAX_TOOLS,
                tool_name: record.tool_name,
            });
        }

        let existing_bytes = self
            .entries
            .get(&record.tool_name)
            .map(entry_byte_len)
            .unwrap_or(0);
        let new_bytes = record.dict_blob.len();
        let projected_total = self
            .total_bytes
            .saturating_sub(existing_bytes)
            .saturating_add(new_bytes);
        if projected_total > MAX_TOTAL_DICT_BYTES {
            return Err(MdlError::StoreByteCapExceeded {
                projected_bytes: projected_total,
                max_bytes: MAX_TOTAL_DICT_BYTES,
            });
        }

        let encoder = validate_dict_blob(&record.dict_blob, self.compression_level)?;
        let dict_sha256: [u8; 32] = Sha256::digest(&record.dict_blob).into();
        let key = record.tool_name.clone();
        let prepared = PreparedToolDict {
            record,
            encoder,
            dict_sha256,
        };

        self.entries.insert(key, ToolDictEntry::Valid(prepared));
        self.total_bytes = projected_total;
        Ok(())
    }

    /// Validates and inserts `record`; if the dictionary blob itself is corrupt, records a
    /// [`ToolDictEntry::Corrupt`] marker for that tool so scoring fails closed with `Ask`,
    /// and returns the validation error.
    pub fn insert_record_or_mark_corrupt(
        &mut self,
        record: ToolDictRecord,
    ) -> Result<(), MdlError> {
        let tool_name = record.tool_name.clone();
        match self.insert_record(record) {
            Ok(()) => Ok(()),
            Err(err @ MdlError::CorruptDictionary { .. }) => {
                if !tool_name.trim().is_empty()
                    && (self.entries.contains_key(&tool_name) || self.entries.len() < MAX_TOOLS)
                {
                    self.mark_corrupt(tool_name, err.to_string());
                }
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Explicitly marks `tool_name` as having a corrupted dictionary (forces fail-closed `Ask`).
    pub fn mark_corrupt(&mut self, tool_name: impl Into<String>, reason: impl Into<String>) {
        let name = tool_name.into();
        if let Some(prev) = self.entries.get(&name) {
            self.total_bytes = self.total_bytes.saturating_sub(entry_byte_len(prev));
        }
        self.entries.insert(
            name.clone(),
            ToolDictEntry::Corrupt {
                tool_name: name,
                reason: reason.into(),
            },
        );
    }

    /// Looks up the dictionary entry for `tool_name`.
    #[inline]
    pub fn get(&self, tool_name: &str) -> Option<&ToolDictEntry> {
        self.entries.get(tool_name)
    }

    /// Removes a tool entry from the store, updating total byte accounting.
    pub fn remove(&mut self, tool_name: &str) -> bool {
        if let Some(prev) = self.entries.remove(tool_name) {
            self.total_bytes = self.total_bytes.saturating_sub(entry_byte_len(&prev));
            true
        } else {
            false
        }
    }

    /// Iterates over all entries in deterministic tool-name order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ToolDictEntry)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Persists a validated [`ToolDictRecord`] into the frozen SQLite `tool_dicts` table.
    pub async fn save_record_sqlite(
        pool: &SqlitePool,
        record: &ToolDictRecord,
    ) -> Result<(), MdlError> {
        // Validate before writing so corrupted blobs never reach durable storage.
        let _ = validate_dict_blob(&record.dict_blob, DEFAULT_COMPRESSION_LEVEL)?;
        sqlx::query(
            "INSERT INTO tool_dicts (tool_name, dict_blob, sample_count, schema_hash, trained_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(tool_name) DO UPDATE SET
                dict_blob = excluded.dict_blob,
                sample_count = excluded.sample_count,
                schema_hash = excluded.schema_hash,
                trained_at = excluded.trained_at",
        )
        .bind(&record.tool_name)
        .bind(&record.dict_blob)
        .bind(record.sample_count)
        .bind(record.schema_hash.as_slice())
        .bind(record.trained_at)
        .execute(pool)
        .await
        .map_err(|e| MdlError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Loads all tool dictionaries from the frozen SQLite `tool_dicts` table.
    ///
    /// Any persisted dictionary that fails validation is recorded as [`ToolDictEntry::Corrupt`]
    /// (never silently dropped) and its error is returned in the companion `Vec<MdlError>`.
    pub async fn load_from_sqlite(
        pool: &SqlitePool,
        compression_level: i32,
    ) -> Result<(Self, Vec<MdlError>), MdlError> {
        let rows = sqlx::query(
            "SELECT tool_name, dict_blob, sample_count, schema_hash, trained_at
             FROM tool_dicts
             ORDER BY tool_name ASC",
        )
        .fetch_all(pool)
        .await
        .map_err(|e| MdlError::Storage(e.to_string()))?;

        let mut store = Self::new(compression_level);
        let mut load_errors = Vec::new();

        for row in rows {
            let tool_name: String = row
                .try_get("tool_name")
                .map_err(|e| MdlError::Storage(e.to_string()))?;
            let dict_blob: Vec<u8> = row
                .try_get("dict_blob")
                .map_err(|e| MdlError::Storage(e.to_string()))?;
            let sample_count: i64 = row
                .try_get("sample_count")
                .map_err(|e| MdlError::Storage(e.to_string()))?;
            let schema_hash_vec: Vec<u8> = row
                .try_get("schema_hash")
                .map_err(|e| MdlError::Storage(e.to_string()))?;
            let trained_at: i64 = row
                .try_get("trained_at")
                .map_err(|e| MdlError::Storage(e.to_string()))?;

            let Ok(schema_hash): Result<[u8; 32], _> = schema_hash_vec.try_into() else {
                let err = MdlError::CorruptDictionary {
                    reason: format!("invalid schema_hash length for '{tool_name}'"),
                };
                store.mark_corrupt(tool_name, err.to_string());
                load_errors.push(err);
                continue;
            };

            let record = ToolDictRecord {
                tool_name,
                dict_blob,
                sample_count,
                schema_hash,
                trained_at,
            };
            if let Err(err) = store.insert_record_or_mark_corrupt(record) {
                load_errors.push(err);
            }
        }

        Ok((store, load_errors))
    }
}

#[inline]
fn entry_byte_len(entry: &ToolDictEntry) -> usize {
    match entry {
        ToolDictEntry::Valid(prepared) => prepared.byte_len(),
        ToolDictEntry::Corrupt { .. } => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use icy_ml_types::LOCAL_ML_SCHEMA_SQL;
    use sqlx::sqlite::SqlitePoolOptions;

    fn synthetic_samples(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| {
                format!(
                    "{{\"cmd\":\"cargo test -p icy-mod-{} -- test_{}\",\"cwd\":\"/workspace\",\"timeout_secs\":60}}",
                    i % 8,
                    i
                )
                .into_bytes()
            })
            .collect()
    }

    #[test]
    fn trains_valid_dict_and_rejects_insufficient_or_tainted() {
        let raw = synthetic_samples(120);
        let samples: Vec<TrainingSample<'_>> = raw
            .iter()
            .map(|b| TrainingSample::trusted_approved(b))
            .collect();

        // Insufficient (<100) fails cleanly
        let err = train_tool_dict(
            "shell__exec",
            [0x11; 32],
            &samples[..99],
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect_err("must reject <100 samples");
        assert!(matches!(
            err,
            MdlError::InsufficientSamples {
                required: 100,
                provided: 99
            }
        ));

        // Tainted sample fails cleanly
        let mut tainted = samples.clone();
        tainted[42].is_tainted = true;
        let err = train_tool_dict(
            "shell__exec",
            [0x11; 32],
            &tainted,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect_err("must reject tainted sample");
        assert!(matches!(
            err,
            MdlError::UntrustedOrTaintedSample { index: 42 }
        ));

        // Unapproved sample fails cleanly
        let mut unapproved = samples.clone();
        unapproved[7].is_owner_approved = false;
        let err = train_tool_dict(
            "shell__exec",
            [0x11; 32],
            &unapproved,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect_err("must reject unapproved sample");
        assert!(matches!(
            err,
            MdlError::UntrustedOrTaintedSample { index: 7 }
        ));

        // Valid training succeeds
        let record = train_tool_dict(
            "shell__exec",
            [0x11; 32],
            &samples,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect("train valid dict");
        assert_eq!(record.tool_name, "shell__exec");
        assert_eq!(record.sample_count, 120);
        assert!(record.dict_blob.len() >= MIN_DICT_BYTES);
        assert_eq!(&record.dict_blob[..4], &ZSTD_DICT_MAGIC);
    }

    #[test]
    fn rejects_corrupt_dictionaries_and_enforces_20_tool_and_byte_caps() {
        let raw = synthetic_samples(120);
        let samples: Vec<TrainingSample<'_>> = raw
            .iter()
            .map(|b| TrainingSample::trusted_approved(b))
            .collect();
        let valid_rec = train_tool_dict(
            "tool_0",
            [0x22; 32],
            &samples,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_000,
        )
        .expect("train dict");

        // Random garbage rejected
        assert!(validate_dict_blob(&vec![0xAB; 1024], DEFAULT_COMPRESSION_LEVEL).is_err());

        // Magic header + corrupted body rejected
        let mut bad_body = valid_rec.dict_blob.clone();
        for b in &mut bad_body[8..64] {
            *b ^= 0xFF;
        }
        assert!(validate_dict_blob(&bad_body, DEFAULT_COMPRESSION_LEVEL).is_err());

        // Enforce 20-tool cap
        let mut store = ToolDictStore::default();
        for i in 0..MAX_TOOLS {
            let mut rec = valid_rec.clone();
            rec.tool_name = format!("tool_{i}");
            store.insert_record(rec).expect("insert within cap");
        }
        assert_eq!(store.tool_count(), MAX_TOOLS);
        assert!(store.total_bytes() <= MAX_TOTAL_DICT_BYTES);

        let mut rec21 = valid_rec.clone();
        rec21.tool_name = "tool_overflow".to_owned();
        let err = store
            .insert_record(rec21)
            .expect_err("21st tool must fail cap");
        assert!(matches!(
            err,
            MdlError::StoreToolCapExceeded { max_tools: 20, .. }
        ));

        // Replacing an existing tool still works at capacity
        let mut replace0 = valid_rec;
        replace0.tool_name = "tool_0".to_owned();
        store
            .insert_record(replace0)
            .expect("replace existing tool");
        assert_eq!(store.tool_count(), MAX_TOOLS);
    }

    #[tokio::test]
    async fn sqlite_roundtrip_and_corrupt_row_marks_corrupt() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("open sqlite");
        sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL)
            .execute(&pool)
            .await
            .expect("apply schema");

        let raw = synthetic_samples(120);
        let samples: Vec<TrainingSample<'_>> = raw
            .iter()
            .map(|b| TrainingSample::trusted_approved(b))
            .collect();
        let valid_rec = train_tool_dict(
            "shell__exec",
            [0x33; 32],
            &samples,
            DEFAULT_TARGET_DICT_BYTES,
            1_700_000_001,
        )
        .expect("train");

        ToolDictStore::save_record_sqlite(&pool, &valid_rec)
            .await
            .expect("save valid dict");

        // Manually inject a corrupted blob row into SQLite
        sqlx::query(
            "INSERT INTO tool_dicts (tool_name, dict_blob, sample_count, schema_hash, trained_at)
             VALUES ('corrupt_tool', ?1, 100, ?2, 1700000002)",
        )
        .bind(vec![0xDEu8; 512])
        .bind([0x44u8; 32].as_slice())
        .execute(&pool)
        .await
        .expect("inject corrupt row");

        let (store, errs) = ToolDictStore::load_from_sqlite(&pool, DEFAULT_COMPRESSION_LEVEL)
            .await
            .expect("load store");
        assert_eq!(errs.len(), 1);
        assert!(matches!(
            store.get("shell__exec"),
            Some(ToolDictEntry::Valid(_))
        ));
        assert!(matches!(
            store.get("corrupt_tool"),
            Some(ToolDictEntry::Corrupt { .. })
        ));
    }
}
