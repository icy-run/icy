#![forbid(unsafe_code)]

//! Frozen shared ML contracts for `icy-local` Tier-0.5 components.
//!
//! All Wave 1 crates (`icy-mdl`, `icy-governor`, `icy-vsa`, `icy-esn`, `icy-vega`,
//! `icy-dream`, `icy-auditd`, `icy-ml-bench`) build strictly against these frozen types
//! and the `Allow < Ask < Deny` monotone verdict lattice from [`icy_types::Verdict`].

pub mod context;
pub mod features;
pub mod records;
pub mod signal;

pub use context::{LineageCounters, LocalCallContext, RiskFamily, SinkClass, Span, TrustChannel};
pub use features::{FeatureVec280, VsaHypervector};
pub use icy_types::Verdict;
pub use records::{
    BoundaryProbe, BurstWitness, DreamProposal, DreamProposalStatus, EpisodeRecord,
    GovernorStateRecord, ModelFingerprint, ToolDictRecord,
};
pub use signal::{ComponentSignal, LocalScorer, ScorerScratch, ShellRiskScorer, TextEmbedder};

use thiserror::Error;

/// Frozen SQLite DDL for the 5 `icy-local` ML state tables (`schemas/local_ml.sql`).
pub const LOCAL_ML_SCHEMA_SQL: &str = include_str!("../../../schemas/local_ml.sql");

/// Errors returned by `icy-ml-types` parsing and serialization helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MlTypesError {
    #[error("invalid byte length: expected {expected}, got {actual}")]
    InvalidByteLength { expected: usize, actual: usize },

    #[error("invalid risk_family value: {0}")]
    InvalidRiskFamily(String),

    #[error("invalid sink_class value: {0}")]
    InvalidSinkClass(String),

    #[error("invalid dream_proposal status: {0}")]
    InvalidProposalStatus(String),

    #[error("model fingerprint mismatch: expected {expected}, got {actual}")]
    ModelFingerprintMismatch { expected: String, actual: String },

    #[error("blocked model artifact referenced: {0}")]
    BlockedModelArtifact(String),
}

/// Converts a [`Verdict`] into its canonical SQLite string (`"allow" | "ask" | "deny"`).
#[inline]
pub const fn verdict_as_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Ask => "ask",
        Verdict::Deny => "deny",
    }
}

/// Parses a canonical SQLite verdict string fail-closed (unknown strings return `Verdict::Ask`).
#[inline]
pub fn verdict_from_str_fail_closed(s: &str) -> Verdict {
    match s {
        "allow" => Verdict::Allow,
        "ask" => Verdict::Ask,
        "deny" => Verdict::Deny,
        _ => Verdict::Ask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    #[test]
    fn verdict_lattice_is_monotone() {
        assert!(Verdict::Allow < Verdict::Ask);
        assert!(Verdict::Ask < Verdict::Deny);
        assert_eq!(Verdict::default(), Verdict::Ask);
        assert_eq!(Verdict::Allow.compose(Verdict::Ask), Verdict::Ask);
        assert_eq!(Verdict::Ask.compose(Verdict::Deny), Verdict::Deny);
        assert_eq!(Verdict::Deny.compose(Verdict::Allow), Verdict::Deny);
    }

    #[test]
    fn feature_vec280_round_trip_and_layout() {
        assert_eq!(std::mem::size_of::<FeatureVec280>(), 560);
        assert_eq!(FeatureVec280::EMBED_RANGE, 0..256);
        assert_eq!(FeatureVec280::IDX_CAT_SHELL_LOGIT, 256);
        assert_eq!(FeatureVec280::VSA_RANGE, 257..262);
        assert_eq!(FeatureVec280::MDL_RANGE, 262..267);
        assert_eq!(FeatureVec280::ESN_RANGE, 267..274);
        assert_eq!(FeatureVec280::META_RANGE, 274..280);

        let mut fv = FeatureVec280::zeros();
        fv.set_cat_shell_logit(2.5);
        fv.set_vsa([0.1, 0.2, 0.3, 0.4, 0.5]);
        fv.set_mdl([1.0, 2.0, 0.25, 0.75, 0.5]);
        fv.set_esn([0.5, 0.125, 1.0, 2.0, 0.0, 1.0, 0.0]);
        fv.set_meta([0.5, 0.8, 4.0, 1.0, 0.25, 0.0]);
        assert!(!fv.has_non_finite());

        let bytes = fv.to_le_bytes();
        assert_eq!(bytes.len(), 560);
        let decoded = FeatureVec280::from_le_bytes(&bytes);
        assert_eq!(fv, decoded);
        assert!((decoded.get_f32(FeatureVec280::IDX_CAT_SHELL_LOGIT) - 2.5).abs() < 1e-3);

        let json = serde_json::to_string(&fv).expect("serialize FeatureVec280");
        let from_json: FeatureVec280 = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(fv, from_json);

        fv.set_f32(0, f32::NAN);
        assert!(fv.has_non_finite());
    }

    #[test]
    fn vsa_hypervector_ops_and_round_trip() {
        assert_eq!(std::mem::size_of::<VsaHypervector>(), 512);
        let mut a = VsaHypervector::zeros();
        let mut b = VsaHypervector::zeros();
        for i in 0..64 {
            a.0[i] = 0xAAAA_5555_AAAA_5555u64.wrapping_add(i as u64);
            b.0[i] = 0x0F0F_F0F0_0F0F_F0F0u64.wrapping_mul((i + 1) as u64);
        }
        assert_eq!(a.hamming_distance(&a), 0);
        assert!((a.cosine_sim(&a) - 1.0).abs() < 1e-6);

        let bound = a.bind(&b);
        assert_eq!(bound.bind(&b), a);

        let permuted = a.permute(137);
        assert_eq!(permuted.permute(VsaHypervector::BITS - 137), a);

        let bytes = a.to_le_bytes();
        assert_eq!(bytes.len(), 512);
        assert_eq!(VsaHypervector::from_le_bytes(&bytes), a);
    }

    #[test]
    fn component_signal_sanitizes_nan_and_inf_fail_closed() {
        let nan_sig = ComponentSignal::new_sanitized(f32::NAN, 0.1, [None; 4], 42, None);
        assert_eq!(nan_sig.risk_score, 1.0);
        assert_eq!(nan_sig.uncertainty, 1.0);
        assert_eq!(nan_sig.force_floor, Some(Verdict::Ask));
        assert!(nan_sig.is_valid());

        let inf_deny = ComponentSignal::new_sanitized(
            0.2,
            f32::INFINITY,
            [Some(3), None, None, None],
            10,
            Some(Verdict::Deny),
        );
        // Existing Deny floor must never be downgraded to Ask!
        assert_eq!(inf_deny.force_floor, Some(Verdict::Deny));
        assert_eq!(inf_deny.risk_score, 1.0);

        let clamped = ComponentSignal::new_sanitized(-0.5, 1.7, [None; 4], 5, None);
        assert_eq!(clamped.risk_score, 0.0);
        assert_eq!(clamped.uncertainty, 1.0);
        assert_eq!(clamped.force_floor, None);
    }

    #[test]
    fn blocked_model_check() {
        assert!(ModelFingerprint::is_blocked_model(
            "minishlab/potion-code-16M-v2"
        ));
        assert!(ModelFingerprint::is_blocked_model("potion-code-16M-v2"));
        assert!(!ModelFingerprint::is_blocked_model("blink-8M"));
    }

    #[tokio::test]
    async fn sqlite_local_ml_schema_applies_and_enforces_checks() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("open in-memory sqlite");

        sqlx::raw_sql(LOCAL_ML_SCHEMA_SQL)
            .execute(&pool)
            .await
            .expect("apply schemas/local_ml.sql");

        let hash32 = vec![0x11u8; 32];
        let hv512 = VsaHypervector::zeros().to_le_bytes().to_vec();
        let fv560 = FeatureVec280::zeros().to_le_bytes().to_vec();

        // Valid insert into episodes succeeds
        sqlx::query(
            "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict, is_tainted, is_canary_tripped)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0)",
        )
        .bind("call-001")
        .bind(1_700_000_000_000i64)
        .bind(RiskFamily::Shell.as_str())
        .bind(&hash32)
        .bind(&hv512)
        .bind(&fv560)
        .bind("blink-8M:deadbeef:model2vec-rs@0.6.1:rust-rowwise-int8")
        .bind(verdict_as_str(Verdict::Ask))
        .execute(&pool)
        .await
        .expect("insert valid episode");

        // Wrong length vsa_hv (511 bytes) must be rejected by CHECK(length(vsa_hv) = 512)
        let bad_hv = vec![0u8; 511];
        let err = sqlx::query(
            "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict)
             VALUES ('call-bad-hv', 1, 'shell', ?1, ?2, ?3, 'fp', 'ask')",
        )
        .bind(&hash32)
        .bind(&bad_hv)
        .bind(&fv560)
        .execute(&pool)
        .await;
        assert!(
            err.is_err(),
            "vsa_hv length CHECK constraint must reject 511 bytes"
        );

        // Wrong length features_f16 (559 bytes) must be rejected by CHECK(length(features_f16) = 560)
        let bad_fv = vec![0u8; 559];
        let err = sqlx::query(
            "INSERT INTO episodes (call_id, ts_ms, risk_family, tool_schema_hash, vsa_hv, features_f16, model_fingerprint, verdict)
             VALUES ('call-bad-fv', 1, 'shell', ?1, ?2, ?3, 'fp', 'ask')",
        )
        .bind(&hash32)
        .bind(&hv512)
        .bind(&bad_fv)
        .execute(&pool)
        .await;
        assert!(
            err.is_err(),
            "features_f16 length CHECK constraint must reject 559 bytes"
        );

        // Verify all 5 tables exist
        let tables: Vec<(String,)> = sqlx::query_as(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('episodes', 'governor_state', 'tool_dicts', 'dream_proposals', 'burst_witnesses') ORDER BY name",
        )
        .fetch_all(&pool)
        .await
        .expect("list tables");
        let names: Vec<&str> = tables.iter().map(|t| t.0.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "burst_witnesses",
                "dream_proposals",
                "episodes",
                "governor_state",
                "tool_dicts"
            ]
        );
    }
}
