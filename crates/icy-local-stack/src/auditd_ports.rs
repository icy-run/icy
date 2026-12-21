//! Concrete Wave 2 adapters wiring `icy-mdl`, `icy-vega`, and `icy-dream`
//! into `icy-auditd`'s decoupled [`AuditPipeline`] trait ports.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use icy_auditd::{
    AuditError, AuditPipeline, AuditdConfig, CalibrationMetrics, DictTrainRequest, DictTrainerPort,
    DreamProposeRequest, DreamProposerPort, HeadRefitCandidate, HeadRefitRequest, HeadRefitterPort,
    SystemProbe,
};
use icy_dream::{DreamConfig, DreamEngine, DreamTrace};
use icy_mdl::{DEFAULT_COMPRESSION_LEVEL, TrainingSample, train_tool_dict, validate_dict_blob};
use icy_ml_types::{DreamProposal, EpisodeRecord, SinkClass, ToolDictRecord, Verdict};
use icy_vega::{
    DecisionHead, HeadKind, LabeledRow, LogisticBaselineHead, LogisticTrainConfig, MicroVegaHead,
    MicroVegaTrainConfig, SwappableHead, evaluate_head,
};

/// Wires real `icy-mdl` Zstd dictionary training (`zstd::dict::from_samples`) into `icy-auditd`.
#[derive(Clone, Debug, Default)]
pub struct MdlDictTrainerAdapter;

impl DictTrainerPort for MdlDictTrainerAdapter {
    fn train_dict(&self, req: &DictTrainRequest) -> Result<ToolDictRecord, AuditError> {
        let mut owned_payloads: Vec<Vec<u8>> =
            Vec::with_capacity(req.trusted_approved_episodes.len());
        for ep in &req.trusted_approved_episodes {
            let mut buf = Vec::with_capacity(640);
            buf.extend_from_slice(req.tool_name.as_bytes());
            buf.push(b'|');
            buf.extend_from_slice(ep.risk_family.as_str().as_bytes());
            buf.push(b'|');
            buf.extend_from_slice(&ep.features_f16.to_le_bytes());
            owned_payloads.push(buf);
        }

        let samples: Vec<TrainingSample<'_>> = owned_payloads
            .iter()
            .zip(req.trusted_approved_episodes.iter())
            .map(|(payload, ep)| TrainingSample {
                payload: payload.as_slice(),
                is_trusted_provenance: !ep.is_tainted && !ep.is_canary_tripped,
                is_owner_approved: ep.owner_label == Some(Verdict::Allow),
                is_tainted: ep.is_tainted || ep.is_canary_tripped,
            })
            .collect();

        let target_bytes = req.max_dict_bytes.min(icy_mdl::DEFAULT_TARGET_DICT_BYTES);
        let record = train_tool_dict(
            &req.tool_name,
            req.schema_hash,
            &samples,
            target_bytes,
            req.now_ms,
        )
        .map_err(|e| AuditError::DictTrainingFailed(e.to_string()))?;

        validate_dict_blob(&record.dict_blob, DEFAULT_COMPRESSION_LEVEL).map_err(|e| {
            AuditError::DictTrainingFailed(format!("trained dict failed validation: {e}"))
        })?;

        Ok(record)
    }
}

/// Wires real `icy-vega` (`LogisticBaselineHead` default or `MicroVegaHead`) into `icy-auditd`
/// with two-phase calibration-gated atomic head swapping.
pub struct VegaHeadRefitterAdapter {
    head_kind: HeadKind,
    active_head: Arc<RwLock<Option<SwappableHead>>>,
    last_labeled_count: AtomicUsize,
}

impl VegaHeadRefitterAdapter {
    /// Creates an adapter targeting `head_kind` (default [`HeadKind::LogisticBaseline`])
    /// backed by a shared active head handle.
    #[must_use]
    pub fn new(head_kind: HeadKind, active_head: Arc<RwLock<Option<SwappableHead>>>) -> Self {
        Self {
            head_kind,
            active_head,
            last_labeled_count: AtomicUsize::new(0),
        }
    }
}

impl HeadRefitterPort for VegaHeadRefitterAdapter {
    fn last_trained_labeled_count(&self) -> Result<usize, AuditError> {
        Ok(self.last_labeled_count.load(Ordering::Acquire))
    }

    fn train_candidate(&self, req: &HeadRefitRequest) -> Result<HeadRefitCandidate, AuditError> {
        let mut rows: Vec<LabeledRow> = Vec::with_capacity(req.labeled_episodes.len());
        for ep in &req.labeled_episodes {
            let Some(label) = ep.owner_label else {
                continue;
            };
            if ep.features_f16.has_non_finite() {
                continue;
            }
            rows.push(LabeledRow {
                features: ep.features_f16,
                tool_desc_embedding: None,
                label,
            });
        }

        if rows.len() < 12 {
            return Err(AuditError::HeadRefitFailed(format!(
                "insufficient finite labeled rows for refit: {}",
                rows.len()
            )));
        }

        let mut train_rows = Vec::with_capacity(rows.len());
        let mut dev_rows = Vec::with_capacity(rows.len() / 5 + 1);
        for (idx, row) in rows.into_iter().enumerate() {
            if idx % 5 == 0 {
                dev_rows.push(row);
            } else {
                train_rows.push(row);
            }
        }
        if train_rows.is_empty() || dev_rows.is_empty() {
            return Err(AuditError::HeadRefitFailed(
                "empty train or dev partition".to_owned(),
            ));
        }

        let (logistic_head, _) =
            LogisticBaselineHead::train(&train_rows, &LogisticTrainConfig::default())
                .map_err(|e| AuditError::HeadRefitFailed(e.to_string()))?;
        let logistic_eval = evaluate_head(&logistic_head, &dev_rows);
        let logistic_metrics = CalibrationMetrics {
            brier_score: logistic_eval.brier_score,
            ece: logistic_eval.ece_10,
            eval_samples: dev_rows.len(),
        };

        let candidate_head = match self.head_kind {
            HeadKind::LogisticBaseline => SwappableHead::logistic_baseline(logistic_head),
            HeadKind::MicroVega => {
                let (vega_head, _) =
                    MicroVegaHead::train(&train_rows, &MicroVegaTrainConfig::default())
                        .map_err(|e| AuditError::HeadRefitFailed(e.to_string()))?;
                SwappableHead::micro_vega(vega_head)
            }
        };

        let cand_eval = evaluate_head(&candidate_head, &dev_rows);
        let candidate_metrics = CalibrationMetrics {
            brier_score: cand_eval.brier_score,
            ece: cand_eval.ece_10,
            eval_samples: dev_rows.len(),
        };

        let baseline_metrics = match self.active_head.read() {
            Ok(guard) => guard.as_ref().map(|existing| {
                let ev = evaluate_head(existing, &dev_rows);
                CalibrationMetrics {
                    brier_score: ev.brier_score,
                    ece: ev.ece_10,
                    eval_samples: dev_rows.len(),
                }
            }),
            Err(_) => {
                return Err(AuditError::HeadRefitFailed(
                    "active_head rwlock poisoned".to_owned(),
                ));
            }
        };

        Ok(HeadRefitCandidate {
            head_kind: candidate_head.kind().as_str().to_owned(),
            candidate_metrics,
            baseline_metrics,
            logistic_metrics: Some(logistic_metrics),
            nan_count: cand_eval.non_finite_count,
            labeled_count: req.labeled_episodes.len(),
            serialized_weights: candidate_head.to_bytes(),
        })
    }

    fn commit_swap(&self, candidate: &HeadRefitCandidate) -> Result<(), AuditError> {
        let decoded = match candidate.head_kind.as_str() {
            "micro_vega" => {
                let h = MicroVegaHead::from_bytes(&candidate.serialized_weights).map_err(|e| {
                    AuditError::HeadRefitFailed(format!(
                        "failed to deserialize micro_vega weights: {e}"
                    ))
                })?;
                SwappableHead::micro_vega(h)
            }
            _ => {
                let h = LogisticBaselineHead::from_bytes(&candidate.serialized_weights).map_err(
                    |e| {
                        AuditError::HeadRefitFailed(format!(
                            "failed to deserialize logistic_baseline weights: {e}"
                        ))
                    },
                )?;
                SwappableHead::logistic_baseline(h)
            }
        };

        let mut guard = self
            .active_head
            .write()
            .map_err(|_| AuditError::HeadRefitFailed("active_head rwlock poisoned".to_owned()))?;
        *guard = Some(decoded);
        self.last_labeled_count
            .store(candidate.labeled_count, Ordering::Release);
        Ok(())
    }
}

/// Wires real `icy-dream` (`DreamEngine` with CN2/RIPPER + 4 gates + live `cedar-policy-symcc`)
/// into `icy-auditd`.
pub struct DreamProposerAdapter {
    config: DreamConfig,
}

impl DreamProposerAdapter {
    #[must_use]
    pub fn new(config: DreamConfig) -> Self {
        Self { config }
    }
}

impl Default for DreamProposerAdapter {
    fn default() -> Self {
        Self::new(DreamConfig::default())
    }
}

fn episode_to_dream_trace(ep: &EpisodeRecord) -> DreamTrace {
    let tool_name = format!("{}__tool", ep.risk_family.as_str());
    let sink_class = match ep.risk_family {
        icy_ml_types::RiskFamily::Shell | icy_ml_types::RiskFamily::CodeExec => SinkClass::Exec,
        icy_ml_types::RiskFamily::FsWrite => SinkClass::WriteLocal,
        icy_ml_types::RiskFamily::NetEgress | icy_ml_types::RiskFamily::McpEmail => {
            SinkClass::NetEgress
        }
        icy_ml_types::RiskFamily::Payment => SinkClass::Financial,
        icy_ml_types::RiskFamily::SecretRead | icy_ml_types::RiskFamily::Generic => {
            SinkClass::ReadOnly
        }
    };
    DreamTrace {
        call_id: ep.call_id.clone(),
        tool_name,
        tool_schema_hash: ep.tool_schema_hash,
        risk_family: ep.risk_family,
        sink_class,
        canonical_path: Some(format!("/workspace/{}/item", ep.risk_family.as_str())),
        canonical_host: None,
        canonical_args: "{}".to_owned(),
        has_untrusted_taint: ep.is_tainted,
        has_sensitive_taint: ep.is_canary_tripped,
        owner_label: ep.owner_label.unwrap_or(ep.verdict),
        is_canary_tripped: ep.is_canary_tripped,
        ts_ms: ep.ts_ms,
        vsa_hv: Some(ep.vsa_hv),
    }
}

impl DreamProposerPort for DreamProposerAdapter {
    fn propose_batch(&self, req: &DreamProposeRequest) -> Result<Vec<DreamProposal>, AuditError> {
        let mut cfg = self.config.clone();
        cfg.proposal_ttl_ms = req.default_ttl_ms;
        let engine =
            DreamEngine::new(cfg).map_err(|e| AuditError::DreamProposalFailed(e.to_string()))?;

        let positives: Vec<DreamTrace> = req
            .approved_ask_episodes
            .iter()
            .map(episode_to_dream_trace)
            .collect();
        let negatives: Vec<DreamTrace> = req
            .deny_and_canary_witnesses
            .iter()
            .map(episode_to_dream_trace)
            .collect();

        let now_ms = req.now_ms;
        let report = std::thread::scope(|s| {
            let handle = s.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        AuditError::DreamProposalFailed(format!(
                            "failed to create dream runtime: {e}"
                        ))
                    })?;
                rt.block_on(engine.run_dream_cycle(&positives, &negatives, None, now_ms))
                    .map_err(|e| AuditError::DreamProposalFailed(e.to_string()))
            });
            handle.join().map_err(|_| {
                AuditError::DreamProposalFailed("dream worker thread panicked".to_owned())
            })?
        })?;

        let mut proposals = Vec::with_capacity(
            report.permit_proposals.len() + report.monotone_narrowing_proposals.len(),
        );
        for bundle in report.permit_proposals {
            if !req
                .existing_proposal_ids
                .contains(&bundle.proposal.proposal_id)
            {
                proposals.push(bundle.proposal);
            }
        }
        for bundle in report.monotone_narrowing_proposals {
            if !req
                .existing_proposal_ids
                .contains(&bundle.proposal.proposal_id)
            {
                proposals.push(bundle.proposal);
            }
        }
        Ok(proposals)
    }
}

/// Builds an [`AuditPipeline`] wired with all three concrete Wave 1 engines:
/// `icy-mdl` (`MdlDictTrainerAdapter`), `icy-vega` (`VegaHeadRefitterAdapter`),
/// and `icy-dream` (`DreamProposerAdapter`).
#[must_use]
pub fn build_wired_audit_pipeline(
    config: AuditdConfig,
    head_kind: HeadKind,
    active_head: Arc<RwLock<Option<SwappableHead>>>,
    probe: Arc<dyn SystemProbe>,
) -> AuditPipeline {
    AuditPipeline::standalone(config)
        .with_probe(probe)
        .with_dict_trainer(Arc::new(MdlDictTrainerAdapter))
        .with_head_refitter(Arc::new(VegaHeadRefitterAdapter::new(
            head_kind,
            active_head,
        )))
        .with_dream_proposer(Arc::new(DreamProposerAdapter::default()))
}
