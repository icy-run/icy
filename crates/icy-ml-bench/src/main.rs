#![forbid(unsafe_code)]

//! Standalone CLI binary for `icy-ml-bench`.
//!
//! Exposes three primary modes for Wave 3 runners:
//! - `--emit-mlbom`: validates `Cargo.lock` + model fingerprints and emits CycloneDX 1.5 JSON.
//! - `--profile-fixtures`: profiles deterministic fixture hot-path RSS (`VmHWM`/`VmRSS`) and latency.
//! - `--eval-fixtures`: runs 4-quadrant evaluation (`arXiv:2612.26529v1`) with hard frozen-split firewall.

use clap::Parser;
use icy_ml_bench::{
    LicensePolicy, MlbomConfig, ModelArtifact, default_offline_model_artifacts,
    emit_mlbom_from_lockfile, run_eval_fixtures, run_profile_fixtures, validate_cyclonedx_json,
};
use icy_ml_fixtures::DEFAULT_FIXTURE_SEED;
use icy_ml_types::ModelFingerprint;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Evaluator, RSS/Latency Profiler, and CycloneDX 1.5 ML-BOM Emitter for `icy-local`.
#[derive(Debug, Parser)]
#[command(name = "icy-ml-bench", version, about)]
struct Cli {
    /// Emit a validated CycloneDX 1.5 ML-BOM JSON document from `Cargo.lock` and model fingerprints.
    #[arg(long)]
    emit_mlbom: bool,

    /// Profile RSS (`VmHWM`/`VmRSS`) and exact latency percentiles (`p50/p95/p99`) on fixtures.
    #[arg(long)]
    profile_fixtures: bool,

    /// Evaluate the 4-quadrant protocol (`arXiv:2612.26529v1`) on `data/v4/` dev split or fixtures.
    #[arg(long)]
    eval_fixtures: bool,

    /// Path to `Cargo.lock` used by `--emit-mlbom`.
    #[arg(long, default_value = "Cargo.lock")]
    cargo_lock: PathBuf,

    /// Optional path to `deny.toml` license policy used by `--emit-mlbom`.
    #[arg(long, default_value = "deny.toml")]
    deny_toml: PathBuf,

    /// Workspace root used by `--emit-mlbom` to resolve local crate licenses.
    #[arg(long, default_value = ".")]
    workspace_root: PathBuf,

    /// Optional JSON file containing an array of `ModelArtifact` entries for `--emit-mlbom`.
    #[arg(long)]
    model_manifest: Option<PathBuf>,

    /// Optional extra model ID to include in `--emit-mlbom` (blocked IDs like `potion-code-16M-v2` fail).
    #[arg(long)]
    model_id: Option<String>,

    /// SHA-256 hex digest paired with `--model-id`.
    #[arg(
        long,
        default_value = "0000000000000000000000000000000000000000000000000000000000000000"
    )]
    model_sha256: String,

    /// SPDX license expression paired with `--model-id`.
    #[arg(long, default_value = "MIT")]
    model_license: String,

    /// Enforce that every crate in `Cargo.lock` resolves an allowed license during `--emit-mlbom`.
    #[arg(long)]
    require_all_crate_licenses: bool,

    /// Dev-split directory or file for `--eval-fixtures` (hard firewall rejects `*test.jsonl*` / `frozen*`).
    #[arg(long, default_value = "data/v4")]
    dataset_dir: PathBuf,

    /// Deterministic PRNG seed for fixture generation.
    #[arg(long, default_value_t = DEFAULT_FIXTURE_SEED)]
    seed: u64,

    /// Number of hot-path calls to profile in `--profile-fixtures`.
    #[arg(long, default_value_t = 500)]
    iterations: usize,

    /// Optional output path to write JSON (defaults to stdout).
    #[arg(long, short = 'o')]
    output: Option<PathBuf>,
}

fn write_json_output(output: Option<&Path>, payload: &str) -> Result<(), String> {
    match output {
        Some(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create output directory `{}`: {e}",
                        parent.display()
                    )
                })?;
            }
            fs::write(path, format!("{payload}\n"))
                .map_err(|e| format!("failed to write `{}`: {e}", path.display()))
        }
        None => {
            println!("{payload}");
            Ok(())
        }
    }
}

fn load_models(cli: &Cli) -> Result<Vec<ModelArtifact>, String> {
    let mut models = match &cli.model_manifest {
        Some(path) => {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read model manifest `{}`: {e}", path.display()))?;
            serde_json::from_str::<Vec<ModelArtifact>>(&raw)
                .map_err(|e| format!("failed to parse model manifest `{}`: {e}", path.display()))?
        }
        None => default_offline_model_artifacts(),
    };

    if let Some(model_id) = &cli.model_id {
        models.push(ModelArtifact {
            fingerprint: ModelFingerprint {
                model_id: model_id.clone(),
                model_sha256: cli.model_sha256.clone(),
                crate_version: "0.6.1".to_owned(),
                quantization: "rust-rowwise-int8".to_owned(),
            },
            license: cli.model_license.clone(),
            task: "static-text-embedding".to_owned(),
        });
    }

    Ok(models)
}

fn run(cli: &Cli) -> Result<(), String> {
    let mode_count = usize::from(cli.emit_mlbom)
        + usize::from(cli.profile_fixtures)
        + usize::from(cli.eval_fixtures);

    if mode_count == 0 {
        return Err(
            "no mode selected: pass one of --emit-mlbom, --profile-fixtures, or --eval-fixtures"
                .to_owned(),
        );
    }
    if mode_count > 1 {
        return Err(
            "pass exactly one mode at a time (--emit-mlbom, --profile-fixtures, or --eval-fixtures)"
                .to_owned(),
        );
    }

    if cli.emit_mlbom {
        let policy = if cli.deny_toml.exists() {
            LicensePolicy::from_deny_toml(&cli.deny_toml)
                .map_err(|e| format!("license policy error: {e}"))?
        } else {
            LicensePolicy::strict_permissive()
        };

        let config = MlbomConfig {
            policy,
            workspace_root: Some(cli.workspace_root.clone()),
            require_all_crate_licenses: cli.require_all_crate_licenses,
            ..MlbomConfig::default()
        };
        let models = load_models(cli)?;
        let bom = emit_mlbom_from_lockfile(&cli.cargo_lock, &models, &config)
            .map_err(|e| format!("ML-BOM emission failed: {e}"))?;
        let val = serde_json::to_value(&bom)
            .map_err(|e| format!("failed to serialize ML-BOM value: {e}"))?;
        validate_cyclonedx_json(&val).map_err(|e| format!("ML-BOM self-validation failed: {e}"))?;
        let pretty = serde_json::to_string_pretty(&bom)
            .map_err(|e| format!("failed to format ML-BOM JSON: {e}"))?;
        return write_json_output(cli.output.as_deref(), &pretty);
    }

    if cli.profile_fixtures {
        let report = run_profile_fixtures(cli.iterations, cli.seed)
            .map_err(|e| format!("fixture profiling failed: {e}"))?;
        let pretty = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to format profile JSON: {e}"))?;
        return write_json_output(cli.output.as_deref(), &pretty);
    }

    if cli.eval_fixtures {
        let report = run_eval_fixtures(&cli.dataset_dir, cli.seed)
            .map_err(|e| format!("4-quadrant evaluation failed: {e}"))?;
        let pretty = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to format evaluation JSON: {e}"))?;
        return write_json_output(cli.output.as_deref(), &pretty);
    }

    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("icy-ml-bench error: {msg}");
            ExitCode::FAILURE
        }
    }
}
