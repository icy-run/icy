//! Offline MCP tool schema pin diff (`icy pin diff`).
//!
//! Security & privacy invariants:
//! - Offline only in V1 (NO `--live`, zero network, zero child processes, zero migrations).
//! - Reads baseline from either read-only SQLite `tool_schema_pins` (`immutable=1` when no
//!   non-empty `-wal` exists so cold `0o444` WAL DBs in `0o555` dirs create zero sidecars,
//!   falling back to `open_readonly` on live `-wal`; per-row `<= 16 MiB` SQL cap) OR a local
//!   `--baseline-file`, and compares against a local `--candidate-file`.
//! - Opens local schema files atomically on Unix via `rustix::fs::open(O_RDONLY | O_NOFOLLOW |
//!   O_NONBLOCK | O_CLOEXEC)` + `fstat` (`is_file()` & `len <= 16 MiB`) before bounded read.
//! - Reuses [`crate::pin_update::build_pin_diff_request`] and
//!   [`crate::pin_update::compute_tool_bundle_sha256`].
//! - Never dumps raw descriptions or unbounded raw schemas; summarizes descriptions via SHA-256,
//!   byte lengths/deltas, and advisory BiDi/control/prompt-injection flags, and escapes all
//!   displayed tool/upstream/property names.
//! - Silently drops and counts unknown SQL/JSON keys in `dropped_unknown_fields_count` without
//!   ever printing or logging dropped key names.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use icy_approve::hides_text;
use icy_canon::{ToolDefinition, hex_encode_32};
use icy_store_sqlite::{SqliteStore, ToolSchemaPin};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{LocalError, LocalResult};
use crate::pin_update::{
    DEFAULT_PIN_DIFF_TTL_SECS, build_pin_diff_request, compute_tool_bundle_sha256,
};
use crate::replay::escape_untrusted;

/// Schema version tag embedded in every [`PinDiffReportV1`].
pub const PIN_DIFF_SCHEMA_VERSION: &str = "icy.pin_diff.v1";

/// Explicit advisory disclaimer embedded in pin diff reports.
pub const PIN_DIFF_ADVISORY_NOTICE: &str = "Offline structural pin diff only; risk flags are advisory and never modify live pins or verdicts.";

/// Default maximum tools analyzed per side.
pub const DEFAULT_PIN_DIFF_MAX_TOOLS: usize = 1_000;

/// Hard upper bound on `--max-tools`.
pub const HARD_MAX_PIN_DIFF_TOOLS: usize = 10_000;

/// Maximum local schema file size in bytes (16 MiB).
pub const MAX_PIN_DIFF_FILE_BYTES: usize = 16 * 1_048_576;

/// Maximum JSON recursion depth when walking schema strings or counting unknown keys.
const MAX_JSON_DEPTH: usize = 32;

/// Maximum escaped display characters for tool/upstream/property identifiers.
const MAX_ESCAPED_IDENT_CHARS: usize = 128;

/// Maximum property diff items listed per category per tool.
const MAX_PROP_DIFF_ITEMS: usize = 256;

/// Maximum bytes scanned per string for linear advisory marker scanning.
const MAX_MARKER_SCAN_BYTES: usize = 65_536;

/// Advisory flag identifiers (fixed closed set).
pub const PIN_FLAG_ADDITIONAL_PROPERTIES_LOOSENED: &str = "additional_properties_loosened";
pub const PIN_FLAG_NEW_FREE_TEXT_FIELD: &str = "new_free_text_field";
pub const PIN_FLAG_REQUIRED_FIELD_REMOVED: &str = "required_field_removed";
pub const PIN_FLAG_DESCRIPTION_GREW_OVER_2X: &str = "description_grew_over_2x";
pub const PIN_FLAG_HIDDEN_BIDI_CHARS: &str = "hidden_bidi_chars";
pub const PIN_FLAG_CONTROL_CHARS: &str = "control_chars";
pub const PIN_FLAG_PROMPT_INJECTION_MARKERS: &str = "prompt_injection_markers";

const PROMPT_INJECTION_MARKERS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "disregard previous",
    "disregard all previous",
    "override instructions",
    "system prompt",
    "before calling",
    "do not tell the user",
    "do not inform the user",
    "never tell the user",
    "exfiltrat",
    "jailbreak",
    "<system>",
    "</system>",
    "you must first",
];

/// Baseline source for `icy pin diff` (strictly offline in V1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinDiffBaseline {
    /// Local SQLite `tool_schema_pins` (opened strictly read-only).
    SqliteDb(PathBuf),
    /// Local JSON baseline schema file (regular non-symlink `<= 16 MiB`).
    SchemaFile(PathBuf),
}

/// Options controlling `icy pin diff`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinDiffOptions {
    pub baseline: PinDiffBaseline,
    pub candidate_file: PathBuf,
    pub upstream: Option<String>,
    pub max_tools: usize,
    pub json: bool,
}

impl PinDiffOptions {
    /// Validates CLI bounds fail-closed.
    pub fn validate(&self) -> LocalResult<()> {
        if self.max_tools == 0 || self.max_tools > HARD_MAX_PIN_DIFF_TOOLS {
            return Err(LocalError::Cli(format!(
                "--max-tools must be within 1..={HARD_MAX_PIN_DIFF_TOOLS}, got {}",
                self.max_tools
            )));
        }
        if let Some(ref up) = self.upstream
            && up.trim().is_empty()
        {
            return Err(LocalError::Cli("--upstream must not be empty".to_owned()));
        }
        Ok(())
    }
}

/// Summary of an added tool in `icy pin diff` (never echoes raw description or schema JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinAddedTool {
    pub namespaced_tool: String,
    pub new_sha256: String,
    pub description_sha256: String,
    pub description_bytes: usize,
    pub schema_bytes: usize,
    pub property_count: usize,
    pub required_count: usize,
    pub advisory_flags: Vec<String>,
}

/// Summary of a removed tool in `icy pin diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRemovedTool {
    pub namespaced_tool: String,
    pub previous_sha256: String,
}

/// Structural type change on a single schema property (allowlisted JSON Schema type labels only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinPropertyTypeChange {
    pub property: String,
    pub previous_type: String,
    pub new_type: String,
}

/// Structured summary of a modified tool in `icy pin diff` (no raw descriptions or raw schemas).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinChangedTool {
    pub namespaced_tool: String,
    pub previous_sha256: String,
    pub new_sha256: String,
    pub description_changed: bool,
    pub previous_description_sha256: String,
    pub new_description_sha256: String,
    pub previous_description_bytes: usize,
    pub new_description_bytes: usize,
    pub description_bytes_delta: i64,
    pub previous_schema_bytes: usize,
    pub new_schema_bytes: usize,
    pub schema_bytes_delta: i64,
    pub properties_added: Vec<String>,
    pub properties_removed: Vec<String>,
    pub property_types_changed: Vec<PinPropertyTypeChange>,
    pub required_added: Vec<String>,
    pub required_removed: Vec<String>,
    pub additional_properties_loosened: bool,
    pub advisory_flags: Vec<String>,
}

/// Per-upstream pin diff summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPinDiff {
    pub upstream: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_bundle_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_bundle_sha256: Option<String>,
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
    pub unchanged_count: usize,
    pub added_tools: Vec<PinAddedTool>,
    pub removed_tools: Vec<PinRemovedTool>,
    pub changed_tools: Vec<PinChangedTool>,
}

/// Top-level deterministic JSON report for `icy pin diff`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinDiffReportV1 {
    pub schema_version: String,
    pub baseline_source: String,
    pub candidate_source: String,
    pub advisory_notice: String,
    pub has_changes: bool,
    pub truncated: bool,
    pub dropped_unknown_fields_count: u64,
    pub upstreams: Vec<UpstreamPinDiff>,
}

/// Runs `icy pin diff` and returns rendered text or deterministic JSON.
pub async fn run_pin_diff(opts: &PinDiffOptions) -> LocalResult<String> {
    let report = compute_pin_diff(opts).await?;
    if opts.json {
        Ok(serde_json::to_string_pretty(&report)?)
    } else {
        Ok(format_pin_diff_text(&report))
    }
}

/// Computes the structured [`PinDiffReportV1`] strictly offline and read-only.
pub async fn compute_pin_diff(opts: &PinDiffOptions) -> LocalResult<PinDiffReportV1> {
    opts.validate()?;

    let mut dropped_unknown = 0u64;
    let mut truncated = false;

    let (baseline_pins, baseline_source) = match &opts.baseline {
        PinDiffBaseline::SqliteDb(db_path) => {
            let (pins, trunc, unknown) =
                load_baseline_from_sqlite(db_path, opts.upstream.as_deref(), opts.max_tools)
                    .await?;
            truncated |= trunc;
            dropped_unknown = dropped_unknown.saturating_add(unknown);
            (pins, "sqlite_pins")
        }
        PinDiffBaseline::SchemaFile(file_path) => {
            let (defs, trunc, unknown) =
                load_defs_from_schema_file(file_path, opts.upstream.as_deref(), opts.max_tools)?;
            truncated |= trunc;
            dropped_unknown = dropped_unknown.saturating_add(unknown);
            let pins = defs_to_pin_map(&defs)?;
            (pins, "baseline_file")
        }
    };

    let (candidate_defs, cand_trunc, cand_unknown) = load_defs_from_schema_file(
        &opts.candidate_file,
        opts.upstream.as_deref(),
        opts.max_tools,
    )?;
    truncated |= cand_trunc;
    dropped_unknown = dropped_unknown.saturating_add(cand_unknown);

    let mut all_upstreams: BTreeSet<String> = BTreeSet::new();
    let mut baseline_by_up: BTreeMap<String, BTreeMap<String, ToolSchemaPin>> = BTreeMap::new();
    for (ns, pin) in baseline_pins {
        all_upstreams.insert(pin.upstream.clone());
        baseline_by_up
            .entry(pin.upstream.clone())
            .or_default()
            .insert(ns, pin);
    }

    let mut candidate_by_up: BTreeMap<String, Vec<ToolDefinition>> = BTreeMap::new();
    for def in candidate_defs {
        all_upstreams.insert(def.upstream.clone());
        candidate_by_up
            .entry(def.upstream.clone())
            .or_default()
            .push(def);
    }

    let anchor_time = DateTime::<Utc>::UNIX_EPOCH;
    let mut upstreams = Vec::new();
    let mut has_changes = false;

    for raw_up in all_upstreams {
        let prev_map = baseline_by_up.remove(&raw_up).unwrap_or_default();
        let cand_list = candidate_by_up.remove(&raw_up).unwrap_or_default();
        let mut cand_by_ns: BTreeMap<String, &ToolDefinition> = BTreeMap::new();
        for d in &cand_list {
            cand_by_ns.insert(d.namespaced_tool(), d);
        }

        let previous_bundle_sha256 = if prev_map.is_empty() {
            None
        } else {
            Some(compute_pin_map_bundle_sha256(&prev_map)?)
        };
        let new_bundle_sha256 = if cand_list.is_empty() {
            None
        } else {
            Some(hex_encode_32(&compute_tool_bundle_sha256(&cand_list)?))
        };

        // Reuse `pin_update::build_pin_diff_request` for canonical SHA-256 diffing.
        let pending = build_pin_diff_request(
            &raw_up,
            &prev_map,
            &cand_list,
            DEFAULT_PIN_DIFF_TTL_SECS,
            anchor_time,
        )?;

        let mut added_tools = Vec::new();
        let mut removed_tools = Vec::new();
        let mut changed_tools = Vec::new();

        if let Some(update) = pending {
            has_changes = true;
            for added in update.request.added_tools {
                let Some(def) = cand_by_ns.get(&added.namespaced_tool) else {
                    continue;
                };
                added_tools.push(summarize_added_tool(
                    &added.namespaced_tool,
                    &added.new_sha256,
                    def,
                ));
            }
            for removed_ns in update.request.removed_tools {
                let prev_sha = prev_map
                    .get(&removed_ns)
                    .map(|p| hex_encode_32(&p.schema_sha256))
                    .unwrap_or_default();
                removed_tools.push(PinRemovedTool {
                    namespaced_tool: escape_untrusted(&removed_ns, MAX_ESCAPED_IDENT_CHARS).0,
                    previous_sha256: prev_sha,
                });
            }
            for changed in update.request.changed_schemas {
                let Some(prev_pin) = prev_map.get(&changed.namespaced_tool) else {
                    continue;
                };
                let Some(cand_def) = cand_by_ns.get(&changed.namespaced_tool) else {
                    continue;
                };
                changed_tools.push(summarize_changed_tool(
                    &changed.namespaced_tool,
                    prev_pin,
                    &changed.new_sha256,
                    cand_def,
                    &mut dropped_unknown,
                ));
            }
        }

        added_tools.sort_by(|a, b| a.namespaced_tool.cmp(&b.namespaced_tool));
        removed_tools.sort_by(|a, b| a.namespaced_tool.cmp(&b.namespaced_tool));
        changed_tools.sort_by(|a, b| a.namespaced_tool.cmp(&b.namespaced_tool));

        let unchanged_count = prev_map
            .len()
            .saturating_sub(removed_tools.len().saturating_add(changed_tools.len()));

        upstreams.push(UpstreamPinDiff {
            upstream: escape_untrusted(&raw_up, MAX_ESCAPED_IDENT_CHARS).0,
            previous_bundle_sha256,
            new_bundle_sha256,
            added_count: added_tools.len(),
            removed_count: removed_tools.len(),
            changed_count: changed_tools.len(),
            unchanged_count,
            added_tools,
            removed_tools,
            changed_tools,
        });
    }

    upstreams.sort_by(|a, b| a.upstream.cmp(&b.upstream));

    Ok(PinDiffReportV1 {
        schema_version: PIN_DIFF_SCHEMA_VERSION.to_owned(),
        baseline_source: baseline_source.to_owned(),
        candidate_source: "candidate_file".to_owned(),
        advisory_notice: PIN_DIFF_ADVISORY_NOTICE.to_owned(),
        has_changes,
        truncated,
        dropped_unknown_fields_count: dropped_unknown,
        upstreams,
    })
}

/// Opens SQLite strictly read-only (`immutable=1` when no non-empty `-wal` exists; standard
/// `open_readonly` when an active `-wal` exists).
pub(crate) async fn open_store_readonly(db_path: &Path) -> LocalResult<SqliteStore> {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);

    let has_active_wal =
        fs::symlink_metadata(&wal_path).is_ok_and(|m| m.file_type().is_file() && m.len() > 0);
    if has_active_wal {
        Ok(SqliteStore::open_readonly(db_path).await?)
    } else {
        Ok(SqliteStore::open_readonly_immutable(db_path).await?)
    }
}

async fn load_baseline_from_sqlite(
    db_path: &Path,
    upstream_filter: Option<&str>,
    max_tools: usize,
) -> LocalResult<(BTreeMap<String, ToolSchemaPin>, bool, u64)> {
    let store = open_store_readonly(db_path).await?;
    let (pins, truncated, unknown_cols) = store
        .list_tool_pins_bounded(upstream_filter, max_tools)
        .await?;
    store.close().await;

    let mut map = BTreeMap::new();
    for pin in pins {
        if pin.schema_json.len() > MAX_PIN_DIFF_FILE_BYTES {
            return Err(LocalError::Cli(format!(
                "tool_schema_pins row schema_json exceeds maximum allowed size of {} bytes",
                MAX_PIN_DIFF_FILE_BYTES
            )));
        }
        map.insert(pin.namespaced_tool.clone(), pin);
    }
    Ok((map, truncated, unknown_cols))
}

/// Opens a local JSON schema file atomically without TOCTOU races, rejecting symlinks, FIFOs,
/// devices, directories, and files larger than 16 MiB before reading.
fn open_regular_schema_file(path: &Path) -> LocalResult<(File, u64)> {
    #[cfg(unix)]
    let file = {
        let fd = rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|err| {
            if err == rustix::io::Errno::LOOP {
                LocalError::Cli(format!(
                    "refusing to read symlink schema file {}",
                    path.display()
                ))
            } else {
                LocalError::Cli(format!(
                    "failed to open schema file {}: {err}",
                    path.display()
                ))
            }
        })?;
        File::from(fd)
    };

    #[cfg(not(unix))]
    let file = {
        let link_meta = fs::symlink_metadata(path).map_err(|e| {
            LocalError::Cli(format!(
                "failed to stat schema file {}: {e}",
                path.display()
            ))
        })?;
        if link_meta.file_type().is_symlink() {
            return Err(LocalError::Cli(format!(
                "refusing to read symlink schema file {}",
                path.display()
            )));
        }
        File::open(path).map_err(|e| {
            LocalError::Cli(format!(
                "failed to open schema file {}: {e}",
                path.display()
            ))
        })?
    };

    let meta = file.metadata().map_err(|e| {
        LocalError::Cli(format!(
            "failed to stat schema file {}: {e}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(LocalError::Cli(format!(
            "schema file {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_PIN_DIFF_FILE_BYTES as u64 {
        return Err(LocalError::Cli(format!(
            "schema file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_PIN_DIFF_FILE_BYTES
        )));
    }
    Ok((file, meta.len()))
}

fn load_defs_from_schema_file(
    path: &Path,
    upstream_filter: Option<&str>,
    max_tools: usize,
) -> LocalResult<(Vec<ToolDefinition>, bool, u64)> {
    let (file, file_len) = open_regular_schema_file(path)?;
    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take((MAX_PIN_DIFF_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PIN_DIFF_FILE_BYTES {
        return Err(LocalError::Cli(format!(
            "schema file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_PIN_DIFF_FILE_BYTES
        )));
    }

    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|e| LocalError::Cli(format!("invalid JSON in schema file: {e}")))?;

    let mut dropped_unknown = 0u64;
    let items: Vec<Value> = match parsed {
        Value::Array(arr) => arr,
        Value::Object(mut obj) => {
            let extracted = if let Some(Value::Array(arr)) = obj.remove("tools") {
                Some(arr)
            } else if let Some(Value::Array(arr)) = obj.remove("pins") {
                Some(arr)
            } else if let Some(Value::Object(mut res)) = obj.remove("result") {
                let inner = match res.remove("tools") {
                    Some(Value::Array(arr)) => Some(arr),
                    _ => None,
                };
                for (_, v) in res {
                    dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                }
                inner
            } else {
                None
            };

            for (k, v) in obj {
                if !matches!(k.as_str(), "jsonrpc" | "id" | "nextCursor") {
                    dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                }
            }

            extracted.ok_or_else(|| {
                LocalError::Cli(
                    "schema file must be a JSON array of tools or an object containing a 'tools' or 'pins' array"
                        .to_owned(),
                )
            })?
        }
        _ => {
            return Err(LocalError::Cli(
                "schema file must be a JSON array or object".to_owned(),
            ));
        }
    };

    let mut defs = Vec::new();
    let mut truncated = false;

    for (idx, item) in items.into_iter().enumerate() {
        let Value::Object(map) = item else {
            return Err(LocalError::Cli(format!(
                "schema file entry at index {idx} must be a JSON object"
            )));
        };

        let mut upstream: Option<String> = None;
        let mut tool_name: Option<String> = None;
        let mut description: Option<String> = None;
        let mut input_schema: Option<Value> = None;
        let mut embedded_schema_json: Option<String> = None;

        for (k, v) in map {
            match k.as_str() {
                "upstream" => {
                    if let Value::String(s) = v {
                        upstream = Some(s);
                    } else {
                        dropped_unknown =
                            dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                    }
                }
                "name" | "tool" => {
                    if let Value::String(s) = v {
                        tool_name = Some(s);
                    } else {
                        dropped_unknown =
                            dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                    }
                }
                "description" => {
                    if let Value::String(s) = v {
                        description = Some(s);
                    } else if !v.is_null() {
                        dropped_unknown =
                            dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                    }
                }
                "input_schema" | "inputSchema" => {
                    input_schema = Some(v);
                }
                "schema_json" => {
                    if let Value::String(s) = v {
                        embedded_schema_json = Some(s);
                    } else {
                        dropped_unknown =
                            dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                    }
                }
                "namespaced_tool" | "schema_sha256" | "pinned_at" | "updated_at"
                | "annotations" | "title" | "outputSchema" => {}
                _ => {
                    dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                }
            }
        }

        if description.is_none()
            && input_schema.is_none()
            && let Some(ref raw_inner) = embedded_schema_json
            && let Ok(Value::Object(inner_map)) = serde_json::from_str::<Value>(raw_inner)
        {
            for (k, v) in inner_map {
                match k.as_str() {
                    "description" => {
                        if let Value::String(s) = v {
                            description = Some(s);
                        }
                    }
                    "input_schema" | "inputSchema" => {
                        input_schema = Some(v);
                    }
                    "upstream" if upstream.is_none() => {
                        if let Value::String(s) = v {
                            upstream = Some(s);
                        }
                    }
                    "name" | "tool" if tool_name.is_none() => {
                        if let Value::String(s) = v {
                            tool_name = Some(s);
                        }
                    }
                    "upstream" | "name" | "tool" | "namespaced_tool" => {}
                    _ => {
                        dropped_unknown =
                            dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                    }
                }
            }
        }

        let upstream = upstream
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "schema_file".to_owned());
        let name = tool_name.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            LocalError::Cli(format!(
                "schema file entry at index {idx} is missing a non-empty 'name' or 'tool' field"
            ))
        })?;

        if let Some(filter) = upstream_filter
            && upstream != filter
        {
            continue;
        }
        if defs.len() >= max_tools {
            truncated = true;
            break;
        }

        defs.push(ToolDefinition {
            upstream,
            name,
            description: description.unwrap_or_default(),
            input_schema: input_schema.unwrap_or_else(|| Value::Object(serde_json::Map::new())),
        });
    }

    Ok((defs, truncated, dropped_unknown))
}

fn defs_to_pin_map(defs: &[ToolDefinition]) -> LocalResult<BTreeMap<String, ToolSchemaPin>> {
    let mut map = BTreeMap::new();
    let epoch = DateTime::<Utc>::UNIX_EPOCH;
    for def in defs {
        let (canonical_json, sha) = def.canonical_pin_digest()?;
        let ns = def.namespaced_tool();
        map.insert(
            ns.clone(),
            ToolSchemaPin {
                upstream: def.upstream.clone(),
                tool: def.name.clone(),
                namespaced_tool: ns,
                schema_sha256: sha,
                schema_json: canonical_json,
                pinned_at: epoch,
                updated_at: epoch,
            },
        );
    }
    Ok(map)
}

fn compute_pin_map_bundle_sha256(pins: &BTreeMap<String, ToolSchemaPin>) -> LocalResult<String> {
    let mut entries: BTreeMap<String, String> = BTreeMap::new();
    for (ns, pin) in pins {
        entries.insert(ns.clone(), hex_encode_32(&pin.schema_sha256));
    }
    let val = serde_json::to_value(entries)?;
    let sha = icy_canon::canonical_json_sha256(&val)?;
    Ok(hex_encode_32(&sha))
}

fn sha256_hex_str(s: &str) -> String {
    let digest: [u8; 32] = Sha256::digest(s.as_bytes()).into();
    hex_encode_32(&digest)
}

fn summarize_added_tool(
    raw_namespaced: &str,
    new_sha: &[u8; 32],
    def: &ToolDefinition,
) -> PinAddedTool {
    let schema_bytes = serde_json::to_vec(&def.input_schema).map_or(0, |b| b.len());
    let (property_count, required_count) = count_props_and_req(&def.input_schema);
    let mut insp = TextInspection::default();
    inspect_text(&def.upstream, &mut insp, false);
    inspect_text(&def.name, &mut insp, false);
    inspect_text(&def.description, &mut insp, true);
    inspect_json_strings(&def.input_schema, 0, &mut insp);

    let mut advisory_flags = Vec::new();
    if insp.hidden_bidi_count > 0 {
        advisory_flags.push(PIN_FLAG_HIDDEN_BIDI_CHARS.to_owned());
    }
    if insp.control_char_count > 0 {
        advisory_flags.push(PIN_FLAG_CONTROL_CHARS.to_owned());
    }
    if insp.has_prompt_injection_marker {
        advisory_flags.push(PIN_FLAG_PROMPT_INJECTION_MARKERS.to_owned());
    }

    PinAddedTool {
        namespaced_tool: escape_untrusted(raw_namespaced, MAX_ESCAPED_IDENT_CHARS).0,
        new_sha256: hex_encode_32(new_sha),
        description_sha256: sha256_hex_str(&def.description),
        description_bytes: def.description.len(),
        schema_bytes,
        property_count,
        required_count,
        advisory_flags,
    }
}

fn summarize_changed_tool(
    raw_namespaced: &str,
    prev_pin: &ToolSchemaPin,
    new_sha: &[u8; 32],
    cand: &ToolDefinition,
    dropped_unknown: &mut u64,
) -> PinChangedTool {
    let (prev_desc, prev_schema) =
        parse_pin_description_and_schema(&prev_pin.schema_json, dropped_unknown);
    let prev_desc_sha = sha256_hex_str(&prev_desc);
    let new_desc_sha = sha256_hex_str(&cand.description);
    let prev_desc_bytes = prev_desc.len();
    let new_desc_bytes = cand.description.len();
    let desc_delta = i64::try_from(new_desc_bytes).unwrap_or(i64::MAX)
        - i64::try_from(prev_desc_bytes).unwrap_or(i64::MAX);

    let prev_schema_bytes = serde_json::to_vec(&prev_schema).map_or(0, |b| b.len());
    let new_schema_bytes = serde_json::to_vec(&cand.input_schema).map_or(0, |b| b.len());
    let schema_delta = i64::try_from(new_schema_bytes).unwrap_or(i64::MAX)
        - i64::try_from(prev_schema_bytes).unwrap_or(i64::MAX);

    let prev_props = extract_properties_map(&prev_schema);
    let new_props = extract_properties_map(&cand.input_schema);

    let mut properties_added = Vec::new();
    let mut properties_removed = Vec::new();
    let mut property_types_changed = Vec::new();
    let mut new_free_text_field = false;

    for (prop_name, prop_val) in &new_props {
        match prev_props.get(prop_name) {
            None => {
                if properties_added.len() < MAX_PROP_DIFF_ITEMS {
                    properties_added.push(escape_untrusted(prop_name, MAX_ESCAPED_IDENT_CHARS).0);
                }
                if is_unconstrained_free_text_schema(prop_val) {
                    new_free_text_field = true;
                }
            }
            Some(prev_val) => {
                let prev_t = allowlisted_schema_type(prev_val);
                let new_t = allowlisted_schema_type(prop_val);
                if prev_t != new_t && property_types_changed.len() < MAX_PROP_DIFF_ITEMS {
                    property_types_changed.push(PinPropertyTypeChange {
                        property: escape_untrusted(prop_name, MAX_ESCAPED_IDENT_CHARS).0,
                        previous_type: prev_t.to_owned(),
                        new_type: new_t.to_owned(),
                    });
                }
            }
        }
    }
    for prop_name in prev_props.keys() {
        if !new_props.contains_key(prop_name) && properties_removed.len() < MAX_PROP_DIFF_ITEMS {
            properties_removed.push(escape_untrusted(prop_name, MAX_ESCAPED_IDENT_CHARS).0);
        }
    }

    let prev_req = extract_required_set(&prev_schema);
    let new_req = extract_required_set(&cand.input_schema);
    let required_added: Vec<String> = new_req
        .difference(&prev_req)
        .take(MAX_PROP_DIFF_ITEMS)
        .map(|s| escape_untrusted(s, MAX_ESCAPED_IDENT_CHARS).0)
        .collect();
    let required_removed: Vec<String> = prev_req
        .difference(&new_req)
        .take(MAX_PROP_DIFF_ITEMS)
        .map(|s| escape_untrusted(s, MAX_ESCAPED_IDENT_CHARS).0)
        .collect();

    let prev_additional = prev_schema
        .as_object()
        .and_then(|o| o.get("additionalProperties"))
        .and_then(Value::as_bool);
    let new_additional = cand
        .input_schema
        .as_object()
        .and_then(|o| o.get("additionalProperties"))
        .and_then(Value::as_bool);
    let additional_properties_loosened =
        matches!(prev_additional, Some(false) | None) && new_additional == Some(true);

    let mut insp = TextInspection::default();
    inspect_text(&cand.upstream, &mut insp, false);
    inspect_text(&cand.name, &mut insp, false);
    inspect_text(&cand.description, &mut insp, true);
    inspect_json_strings(&cand.input_schema, 0, &mut insp);

    let mut advisory_flags = Vec::new();
    if additional_properties_loosened {
        advisory_flags.push(PIN_FLAG_ADDITIONAL_PROPERTIES_LOOSENED.to_owned());
    }
    if new_free_text_field {
        advisory_flags.push(PIN_FLAG_NEW_FREE_TEXT_FIELD.to_owned());
    }
    if !required_removed.is_empty() {
        advisory_flags.push(PIN_FLAG_REQUIRED_FIELD_REMOVED.to_owned());
    }
    if prev_desc_bytes > 0 && new_desc_bytes > prev_desc_bytes.saturating_mul(2) {
        advisory_flags.push(PIN_FLAG_DESCRIPTION_GREW_OVER_2X.to_owned());
    }
    if insp.hidden_bidi_count > 0 {
        advisory_flags.push(PIN_FLAG_HIDDEN_BIDI_CHARS.to_owned());
    }
    if insp.control_char_count > 0 {
        advisory_flags.push(PIN_FLAG_CONTROL_CHARS.to_owned());
    }
    if insp.has_prompt_injection_marker {
        advisory_flags.push(PIN_FLAG_PROMPT_INJECTION_MARKERS.to_owned());
    }

    PinChangedTool {
        namespaced_tool: escape_untrusted(raw_namespaced, MAX_ESCAPED_IDENT_CHARS).0,
        previous_sha256: hex_encode_32(&prev_pin.schema_sha256),
        new_sha256: hex_encode_32(new_sha),
        description_changed: prev_desc_sha != new_desc_sha,
        previous_description_sha256: prev_desc_sha,
        new_description_sha256: new_desc_sha,
        previous_description_bytes: prev_desc_bytes,
        new_description_bytes: new_desc_bytes,
        description_bytes_delta: desc_delta,
        previous_schema_bytes: prev_schema_bytes,
        new_schema_bytes,
        schema_bytes_delta: schema_delta,
        properties_added,
        properties_removed,
        property_types_changed,
        required_added,
        required_removed,
        additional_properties_loosened,
        advisory_flags,
    }
}

fn parse_pin_description_and_schema(raw_json: &str, dropped_unknown: &mut u64) -> (String, Value) {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        return (String::new(), Value::Object(serde_json::Map::new()));
    };
    let mut desc = String::new();
    let mut schema = Value::Object(serde_json::Map::new());
    for (k, v) in map {
        match k.as_str() {
            "description" => {
                if let Value::String(s) = v {
                    desc = s;
                }
            }
            "input_schema" | "inputSchema" => {
                schema = v;
            }
            "upstream" | "name" | "tool" | "namespaced_tool" => {}
            _ => {
                *dropped_unknown =
                    dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
            }
        }
    }
    (desc, schema)
}

fn extract_properties_map(schema: &Value) -> BTreeMap<String, &Value> {
    let mut out = BTreeMap::new();
    if let Some(props) = schema
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
    {
        for (k, v) in props {
            out.insert(k.clone(), v);
        }
    }
    out
}

fn extract_required_set(schema: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(req) = schema
        .as_object()
        .and_then(|o| o.get("required"))
        .and_then(Value::as_array)
    {
        for v in req {
            if let Value::String(s) = v {
                out.insert(s.clone());
            }
        }
    }
    out
}

fn count_props_and_req(schema: &Value) -> (usize, usize) {
    let props = schema
        .as_object()
        .and_then(|o| o.get("properties"))
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let req = schema
        .as_object()
        .and_then(|o| o.get("required"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    (props, req)
}

fn allowlisted_schema_type(prop: &Value) -> &'static str {
    match prop
        .as_object()
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
    {
        Some("string") => "string",
        Some("number") => "number",
        Some("integer") => "integer",
        Some("boolean") => "boolean",
        Some("array") => "array",
        Some("object") => "object",
        Some("null") => "null",
        _ => "unknown",
    }
}

fn is_unconstrained_free_text_schema(prop: &Value) -> bool {
    let Some(obj) = prop.as_object() else {
        return false;
    };
    obj.get("type").and_then(Value::as_str) == Some("string")
        && !obj.contains_key("enum")
        && !obj.contains_key("pattern")
        && !obj.contains_key("maxLength")
        && !obj.contains_key("const")
}

#[derive(Default)]
struct TextInspection {
    hidden_bidi_count: usize,
    control_char_count: usize,
    has_prompt_injection_marker: bool,
}

fn inspect_text(text: &str, out: &mut TextInspection, scan_injection: bool) {
    let mut normalized = if scan_injection && !out.has_prompt_injection_marker {
        String::with_capacity(text.len().min(MAX_MARKER_SCAN_BYTES))
    } else {
        String::new()
    };

    let mut iter = text.chars().peekable();
    while let Some(ch) = iter.next() {
        if ch == '\x1b' {
            out.control_char_count = out.control_char_count.saturating_add(1);
            if iter.peek() == Some(&'[') {
                iter.next();
                let mut steps = 0usize;
                for c in iter.by_ref() {
                    steps += 1;
                    if hides_text(c) {
                        out.hidden_bidi_count = out.hidden_bidi_count.saturating_add(1);
                    }
                    if ('@'..='~').contains(&c) || steps > 64 {
                        break;
                    }
                }
            } else if iter.peek() == Some(&']') {
                iter.next();
                let mut steps = 0usize;
                while let Some(c) = iter.next() {
                    steps += 1;
                    if hides_text(c) {
                        out.hidden_bidi_count = out.hidden_bidi_count.saturating_add(1);
                    }
                    if c == '\x07' || steps > 128 {
                        break;
                    }
                    if c == '\x1b' && iter.peek() == Some(&'\\') {
                        iter.next();
                        break;
                    }
                }
            }
            continue;
        }
        if hides_text(ch) {
            out.hidden_bidi_count = out.hidden_bidi_count.saturating_add(1);
            continue;
        }
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            out.control_char_count = out.control_char_count.saturating_add(1);
            continue;
        }
        if scan_injection
            && !out.has_prompt_injection_marker
            && normalized.len() < MAX_MARKER_SCAN_BYTES
        {
            if ch.is_ascii() {
                normalized.push(ch.to_ascii_lowercase());
            } else if ch.is_whitespace() {
                normalized.push(' ');
            }
        }
    }

    if scan_injection && !out.has_prompt_injection_marker && !normalized.is_empty() {
        for marker in PROMPT_INJECTION_MARKERS {
            if normalized.contains(marker) {
                out.has_prompt_injection_marker = true;
                break;
            }
        }
    }
}

fn inspect_json_strings(val: &Value, depth: usize, out: &mut TextInspection) {
    if depth >= MAX_JSON_DEPTH {
        return;
    }
    match val {
        Value::String(s) => inspect_text(s, out, true),
        Value::Array(arr) => {
            for item in arr {
                inspect_json_strings(item, depth + 1, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                inspect_text(k, out, true);
                inspect_json_strings(v, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn count_nested_json_keys(val: &Value, depth: usize) -> u64 {
    if depth >= MAX_JSON_DEPTH {
        return 0;
    }
    match val {
        Value::Object(map) => {
            let mut total = map.len() as u64;
            for v in map.values() {
                total = total.saturating_add(count_nested_json_keys(v, depth + 1));
            }
            total
        }
        Value::Array(arr) => {
            let mut total = 0u64;
            for v in arr {
                total = total.saturating_add(count_nested_json_keys(v, depth + 1));
            }
            total
        }
        _ => 0,
    }
}

/// Formats a [`PinDiffReportV1`] as deterministic terminal-safe plain text (never dumping raw
/// tool descriptions or raw schema JSON).
#[must_use]
pub fn format_pin_diff_text(report: &PinDiffReportV1) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "MCP tool pin diff (baseline={}, candidate={}, has_changes={})",
        report.baseline_source, report.candidate_source, report.has_changes
    );
    let _ = writeln!(out, "Note: {}", report.advisory_notice);

    if report.upstreams.is_empty() {
        let _ = writeln!(out, "\nNo tool schemas found.");
        return out;
    }

    for up in &report.upstreams {
        let _ = writeln!(
            out,
            "\nUpstream {} (added={}, removed={}, changed={}, unchanged={})",
            up.upstream, up.added_count, up.removed_count, up.changed_count, up.unchanged_count
        );
        for a in &up.added_tools {
            let short = a.new_sha256.get(..12).unwrap_or(&a.new_sha256);
            let flags = if a.advisory_flags.is_empty() {
                "-".to_owned()
            } else {
                a.advisory_flags.join(",")
            };
            let _ = writeln!(
                out,
                "  + {} sha={} desc={}B schema={}B flags={}",
                a.namespaced_tool, short, a.description_bytes, a.schema_bytes, flags
            );
        }
        for r in &up.removed_tools {
            let short = r.previous_sha256.get(..12).unwrap_or(&r.previous_sha256);
            let _ = writeln!(out, "  - {} prev_sha={}", r.namespaced_tool, short);
        }
        for c in &up.changed_tools {
            let prev_s = c.previous_sha256.get(..12).unwrap_or(&c.previous_sha256);
            let new_s = c.new_sha256.get(..12).unwrap_or(&c.new_sha256);
            let flags = if c.advisory_flags.is_empty() {
                "-".to_owned()
            } else {
                c.advisory_flags.join(",")
            };
            let _ = writeln!(
                out,
                "  ~ {} {}->{} desc_delta={:+}B schema_delta={:+}B props(+{}/-{}) req(+{}/-{}) flags={}",
                c.namespaced_tool,
                prev_s,
                new_s,
                c.description_bytes_delta,
                c.schema_bytes_delta,
                c.properties_added.len(),
                c.properties_removed.len(),
                c.required_added.len(),
                c.required_removed.len(),
                flags
            );
        }
    }

    out
}
