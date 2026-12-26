//! Offline MCP tool description and schema size report (`icy tools size`).
//!
//! Security & privacy invariants:
//! - Offline only in V1 (no `--live`, no network calls, no child processes).
//! - Reads either `tool_schema_pins` strictly read-only (`immutable=1` when no non-empty `-wal`
//!   sidecar exists so cold `0o444` WAL DBs in `0o555` dirs create zero `-wal`/`-shm` files,
//!   falling back to `SqliteStore::open_readonly` when an active `-wal` exists) OR a local
//!   `--schema-file <path>` (regular non-symlink file capped `<= 16 MiB`).
//! - Never echoes raw tool descriptions or raw schema JSON in text, JSON, logs, or errors.
//! - Escapes all displayed upstream/tool names against ANSI CSI/OSC, C0/C1 controls, CR/LF/TAB,
//!   and invisible/BiDi characters (`icy_approve::hides_text`).
//! - Silently drops and counts unknown JSON/SQL fields without ever printing dropped key names.
//! - Deterministic ordering (`total_bytes DESC`, `namespaced_tool ASC`, `schema_sha256 ASC`) and
//!   strict `#[serde(deny_unknown_fields)]` JSON structs.
//! - Advisory flags only (`oversized`, `hidden_bidi_chars`, `control_chars`,
//!   `prompt_injection_markers`); never alters live policy verdicts or hot-path execution.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use icy_approve::hides_text;
use icy_canon::{ToolDefinition, hex_encode_32};
use icy_store_sqlite::SqliteStore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{LocalError, LocalResult};

/// Schema version tag embedded in every [`ToolsSizeReport`].
pub const TOOLS_SIZE_SCHEMA_VERSION: &str = "icy.tools_size.v1";

/// Explicit advisory disclaimer embedded in reports.
pub const TOOLS_SIZE_ADVISORY_NOTICE: &str = "Advisory size and content metrics only; not a policy or security verdict. Token counts are estimates (ceil(bytes / 4)).";

/// Default number of largest tools shown in `tools`.
pub const DEFAULT_TOOLS_SIZE_TOP: usize = 20;

/// Hard upper bound on `--top`.
pub const MAX_TOOLS_SIZE_TOP: usize = 500;

/// Default advisory token-estimate threshold (`2048 bytes / 4 = 512 est_tokens`).
pub const DEFAULT_TOOLS_SIZE_THRESHOLD_TOKENS: usize = 512;

/// Hard upper bound on total tools analyzed in a single invocation.
pub const MAX_TOOLS_ANALYZED: usize = 10_000;

/// Maximum `--schema-file` size in bytes (16 MiB).
pub const MAX_SCHEMA_FILE_BYTES: usize = 16 * 1_048_576;

/// Maximum JSON recursion depth when inspecting `input_schema` or counting unknown keys.
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum Unicode scalar values emitted for escaped upstream/tool display names.
pub const MAX_ESCAPED_NAME_CHARS: usize = 128;

/// Exit code returned when `--fail-on-warning` triggers on one or more advisory flags.
pub const TOOLS_SIZE_WARNING_EXIT_CODE: i32 = 2;

/// Advisory flag identifiers (fixed closed set).
pub const FLAG_OVERSIZED: &str = "oversized";
pub const FLAG_HIDDEN_BIDI_CHARS: &str = "hidden_bidi_chars";
pub const FLAG_CONTROL_CHARS: &str = "control_chars";
pub const FLAG_PROMPT_INJECTION_MARKERS: &str = "prompt_injection_markers";

/// Maximum normalized bytes inspected per string for linear advisory marker scanning.
const MAX_MARKER_SCAN_BYTES: usize = 65_536;

/// Case-insensitive ASCII substrings that trigger the purely advisory
/// `prompt_injection_markers` flag (linear substring scans, zero regexes).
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

/// Input source for `icy tools size` (strictly offline in V1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolsSizeSource {
    /// Local SQLite `tool_schema_pins` table (opened read-only).
    SqliteDb(PathBuf),
    /// Local JSON schema snapshot file (regular non-symlink file `<= 16 MiB`).
    SchemaFile(PathBuf),
}

/// Options controlling `icy tools size`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolsSizeOptions {
    pub source: ToolsSizeSource,
    pub upstream: Option<String>,
    pub top: usize,
    pub threshold_tokens: usize,
    pub fail_on_warning: bool,
    pub json: bool,
}

impl ToolsSizeOptions {
    /// Validates CLI bounds fail-closed before reading any file or database.
    pub fn validate(&self) -> LocalResult<()> {
        if self.top == 0 || self.top > MAX_TOOLS_SIZE_TOP {
            return Err(LocalError::Cli(format!(
                "--top must be within 1..={MAX_TOOLS_SIZE_TOP}, got {}",
                self.top
            )));
        }
        if self.threshold_tokens == 0 {
            return Err(LocalError::Cli(
                "--threshold-tokens must be at least 1".to_owned(),
            ));
        }
        if let Some(ref up) = self.upstream
            && up.trim().is_empty()
        {
            return Err(LocalError::Cli("--upstream must not be empty".to_owned()));
        }
        Ok(())
    }
}

/// Per-tool size and advisory content metrics (raw description and raw schema JSON omitted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSizeEntry {
    pub upstream: String,
    pub tool: String,
    pub namespaced_tool: String,
    pub schema_sha256: String,
    pub description_bytes: usize,
    pub description_chars: usize,
    pub schema_bytes: usize,
    pub total_bytes: usize,
    pub est_tokens: usize,
    pub property_count: usize,
    pub required_count: usize,
    pub hidden_bidi_count: usize,
    pub control_char_count: usize,
    pub advisory_flags: Vec<String>,
}

/// Per-upstream aggregated size summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamSizeSummary {
    pub upstream: String,
    pub tool_count: usize,
    pub description_bytes: usize,
    pub schema_bytes: usize,
    pub total_bytes: usize,
    pub est_tokens: usize,
    pub warning_tools_count: usize,
}

/// Top-level deterministic JSON report for `icy tools size`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsSizeReport {
    pub schema_version: String,
    pub source: String,
    pub advisory_notice: String,
    pub threshold_tokens: usize,
    pub top_limit: usize,
    pub total_tools_analyzed: usize,
    pub total_bytes: usize,
    pub total_est_tokens: usize,
    pub warning_tools_count: usize,
    pub input_truncated: bool,
    pub tools_truncated_by_top: bool,
    pub dropped_unknown_fields_count: u64,
    pub upstreams: Vec<UpstreamSizeSummary>,
    pub tools: Vec<ToolSizeEntry>,
}

/// Result returned by [`run_tools_size`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolsSizeOutput {
    pub report: ToolsSizeReport,
    pub rendered: String,
    pub has_warnings: bool,
}

/// Statistics captured while escaping an untrusted display name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EscapeStats {
    pub hidden_or_bidi_count: usize,
    pub ansi_seq_count: usize,
    pub control_count: usize,
    pub truncated: bool,
}

/// Escapes ANSI CSI/OSC sequences, CR/LF/TAB, C0/C1 controls, and invisible/BiDi characters
/// (`icy_approve::hides_text`) in a single linear pass, strictly capping output to at most
/// `max_chars` Unicode scalar values (including `"[TRUNCATED]"` when `max_chars >= 11`).
#[must_use]
pub fn escape_untrusted_name(input: &str, max_chars: usize) -> (String, EscapeStats) {
    const TRUNCATED_SUFFIX: &str = "[TRUNCATED]";
    let suffix_budget = max_chars.saturating_sub(TRUNCATED_SUFFIX.len());
    let mut trunc_byte_idx = 0usize;
    let mut out = String::with_capacity(input.len().min(max_chars.saturating_add(16)));
    let mut stats = EscapeStats::default();
    let mut iter = input.chars().peekable();
    let mut emitted_chars = 0usize;

    let push_escaped = |out: &mut String,
                        emitted: &mut usize,
                        trunc_idx: &mut usize,
                        truncated: &mut bool,
                        piece: &str|
     -> bool {
        let piece_len = piece.chars().count();
        if *emitted + piece_len > max_chars {
            *truncated = true;
            return false;
        }
        out.push_str(piece);
        *emitted += piece_len;
        if *emitted <= suffix_budget {
            *trunc_idx = out.len();
        }
        true
    };

    while let Some(ch) = iter.next() {
        if ch == '\x1b' {
            match iter.peek().copied() {
                Some('[') => {
                    iter.next();
                    stats.ansi_seq_count += 1;
                    let mut seq = String::from("\\x1b[");
                    let mut steps = 0usize;
                    for c in iter.by_ref() {
                        steps += 1;
                        if c.is_control() || hides_text(c) {
                            let _ = write!(seq, "\\u{{{:x}}}", c as u32);
                        } else {
                            seq.push(c);
                        }
                        if ('@'..='~').contains(&c) || steps > 64 {
                            break;
                        }
                    }
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        &seq,
                    ) {
                        break;
                    }
                    continue;
                }
                Some(']') => {
                    iter.next();
                    stats.ansi_seq_count += 1;
                    let mut steps = 0usize;
                    while let Some(c) = iter.next() {
                        steps += 1;
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && iter.peek() == Some(&'\\') {
                            iter.next();
                            break;
                        }
                        if steps > 128 {
                            break;
                        }
                    }
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        "\\x1b]<OSC>",
                    ) {
                        break;
                    }
                    continue;
                }
                _ => {
                    stats.control_count += 1;
                    if !push_escaped(
                        &mut out,
                        &mut emitted_chars,
                        &mut trunc_byte_idx,
                        &mut stats.truncated,
                        "\\u{1b}",
                    ) {
                        break;
                    }
                    continue;
                }
            }
        }

        if hides_text(ch) {
            stats.hidden_or_bidi_count += 1;
            let esc = format!("\\u{{{:x}}}", ch as u32);
            if !push_escaped(
                &mut out,
                &mut emitted_chars,
                &mut trunc_byte_idx,
                &mut stats.truncated,
                &esc,
            ) {
                break;
            }
            continue;
        }

        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() {
            stats.control_count += 1;
            let esc = match ch {
                '\r' => "\\r".to_owned(),
                '\n' => "\\n".to_owned(),
                '\t' => "\\t".to_owned(),
                other => format!("\\u{{{:x}}}", other as u32),
            };
            if !push_escaped(
                &mut out,
                &mut emitted_chars,
                &mut trunc_byte_idx,
                &mut stats.truncated,
                &esc,
            ) {
                break;
            }
            continue;
        }

        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        if !push_escaped(
            &mut out,
            &mut emitted_chars,
            &mut trunc_byte_idx,
            &mut stats.truncated,
            s,
        ) {
            break;
        }
    }

    if stats.truncated && max_chars >= TRUNCATED_SUFFIX.len() {
        out.truncate(trunc_byte_idx);
        out.push_str(TRUNCATED_SUFFIX);
    }

    (out, stats)
}

/// Runs `icy tools size` and returns the structured report + rendered text/JSON output.
pub async fn run_tools_size(opts: &ToolsSizeOptions) -> LocalResult<ToolsSizeOutput> {
    opts.validate()?;

    let (raw_tools, source_label, input_truncated, dropped_unknown_fields_count) =
        match &opts.source {
            ToolsSizeSource::SqliteDb(db_path) => {
                let loaded = load_from_sqlite(db_path, opts.upstream.as_deref()).await?;
                (loaded.0, "sqlite_pins", loaded.1, loaded.2)
            }
            ToolsSizeSource::SchemaFile(file_path) => {
                let loaded = load_from_schema_file(file_path, opts.upstream.as_deref())?;
                (loaded.0, "schema_file", loaded.1, loaded.2)
            }
        };

    let report = build_tools_size_report(
        raw_tools,
        source_label,
        opts.top,
        opts.threshold_tokens,
        input_truncated,
        dropped_unknown_fields_count,
    );

    let rendered = if opts.json {
        serde_json::to_string_pretty(&report)?
    } else {
        format_tools_size_text(&report)
    };
    let has_warnings = report.warning_tools_count > 0;

    Ok(ToolsSizeOutput {
        report,
        rendered,
        has_warnings,
    })
}

/// Executes `icy tools size` for the CLI, enforcing `--fail-on-warning` via [`LocalError::Exit`].
pub async fn run_tools_size_cli(opts: &ToolsSizeOptions) -> LocalResult<String> {
    let out = run_tools_size(opts).await?;
    if opts.fail_on_warning && out.has_warnings {
        let stderr = if opts.json {
            out.rendered
        } else {
            format!(
                "{}\n\nwarning: {} tool(s) triggered advisory size/content flags (--fail-on-warning)",
                out.rendered, out.report.warning_tools_count
            )
        };
        return Err(LocalError::Exit {
            code: TOOLS_SIZE_WARNING_EXIT_CODE,
            stderr,
        });
    }
    Ok(out.rendered)
}

/// Internal raw tool representation analyzed in memory and never serialized directly.
struct RawToolRecord {
    upstream: String,
    tool: String,
    namespaced_tool: String,
    schema_sha256: String,
    description: String,
    input_schema: Option<Value>,
    schema_bytes: usize,
    total_bytes: usize,
    raw_fallback_text: Option<String>,
}

/// Opens the SQLite database strictly read-only without creating `-wal`/`-shm` sidecars on cold
/// WAL databases, while preserving live WAL visibility when a non-empty `-wal` file exists.
async fn open_store_readonly(db_path: &Path) -> LocalResult<SqliteStore> {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);

    let has_active_wal = fs::symlink_metadata(&wal_path).is_ok_and(|m| m.len() > 0);
    if has_active_wal {
        Ok(SqliteStore::open_readonly(db_path).await?)
    } else {
        Ok(SqliteStore::open_readonly_immutable(db_path).await?)
    }
}

async fn load_from_sqlite(
    db_path: &Path,
    upstream_filter: Option<&str>,
) -> LocalResult<(Vec<RawToolRecord>, bool, u64)> {
    let store = open_store_readonly(db_path).await?;
    let (pins, truncated, mut dropped_unknown) = store
        .list_tool_pins_bounded(upstream_filter, MAX_TOOLS_ANALYZED)
        .await?;
    store.close().await;

    let mut records = Vec::with_capacity(pins.len());
    for pin in pins {
        if pin.schema_json.len() > MAX_SCHEMA_FILE_BYTES {
            return Err(LocalError::Cli(format!(
                "tool_schema_pins row schema_json exceeds maximum allowed size of {} bytes",
                MAX_SCHEMA_FILE_BYTES
            )));
        }
        let schema_sha256 = hex_encode_32(&pin.schema_sha256);
        let total_bytes = pin.schema_json.len();

        let (description, input_schema, schema_bytes, raw_fallback_text) =
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&pin.schema_json) {
                let mut desc = String::new();
                let mut input_val: Option<Value> = None;
                for (k, v) in map {
                    match k.as_str() {
                        "description" => {
                            if let Value::String(s) = v {
                                desc = s;
                            } else {
                                dropped_unknown = dropped_unknown
                                    .saturating_add(1 + count_nested_json_keys(&v, 0));
                            }
                        }
                        "input_schema" | "inputSchema" => {
                            input_val = Some(v);
                        }
                        "upstream" | "name" | "tool" | "namespaced_tool" => {}
                        _ => {
                            dropped_unknown =
                                dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                        }
                    }
                }
                let s_bytes = input_val
                    .as_ref()
                    .and_then(|v| serde_json::to_vec(v).ok())
                    .map_or(0, |b| b.len());
                (desc, input_val, s_bytes, None)
            } else {
                (String::new(), None, total_bytes, Some(pin.schema_json))
            };

        records.push(RawToolRecord {
            upstream: pin.upstream,
            tool: pin.tool,
            namespaced_tool: pin.namespaced_tool,
            schema_sha256,
            description,
            input_schema,
            schema_bytes,
            total_bytes,
            raw_fallback_text,
        });
    }

    Ok((records, truncated, dropped_unknown))
}

/// Opens a `--schema-file` path atomically without TOCTOU races, rejecting symlinks, FIFOs,
/// devices, directories, and oversized files before reading.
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
        // Windows can't open a directory as a file, so name the problem before opening.
        if !link_meta.is_file() {
            return Err(LocalError::Cli(format!(
                "schema file {} is not a regular file",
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

    // Validate the opened file descriptor directly (`fstat`) so the path cannot be swapped after open.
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
    if meta.len() > MAX_SCHEMA_FILE_BYTES as u64 {
        return Err(LocalError::Cli(format!(
            "schema file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_SCHEMA_FILE_BYTES
        )));
    }

    Ok((file, meta.len()))
}

fn load_from_schema_file(
    path: &Path,
    upstream_filter: Option<&str>,
) -> LocalResult<(Vec<RawToolRecord>, bool, u64)> {
    let (file, file_len) = open_regular_schema_file(path)?;
    let mut bytes = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0));
    file.take((MAX_SCHEMA_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SCHEMA_FILE_BYTES {
        return Err(LocalError::Cli(format!(
            "schema file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_SCHEMA_FILE_BYTES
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

    let mut records = Vec::new();
    let mut input_truncated = false;

    for (idx, item) in items.into_iter().enumerate() {
        let Value::Object(map) = item else {
            return Err(LocalError::Cli(format!(
                "schema file entry at index {idx} must be a JSON object"
            )));
        };

        let mut upstream: Option<String> = None;
        let mut tool_name: Option<String> = None;
        let mut namespaced_override: Option<String> = None;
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
                "namespaced_tool" => {
                    if let Value::String(s) = v {
                        namespaced_override = Some(s);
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
                // Known benign MCP / pin metadata fields not exported.
                "schema_sha256" | "pinned_at" | "updated_at" | "annotations" | "title"
                | "outputSchema" => {}
                _ => {
                    dropped_unknown =
                        dropped_unknown.saturating_add(1 + count_nested_json_keys(&v, 0));
                }
            }
        }

        // If `pins` snapshot provided embedded `schema_json` without separate description/input_schema,
        // parse the allowlisted inner fields cleanly.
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
        let tool = tool_name.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            LocalError::Cli(format!(
                "schema file entry at index {idx} is missing a non-empty 'name' or 'tool' field"
            ))
        })?;

        if let Some(filter) = upstream_filter
            && upstream != filter
        {
            continue;
        }

        if records.len() >= MAX_TOOLS_ANALYZED {
            input_truncated = true;
            break;
        }

        let description = description.unwrap_or_default();
        let schema_val = input_schema.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
        let schema_bytes = serde_json::to_vec(&schema_val).map_or(0, |b| b.len());

        let def = ToolDefinition {
            upstream: upstream.clone(),
            name: tool.clone(),
            description: description.clone(),
            input_schema: schema_val.clone(),
        };
        let (canonical_json, digest) = match def.canonical_pin_digest() {
            Ok(pair) => pair,
            Err(_) => {
                let fallback = serde_json::to_string(&schema_val).unwrap_or_default();
                let hash: [u8; 32] = Sha256::digest(fallback.as_bytes()).into();
                (fallback, hash)
            }
        };
        let total_bytes = canonical_json.len();
        let namespaced_tool = namespaced_override
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{upstream}__{tool}"));

        records.push(RawToolRecord {
            upstream,
            tool,
            namespaced_tool,
            schema_sha256: hex_encode_32(&digest),
            description,
            input_schema: Some(schema_val),
            schema_bytes,
            total_bytes,
            raw_fallback_text: None,
        });
    }

    Ok((records, input_truncated, dropped_unknown))
}

#[derive(Default)]
struct ContentInspection {
    hidden_bidi_count: usize,
    control_char_count: usize,
    has_prompt_injection_marker: bool,
}

fn inspect_text(text: &str, out: &mut ContentInspection, scan_injection: bool) {
    let mut normalized = if scan_injection && !out.has_prompt_injection_marker {
        String::with_capacity(text.len().min(MAX_MARKER_SCAN_BYTES))
    } else {
        String::new()
    };

    let mut iter = text.chars().peekable();
    while let Some(ch) = iter.next() {
        if ch == '\x1b' {
            out.control_char_count = out.control_char_count.saturating_add(1);
            // Skip ANSI CSI/OSC payload markers cleanly without losing linear time.
            if iter.peek() == Some(&'[') {
                iter.next();
                let mut steps = 0usize;
                for c in iter.by_ref() {
                    steps += 1;
                    if ('@'..='~').contains(&c) || steps > 64 {
                        break;
                    }
                }
            } else if iter.peek() == Some(&']') {
                iter.next();
                let mut steps = 0usize;
                while let Some(c) = iter.next() {
                    steps += 1;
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

        // Ordinary whitespace (\n, \r, \t) is expected in multiline descriptions; flag all other
        // C0/C1 control characters.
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

fn inspect_json_strings(val: &Value, depth: usize, out: &mut ContentInspection) {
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

fn count_schema_properties_and_required(schema: &Value) -> (usize, usize) {
    let Some(obj) = schema.as_object() else {
        return (0, 0);
    };
    let property_count = obj
        .get("properties")
        .and_then(Value::as_object)
        .map_or(0, serde_json::Map::len);
    let required_count = obj
        .get("required")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    (property_count, required_count)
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

fn build_tools_size_report(
    records: Vec<RawToolRecord>,
    source_label: &'static str,
    top_limit: usize,
    threshold_tokens: usize,
    input_truncated: bool,
    dropped_unknown_fields_count: u64,
) -> ToolsSizeReport {
    let mut entries = Vec::with_capacity(records.len());
    let mut upstream_rollups: BTreeMap<String, UpstreamSizeSummary> = BTreeMap::new();
    let mut total_bytes_all = 0usize;
    let mut warning_tools_count = 0usize;

    for rec in records {
        let mut inspection = ContentInspection::default();
        inspect_text(&rec.upstream, &mut inspection, false);
        inspect_text(&rec.tool, &mut inspection, false);
        inspect_text(&rec.namespaced_tool, &mut inspection, false);
        inspect_text(&rec.description, &mut inspection, true);
        if let Some(ref schema_val) = rec.input_schema {
            inspect_json_strings(schema_val, 0, &mut inspection);
        }
        if let Some(ref fallback) = rec.raw_fallback_text {
            inspect_text(fallback, &mut inspection, true);
        }

        let (escaped_upstream, up_stats) =
            escape_untrusted_name(&rec.upstream, MAX_ESCAPED_NAME_CHARS);
        let (escaped_tool, tool_stats) = escape_untrusted_name(&rec.tool, MAX_ESCAPED_NAME_CHARS);
        let (escaped_namespaced, ns_stats) =
            escape_untrusted_name(&rec.namespaced_tool, MAX_ESCAPED_NAME_CHARS);

        // Also count CR/LF/TAB in identifier names as control characters so injected multiline
        // tool names always surface `control_chars`.
        let name_controls = up_stats
            .control_count
            .saturating_add(up_stats.ansi_seq_count)
            .saturating_add(tool_stats.control_count)
            .saturating_add(tool_stats.ansi_seq_count)
            .saturating_add(ns_stats.control_count)
            .saturating_add(ns_stats.ansi_seq_count);
        let control_char_count = inspection.control_char_count.max(name_controls);

        let description_bytes = rec.description.len();
        let description_chars = rec.description.chars().count();
        let schema_bytes = rec.schema_bytes;
        let total_bytes = rec.total_bytes;
        let est_tokens = total_bytes.div_ceil(4);

        let (property_count, required_count) = rec
            .input_schema
            .as_ref()
            .map_or((0, 0), count_schema_properties_and_required);

        let mut advisory_flags = Vec::new();
        if est_tokens >= threshold_tokens {
            advisory_flags.push(FLAG_OVERSIZED.to_owned());
        }
        if inspection.hidden_bidi_count > 0 {
            advisory_flags.push(FLAG_HIDDEN_BIDI_CHARS.to_owned());
        }
        if control_char_count > 0 {
            advisory_flags.push(FLAG_CONTROL_CHARS.to_owned());
        }
        if inspection.has_prompt_injection_marker {
            advisory_flags.push(FLAG_PROMPT_INJECTION_MARKERS.to_owned());
        }

        let has_warning = !advisory_flags.is_empty();
        if has_warning {
            warning_tools_count = warning_tools_count.saturating_add(1);
        }
        total_bytes_all = total_bytes_all.saturating_add(total_bytes);

        let rollup = upstream_rollups
            .entry(escaped_upstream.clone())
            .or_insert_with(|| UpstreamSizeSummary {
                upstream: escaped_upstream.clone(),
                tool_count: 0,
                description_bytes: 0,
                schema_bytes: 0,
                total_bytes: 0,
                est_tokens: 0,
                warning_tools_count: 0,
            });
        rollup.tool_count = rollup.tool_count.saturating_add(1);
        rollup.description_bytes = rollup.description_bytes.saturating_add(description_bytes);
        rollup.schema_bytes = rollup.schema_bytes.saturating_add(schema_bytes);
        rollup.total_bytes = rollup.total_bytes.saturating_add(total_bytes);
        rollup.est_tokens = rollup.total_bytes.div_ceil(4);
        if has_warning {
            rollup.warning_tools_count = rollup.warning_tools_count.saturating_add(1);
        }

        entries.push(ToolSizeEntry {
            upstream: escaped_upstream,
            tool: escaped_tool,
            namespaced_tool: escaped_namespaced,
            schema_sha256: rec.schema_sha256,
            description_bytes,
            description_chars,
            schema_bytes,
            total_bytes,
            est_tokens,
            property_count,
            required_count,
            hidden_bidi_count: inspection.hidden_bidi_count,
            control_char_count,
            advisory_flags,
        });
    }

    // Deterministic ordering: bytes DESC, name ASC, sha256 ASC.
    entries.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.namespaced_tool.cmp(&b.namespaced_tool))
            .then_with(|| a.schema_sha256.cmp(&b.schema_sha256))
    });

    let total_tools_analyzed = entries.len();
    let tools_truncated_by_top = entries.len() > top_limit;
    entries.truncate(top_limit);

    let mut upstreams: Vec<UpstreamSizeSummary> = upstream_rollups.into_values().collect();
    upstreams.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.upstream.cmp(&b.upstream))
    });

    ToolsSizeReport {
        schema_version: TOOLS_SIZE_SCHEMA_VERSION.to_owned(),
        source: source_label.to_owned(),
        advisory_notice: TOOLS_SIZE_ADVISORY_NOTICE.to_owned(),
        threshold_tokens,
        top_limit,
        total_tools_analyzed,
        total_bytes: total_bytes_all,
        total_est_tokens: total_bytes_all.div_ceil(4),
        warning_tools_count,
        input_truncated,
        tools_truncated_by_top,
        dropped_unknown_fields_count,
        upstreams,
        tools: entries,
    }
}

/// Formats a [`ToolsSizeReport`] as deterministic, terminal-safe plain text (never echoing raw
/// descriptions or raw schema JSON).
#[must_use]
pub fn format_tools_size_text(report: &ToolsSizeReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "MCP tool size report (source={}, tools={}, total_bytes={}, est_tokens=~{}, threshold_tokens={}, warnings={})",
        report.source,
        report.total_tools_analyzed,
        report.total_bytes,
        report.total_est_tokens,
        report.threshold_tokens,
        report.warning_tools_count
    );
    let _ = writeln!(out, "Note: {}", report.advisory_notice);

    if report.total_tools_analyzed == 0 {
        let _ = writeln!(out, "\nNo tool schemas found.");
        return out;
    }

    let _ = writeln!(out, "\nPer-upstream totals:");
    let _ = writeln!(
        out,
        "{:<24} {:>6} {:>10} {:>10} {:>10} {:>10} {:>8}",
        "UPSTREAM", "TOOLS", "DESC_B", "SCHEMA_B", "TOTAL_B", "EST_TOK", "WARNS"
    );
    for up in &report.upstreams {
        let _ = writeln!(
            out,
            "{:<24} {:>6} {:>10} {:>10} {:>10} {:>10} {:>8}",
            up.upstream,
            up.tool_count,
            up.description_bytes,
            up.schema_bytes,
            up.total_bytes,
            up.est_tokens,
            up.warning_tools_count
        );
    }

    let _ = writeln!(
        out,
        "\nTop tools (showing {} of {}):",
        report.tools.len(),
        report.total_tools_analyzed
    );
    let _ = writeln!(
        out,
        "{:<36} {:>8} {:>8} {:>9} {:>8} {:<14} FLAGS",
        "TOOL", "DESC_B", "SCHEMA_B", "TOTAL_B", "EST_TOK", "SHA256"
    );
    for t in &report.tools {
        let short_sha = t.schema_sha256.get(..12).unwrap_or(&t.schema_sha256);
        let flags = if t.advisory_flags.is_empty() {
            "-".to_owned()
        } else {
            t.advisory_flags.join(",")
        };
        let _ = writeln!(
            out,
            "{:<36} {:>8} {:>8} {:>9} {:>8} {:<14} {}",
            t.namespaced_tool,
            t.description_bytes,
            t.schema_bytes,
            t.total_bytes,
            t.est_tokens,
            short_sha,
            flags
        );
    }

    out
}
