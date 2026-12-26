# Inspecting MCP tool schema sizes (`icy tools size`)

`icy tools size` measures the byte size, estimated token footprint, and advisory content indicators of pinned MCP tool descriptions and input schemas — strictly offline and read-only.

## Usage

Read from local pinned schemas in `icy.db` (default) or a local JSON schema snapshot file:

```bash
icy tools size --db icy.db
icy tools size --db icy.db --upstream github --top 10 --threshold-tokens 256 --json
icy tools size --schema-file tools-snapshot.json --fail-on-warning
```

Options:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db <path>` | `icy.db` | Local SQLite database (`tool_schema_pins`, opened strictly read-only; conflicts with `--schema-file`) |
| `--schema-file <path>` | none | Local JSON tool-schema file (array of `ToolDefinition`s, `{"tools": [...]}`, or `{"pins": [...]}`; regular non-symlink file, max 16 MiB) |
| `--upstream <name>` | all | Filter report to an exact upstream name |
| `--top <N>` | `20` (max `500`) | Maximum number of largest tools shown in `tools` |
| `--threshold-tokens <N>` | `512` | Advisory token-estimate threshold (`ceil(bytes / 4)`) that triggers the `oversized` flag |
| `--fail-on-warning` | off | Exit with code `2` if any analyzed tool (after `--upstream` filtering) triggers an advisory flag |
| `--json` | off | Emit deterministic `icy.tools_size.v1` JSON output |

## Advisory flags and guarantees

- **Offline only in V1:** `icy tools size` never connects to MCP upstreams (`--live` is intentionally absent in V1), spawns no child processes, and makes no network requests.
- **Read-only SQLite & WAL sidecar behavior:** When no non-empty `<db>-wal` sidecar exists (cold or checkpointed databases, including `0o444` WAL-mode databases inside read-only `0o555` directories), the database is opened with SQLite `immutable=1`, creating zero `-wal` or `-shm` sidecar files. When a non-empty `<db>-wal` file exists (live writer with uncheckpointed WAL frames), `icy tools size` uses standard SQLite read-only mode (`open_readonly`) so uncommitted WAL rows are included faithfully; in that live-WAL case SQLite may create or map a `-shm` index file in the database directory. Each `tool_schema_pins.schema_json` cell is capped at 16 MiB in SQL and fails closed if exceeded.
- **Safe `--schema-file` opening:** On Unix, `--schema-file` is opened atomically with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and validated via `fstat` on the opened file descriptor before a bounded `<= 16 MiB` read, preventing symlink/FIFO/device swap races.
- **Never echoes raw descriptions or raw schemas:** Neither text nor `--json` output includes raw tool descriptions, raw `schema_json`, or dropped unknown SQL/JSON key names. All displayed upstream and tool names are escaped against ANSI CSI/OSC sequences, C0/C1 control characters, CR/LF/TAB, and invisible/BiDi characters (`icy_approve::hides_text`).
- **Advisory only:** `oversized`, `hidden_bidi_chars`, `control_chars`, and `prompt_injection_markers` are heuristic review indicators (with token counts estimated as `ceil(bytes / 4)`). They never alter live gateway policy verdicts or hot-path execution.
- **Deterministic sorting:** Per-tool results are sorted by `total_bytes DESC`, `namespaced_tool ASC`, `schema_sha256 ASC`; per-upstream rollups are sorted by `total_bytes DESC`, `upstream ASC`.
