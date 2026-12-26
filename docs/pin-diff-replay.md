# Offline pin diffs and redacted replay (`icy pin diff` & `icy replay`)

`icy pin diff` compares pinned MCP tool schemas offline against a candidate JSON schema file, and `icy replay` renders a chronological, redacted-by-default timeline of local audit decisions.

## `icy pin diff`

Compare persisted `tool_schema_pins` in `icy.db` (or a local `--baseline-file`) against a local `--candidate-file` without connecting to any MCP upstream:

```bash
icy pin diff --db icy.db --candidate-file candidate-tools.json
icy pin diff --db icy.db --candidate-file candidate-tools.json --upstream github --json
icy pin diff --baseline-file old-tools.json --candidate-file new-tools.json --json
```

Options:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db <path>` | `icy.db` | Local SQLite database (`tool_schema_pins`, opened read-only; conflicts with `--baseline-file`) |
| `--baseline-file <path>` | none | Local JSON baseline schema file (regular non-symlink `<= 16 MiB`; conflicts with `--db`) |
| `--candidate-file <path>` | required | Local JSON candidate schema file (alias `--against`; regular non-symlink `<= 16 MiB`) |
| `--upstream <name>` | all | Filter diff to an exact upstream name |
| `--max-tools <N>` | `1000` (max `10000`) | Maximum tools loaded per side |
| `--json` | off | Emit deterministic `icy.pin_diff.v1` JSON output |

Guarantees:
- **Offline only in V1:** `--live` is intentionally absent. Zero network connections, zero child processes, zero migrations.
- **Atomic file opening:** On Unix, `--baseline-file` and `--candidate-file` are opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` and validated via `fstat` (`is_file()` and `<= 16 MiB`) before a bounded read, preventing symlink/FIFO/device swap races.
- **No raw descriptions or raw schemas dumped:** Reports SHA-256 digests, description byte lengths/deltas, escaped structural property additions/removals/type-changes (allowlisted JSON Schema type names only), required-field changes, and purely advisory flags (`additional_properties_loosened`, `new_free_text_field`, `required_field_removed`, `description_grew_over_2x`, `hidden_bidi_chars`, `control_chars`, `prompt_injection_markers`).

## `icy replay`

Inspect a chronological (`created_at ASC, call_id ASC`) timeline of local decisions from `icy.db`:

```bash
icy replay --db icy.db --session sess-123
icy replay --db icy.db --agent my-agent --verdict deny --json
icy replay --db icy.db --session sess-123 --key-dir ~/.icy --include-names --json
```

Options:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db <path>` | `icy.db` | Local SQLite database (opened strictly read-only) |
| `--session <id>` | all | Filter by `session_id` or `task_id` |
| `--agent <id>` | all | Filter by exact `agent_id` |
| `--call-id <uuid>` | all | Filter to a single call UUID |
| `--since <rfc3339>` | none | Include calls at or after this UTC timestamp |
| `--until <rfc3339>` | none | Include calls at or before this UTC timestamp |
| `--verdict <allow\|ask\|deny>` | all | Filter by `final_verdict` |
| `--max-rows <N>` | `500` (max `5000`) | Maximum chronological entries returned |
| `--key-dir <dir>` | `~/.icy` if present, else ephemeral key | Device key directory for deterministic keyed HMAC-SHA256 labels (never creates files) |
| `--include-names` | off | Explicitly include escaped plain agent, upstream, tool, rule, and host names alongside HMAC labels |
| `--json` | off | Emit deterministic `icy.replay.v1` JSON output |

## Privacy, security, and WAL read-only guarantees

- **Fail closed on names by default (`icy replay`):** `agent_id`, `upstream`, `tool`/`namespaced_tool`, `rule_id`, and hostnames are emitted only as domain-separated keyed HMAC-SHA256 labels unless `--include-names` is explicitly passed. Even with `--include-names`, raw arguments, `approved_by`, `tainted_sources_json`, `call_outcomes.detail`, `jev_probs_json`, raw filesystem paths, URL userinfo/query/paths, email local parts, and secrets/tokens are never emitted, and displayed names are escaped against ANSI/OSC/BiDi/control characters (`icy_approve::hides_text`).
- **Fixed closed allowlists:** `error_code`, `reason_codes` (prefix before `:`), and canary `encoding_matched` are checked against a fixed closed set of codes defined in `icy`; anything unrecognized collapses to `"unknown"` with zero tail details.
- **Explicit SQL projections & silent unknown-field counting:** Queries name exact allowlisted columns (never `SELECT *`), never read forbidden tables (`staged_actions`, `held_actions`, `agent_tokens`, `approval_grants`, `spend_ledger`, `call_requests`, `canary_tokens`, `open_calls`), and silently count unknown SQL columns or JSON keys in `dropped_unknown_fields_count` without ever printing or logging dropped key names.
- **Read-only SQLite & WAL sidecar behavior:** When no non-empty `<db>-wal` sidecar exists (cold or checkpointed databases, including `0o444` WAL-mode databases inside read-only `0o555` directories), both commands open SQLite with `immutable=1`, creating zero `-wal` or `-shm` sidecar files. When a non-empty `<db>-wal` file exists (live writer with uncheckpointed WAL frames), standard SQLite read-only mode (`open_readonly`) is used so uncommitted WAL rows are visible; in that live-WAL case SQLite may create or map a `-shm` index file in the database directory. Each `tool_schema_pins.schema_json` cell is capped at 16 MiB in SQL and fails closed if exceeded.
- **MCP boundary only:** `icy replay` reflects tool calls seen by `icy` and does not include model prompts or built-in non-MCP tools.
