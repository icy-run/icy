# Exporting redacted incident bundles (`icy incident export`)

`icy incident export` creates a strictly redacted, read-only JSON bundle (`icy.incident_bundle.v1`) for offline triage or sharing without exposing arguments, secrets, file paths, or client names.

## Usage

Choose **one** slice selector (`--session`, `--call-id`, or `--since`):

```bash
icy incident export --db icy.db --session sess-123 -o incident.json
icy incident export --db icy.db --call-id 0195... -o incident.json
icy incident export --db icy.db --since 2026-12-25T00:00:00Z -o incident.json
```

Options:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db <path>` | `icy.db` | SQLite database path (opened strictly read-only; never creates or migrates files) |
| `-o, --output <path>` | stdout | Write atomically with `0o600` permissions; refuses symlinks |
| `--max-rows <N>` | `500` (max `5000`) | Cap rows exported per table (`truncated = true` if more exist) |
| `--max-bytes <N>` | `1048576` (max `10 MiB`) | Hard cap on serialized JSON size; fails closed without writing a partial file |
| `--key-dir <dir>` | `~/.icy` if present, else ephemeral random key | Device key directory used for deterministic keyed HMAC-SHA256 labels |
| `--include-pin-digests` | off | Include pinned tool SHA-256 digests and byte sizes (never raw `schema_json`) |
| `--include-names` | off | Explicitly include escaped plain agent, upstream, tool, rule, and host names alongside HMAC labels |

## Fail-closed privacy and security guarantees

- **Names are HMAC-only by default.** `agent_id`, `upstream`, `tool`/`namespaced_tool`, `rule_id`, and hostnames can contain client names, so by default only domain-separated keyed HMAC-SHA256 labels (`agent_hmac`, `upstream_hmac`, `tool_hmac`, `rule_hmac`, `host_hmac`) are exported. Plain escaped names are included only with `--include-names`.
- **Fixed closed allowlists.** `error_code`, `reason_codes` (prefix before `:`), and canary `encoding_matched` are checked against a closed set of codes defined by `icy`. Any unrecognized code becomes `"unknown"`, and reason details after `:` are never exported.
- **Strict allowlisted projections only.** Queries use explicit SQL column lists (never `SELECT *`) and map into `#[serde(deny_unknown_fields)]` export structs. Unknown SQL columns and unknown `metadata_json` keys are silently dropped and counted in `dropped_unknown_fields_count` without ever printing or logging dropped key names.
- **Excluded tables and fields.** `staged_actions`, `held_actions`, `agent_tokens`, `approval_grants`, `spend_ledger`, `call_requests`, `canary_tokens`, and `open_calls` are never read. `jev_probs_json`, raw `approved_by`, raw `tainted_sources_json`, raw `call_outcomes.detail`, raw `canonical_args_sha256`, and raw `tool_schema_pins.schema_json` are never exported.
- **Read-only SQLite & WAL sidecar behavior.** When no non-empty `<db>-wal` sidecar exists (cold or checkpointed databases, including `0o444` WAL-mode databases inside read-only `0o555` directories), the database is opened with SQLite `immutable=1`, creating zero `-wal` or `-shm` sidecar files. When a non-empty `<db>-wal` file exists (live writer with uncheckpointed WAL frames), `icy incident export` uses standard SQLite read-only mode so uncommitted WAL rows are included faithfully; in that live-WAL case SQLite may create or map a `-shm` index file in the database directory.
- **MCP boundary only.** Exported bundles cover tool calls seen by `icy` and do not contain model prompts or built-in non-MCP tool activity.
