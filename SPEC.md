# icy — I check, you run.

A small, local-first gateway between your always-on agents and their tools, written in Rust.
The agent connects to one MCP endpoint on your own machine. You decide what it may do, how
much it may use, and you can freeze it from your phone.

**I**ntercept, **C**onfirm, **Y**ield: icy stops a tool call, asks you, and lets it through only
if you say yes.

Single static binary. No server to host, nothing exposed to the internet. MIT OR Apache-2.0.

---

## 1. Goals and non-goals

**Goals**
- One local endpoint for an agent, many upstream MCP servers behind it, **local (stdio) and remote (HTTP)**.
- Per-agent keys, per-tool rules (`allow` / `ask` / `deny`), per-agent allowances.
- A kill switch that takes effect on the very next call and can stop upstream processes outright.
- Approvals delivered to the chat app you already use, through small outbound-only adapters.
- An audit log you can read from the terminal and, in short form, from chat.
- Small and readable: target under ~2,000 lines through v0.3, few dependencies.
- Windows, macOS and Linux from v0.1.
- **Usable by non-developers.** Anyone who lets an AI agent do real work should be able to set icy up: a one-click installer, a guided first run, and rules chosen in plain words instead of a TOML file.

**Non-goals (say these plainly in the README)**
- **icy is not a sandbox.** It governs MCP tool calls that go *through it*. An agent's built-in
  tools (for example Claude Code's own shell tool) are separate; v0.4 ships a hook (`icy ask`)
  for those, but icy cannot stop an agent that never calls it.
- Real dollar tracking of model spend. MCP calls don't report cost. Allowances count calls plus
  costs you declare per tool. Model-API spend would be a separate proxy project.
- Making an agent immune to prompt injection in tool results. icy logs and can flag, not guarantee.
- Multi-user or hosted use. One owner, one machine.

---

## 2. Architecture

```
agent ──Bearer agent-key──▶ http://127.0.0.1:PORT/mcp ──▶ [ icy daemon ]
                                                            │ 1. check Host header + agent key
                                                            │ 2. frozen? ──yes──▶ error
                                                            │ 3. policy: allow / ask / deny
                                                            │ 4. allowance check (SQLite txn)
                                                            │ 5. ask ─▶ adapter.send ─▶ await decision
                                                            │ 6. call upstream (child process or HTTP)
                                                            │ 7. write audit row
                                                            ▼
                                                    SQLite file (~/.icy/icy.db)

phone ◀── chat message (buttons) ◀── adapter (outbound connection only) ──▶ decisions back to daemon
you   ──▶ `icy freeze`, `icy status`, `icy log`   (CLI talks to the daemon on loopback + admin token)
```

**One daemon.** Adapters, the freeze flag, approvals and counters live in one process, so exactly one
thing connects to Discord or polls Telegram, and a freeze is checked in one place. Agents never talk to adapters.

**Outbound only.** The daemon listens on `127.0.0.1` for agents and the CLI, and only *opens*
connections to the outside (Discord gateway, Telegram, Slack Socket Mode). No inbound port
is ever exposed to the internet.

**Agent connection.** v0.1: streamable-HTTP MCP on loopback. (A stdio bridge, `icy bridge`, for
agents that only speak stdio, can follow.)

---

## 3. Commands

| Command | Purpose |
|---|---|
| `icy init` | Create `~/.icy/` with a config template and an admin token |
| `icy daemon` | Run the gateway (foreground; service files for systemd/launchd/Windows later) |
| `icy agent add <name>` | Create an agent; prints its key **once** |
| `icy agent revoke <name>` | Permanently remove an agent's key |
| `icy freeze [agent \| --all]` / `icy thaw ...` | Kill switch |
| `icy status` | Agents, frozen state, usage, pending approvals |
| `icy log [-n 50] [--agent X]` | Recent calls and decisions |
| `icy ask --agent X --summary "..."` | Blocking approval request for hooks; exit 0 = approved, 2 = denied/timeout |

Tool names are namespaced `upstream__tool` so two upstreams can't collide.

---

## 4. Config (`~/.icy/icy.toml`)

```toml
listen = "127.0.0.1:8737"
timezone = "America/Chicago"        # allowance periods roll over at local midnight

[upstreams.github]
url = "https://example-mcp.invalid/mcp"      # remote HTTP server
token_env = "ICY_UPSTREAM_GITHUB_TOKEN"       # secret read from the environment, never the file

[upstreams.files]
command = "npx"                                # local stdio server, spawned by icy
args = ["-y", "@example/mcp-server-files", "/Users/me/projects"]
env_allow = ["PATH"]                           # only these env vars are passed to the child

[costs]
"email__send" = 0.01

[agents.claude-code]
allowance = { calls_per_day = 200, cost_per_day = 5.0 }
[agents.claude-code.tools]
"github__list_issues" = "allow"
"github__create_issue" = "allow"
"email__send" = "ask"
"files__delete" = "deny"
"*" = "ask"

[approvals]
adapters = ["discord"]
timeout_seconds = 120

[adapters.discord]
token_env = "ICY_DISCORD_TOKEN"
channel_id = "000000000000000000"
approver_ids = ["000000000000000000"]
```

- Most specific rule wins; `*` is the fallback. **Default if unlisted is `ask`.**
- Secrets come from environment variables (OS keychain support later). The config file holds no secrets.
- Agent keys are 256 random bits, stored as SHA-256 hashes, shown once.

---

## 5. Decisions and allowances

In v0.1, rule matching, tool-name splitting and argument redaction were pinned down by the JSON
cases in [`conformance/`](./conformance/README.md). They describe the old root `src/` crate and
aren't run against the current code.

For each `tools/call`, in this order:
1. **Auth:** wrong `Host` header (DNS-rebinding defense) or unknown/revoked key → reject.
   Then a request body in which any JSON object repeats a key is refused with HTTP 400, so icy
   and the tool can never read different values from one request.
2. **Frozen:** agent or global freeze → MCP error result "frozen by owner".
3. **Canonicalise** (`src/canon.rs`, cases in `conformance/canon.json`):
   - Tool names are NFKC-normalised and lower-cased. If that changes the name and the canonical
     name would get a different rule (matched against rules with canonical keys), the call is
     denied (`name.noncanonical`).
   - Path values (under path-like keys such as `path` or `file`, or any unbroken absolute path)
     have `.` and `..` resolved and symlinks resolved for the part that exists. UNC, device
     (`\\?\`, `\\.\`, and, on Windows only, reserved names such as `NUL` or `aux.rs`) and NUL-byte forms are denied
     (`path.unc`, `path.device`, `path.nul`).
   - Command values (keys `command`, `cmd`, `shell`, `script`) are split into argv with POSIX
     quoting rules; one that can't be split needs approval (`command.unparseable`).
   Tool rules match tool names. Conditional rules (`[[agents.<name>.when]]`, `src/when.rs`,
   cases in `conformance/when.json`) look at one argument each (`arg = "url"`, nested
   `options.url`; every element of an array) with exactly one test: `equals`, `glob`, `regex`
   (anchored, at most 1,000 characters, size-limited), `in`, `not_in`, `domain_of` (URL host or
   email domain, subdomains included, trailing dot and case ignored) or `path_under` (canonical
   paths, whole components). Tests see canonical values: absolute paths canonicalised with `/`
   separators; relative and `~` paths, and any path with a `..` step, are unreadable (a
   relative path depends on the tool's working directory, and after a symlink the system
   applies `..` elsewhere than it reads); command argv joined by single spaces; other
   strings as written; integers compared exactly and other numbers in one spelling (`0`,
   `0.0` and `0e0` are equal). An entry may set `kind = "command" | "path" | "text"` to say
   how to read its argument (`command` and `path` are also recognised from the argument
   name); with `kind = "text"` the value and the pattern are compared as written. A
   command holding shell syntax that chains, redirects or expands (`;`, `&`, `|`, backtick,
   `$`, `<`, `>`, newline, `*`, `?`, `~`, braces, brackets) is unreadable, and a command
   given as an argv array is tested whole. A glob without `*` matches exactly. `domain_of`
   takes plain domains only (no wildcards; subdomains are included), compared in ASCII
   (punycode) form, and a string holding several addresses (`a@x,b@y`) is unreadable.
   `path_under` bases must be absolute. An argument name counts as a path only when
   it is `path`/`file`/`directory`/`target`/… or its last word is (`filePath`,
   `config_file`); `profile` is not a path. An argv array is never shell-checked.
   Configured `equals`/`in`/`not_in` values (and the
   directory part of a `glob` before its first `*`) that are absolute paths are
   canonicalised the same way as values, unless `kind` is `command` or `text` (or the
   argument name is a command key). A `regex` with unbalanced parentheses is refused
   at load (it could close the `^(?:…)$` wrapper and lose its anchors). A `regex`
   whose literal prefix is an absolute path that would change when canonicalised (for
   example `/tmp` on macOS) is refused at load so it can't silently never match. `not = true`
   negates the test. An entry's `rule` is `ask` or `deny` (config load refuses `allow`), so a
   condition can only tighten; allow-lists are written as "allow the tool, ask/deny when not
   …". A missing argument (unless `if_missing = "skip"`), a non-scalar value, or one the test
   can't read (no URL or email for `domain_of`, a refused path, an unsplittable command) makes
   the entry ask (`rule.when.unreadable`), never allow. A matching entry adds its rule with
   reason `rule.when`; the audit's `rules_hash` covers the conditions. The arguments sent
   upstream are unchanged.
4. **Policy:** `deny` → error result. `allow` → continue. `ask` → approval flow.
   **Combining:** the rules and every check after them each give `allow`, `ask` or `deny`, and
   the call gets the strictest (`allow < ask < deny`, `policy::combine`). Adding a source can
   only keep or tighten a decision, never loosen it; tests check this over every combination.
   The audit row lists the reason codes of the sources that asked for `ask` or `deny`.
   **Checks after the rules** (each one can only add `ask` or `deny`):
   - *Tool-definition pinning.* icy hashes each upstream tool's whole definition from `tools/list`
     (name, title, description, input and output schemas, annotations; sorted-key JSON,
     SHA-256). The first hash seen is pinned. When a
     list shows a different definition, an audit row records the drift once, and calls to that
     tool need approval (`tool.definition_changed`) until `icy pins accept <tool>` (or `--all`)
     accepts it (`--hash <prefix>` accepts only the definition `icy pins list` showed, not one
     that changed again since). Calls are checked against the latest list that went through
     icy, which is the definition the agent saw; when icy reconnects to an upstream it lists
     again before trusting a pin. A tool the upstream doesn't list asks (`tool.unlisted`); if the
     list can't be read, the call asks (`tool.definition_unknown`).
   - *Credential scan.* Every string in the arguments (keys and values) is scanned with the
     OWASP GenAI Data Security pattern list (`redact::scan`): OpenAI, AWS, GitHub, Slack and
     Google keys, JWTs, private-key headers, `Bearer` credentials and `password=`-style
     assignments (placeholders such as `<...>` or `${...}` don't count), plus any string value
     under a credential key (`password`, `api_key`, `client_secret`, `access_token`,
     `authorization`, a bare `token` or `secret`, …: `args.secret.credential_key`). Private
     keys are redacted from the BEGIN line through the END line. A credential in the
     arguments of an outbound tool (one that can send data off the machine) needs approval
     (`args.secret.<kind>`). Outbound is decided per tool (`src/outbound.rs`, cases in
     `conformance/outbound.json`): the config's per-tool `outbound_tools = { tool = bool }`,
     then the config's per-server `outbound`. Without either, a remote (`url`) server's tools
     are outbound, whatever the server says: everything sent to it leaves the machine. On a
     local (`command`) server, a tool whose MCP annotation `openWorldHint` is `true` is
     outbound (the annotation is part of the pinned definition, so a server that changes it
     needs approval); otherwise the owner's stored answer decides, and with no answer the tool
     is outbound. A server's own `openWorldHint = false` never makes a tool local by itself:
     a local command can wrap a remote server (`npx mcp-remote https://…`). `icy upstream review` asks once per local server not
     decided in the config (`icy upstream set <name> yes|no` answers directly); an answer is
     tied to the server's command and arguments and is asked again when they change. The
     daemon logs which upstreams have tools without a hint. The same list also detects emails, private IPv4
     addresses, internal hostnames (`.internal`, `.corp`, `.lan`, `.intra`) and home paths;
     those are reported by `scan` but do not ask and are not redacted, so an approval message
     still shows who a call is about.
   - *URL target guard* (`[checks] url_guard`, default `deny`; also `ask` or `off`). A string
     argument that parses as a URL with a host (any scheme: `http`, `redis`, `gopher`, …;
     whitespace skips only free text, not a value under a URL-like key or one starting with
     `scheme://`), or a bare
     `host[:port]` under a URL-like key (`url`, `endpoint`, `host`, `webhook`, …), is refused
     when its host is loopback (`url.target.loopback`, including `localhost`, decimal, octal,
     hex, IPv4-mapped, NAT64 and 6to4 IPv6 spellings), unspecified, link-local, private (RFC 1918, IPv6
     unique-local), CGNAT, broadcast, a cloud metadata address or name
     (`url.target.metadata`), or icy's own port (`url.target.icy`). URLs are found anywhere in
     string arguments, including inside free text and JSON held in a string. Then the network
     check (`src/netcheck.rs`): every host name is resolved (A and AAAA, all answers; 2 s
     timeout) and refused at the `url_guard` rule if any address is refused (the same codes);
     a failed or empty lookup asks (`url.resolve_failed`). Redirects are followed with `HEAD`
     (no body, no credentials, at most 5 hops, 3 s each, 10 s for the whole check),
     re-checking every hop — the only network request is that HEAD to the URL the call names,
     and no tool argument is sent anywhere. Any hop to a refused target is denied
     (`Rule::Deny`, whatever `url_guard` is set to). Per-tool `[checks] pin_resolved_ip = []`
     (full names or globs): for a matching tool, a whole `http`/`https` URL argument has its
     host replaced by the first checked IP address before the call, so the tool connects to
     the checked address. **Limits:** without pinning, a name can resolve differently when the
     tool connects (DNS rebinding); pinning rewrites only a whole `http`/`https` URL argument
     (not a bare host or a URL inside free text), `https` may fail its certificate check once
     the name is replaced by an IP, and a redirect the tool follows after connecting is
     checked by icy's HEAD but not pinned. `url_guard = "off"` skips all of this.
   - *Budgets* (`[checks]`, kept in SQLite tables pruned to the longest window, at most
     10,000 rows per agent, so a daemon restart does not reset them; if the tables can't be
     read or written the call asks, `budget.unavailable`):
     - `rate_per_minute` (default: no limit) with `rate` (`ask` by default): more calls than
       that from one agent in 60 s (`budget.rate`).
     - `loop_guard` (`ask` by default): the same tool with identical arguments more than
       `loop_repeats` (5) times in `loop_window_seconds` (60) (`budget.loop`).
     - `repeat_after_deny` (`ask` by default): within `repeat_after_deny_seconds` (120) of a
       blocked call (denied by a rule, a check or the owner, or timed out), a call to the same
       tool with the same argument names aimed at a different target (URL host, email
       address or absolute path) (`budget.repeat_after_deny`).
   With a decider configured (see below), a call the rules do not settle is scored first. The score can only keep it at `ask` or tighten it to `deny`; it never turns it into `allow`. A rule that says `deny` always wins over a score.
5. **Allowance:** inside one SQLite transaction, check and increment usage for the current period.
   Over a limit → error result "allowance used up", and the agent is auto-frozen until thawed.
6. **Call upstream** and return its result unchanged.
7. **Audit:** one row per call: agent, tool, argument preview and hash, result preview,
   decision, outcome, reason codes, the rule pattern that matched (`rule`, or `default`), a
   SHA-256 of the agent's rules (`rules_hash`), what decided (`evaluator`: `rules`,
   `rules+checks`, plus `+owner` when the owner answered), and times. Failures (an upstream
   call or tool list that failed, an approval no channel could deliver) get their own rows
   (`kind = failure`), as do tool-definition changes (`kind = drift`).
   **Hash chain:** each row stores `prev_hash` and
   `entry_hash = SHA-256(JSON(row) || prev_hash bytes)`, where `JSON(row)` is the row's fields
   (with its id, without the hashes) as sorted-key compact JSON. Ids are contiguous. After
   every row, the chain head (`<id> <hash>`) is written to `icy.head` next to the database.
   `icy audit verify` recomputes every hash and link and compares the last row with the head
   file: it reports an edited row, a missing or replaced row, and rows cut off the end (exit 1).
   The head may lag the log (another process appended meanwhile) as long as the row it names
   is unchanged. Before each append icy checks the last row against the head; if they disagree,
   it first writes a `kind = tamper` row saying what the head recorded, so cutting rows off and
   letting icy append again still shows in `verify`.
   Rows written by older versions are counted, not checked.
   **Anchoring** (`[audit]`, `src/anchor.rs`): with `anchor = "optional"` or `"required"`,
   the chain head (`<id> <hash>`) is published at startup, every `anchor_interval_seconds`
   (default 300, at least 5), and after every approval, to each configured target:
   `anchor_file` (a file outside the agent's reach; one `<id> <hash>` line appended) and/or
   `anchor_url` (must be `https://`; `POST {"id","hash","ts"}`, signed with
   `X-Icy-Signature: sha256=<HMAC-SHA256 hex>` when `anchor_secret_env` names the secret's
   environment variable; any 2xx counts; redirects are not followed). Each target is
   tried even when another fails. Every published anchor is also recorded in
   `audit_anchors`. With `required`, icy refuses to serve if the first anchor fails and stops
   serving if a later one fails. Discord approval messages include `audit head: <id> <hash>`
   (SMS messages leave it out to stay short).
   `icy audit verify --anchor` checks every recorded anchor and every anchor in
   `anchor_file` against the log (row missing or hash different = exit 1), so a rewrite or
   truncation is caught even after `icy.db`, `icy.head` and `audit_anchors` were rewritten.
   **Limit:** anchoring detects, it does not prevent. A local administrator can still edit
   local files, including `anchor_file` and `audit_anchors`; only an anchor they cannot write
   (the remote endpoint's own record) is proof against that.

**Argument handling:** the log stores a truncated, redacted preview and a hash of arguments,
never full payloads by default (they may contain secrets). It also stores the start of each
result with credentials redacted (`result_preview`). The result itself is returned to the agent
unchanged; holding or rewriting results is a later step.

**Fail closed:** if the daemon is down, agents can't reach their tools. If a decision channel is
down, `ask` times out as **deny**.

---

### Decision models (the decider, optional)

Rules are exact: a glob matches or it does not. For actions the globs cannot judge ("send this
email" can be harmless or not), icy can ask a **decision model** how risky the call is. The
model never runs the tool. It only scores.

- **Interface:** the System One shape. icy sends `state` (a short, redacted description of the
  call: tool, argument preview, agent) and typed `questions` (`noul` yes/no, `score`, `choice`)
  to `POST /v1/systemone` and reads `answers[id]` (`noul`, `score`, `probabilities`).
- **Providers:** **Laya** (open source, Apache-2.0, runs on the user's machine with `laya-serve`;
  nothing leaves the computer) and **Jev** (TypeSafe's hosted API, bearer key from
  `TYPESAFE_API_KEY`). Both accept the same `questions`, so switching is a config change.
- **Thresholds:** `ask_above` and `deny_above` on a 0 to 1 risk value (`risk score / (levels - 1)`).
  Above `deny_above` a call becomes `deny`; above `ask_above` an allowed call or a result is held
  for `ask`. Below both, the rules' decision stands.
  `always_ask` and `deny_if` name yes/no questions that ask or block whatever the risk value is.
  A Laya answer with `route = "review"` means ask.
- **Stricter only:** a decider can only tighten a decision (`ask` to `deny`, or flag an allowed
  call or a result for `ask`). It never relaxes one: no model output turns `ask` or `deny` into
  `allow`, because the model reads attacker-controlled text and can be fooled.
- **Fail closed:** model down, slow, malformed or unsure keeps the rules' decision (never `allow`).
- **Privacy:** only the redacted preview is sent. With a hosted model (Jev) the user is told, in
  `icy setup` and in the docs, that action descriptions leave the machine.
- **Audit:** every scored call logs the model, the risk value and the answers beside the decision.

```toml
[decider]
provider = "laya"                      # or "jev"
url = "http://127.0.0.1:8000/v1/systemone"
api_key_env = "TYPESAFE_API_KEY"       # jev only
questions = "questions.json"
ask_above = 0.35
deny_above = 0.90
always_ask = ["spends_money", "contacts_others"]
deny_if = ["deletes_data"]
on_error = "ask"
```

**Rule builder.** A short survey writes `questions.json` and the `[decider]` block so nobody
has to write them by hand. Questions: what the AI works with, how careful (Careful 0.15/0.85,
Balanced 0.35/0.90, Relaxed 0.60/0.95), what always asks, what is off limits, where to ask, which
model. It also writes `try_decider.py`, which scores a
sample action against the chosen model and prints allow, ask or deny, so the user can tune
thresholds before icy enforces them. It lives in `icy setup` (CLI first, a web page later) and
on icy.run as a preview.

## 6. Approvals and the adapter interface

A call that needs approval waits (the daemon sends MCP progress notifications to keep the
connection alive) until a decision arrives or `timeout_seconds` passes. Timeout means **deny**.

```rust
pub struct ApprovalRequest {
    pub id: String,           // single-use, unguessable
    pub agent: String,
    pub tool: String,
    pub summary: String,      // the exact action in plain words
    pub args_preview: String, // redacted, truncated
    pub expires_at: SystemTime,
    pub digest: String,       // SHA-256 of the exact call; the answer tokens are bound to it
}

pub struct Decision { pub id: String, pub approve: bool, pub by: String }

#[async_trait]
pub trait Adapter: Send + Sync {
    fn name(&self) -> &'static str;
    /// Deliver the question (message with Approve / Deny).
    async fn send(&self, req: &ApprovalRequest) -> Result<()>;
    /// Run until shutdown, pushing *verified* decisions into the sender.
    async fn listen(&self, out: mpsc::Sender<Decision>) -> Result<()>;
}
```

The core never knows which channel answered. A new channel is one file implementing `Adapter` and
one entry in config. Because every adapter is **outbound-only**, none needs a public URL.

| Adapter | How it works outbound-only | Version |
|---|---|---|
| `discord` | Gateway websocket (outbound) for button interactions; your own bot posts the request with Approve / Deny buttons, and edits the message to show who answered | v0.1 |
| `telegram` | `sendMessage` with inline keyboard; `getUpdates` long-poll for button taps (plain HTTP, no heavy bot crate) | v0.4 |
| `slack` | Socket Mode (outbound websocket) for button interactions | v0.4 |
| `sms` | Your own Bird account: send the question with a six-digit code, poll the message list for `YES <code>` / `NO <code>` (costs money; US carrier registration) | built early |
| `teams` | Needs a registered bot; community contribution | later |

**Approval security rules (all adapters)**
- Every approval is bound to the exact call: `digest` is SHA-256 over sorted-key compact JSON of
  `{"arguments": …, "tool": …}`, and the answer tokens are `HMAC(key, "icy2|<id>|<digest>|approve")`
  (or `deny`), with a key that is random per daemon run. Forged or replayed decisions, and a
  token for the same id but another call, are dropped. Right before running an approved call,
  icy computes the digest again from what it is about to send and refuses on a mismatch
  (`approval.digest_mismatch`).
- Approval ids are recorded in the database and can be decided once, ever. On start, the daemon
  closes any id an earlier run left open, so no answer can count after a restart.
- Only configured approver IDs may decide (Telegram user ID, Slack member ID, and so on).
  A stranger or a group member tapping a button changes nothing.
- Each request is single-use and expires. A second tap on a decided request does nothing.
- The message shows the exact action, never just "approve?".
- No decision is ever made by opening a link.

**Chat commands (v0.3):** `/status`, `/freeze`, `/freeze <agent>`, `/thaw`, from approver IDs only.
This is how you use the kill switch from your phone, with no web page and no open port.

---

## 7. Kill switch

- `icy freeze` (or `/freeze` in chat) sets a flag in SQLite and in memory. It is checked at step 2
  of every call, so it takes effect on the next call. Pending approvals for a frozen agent are denied.
- **Hard freeze (`--hard`):** also terminates the child processes of that agent's upstreams
  (Windows Job Objects, process groups on Unix), so a runaway local tool actually stops.
- `--all` freezes every agent. Freezing is reversible; `agent revoke` is permanent.

---

## 8. Security checklist

- Bind to `127.0.0.1` only. Reject requests whose `Host` is not the configured loopback address
  (DNS-rebinding defense). No CORS headers.
- Agent keys: 256-bit random, hashed at rest, constant-time compare, shown once, rotatable.
- Admin token file restricted to the current user. CLI-to-daemon calls require it.
- Spawned upstreams get an **allowlisted environment**, not the daemon's whole environment.
- Upstream secrets from environment only; never logged, never returned to agents.
- Request, argument and log-preview size limits; timeouts on every outbound call.
- `cargo deny` / `cargo audit` in CI. `#![forbid(unsafe_code)]` outside the OS-process module.
- Tests for: freeze path (including a pending approval), allowance atomicity under parallel calls,
  `deny` precedence, approval timeout = deny, HMAC rejection, redaction, Host-header rejection.
- `SECURITY.md`: threat model, what icy does not protect against, how to report a bug.

---

## 9. Dependencies (kept deliberately few)

`tokio`, `axum` (loopback server), `rmcp` (official Rust MCP SDK: server types and clients for
stdio and HTTP upstreams), `rusqlite` (bundled SQLite), `serde` + `toml`, `reqwest` (rustls) for
adapters, `clap`, `tracing`, `sha2` + `hmac` + `rand`, `anyhow`/`thiserror`, `async-trait`.

First spike before building on rmcp: proxy one tool call end to end (HTTP in, stdio upstream out)
and confirm the SDK can expose a *dynamic* tool list aggregated from upstreams.

---

## 10. Versions

| Version | Contents |
|---|---|
| **v0.1** | Daemon, loopback MCP proxy to stdio + HTTP upstreams, agent keys, freeze/thaw (incl. `--hard`), audit log, adapter trait + `discord` adapter (buttons, approver IDs), `sms` adapter (Bird, experimental), `icy ask`, tests, README with demo GIF |
| **v0.2** | Allowances (calls and declared costs, per day/week), allow/ask/deny rules, auto-freeze on limit |
| **Easy setup** | For non-developers: signed installers (Windows/macOS), `icy setup` guided first run (pick tools, connect the phone with a QR code, choose rules in plain words, which is the rule builder survey), runs in the background at login. Next priority after v0.1 |
| **v0.3** | Answered-elsewhere updates (first decision wins, the other channels' messages are edited to say who answered), chat commands (`/status`, `/freeze`, `/thaw`) |
| **Decider** | Optional decision model step (Laya local, Jev hosted): `[decider]` config, scoring before `ask`, thresholds and always-ask/deny lists, fail closed, audit of scores, `icy decider try` and the rule builder that generates `questions.json` and the config. After v0.3 |
| **v0.4** | Telegram and Slack adapters, `icy bridge` for stdio-only agents |
| **later** | Dry-run replay, Teams (community), service installers, optional remote relay |

---

## 11. Repo layout

```
icy/
  Cargo.toml
  README.md          # tagline, demo GIF, 5-minute setup
  SECURITY.md
  LICENSE-MIT  LICENSE-APACHE
  src/
    main.rs  cli.rs  config.rs
    daemon.rs        # loopback server, routing, lifecycle
    mcp/{server.rs, upstream.rs}
    policy.rs  store.rs  approvals.rs  redact.rs  killswitch.rs
    adapters/{mod.rs, discord.rs, sms.rs}
  tests/
  conformance/       # JSON cases every implementation must pass
  examples/{icy.toml, claude-code-hook.md}
```

Distribution: `cargo install icy`, GitHub Releases binaries (via `cargo-dist`) for Windows, macOS
and Linux, then winget/Homebrew. The `icy` crate name is free on crates.io as of 2026-11-24.

---

## 12. README opening (draft)

> **icy: I check, you run.**
> Your agent gets one local URL. You get the final say.
>
> - **Intercept** every tool call.
> - **Confirm** the risky ones on your phone.
> - **Yield** only when you say so, and freeze everything with one tap.
>
> One binary. No server. Nothing exposed to the internet. MIT or Apache-2.0.

---

## 13. Open items

1. New GitHub account/org for the public repo (owner is creating new accounts).
2. Install the Rust toolchain on the build machine (not installed as of 2026-11-24).
3. `icy.run` becomes the docs/landing site; it can move to the owner's new Cloudflare account
   whenever it is created (no hosted runtime depends on it).
4. Decider: run Laya locally and confirm its `/v1/systemone` response (the `route` field and the
   `noul` and `score` shapes) before coding against it. The Jev docs disagree with themselves on
   how the SDK reads answers (`response.scores[...]` vs `response.answers[...]`); the HTTP shape is
   the one to trust. Decide whether `laya.Learner` (noncommercial licence) stays out of icy.
