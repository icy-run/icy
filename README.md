<p align="center">
  <a href="https://icy.run">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/icy-mark-dark.svg">
      <img src="./assets/icy-mark-light.svg" width="76" height="76" alt="icy logo, a terminal prompt">
    </picture>
  </a>
</p>

<h1 align="center">icy</h1>

[![CI](https://github.com/icydotrun/icy/actions/workflows/ci.yml/badge.svg)](https://github.com/icydotrun/icy/actions/workflows/ci.yml)
[![cargo-deny](https://github.com/icydotrun/icy/actions/workflows/deny.yml/badge.svg)](https://github.com/icydotrun/icy/actions/workflows/deny.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/icydotrun/icy/badge)](https://scorecard.dev/viewer/?uri=github.com/icydotrun/icy)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18487/badge)](https://www.bestpractices.dev/projects/18487)

<p align="center"><strong>Trust but verify your agentic workflows.</strong><br>Define, build, and own the notification layer.</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="https://icy.run/docs">Docs</a> ·
  <a href="https://icy.run">Website</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="https://x.com/icy_run">X</a>
</p>

<p align="center">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT or Apache-2.0"></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/rust-1.88%2B-orange" alt="Minimum Rust version 1.88"></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="800" alt="Illustration of an icy approval request on a phone: inbox-helper wants to send an email, with Deny, Chat, and Approve buttons.">
</p>

**Don't trust the model. Trust the gate.** Your always-on agents run on models from companies you don't control. **icy** (*I check, you run — Intercept, Confirm, Yield*) is a local-first gateway in Rust that sits between those agents and their tools, and treats every model the same, because it trusts none of them. It has no model inside and sends nothing to any AI company. Your agent connects to one loopback URL on your machine instead of talking to your tools directly. Every call stops at icy first: safe actions run, risky ones wait for your approval on your phone, silence means no, a kill switch freezes everything on the next call, and every decision is logged locally with secrets redacted.

## Features

- **One local URL for every MCP tool.** icy binds strictly to `127.0.0.1` and exposes one streamable-HTTP MCP endpoint (`http://127.0.0.1:8737/mcp`). Behind it, icy manages both local `stdio` MCP servers (with an allowlisted environment) and remote HTTP MCP servers. Tools are namespaced `upstream__tool`, and upstream credentials stay with icy — never in the agent's environment.
- **Per-agent keys & glob rules.** Each agent gets a 256-bit random key (SHA-256 hashed at rest, printed once, revocable anytime) and its own `allow` / `ask` / `deny` rules in `~/.icy/icy.toml`. Exact match wins, then longest pattern, then `deny > ask > allow`. Anything unlisted defaults to `ask`. **Denied tools are hidden** from the agent's tool list. `[[agents.<name>.when]]` conditions look at argument values (`equals`, `glob`, anchored `regex`, `in`, `not_in`, `domain_of`, `path_under`, on canonical paths and commands) and can only tighten: "ask unless the URL is on docs.rs", "deny writes outside ~/projects". A missing or unreadable argument asks.
- **Fail-closed phone approvals (your own Discord bot; SMS experimental).** Risky calls send the exact action to your phone over outbound-only connections — no inbound port, no tunnel, no public server. Buttons are HMAC-signed, single-use, and expire (`timeout_seconds`, default `120`). Timeout or unreachable channel means **deny**.
- **Instant kill switch.** `icy freeze <agent>` or `icy freeze --all` blocks the next call immediately and denies pending approvals. Add `--hard` to terminate spawned upstream child processes outright (Windows Job Objects / Unix process groups). Works even while the daemon is stopped.
- **Hooks for built-in tools (`icy ask`).** Gate non-MCP tools (like Claude Code's shell or file editor) via `icy ask --agent <name> --summary -`. Reads plain text or Claude Code `PreToolUse` JSON from stdin; exits `0` on approve, `2` on deny, timeout, or error.
- **Checks that only tighten.** After the rules, icy runs its own checks; each can turn a call into `ask` or `deny`, never into `allow`. A tool whose definition changed since icy first saw it needs approval until you accept it (`icy pins accept`). A credential (API key, token, private key) in the arguments of a tool that can send data out needs approval; tools on a remote server always count as outbound; on a local server, only you can mark tools local (your answer to `icy upstream review`, or the config); a tool's own `openWorldHint = true` still makes it outbound. Until you answer, every tool counts as outbound. A URL argument aimed at this machine, the local network or a cloud metadata service is refused. Per-agent budgets ask on loops, on retries aimed at a new target right after a block, and (if you set a rate) on bursts. An approval covers only the exact call it was asked for.
- **Local audit log with redaction.** Every call, decision, approver, duration, and a truncated redacted preview is stored locally in SQLite (`~/.icy/icy.db`). Rows are hash-chained; `icy audit verify` reports an edited, missing or cut-off row. With `[audit] anchor` set, the chain head is also published, at startup, every `anchor_interval_seconds`, and on every approval: to a file outside the agent's reach and/or a signed HTTPS endpoint. Discord approval messages also show the current head. `icy audit verify --anchor` compares the log with those anchors.

## Install

Requires Rust 1.88 or newer on Windows, macOS, or Linux. Build and install from source:

```bash
git clone https://github.com/icy-run/icy
cd icy
cargo install --path .
```

This puts `icy` on your `PATH` (in `~/.cargo/bin`). To build without installing, run `cargo build --release`; the binary is `target/release/icy` (`target\release\icy.exe` on Windows).

## Quickstart

### 1. Initialize `~/.icy`

```bash
icy init
```

Creates `~/.icy/icy.toml`, a private admin token (`~/.icy/admin.token`), and the local database (`~/.icy/icy.db`). Set `ICY_HOME` to use a different directory.

### 2. Configure upstreams, rules, and approvals

Edit `~/.icy/icy.toml` (see [`examples/icy.toml`](./examples/icy.toml) for a full template — no secrets go in this file):

```toml
listen = "127.0.0.1:8737"

[upstreams.files]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/projects"]
env_allow = []
outbound = false   # local only: credentials in its arguments don't ask

[upstreams.github]
url = "https://example-mcp.invalid/mcp"
token_env = "ICY_UPSTREAM_GITHUB_TOKEN"

[agents.claude-code.tools]
"files__read_*" = "allow"
"files__list_*" = "allow"
"github__list_*" = "allow"
"*__delete*" = "deny"
"*" = "ask"

[approvals]
adapters = ["discord"]
timeout_seconds = 120

[adapters.discord]
token_env = "ICY_DISCORD_TOKEN"
channel_id = "000000000000000000"
approver_ids = ["000000000000000000"]   # only these users can answer
```

> **Windows note:** Run npm-based local servers through `cmd`: `command = "cmd"`, `args = ["/c", "npx", ...]`.

### 3. Set up approvals on your phone (Discord)

You run your own bot, so nothing goes through an icy server.

1. In the Discord developer portal (discord.com/developers/applications), create an application, open Bot, and copy the token. Leave "Interactions Endpoint URL" empty, or taps never reach icy.
2. Invite the bot to your server (OAuth2, scope bot) with View Channels and Send Messages, and give it access to a private channel.
3. In Discord, turn on Developer Mode (Settings, Advanced), then copy the channel ID and your own user ID.

4. Put the IDs in `[adapters.discord]` above and export the token:

```bash
export ICY_DISCORD_TOKEN="your bot token"
```

Questions include a redacted preview of the arguments and are stored by Discord, so keep the channel private.

#### Or approve by text message

SMS is experimental: approval of the provider number is still pending. Discord is the main channel.

You use your own [Bird](https://bird.com) account, which charges per message. You need a Bird API key that starts with `bk_us1_` or `bk_eu1_`, a number your workspace owns that can send and receive texts, and your country enabled for SMS. Carriers may require you to register the number first.

```toml
[approvals]
adapters = ["sms"]

[adapters.sms]
api_key_env = "ICY_BIRD_API_KEY"
from = "+15550000001"        # a number your Bird workspace owns
to = ["+15550000002"]        # only these numbers can answer
```

```bash
export ICY_BIRD_API_KEY="bk_us1_..."
```

Reply `YES <code>` or `NO <code>` with the six-digit code in the message. The text includes a short redacted preview of the arguments.

### 4. Add an agent and start the daemon

```bash
icy agent add claude-code      # prints the agent's Bearer key once
icy daemon                     # listens on 127.0.0.1:8737
```

### 5. Connect your agent

Point any streamable-HTTP MCP client at `http://127.0.0.1:8737/mcp` with its Bearer key. For Claude Code:

```bash
claude mcp add --transport http icy http://127.0.0.1:8737/mcp \
  --header "Authorization: Bearer YOUR_AGENT_KEY"
```

To also gate Claude Code's built-in `Bash`, `Write`, and `Edit` tools, see [`examples/claude-code-hook.md`](./examples/claude-code-hook.md).

## CLI reference

| Command | What it does |
| --- | --- |
| `icy init` | Create `~/.icy/` with `icy.toml`, private `admin.token`, and `icy.db` |
| `icy daemon` | Run the loopback MCP gateway in the foreground |
| `icy agent add <name>` | Create an agent and print its 256-bit key once |
| `icy agent revoke <name>` | Permanently revoke an agent's key |
| `icy agent list` | List agents and whether each is frozen |
| `icy freeze <agent> \| --all [--hard]` | Block the next call; `--hard` stops running local upstream processes |
| `icy thaw <agent> \| --all` | Lift a freeze |
| `icy status` | Daemon state, agents, 24h call counts, upstreams, pending approvals |
| `icy log [-n 50] [--agent <name>]` | Recent calls, decisions, durations, and redacted previews |
| `icy pins list` / `icy pins accept <tool> \| --all` | Show pinned tool definitions; accept a changed one |
| `icy upstream list` / `review` / `set <name> yes\|no` | Whether each server's tools can send data out; `review` asks once per server whose tools don't say |
| `icy audit verify [--anchor]` | Check the audit log's hash chain (`0` = intact, `1` = edited, missing or cut-off rows); `--anchor` also checks it against the recorded anchors |
| `icy ask --agent <name> --summary <text \| ->` | Blocking approval for hooks/scripts (`0` = approve, `2` = deny/timeout) |
| `icy observe --agent <name>` | Record a Claude Code hook event (stdin) in the audit log; never asks, always exits `0` |

## How a tool call flows

1. **Auth & host check:** Rejects non-loopback `Host` headers (DNS-rebinding defense) and unknown or revoked Bearer keys.
2. **Freeze check:** If the agent or global kill switch is set, returns a frozen error immediately.
3. **Policy evaluation:** Matches `[agents.<name>.tools]` rules (`exact` → `longest glob` → `deny > ask > allow` → default `ask`), then runs icy's checks (tool pins, credential scan, URL guard, budgets). The call gets the strictest answer.
4. **Approval:** On `ask`, sends an HMAC-signed, single-use request over the configured outbound adapter and waits up to `timeout_seconds` (timeout = deny).
5. **Upstream call:** Invokes the local stdio or remote HTTP MCP server and returns its response.
6. **Audit:** Writes one redacted, hash-chained row to `~/.icy/icy.db`.

## Limits of the checks

- **The URL guard checks the network, with one race left.** It finds URLs anywhere in arguments, resolves host names and follows redirects with `HEAD`, refusing any refused address. Without `pin_resolved_ip` (per tool, under `[checks]`), a name can still resolve to a different address when the tool connects (DNS rebinding). Pinning rewrites only a whole `http`/`https` URL argument to the checked IP (an `https` certificate check may then fail), and redirects the tool follows after connecting are checked but not pinned. It can be set to `ask` or `off` under `[checks]`.
- **The audit chain and anchors detect edits; they do not prevent them.** Someone who can write both `icy.db` and `icy.head` can rewrite the whole chain. Anchoring (`[audit] anchor_file` outside the agent's reach and/or `anchor_url` at an HTTPS endpoint, verified with `icy audit verify --anchor`) catches that, but a local administrator who can also edit the local anchors and `anchor_file` can still cover their tracks locally: only an anchor they cannot write (the remote endpoint's record) proves nothing was rewritten. `anchor = "required"` makes icy refuse to serve if anchoring fails.

## What icy is not

- **Not a sandbox.** icy governs MCP tool calls routed through it. Built-in agent tools (such as an agent's native shell) bypass MCP unless gated with an `icy ask` hook.
- **Not a real-time LLM spend meter.** MCP calls do not report model token cost.
- **Not prompt-injection proof.** icy logs, redacts, and pauses risky actions for human review, but cannot guarantee an agent won't be misled by untrusted tool output.

## Learn more

- [Docs](https://icy.run/docs): configuration, rules, approvals, and the kill switch in depth.
- [`SECURITY.md`](./SECURITY.md): threat model and how to report a vulnerability.
- [`SPEC.md`](./SPEC.md): the full technical design.

## License

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT license](./LICENSE-MIT), at your option.
