<p align="center">
  <a href="https://icy.run">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./assets/icy-mark-dark.svg">
      <img src="./assets/icy-mark-light.svg" width="76" height="76" alt="icy logo, a terminal prompt">
    </picture>
  </a>
</p>

<h1 align="center">icy</h1>

<p align="center"><strong>Trust but verify your agentic workflows.</strong><br>Define, build, and own the notification layer.</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> ·
  <a href="https://icy.run/docs">Docs</a> ·
  <a href="https://icy.run">Website</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="https://x.com/icy_run">X</a>
</p>

<p align="center">
  <a href="https://github.com/icydotrun/icy/actions/workflows/ci.yml"><img src="https://github.com/icydotrun/icy/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue" alt="License: MIT or Apache-2.0"></a>
  <a href="./Cargo.toml"><img src="https://img.shields.io/badge/rust-1.89%2B-orange" alt="Minimum Rust version 1.89"></a>
</p>

<p align="center">
  <img src="./.github/readme/hero.png" width="800" alt="Illustration of an icy approval request on a phone: inbox-helper wants to send an email, with Deny, Chat, and Approve buttons.">
</p>

**Don't trust the model. Trust the gate.** Your always-on agents run on models from companies you don't control. **icy** (*I check, you run — Intercept, Confirm, Yield*) is a local-first gateway in Rust that sits between those agents and their tools, and treats every model the same, because it trusts none of them. It has no model inside and sends nothing to any AI company. Your agent connects to one loopback URL on your machine instead of talking to your tools directly. Every call stops at icy first: safe actions run, risky ones wait for your approval on your phone, silence means no, a kill switch freezes everything on the next call, and every decision is logged locally with secrets redacted.

## Features

- **One local URL for every MCP tool.** icy binds to `127.0.0.1` and exposes one streamable-HTTP MCP endpoint (`http://127.0.0.1:8737/mcp`). Behind it, icy runs local `stdio` MCP servers in a sandbox and connects to HTTP ones. Tools are namespaced `upstream__tool`.
- **Allow, ask, or deny.** Rules live in `icy.toml` and are checked by a solver before icy starts. Anything without a rule is an ask. Spend caps and time-based rules can tighten the answer further.
- **Approvals on your phone.** Answer asks from Telegram, Discord or Slack with your own bot, from [your own inbox on Cloudflare](#your-own-inbox-on-cloudflare), or through [app.icy.run](https://app.icy.run). No answer, or a channel icy can't reach, means **deny**.
- **Kill switch.** `icy freeze` denies the next call from every agent, or from one of them.
- **Checks on the real target.** Paths, URLs, and shell commands are resolved before the rules run, and a tool whose description changed since icy first saw it is caught.
- **Local log.** Every decision becomes a row in a SQLite file on your machine.

## Install

icy runs on Linux and macOS. You need [Rust](https://rustup.rs) 1.89 or newer and [cvc5](https://github.com/cvc5/cvc5/releases), the solver icy uses to check your rules.

```bash
sudo apt-get install -y cvc5     # Ubuntu 24.04; elsewhere, put a cvc5 release on your PATH
cargo install --locked --git https://github.com/icydotrun/icy icy-local
icy selftest
```

## Quickstart

### 1. Create a config and an agent key

```bash
icy init --agent claude-code
```

This writes `icy.toml` in the current folder and prints the agent's key once. The file stores only a hash of it, so save the key now.

### 2. Add a tool server

This example uses the MCP filesystem server. Install it first: icy runs local servers in a sandbox without network access, so `npx` can't download anything from in there.

```bash
sudo npm install -g @modelcontextprotocol/server-filesystem
```

Then add it to `icy.toml`:

```toml
[upstreams.files]
transport = "stdio"
command = "mcp-server-filesystem"
args = ["/home/you/project"]
allowed_roots = ["/home/you/project"]
```

`icy init` already wrote starter rules that allow reading files and deny deleting them. To add your own:

```toml
[[rules]]
agent = "*"
tools = ["files__write_file"]
verdict = "ask"
```

### 3. Choose where you answer asks

Without one of these, every ask is denied.

#### Telegram, with your own bot

The bot is yours and icy connects out to Telegram, so you need no public address and nothing goes through an icy server.

1. In Telegram, message [@BotFather](https://t.me/BotFather), send `/newbot`, and copy the token.
2. Open your new bot and press **Start**. A bot can't message you first.
3. Before you start icy, get your user ID. It's the `id` under `from`:

   ```bash
   read -rs ICY_TELEGRAM_TOKEN && export ICY_TELEGRAM_TOKEN   # paste the token, then press Enter
   curl -s "https://api.telegram.org/bot$ICY_TELEGRAM_TOKEN/getUpdates"
   ```

4. Add this to `icy.toml`:

   ```toml
   [telegram]
   token_env = "ICY_TELEGRAM_TOKEN"   # the variable's name, never the token
   chat_id = 123456789                # your user ID, or a group's (negative) ID
   approver_ids = [123456789]         # only these users can answer
   ```

Each question shows the agent, the tool, and its arguments, with known credential formats masked. Telegram stores these messages and bot chats aren't end-to-end encrypted, so keep the chat private. Use a bot that nothing else reads from. A tap approves one call only.

`icy service install` doesn't pass on variables from your shell. If you use it, set `ICY_TELEGRAM_TOKEN` in the service's own environment.

#### Discord, with your own bot

Discord works the same way, through a bot you create. Follow [Approve from Discord](docs/discord-approvals.md).

#### Slack, with your own app

Slack works the same way, through an app you create in your own workspace. Follow [Approve from Slack](docs/slack-approvals.md).

#### Your own inbox on Cloudflare

One click puts a private approvals page on your own Cloudflare account. It's built to fit the free plan. You approve, deny or freeze from any browser, and icy keeps running on your computer.

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/icydotrun/icy/tree/main/deploy/cloudflare)

1. Run `openssl rand -hex 32` to make your sign-in token, and save it in a password manager. Never give it to an agent.
2. Press the button, sign in to Cloudflare, and connect GitHub or GitLab when it asks.
3. Paste the token as `ICY_INBOX_TOKEN`, then deploy.
4. Open the `workers.dev` address Cloudflare gives you, and sign in with the token.
5. Follow **Connect a computer** on that page. It has three steps, with your own address and key filled in.

The [inbox guide](deploy/cloudflare/README.md) covers what the inbox stores and its limits.

#### The web app

Connect icy to [app.icy.run](https://app.icy.run), the hosted service, and answer there.

### 4. Start icy and connect your agent

```bash
OPENSSL_CONF=/dev/null icy up
```

`OPENSSL_CONF=/dev/null` lets Node-based servers start inside the Linux sandbox. In another terminal, for Claude Code:

```bash
claude mcp add --transport http icy http://127.0.0.1:8737/mcp \
  --header "Authorization: Bearer YOUR_AGENT_KEY"
```

Any MCP client that speaks streamable HTTP works the same way.

## CLI reference

| Command | What it does |
| --- | --- |
| `icy init` | Write a starter `icy.toml` and print an agent key |
| `icy up` | Check the rules and start the gateway on `127.0.0.1:8737` |
| `icy freeze` / `icy unfreeze` | Stop or resume every agent; add `--scope agent --target <name>` for one |
| `icy log local` | Show recent decisions |
| `icy doctor` | Check your setup without changing anything |
| `icy selftest` | Run the built-in security checks |
| `icy pin refresh` | Accept changed tool descriptions |
| `icy login` | Create this device's key and a link to pair it with app.icy.run |
| `icy service install` | Start icy when you log in (systemd or launchd) |

`icy --help` lists the rest.

## What icy is not

- **Not a sandbox.** icy governs MCP tool calls routed through it. Built-in agent tools (such as an agent's native shell) bypass MCP unless gated with an `icy hook` hook.
- **Not a real-time LLM spend meter.** MCP calls do not report model token cost.
- **Not prompt-injection proof.** icy logs, redacts, and pauses risky actions for human review, but cannot guarantee an agent won't be misled by untrusted tool output.

## Learn more

- [Docs](https://icy.run/docs): configuration, rules, approvals, and the kill switch in depth.
- [`SECURITY.md`](./SECURITY.md): threat model and how to report a vulnerability.
- [`SPEC.md`](./SPEC.md): the full technical design.

## License

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT license](./LICENSE-MIT), at your option.
