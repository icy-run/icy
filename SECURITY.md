# Security

icy sits between always-on agents and tools that act on real things, so its security story should be
plain. This page says what icy protects against, what it does not, and how to report a bug.

## Reporting a vulnerability

Please email **dev@icy.run** with steps to reproduce. Don't open a public issue for security
bugs. You'll get a reply within a few days. Fixes ship as a new release with a note in the
changelog, and reporters are credited unless they'd rather not be.

## What icy is for

icy is a local checkpoint for **MCP tool calls that go through it**. One owner, one machine.

It protects against:

- **An agent doing more than you meant.** Every call is checked against your rules
  (`allow` / `ask` / `deny`). Anything unlisted needs your approval.
- **Runaway behaviour.** `icy freeze` stops an agent at its next call and denies its pending
  approvals. `--hard` also stops the local tool processes and everything they spawned
  (Windows Job Objects, Unix process groups).
- **Other software on your machine, or web pages, reaching your tools.** icy listens on
  loopback only, requires a per-agent key, rejects foreign `Host` and `Origin` headers
  (DNS rebinding and cross-site requests), and limits request size.
- **Forged approvals.** Each approval button carries an HMAC made with a key that exists only
  in the daemon's memory. Answers are single-use, expire, and are ignored once a request is
  decided or frozen.
- **Secrets leaking into logs and phones.** The audit log and approval messages hold a
  redacted, truncated preview of the arguments plus a hash, never the full payload.

## What icy does not protect against

- **icy is not a sandbox.** It can't stop an agent from using tools that don't go through it,
  such as an agent's built-in shell. A hook (`icy ask`) can cover those for agents that support
  hooks. See `examples/claude-code-hook.md`.
- **Prompt injection.** A tool result can still mislead the agent. icy limits what the agent
  can then do; it doesn't make the agent trustworthy.
- **Malicious upstream servers.** icy passes a server's answers through unchanged. Only
  connect servers you trust.
- **Someone with access to your user account.** They can read icy's admin token and database,
  just as they can read your other files.
- **Your approval channel.** With Discord, anyone who can see the channel can read them, and Discord stores them. Only the
  user IDs in `approver_ids` can answer, so whoever controls one of those accounts, or your bot
  token, matters: keep both safe.
  With SMS, Bird and the phone carriers can read the questions. A reply counts only from a number
  in `to` that quotes the open six-digit code. Sender numbers can be forged, so the code is the
  real protection, and anyone who can read your texts can approve.
- **Spend.** icy counts calls, not money.

## How it is built

- Rust with `#![forbid(unsafe_code)]`.
- Agent keys are 256 random bits, stored only as SHA-256 hashes, shown once.
- The admin token lives in `~/.icy/admin.token`, readable only by your user.
- Secrets for upstreams and adapters come from environment variables, never the config file.
- Local tool servers get an allowlisted environment, not the daemon's whole environment.
- When anything is unclear (store error, channel down, approval timeout), icy says no.

The full design is in [`SPEC.md`](SPEC.md).
