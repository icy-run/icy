# Changelog

All notable changes to `icy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0]

The first release.

### Added
- Windows support: a sandbox for local tool servers, and the same file and key checks as on Linux and macOS.
- Request ids (`X-Icy-Request-Id`): an agent can give a call its own id, look up what happened to it, and never send it twice. See `docs/held-actions.md`.
- Held actions (`held_actions` under `[cloud]`, off by default): the owner can answer an ask later, and a signed yes lets that exact call go out once. See `docs/held-actions.md`.
- Watch-only agents (`watch_only` and `read_tools` under `[agents.<id>]`): icy checks and records each call but only sends the tools you list.
- `icy hook` now sends an ask to the owner and waits for the answer, so built-in shell and file tools can be approved from a phone.
- `icy log local` shows each call's result (succeeded, failed or unknown) and, with `--json`, the SHA-256 of the rules that applied.
- `parent` under `[agents.<id>]`: a worker can never do more than the agent that started it, and freezing the parent stops the worker.
- `icy freeze --hard` ends local tool servers and everything they started.
- Approvals through your own inbox on Cloudflare (`deploy/cloudflare`), set up with a **Deploy to Cloudflare** button.
- Approvals through your own Discord bot (`[discord]` in `icy.toml`), over Discord's gateway, with no hosted service or public address needed.
- Approvals through your own Slack app (`[slack]` in `icy.toml`), over Slack's Socket Mode, with no hosted service or public address needed.
- Approvals through your own Telegram bot (`[telegram]` in `icy.toml`), with no hosted service or public address needed.
- Core Rust Reference Monitor workspace (`icy-types`, `icy-canon`, `icy-pdp`, `icy-config`, `icy-store-sqlite`, `icy-approve`, `icy-vault`, `icy-decider`, `icy-intent`, `icy-sandbox`, and `icy-local`).
- Committed JSON Schema contracts (`schemas/`) and starter agent packs (`packs/`).
- Automated CI checks (`cargo fmt`, `cargo clippy`, `cargo test`, `cargo deny`, `gitleaks`, CodeQL, `cargo-fuzz`, and OpenSSF Scorecard).

- `private_tools` under `[upstreams.<name>]` lists the tools whose answers are private, such as an inbox. Until now icy only knew private content by its file path.
- `answers = "trusted"` under `[upstreams.<name>]`, for a tool server whose answers only your own systems write.
- `icy clear-labels` lets an agent you've restarted begin without its old labels. It needs the admin password.

### Changed
- icy now asks before a shell command installs packages or runs one it may first download (`npm install`, `npx`, `pip install`, `uv run`, `cargo install`, `brew install` and the like), whatever your rules allow. Everyday commands such as `npm test` and `cargo build` don't ask, and neither do `npx --no-install` and `uv run --no-sync`, which only use what is installed.
- icy now asks before a call changes a file that decides what an agent or shell does later: `CLAUDE.md`, `AGENTS.md`, `.claude/`, `.cursor/`, `.mcp.json`, git hooks and settings, and shell startup files.
- An agent is told which kind of check refused its call, and no longer the path, amount, limit or rule behind it. `icy log local` now shows you those for each refused call.
- You may be asked more often. A tool server's answers now count as untrusted unless you set `answers = "trusted"`, and labels follow an agent into its new sessions. An approval that covers several calls ends when the agent first reads something untrusted, as before, so that happens sooner too.
- icy now finds paths, web addresses and amounts in a tool's arguments by what they look like, at any depth, and not only under names such as `path` and `url`. A path outside a server's `allowed_roots` is refused whatever it is called. A path sent to a server without `allowed_roots`, or an amount the spend caps can't count, is a question for you.
- A payment is counted before it is sent, so one whose result is unknown still counts after a restart. A payment icy can't count isn't sent.
- The Claude Code hook example sets `"onFailure": "block"`. If you use the hook, add that line: without it, Claude Code runs the tool when the hook crashes, times out or is missing.

### Fixed
- Approval cards spell out every character that hides or reorders text, such as zero-width spaces and tag characters, wherever you answer.
- A command started through `timeout`, `setsid`, `stdbuf` or `ionice` is now judged like the command itself.
- Identical retries from an agent that had read something untrusted each asked you again. Now they share one question.
- The paired service is now told when a yes runs out unused, or when an action is closed because its file changed.
- A power cut could undo icy's last records, so a call or a used yes could go out again. Each record now reaches the disk before the call goes out.
- `icy hook` no longer turns every allowed built-in tool call into an ask. These tools have no schema to pin.
- A call to a tool server is no longer sent if icy can't record it first.
- README install, setup, and command sections now match the shipped `icy` binary.

### Security
- Answers from tools such as `get_issue` now count as untrusted. Before, icy went by the tool's name and missed most of them, so an agent that had also read something sensitive could send data out without an ask.
- An agent can no longer drop its labels by switching to a new session id.
- If icy can't save where an answer came from, the agent doesn't get the answer. Before, it got the answer and icy only logged a warning.
- A file or note is labelled before it is written, and isn't written if that fails.
- Held actions: the owner now sees everything that `redact_fields` doesn't hide. Before, an agent could make its own text look hidden.
- An argument in `redact_fields` is now hidden even if the agent made it look like it was already hidden.
- Held actions: a freeze cancels every unused yes it covers. Before, one could still be used after the freeze ended.
- `icy up` always has an admin password. If you don't set one, icy creates it in `~/.icy/admin.token`. Before, any program on the computer could lift a freeze, accept changed tools or release a held action.
- Hashes of hidden values that leave the device are now keyed, in log rows, telemetry and approval requests, so a short hidden value can't be guessed from them. In log rows, the hash no longer matches the plain SHA-256 in the local log. Match rows by `call_id`.
- Hiding an argument that holds a path or web address now also hides the resolved path or address in the approval request.
- Enforced fail-closed defaults, strict unknown-field rejection, kernel-backed path confinement, URL/SSRF validation, and RAM-only secret vaulting.
- Documented private vulnerability reporting and response SLAs in `SECURITY.md`.
- Hardened IPv4/IPv6 special-use URL guard classification against CWE-918 SSRF bypasses (RFC 6890 ranges, IPv4-mapped and IPv4-translated SIIT, NAT64, 6to4, Teredo, site-local, SRv6, documentation `3fff::/20`, and other non-global IPv6 blocks) in `crates/icy-canon` and the legacy `src/target.rs` guard. Credit: **Rein**.
