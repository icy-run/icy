# Security Policy

## Architecture & Trust Boundaries

`icy` is split into two binaries with strict cryptographic and network boundaries:

1. **`icy-local` (Open Source — runs on your laptop or VPS):**
   - Binds strictly to `127.0.0.1:8737` (loopback only; refuses `0.0.0.0` unless explicitly overridden).
   - Holds all local filesystem access, MCP upstream credentials, `icy-vault` ephemeral secrets, and the local SQLite WAL audit database.
   - Opens an **outbound-only** TLS WebSocket tunnel (`wss://app.icy.run/v1/relay`) authenticated via local Ed25519 device keys (`0600` permissions). Zero inbound firewall ports are required.
2. **`icy-cloud` (`app.icy.run` — Managed Control Plane):**
   - Never receives your MCP API keys, raw LLM prompts, plaintext `icy-vault` secrets/canaries, or local files unless an agent explicitly passes unredacted text as arguments to an escalated `ASK`/`STAGE` tool call (which you can prevent per-field via `[sealed_handles].redact_fields`).
   - Receives canonicalized action diffs (`canonical_diff`) for `ASK`/`STAGE` approvals, audit metadata, and `FREEZE` commands when `[cloud].enabled = true`.
   - Signs every `ApprovalDecision`, `ApprovalGrant`, `FreezeCommand`, and `PolicySync` with its Ed25519 key; `icy-local` verifies both `cloud_sig` and the exact `body_sha256` match against the call held in memory before executing.

---

## Privacy & Data-Flow Scope

### Cloud Approval Metadata Scope
When `[cloud].enabled = true` (paired with `app.icy.run`), **`canonical_diff` tool arguments for `ASK` and `STAGE` calls traverse `app.icy.run`**—and are forwarded to **Discord** and/or **Twilio SMS** if you have enabled those notification channels—so the human owner can inspect the exact action being approved or released from the Morning Outbox.

- **What crosses the relay on `ASK`/`STAGE`:** Tool name, agent/session identifiers, raw provenance entries, and the canonicalized tool arguments (`canonical_diff`) for that escalated call (subject to `[sealed_handles].redact_fields` below).
- **What never leaves `icy-local`:** Upstream MCP API keys/tokens, raw LLM conversation prompts, `ALLOW`-only read results, plaintext `icy-vault` secrets or canary values, and any tool argument field configured under `[sealed_handles].redact_fields`.
- **Offline / Local-Only Mode:** Setting `[cloud].enabled = false` disables the outbound WSS relay entirely so zero approval metadata leaves the local host.

### Field Redaction (`redact_fields`)
To keep sensitive payloads (such as outbound email bodies or file write contents) strictly on your local machine even when a call is escalated to `ASK` or `STAGE`, configure `[sealed_handles].redact_fields` in `icy.toml`:

```toml
[sealed_handles]
enabled = true
redact_fields = [
  "gmail__send.body",
  "files__write.content",
]
```

Before an `ApprovalRequest` or `StagedAction` leaves `icy-local`, every matching field is replaced in `canonical_diff` with a local opaque handle (`{{ICY_REF:redacted:...}}`) accompanied only by its byte length and SHA-256 digest preview. The plaintext value stays strictly in `icy-local` RAM and never traverses `app.icy.run`, Discord, or Twilio SMS.

---

## Same-UID Local Threat Model

`icy-local` enforces policy, taint, Ring-0 canonicalization, and secret sealing as a user-space local security gateway. **It cannot isolate itself from an arbitrary local bash or code-execution agent running as the exact same OS UID without OS-level confinement.** If an untrusted local process shares your exact OS UID without a sandbox:

- It can read files owned by your UID under `~/.icy/` (including `icy.toml`, local SQLite audit DB `icy.db`, Ed25519 device keys, and agent bearer tokens).
- It can send OS signals (such as `SIGKILL`) to terminate `icy-local` or attempt to bypass the gateway by invoking upstream tools directly.

**Recommended OS Isolation Defenses for Untrusted Local Bash Agents:**
- **Separate OS UID + `SO_PEERCRED`:** Run untrusted agents under a dedicated unprivileged OS user account (distinct UID from the user running `icy-local`), bind `[agents.<id>].allowed_uid` over the Unix domain socket, and restrict `~/.icy/` permissions to `0700`/`0600`.
- **Linux Landlock & Seccomp (`icy-sandbox`):** Confine agent child processes with Linux Landlock filesystem rules and seccomp syscall filters so they cannot access `~/.icy/` or open direct outbound sockets.
- **macOS Seatbelt:** Wrap untrusted local agents in a Seatbelt sandbox profile denying reads to `~/.icy/` and direct network egress.
- **MicroVM Isolation (`boxd.sh`):** For fully untrusted autonomous coding or bash agents, run the agent inside a `boxd.sh` microVM and expose only the authenticated `icy-local` gateway endpoint across the VM boundary.

---

## Verifiable Guarantees (Enforced in CI)

Every claim below is gated by automated tests in the workspace:

- **Fail-Closed Execution:** Parse errors, JSON-RPC batch arrays, empty resource lists, approval TTL expirations, and lost relay connections default strictly to `DENY`.
- **Strict TLS Verification:** All outbound HTTP and WebSocket connections use `rustls` (`openssl-sys` and `native-tls` are banned via `deny.toml`). Automated tests assert certificate validation is never weakened (`danger_accept_invalid_certs` is forbidden).
- **Zero-Exfil Relay Frame Proof:** Integration tests capture every outbound `DeviceToCloud` WSS frame and assert that zero raw prompts, zero upstream credentials, and zero plaintext `icy-vault` secrets or canary strings leave `icy-local`.
- **Zero-Exposure Vault & Canaries:** Sealed handles (`{{ICY_REF:...}}`) and active canary tokens live strictly in RAM wrapped in `zeroize::Zeroizing<String>` and are wiped on session close or `FREEZE`. Only one-way SHA-256 hashes (`value_sha256`) of canaries are stored in SQLite.
- **Ring-0 Confinement & Pinning:** Filesystem checks use kernel `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux (strict component-wise `lstat` walk on macOS), URLs/IPs are validated at connect time and on every redirect hop, financial limits use exact `rust_decimal` + ISO-4217 math, and upstream MCP tool schemas are SHA-256 pinned against rug pulls.
- **ASPI-Safe Approvals:** Approval cards and Outbox items render strictly from canonicalized tool arguments and raw provenance—never agent-written prose.

---

## Verifying Release Binaries

Every official `icy-local` release is built with `cargo-dist` and signed with **SLSA Build Level 2** GitHub Artifact Attestations alongside SHA-256 checksums:

```bash
# Verify SLSA provenance with GitHub CLI
gh attestation verify icy-local-*.tar.xz --owner icy-run

# Verify SHA-256 checksum
sha256sum -c sha256sums.txt
```

You can also audit your local host configuration for unguarded or bypassing MCP servers at any time without modifying files:

```bash
icy doctor
```

---

## Supported Versions

Security fixes are applied to the latest minor release on `main`.

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |
| `< 0.1.0` | No |

---

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via:
- **GitHub Security Advisories:** https://github.com/icy-run/icy/security/advisories/new
- **Email:** security@icy.run

### What to Include
- Affected component (`icy-canon`, `icy-pdp`, `icy-vault`, `icy-sandbox`, `icy-local`, `icy-cloud`, etc.) and version/commit hash.
- Minimal reproduction steps, adversarial payload, or proof-of-concept test case.
- Impact assessment (e.g., Ring-0 path/SSRF bypass, taint escape, signature bypass, secret leak).

### Response Commitments
- **Acknowledgment:** Within 48 hours.
- **Triage & Severity Assessment:** Within 5 business days.
- **Fix & Coordinated Disclosure:** Critical bypasses (Ring-0 escape, signature forgery, secret exfiltration) are prioritized for patch release within 72 hours of confirmation.

### Out of Scope
- Attacks requiring root/administrator compromise of the host OS running `icy-local`.
- Vulnerabilities in third-party upstream MCP servers that do not bypass `icy-local`'s policy, taint, or confinement boundaries.
- Social engineering against `icy.run` maintainers or denial-of-service against local loopback sockets by an already-privileged local user.
