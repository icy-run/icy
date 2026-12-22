# Changelog

All notable changes to `icy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Approvals through your own inbox on Cloudflare (`deploy/cloudflare`), set up with a **Deploy to Cloudflare** button.
- Approvals through your own Discord bot (`[discord]` in `icy.toml`), over Discord's gateway, with no hosted service or public address needed.
- Approvals through your own Slack app (`[slack]` in `icy.toml`), over Slack's Socket Mode, with no hosted service or public address needed.
- Approvals through your own Telegram bot (`[telegram]` in `icy.toml`), with no hosted service or public address needed.
- Core Rust Reference Monitor workspace (`icy-types`, `icy-canon`, `icy-pdp`, `icy-config`, `icy-store-sqlite`, `icy-approve`, `icy-vault`, `icy-decider`, `icy-intent`, `icy-sandbox`, and `icy-local`).
- Committed JSON Schema contracts (`schemas/`) and starter agent packs (`packs/`).
- Automated CI checks (`cargo fmt`, `cargo clippy`, `cargo test`, `cargo deny`, `gitleaks`, CodeQL, `cargo-fuzz`, and OpenSSF Scorecard).

### Fixed
- README install, setup, and command sections now match the shipped `icy` binary.

### Security
- Enforced fail-closed defaults, strict unknown-field rejection, kernel-backed path confinement, URL/SSRF validation, and RAM-only secret vaulting.
- Documented private vulnerability reporting and response SLAs in `SECURITY.md`.
- Hardened IPv4/IPv6 special-use URL guard classification against CWE-918 SSRF bypasses (RFC 6890 ranges, IPv4-mapped and IPv4-translated SIIT, NAT64, 6to4, Teredo, site-local, SRv6, documentation `3fff::/20`, and other non-global IPv6 blocks) in `crates/icy-canon` and the legacy `src/target.rs` guard. Credit: **Rein**.