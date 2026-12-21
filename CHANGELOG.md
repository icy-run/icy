# Changelog

All notable changes to `icy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Core Rust Reference Monitor workspace (`icy-types`, `icy-canon`, `icy-pdp`, `icy-config`, `icy-store-sqlite`, `icy-approve`, `icy-vault`, `icy-decider`, `icy-intent`, `icy-sandbox`, and `icy-local`).
- Committed JSON Schema contracts (`schemas/`) and starter agent packs (`packs/`).
- Automated CI checks (`cargo fmt`, `cargo clippy`, `cargo test`, `cargo deny`, `gitleaks`, CodeQL, `cargo-fuzz`, and OpenSSF Scorecard).

### Security
- Enforced fail-closed defaults, strict unknown-field rejection, kernel-backed path confinement, URL/SSRF validation, and RAM-only secret vaulting.
- Documented private vulnerability reporting and response SLAs in `SECURITY.md`.