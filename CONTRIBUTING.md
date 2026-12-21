# Contributing to icy

Thank you for your interest in contributing to `icy`. Contributions are submitted via GitHub Pull Requests against `main` at https://github.com/icydotrun/icy.

## How to Contribute

1. Fork `icydotrun/icy` and create a feature or fix branch from `main`.
2. Keep changes focused and include tests covering new behavior or bug fixes.
3. Run the verification checks below before opening a Pull Request.
4. Open a PR explaining the change, rationale, and verification performed.

## Requirements for Acceptable Contributions

Every Pull Request must satisfy the following coding, quality, and security standards (enforced by GitHub Actions CI):

- **Coding Standard & Formatting:** Follow standard Rust formatting and lints via `cargo fmt --all --check` and `cargo clippy --all-targets --locked`.
- **Zero Compiler Warnings:** All targets must compile cleanly under `RUSTFLAGS="-D warnings"`.
- **Automated Tests:** The workspace test suite must pass (`cargo test --locked`). Changes to security boundaries (path confinement, URL/SSRF guards, policy/taint logic, or vault isolation) must include adversarial regression tests.
- **Dependency & License Hygiene:** Dependencies must pass `cargo deny check advisories licenses bans sources` and be compatible with `Apache-2.0 OR MIT`.
- **No Leaked Secrets:** All commits must pass `gitleaks` secret scanning. Use synthetic placeholder domains and tokens (e.g., `example.com`) in tests.
- **Fail-Closed & Strict Parsing:** Authorization, policy, and untrusted wire boundaries must fail closed (`Deny`) and reject unknown fields (`#[serde(deny_unknown_fields)]`).
- **Schema Parity:** Changes to `crates/icy-types` must keep committed `schemas/*.schema.json` snapshots up to date.

## Reporting Security Issues

Do **not** report undisclosed security vulnerabilities in public issues or PRs. Follow [SECURITY.md](SECURITY.md) to report privately via GitHub Security Advisories or `security@icy.run`.

## License

By contributing to `icydotrun/icy`, you agree that your contributions are dual-licensed under **Apache-2.0 OR MIT** (see [LICENSE](LICENSE)).