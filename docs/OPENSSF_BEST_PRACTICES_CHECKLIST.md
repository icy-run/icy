# OpenSSF Best Practices (`bestpractices.dev`) — Pre-Filled Passing Checklist for `icydotrun/icy`

Register at **https://www.bestpractices.dev/en/projects/new** using `https://github.com/icydotrun/icy`.
Completing the Passing criteria unlocks the official OpenSSF Best Practices badge and lifts OpenSSF Scorecard's `CII-Best-Practices` check from `0` to `5`.

---

## 1. Basics
* **Project Name:** `icy`
* **Project Description:** Open-source Rust Reference Monitor and Runtime Authorization engine for always-on AI agents (`icy-canon`, `icy-pdp`, `icy-vault`, `icy-local`, `icy-harness`).
* **Project Homepage URL:** `https://icy.run` (served over HTTPS)
* **Repository URL:** `https://github.com/icydotrun/icy` (served over HTTPS)
* **License (`floss_license` / `floss_license_osi`):** Dual-licensed under OSI-approved `Apache-2.0 OR MIT`; license file located at repository root (`LICENSE`).
* **Documentation (`documentation_basics` / `documentation_interface`):** `README.md`, `schemas/` specifications, and Rust crate docs (`cargo doc` / `docs.rs`).
* **Contribution Process (`contribution` / `contribution_requirements`):** Public GitHub PR workflow with CI gates (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --locked`, `cargo deny`, `gitleaks`).

## 2. Change Control
* **Public Version-Controlled Source Repository (`repo_public` / `repo_track` / `repo_interim`):** Public Git repository hosted on GitHub (`icydotrun/icy`) with branch history and PR review workflow.
* **Distributed VCS (`repo_distributed`):** Git.
* **Unique Version Numbering (`version_unique` / `version_semver`):** Semantic Versioning 2.0.0 (`v0.1.0`, plus wire-contract tags like `contract-v1`).
* **Release Notes (`release_notes` / `release_notes_vulns`):** Human-readable `CHANGELOG.md` and GitHub Release notes documenting changes and any fixed security advisories.

## 3. Reporting
* **Bug Reporting Process (`report_process` / `report_tracker` / `report_archive`):** Public GitHub Issues on `https://github.com/icydotrun/icy/issues`, searchable archive.
* **Vulnerability Reporting (`vulnerability_report_process` / `vulnerability_report_private`):** Documented in `SECURITY.md` with GitHub Private Vulnerability Reporting enabled and structured custom intake form (`.github/VULNERABILITY_REPORT.yml`).
* **Response Time (`vulnerability_report_response`):** 48-hour acknowledgment SLA, 5-business-day triage SLA, and 72-hour patch target for critical bypasses.

## 4. Quality
* **Working Build System (`build` / `build_common_tools` / `build_floss_tools`):** Standard Cargo workspace (`cargo build --workspace --locked`) using 100% open-source Rust toolchain.
* **Automated Test Suite (`test` / `test_invocation` / `test_most` / `test_continuous_integration`):**
  * Invoked via standard `cargo test --locked`.
  * Runs on every push and PR via GitHub Actions (`.github/workflows/ci.yml`) on Linux (`ubuntu-latest`) and Windows (`windows-latest`), plus scheduled macOS CI.
  * Includes 127-case conformance suite (`schemas/`), `proptest` monotonicity checks (10,000 randomized tuples), `trybuild` compile-fail isolation tests, and Ring-0 adversarial suites.
* **Warning Flags (`warnings` / `warnings_fixed` / `warnings_strict`):** Enforced strictly via `RUSTFLAGS="-D warnings"`, `cargo clippy --all-targets --locked`, and `cargo fmt --all --check` in CI.

## 5. Security
* **Know Secure Design Principles (`know_secure_design` / `know_common_errors`):** Architecture enforces fail-closed defaults, kernel-backed `openat2`/`lstat` path confinement, single-parse URL/SSRF validation, `#[serde(deny_unknown_fields)]`, RAM-only secret vaulting (`zeroize`), and SMT policy floor containment (`cedar-policy-symcc` + `cvc5`).
* **Cryptography (`crypto_published` / `crypto_call` / `crypto_floss` / `crypto_keylength` / `crypto_working` / `crypto_pfs` / `crypto_random`):**
  * Uses only standard, audited, open-source Rust cryptographic crates (`ed25519-dalek`, `sha2`, `blake3`, `rustls` TLS 1.2/1.3 with PFS, OS CSPRNG via `rand`/`getrandom`).
  * Zero custom cryptographic primitives; zero broken hashes (MD5/SHA-1) for security functions.
  * Secrets and canary tokens never persisted in plaintext (`zeroize` RAM buffers).
* **Secured Delivery (`delivery_mitm` / `delivery_unsigned`):**
  * Source and releases served exclusively over HTTPS.
  * Releases protected by GitHub Immutable Releases, `.sha256` checksums, `cargo auditable` embedded SBOMs, and GitHub Artifact Attestations (`gh attestation verify`).
* **Known Vulnerabilities (`vulnerabilities_fixed_60_days` / `vulnerabilities_critical_fixed`):**
  * Monitored daily via `.github/workflows/deny.yml` (`cargo deny check advisories licenses bans sources`) against RustSec.
  * Automated weekly dependency updates via `.github/dependabot.yml` (`cargo` + `github-actions`).
* **No Leaked Credentials (`no_leaked_credentials`):** Enforced on every commit via full-history `gitleaks` scanning in `.github/workflows/ci.yml`.

## 6. Analysis
* **Static Code Analysis (`static_analysis` / `static_analysis_common_vulnerabilities` / `static_analysis_fixed` / `static_analysis_often`):**
  * Rust borrow checker & compile-time memory safety.
  * `cargo clippy --all-targets --locked` with `RUSTFLAGS="-D warnings"` on every PR.
  * `cargo deny` advisory/license/ban/source verification daily and on every PR.
  * `cedar-policy-symcc` (`cvc5`) formal policy containment verification.
* **Dynamic Analysis (`dynamic_analysis` / `dynamic_analysis_unsafe` / `dynamic_analysis_enable_assertions` / `dynamic_analysis_fixed`):**
  * `proptest` property-based randomized testing (10,000 verdict monotonicity tuples) + adversarial Red-Team harness tests run with Rust debug assertions active in CI.
