# Contributing to icy

Thanks for helping. Small, focused changes are easiest to review.

## Build and test

You need a stable Rust toolchain (1.88 or later).

```bash
cargo build
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on Linux and Windows on every pull request, plus `cargo deny`; macOS runs them nightly (`macos.yml`). Please make sure they pass before you open a pull request.

## Making a change

1. Open an issue first for anything bigger than a small fix, so we can agree on the approach.
2. Fork the repo and create a branch from `main`.
3. Keep the change focused. Add or update tests for behavior changes.
4. If you change a command, flag, default or config field, update `README.md` and `examples/icy.toml` in the same pull request.
5. Open a pull request against `main` and describe what changed and why.

Keep dependencies few. If a change needs a new crate, say why in the pull request.

## Security issues

Do not report security problems in public issues. Follow [SECURITY.md](SECURITY.md) instead.

## Licence

icy is dual-licensed under MIT or Apache-2.0, at your option. Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in icy, as defined in the Apache-2.0 licence, is dual-licensed as above, without any additional terms or conditions.

## Code of conduct

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
