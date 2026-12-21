# cargo-fuzz

Fuzz targets for `icy` Ring-0 parsers, built with [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz).

```bash
cargo install cargo-fuzz
cargo fuzz run parse_strict_json
```

The fuzz crate is intentionally a separate Cargo workspace so nightly/libFuzzer
toolchains never affect the main workspace build or CI lockfile.
