# syntax=docker/dockerfile:1
#
# Multi-stage hardened sidecar container for `icy-local` (binary: `icy`) — Hermes VPS sidecar.
#
# Build from the monorepo root:
#   docker build -f bins/icy-local/Dockerfile -t icy-local:local .
#
# Notes on static musl compilation:
#   - Installs `musl-tools` and sets `CC_x86_64_unknown_linux_musl=musl-gcc` so C dependencies
#     (`libsqlite3-sys`, `aws-lc-sys`) compile cleanly against musl libc for a fully static-PIE binary.
#
# Runtime configuration (mount volumes / inject runtime env — NEVER bake secrets into the image):
#   - Mount policy config at `/var/lib/icy/icy.toml` (read-only recommended)
#   - Mount persistent writable volume at `/var/lib/icy` (for SQLite WAL `icy.db`, freeze state, and
#     `0600` Ed25519 device keys under `/var/lib/icy/.icy`)
#   - Optional runtime env: `ICY_CLOUD_PUBKEY_HEX`, `ICY_ADMIN_TOKEN`, `RUST_LOG`
#   - Inbound MCP endpoint: `POST/GET /mcp` and health check `GET /healthz` on port 8737

ARG RUST_IMAGE=rust:1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# ---------------------------------------------------------------------------
# Stage 1: Build static musl `icy` binary (`x86_64-unknown-linux-musl`)
# ---------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        cmake \
        musl-tools \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy toolchain pin first so `rustup` honors the pinned MSRV and installs the musl target for it.
COPY rust-toolchain.toml ./
RUN rustup target add x86_64-unknown-linux-musl

# Copy only workspace manifests and source trees required to compile `icy-local`.
# Intentionally omits `.git`, `.env`, local configs, and key material.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bins ./bins

# Explicit `CC_x86_64_unknown_linux_musl=musl-gcc` ensures bundled SQLite (`libsqlite3-sys`)
# and `aws-lc-sys` build cleanly against musl for a standalone static binary.
ENV CC_x86_64_unknown_linux_musl=musl-gcc

RUN cargo build --locked --release -p icy-local --bin icy --target x86_64-unknown-linux-musl \
    && strip /src/target/x86_64-unknown-linux-musl/release/icy \
    && mkdir -p /var/lib/icy/.icy \
    && chmod 0750 /var/lib/icy \
    && chmod 0700 /var/lib/icy/.icy

# ---------------------------------------------------------------------------
# Stage 2: Minimal hardened non-root static runtime image (includes ca-certificates, zero shell)
# ---------------------------------------------------------------------------
FROM ${DISTROLESS_IMAGE} AS runtime

LABEL org.opencontainers.image.title="icy-local" \
      org.opencontainers.image.description="Local-first, fail-closed MCP security gateway sidecar (icy)" \
      org.opencontainers.image.source="https://github.com/icy-run/icy-monorepo" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder --chown=root:root --chmod=0555 /src/target/x86_64-unknown-linux-musl/release/icy /usr/local/bin/icy
COPY --from=builder --chown=65532:65532 /var/lib/icy /var/lib/icy

USER 65532:65532
WORKDIR /var/lib/icy

# Non-secret container defaults only; mount `icy.toml` and inject any tokens at runtime.
ENV HOME="/var/lib/icy" \
    RUST_LOG="info"

EXPOSE 8737

ENTRYPOINT ["/usr/local/bin/icy"]
CMD ["up", "--config", "/var/lib/icy/icy.toml", "--db", "/var/lib/icy/icy.db"]
