#!/usr/bin/env bash
# 2 GB cgroup RSS & latency profiler wrapper for `icy-ml-bench` / `icy-local`.
#
# Execution hierarchy (strictly offline, zero network pulls):
#   1. `systemd-run --user --scope -p MemoryMax=2G -p MemorySwapMax=0` (Linux cgroup v2)
#   2. Automatic fallback to `docker run --rm --network=none --memory=2g --memory-swap=2g`
#      when a local cached image is available (never pulls over the network).
#   3. Native `/proc/self/status` `VmHWM` / `VmRSS` fallback with an explicit notice that
#      Linux `MemoryMax=2G` cgroup verification still awaits a systemd/Docker host.
#
# Usage:
#   ./crates/icy-ml-bench/scripts/profile_2gb_cgroup.sh [--check-mode] [--] [COMMAND [ARGS...]]
#
# Environment overrides:
#   ICY_PROFILE_DOCKER_IMAGE   Local Docker image to use for Docker fallback (default: ubuntu:24.04)
#   ICY_PROFILE_FORCE_MODE     Optional test override: auto | systemd | docker | native

set -euo pipefail

CHECK_MODE=0
if [[ "${1:-}" == "--check-mode" ]]; then
    CHECK_MODE=1
    shift
fi
if [[ "${1:-}" == "--" ]]; then
    shift
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
DOCKER_IMAGE="${ICY_PROFILE_DOCKER_IMAGE:-ubuntu:24.04}"
FORCE_MODE="${ICY_PROFILE_FORCE_MODE:-auto}"

if [[ $# -eq 0 ]]; then
    if [[ -x "${REPO_ROOT}/target/release/icy-ml-bench" ]]; then
        set -- "${REPO_ROOT}/target/release/icy-ml-bench" --profile-fixtures
    else
        set -- cargo run -p icy-ml-bench --offline --locked --release -- --profile-fixtures
    fi
fi

has_systemd_user_scope() {
    command -v systemd-run >/dev/null 2>&1 &&
        systemd-run --user --scope --quiet true >/dev/null 2>&1
}

has_offline_docker() {
    command -v docker >/dev/null 2>&1 &&
        docker info >/dev/null 2>&1 &&
        docker image inspect "${DOCKER_IMAGE}" >/dev/null 2>&1
}

detect_mode() {
    case "${FORCE_MODE}" in
        systemd|docker|native)
            printf '%s\n' "${FORCE_MODE}"
            return 0
            ;;
        auto)
            if has_systemd_user_scope; then
                printf 'systemd\n'
            elif has_offline_docker; then
                printf 'docker\n'
            else
                printf 'native\n'
            fi
            return 0
            ;;
        *)
            echo "[profile_2gb_cgroup] ERROR: unsupported ICY_PROFILE_FORCE_MODE='${FORCE_MODE}'" >&2
            return 2
            ;;
    esac
}

MODE="$(detect_mode)"

if [[ "${CHECK_MODE}" -eq 1 ]]; then
    printf 'mode=%s\n' "${MODE}"
    exit 0
fi

case "${MODE}" in
    systemd)
        echo "[profile_2gb_cgroup] Running under systemd-run --user --scope -p MemoryMax=2G -p MemorySwapMax=0" >&2
        exec systemd-run --user --scope -p MemoryMax=2G -p MemorySwapMax=0 -- "$@"
        ;;
    docker)
        echo "[profile_2gb_cgroup] NOTICE: systemd-run --user unavailable; falling back to offline Docker (--memory=2g --memory-swap=2g --network=none, image=${DOCKER_IMAGE})" >&2
        exec docker run --rm \
            --network=none \
            --memory=2g \
            --memory-swap=2g \
            -v "${REPO_ROOT}:/workspace:ro" \
            -w /workspace \
            "${DOCKER_IMAGE}" \
            "$@"
        ;;
    native)
        echo "[profile_2gb_cgroup] NOTICE: systemd-run --user and offline Docker container unavailable; falling back to native /proc/self/status VmHWM measurement. Linux MemoryMax=2G cgroup verification still awaits a systemd/Docker host." >&2
        "$@"
        STATUS=$?
        if [[ -r /proc/self/status ]]; then
            echo "[profile_2gb_cgroup] Wrapper /proc/self/status memory snapshot:" >&2
            grep -E '^(VmHWM|VmRSS):' /proc/self/status >&2 || true
        fi
        exit "${STATUS}"
        ;;
esac
