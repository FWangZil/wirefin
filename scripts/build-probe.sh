#!/usr/bin/env bash
# Build a self-contained static wirefin-probe binary for remote /dev/shm edge dissection.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ARCH=""
RUST_TARGET=""
OUT_BIN=""

usage() {
  cat <<'EOF'
Wirefin Edge Probe Builder

Usage:
  ./scripts/build-probe.sh [options]

Options:
  --arch <x86_64|aarch64>   Target CPU architecture (default: host uname -m)
  --target <rust-triple>    Rust target triple (e.g. x86_64-unknown-linux-musl)
  --out-bin <path>          Copy the resulting self-contained binary to <path>
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="${2:-}"; shift 2 ;;
    --target) RUST_TARGET="${2:-}"; shift 2 ;;
    --out-bin) OUT_BIN="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ -z "${ARCH}" ]]; then
  ARCH="$(uname -m)"
fi

case "${ARCH}" in
  x86_64|amd64) CANON_ARCH="x86_64" ;;
  aarch64|arm64) CANON_ARCH="aarch64" ;;
  *)
    echo "error: unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

CARGO_ARGS=(build --locked --release --manifest-path "${ROOT_DIR}/Cargo.toml" -p wirefin-probe)
if [[ -n "${RUST_TARGET}" ]]; then
  CARGO_ARGS+=(--target "${RUST_TARGET}")
  BUILT_BIN="${ROOT_DIR}/target/${RUST_TARGET}/release/wirefin-probe"
else
  BUILT_BIN="${ROOT_DIR}/target/release/wirefin-probe"
fi

SOCK_BPF_SRC="${ROOT_DIR}/crates/wirefin-ebpf/ebpf/wirefin_sock.bpf.c"
if [[ -f "${SOCK_BPF_SRC}" ]] && command -v clang >/dev/null 2>&1; then
  if [[ "${CANON_ARCH}" == "aarch64" ]]; then
    BPF_ARCH_DEF="-D__TARGET_ARCH_arm64"
  else
    BPF_ARCH_DEF="-D__TARGET_ARCH_x86"
  fi
  SOCK_BPF_DIR="${ROOT_DIR}/target/ebpf/${CANON_ARCH}"
  SOCK_BPF_OBJ="${SOCK_BPF_DIR}/wirefin_sock.bpf.o"
  SOCK_LEGACY_BPF_OBJ="${SOCK_BPF_DIR}/wirefin_sock_legacy.bpf.o"
  mkdir -p "${SOCK_BPF_DIR}"
  if clang -O2 -g -target bpf "${BPF_ARCH_DEF}" -Wall -Wextra -Werror -c "${SOCK_BPF_SRC}" -o "${SOCK_BPF_OBJ}" 2>/dev/null; then
    export WIREFIN_SOCK_BPF_OBJ_PATH="${SOCK_BPF_OBJ}"
    echo "[wirefin-probe] Compiled modern socket BPF object (>=5.8 RingBuf/BTF-ready): ${SOCK_BPF_OBJ}"
  else
    echo "[wirefin-probe] Note: clang failed to compile modern socket BPF target; continuing."
  fi
  if clang -O2 -g -target bpf "${BPF_ARCH_DEF}" -DWIREFIN_BPF_LEGACY -Wall -Wextra -Werror -c "${SOCK_BPF_SRC}" -o "${SOCK_LEGACY_BPF_OBJ}" 2>/dev/null; then
    export WIREFIN_SOCK_LEGACY_BPF_OBJ_PATH="${SOCK_LEGACY_BPF_OBJ}"
    echo "[wirefin-probe] Compiled legacy socket BPF object (>=4.14 PerfEventArray, no BTF): ${SOCK_LEGACY_BPF_OBJ}"
  else
    echo "[wirefin-probe] Note: clang failed to compile legacy socket BPF target; continuing."
  fi
fi

echo "[wirefin-probe] Building wirefin-probe (${CANON_ARCH})..."
BUILD_RUSTFLAGS="${RUSTFLAGS:-} -C strip=symbols"
if command -v rustup >/dev/null 2>&1; then
  RUSTC="$(rustup which --toolchain stable rustc 2>/dev/null || true)"
  RUSTDOC="$(rustup which --toolchain stable rustdoc 2>/dev/null || true)"
  CARGO="$(rustup which --toolchain stable cargo 2>/dev/null || true)"
  if [[ -n "${RUSTC}" && -n "${RUSTDOC}" && -n "${CARGO}" ]]; then
    RUSTFLAGS="${BUILD_RUSTFLAGS}" RUSTC="${RUSTC}" RUSTDOC="${RUSTDOC}" "${CARGO}" "${CARGO_ARGS[@]}"
  else
    RUSTFLAGS="${BUILD_RUSTFLAGS}" cargo "${CARGO_ARGS[@]}"
  fi
else
  RUSTFLAGS="${BUILD_RUSTFLAGS}" cargo "${CARGO_ARGS[@]}"
fi

if [[ -n "${OUT_BIN}" ]]; then
  mkdir -p "$(dirname "${OUT_BIN}")"
  cp "${BUILT_BIN}" "${OUT_BIN}"
  chmod 0755 "${OUT_BIN}"
fi

echo "[wirefin-probe] Done:"
echo "  Binary: ${BUILT_BIN}"
if [[ -n "${OUT_BIN}" ]]; then
  echo "  Copied to: ${OUT_BIN}"
fi
