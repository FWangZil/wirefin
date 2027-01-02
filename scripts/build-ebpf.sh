#!/usr/bin/env bash
# Compile CO-RE eBPF bytecode (wirefin_tls.bpf.o) and build a self-contained
# single-file wirefin-ebpf probe with the BPF ELF embedded at compile time.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BPF_SRC="${ROOT_DIR}/crates/wirefin-ebpf/ebpf/wirefin_tls.bpf.c"

ARCH=""
RUST_TARGET=""
OUT_BIN=""

usage() {
  cat <<'EOF'
Wirefin eBPF TLS Probe Builder

Usage:
  ./scripts/build-ebpf.sh [options]

Options:
  --arch <x86_64|aarch64>   Target CPU architecture for BPF pt_regs layout (default: host uname -m)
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

if ! command -v clang >/dev/null 2>&1; then
  echo "error: clang is required to compile wirefin_tls.bpf.c" >&2
  exit 1
fi

if [[ -z "${ARCH}" ]]; then
  ARCH="$(uname -m)"
fi

case "${ARCH}" in
  x86_64|amd64)
    CANON_ARCH="x86_64"
    TARGET_ARCH_MACRO="-D__TARGET_ARCH_x86"
    ;;
  aarch64|arm64)
    CANON_ARCH="aarch64"
    TARGET_ARCH_MACRO="-D__TARGET_ARCH_arm64"
    ;;
  *)
    echo "error: unsupported architecture: ${ARCH}" >&2
    exit 1
    ;;
esac

OUT_DIR="${ROOT_DIR}/target/ebpf/${CANON_ARCH}"
BPF_OBJ="${OUT_DIR}/wirefin_tls.bpf.o"
mkdir -p "${OUT_DIR}"

echo "[wirefin-ebpf] Compiling CO-RE eBPF object (${CANON_ARCH}) -> ${BPF_OBJ}"
clang -O2 -g -target bpf "${TARGET_ARCH_MACRO}" \
  -Wall -Wextra -Werror \
  -c "${BPF_SRC}" -o "${BPF_OBJ}"

if [[ ! -s "${BPF_OBJ}" ]]; then
  echo "error: compiled BPF object is missing or empty: ${BPF_OBJ}" >&2
  exit 1
fi

CARGO_ARGS=(build --locked --release --manifest-path "${ROOT_DIR}/Cargo.toml" -p wirefin-ebpf)
if [[ -n "${RUST_TARGET}" ]]; then
  CARGO_ARGS+=(--target "${RUST_TARGET}")
  BUILT_BIN="${ROOT_DIR}/target/${RUST_TARGET}/release/wirefin-ebpf"
else
  BUILT_BIN="${ROOT_DIR}/target/release/wirefin-ebpf"
fi

echo "[wirefin-ebpf] Building single-file wirefin-ebpf with embedded BPF object"
BUILD_RUSTFLAGS="${RUSTFLAGS:-} -C strip=symbols"
if command -v rustup >/dev/null 2>&1; then
  RUSTC="$(rustup which --toolchain stable rustc 2>/dev/null || true)"
  RUSTDOC="$(rustup which --toolchain stable rustdoc 2>/dev/null || true)"
  CARGO="$(rustup which --toolchain stable cargo 2>/dev/null || true)"
  if [[ -n "${RUSTC}" && -n "${RUSTDOC}" && -n "${CARGO}" ]]; then
    RUSTFLAGS="${BUILD_RUSTFLAGS}" WIREFIN_BPF_OBJ_PATH="${BPF_OBJ}" RUSTC="${RUSTC}" RUSTDOC="${RUSTDOC}" "${CARGO}" "${CARGO_ARGS[@]}"
  else
    RUSTFLAGS="${BUILD_RUSTFLAGS}" WIREFIN_BPF_OBJ_PATH="${BPF_OBJ}" cargo "${CARGO_ARGS[@]}"
  fi
else
  RUSTFLAGS="${BUILD_RUSTFLAGS}" WIREFIN_BPF_OBJ_PATH="${BPF_OBJ}" cargo "${CARGO_ARGS[@]}"
fi

if [[ -n "${OUT_BIN}" ]]; then
  mkdir -p "$(dirname "${OUT_BIN}")"
  cp "${BUILT_BIN}" "${OUT_BIN}"
  chmod 0755 "${OUT_BIN}"
fi

echo "[wirefin-ebpf] Done:"
echo "  BPF object: ${BPF_OBJ}"
echo "  Binary:     ${BUILT_BIN}"
if [[ -n "${OUT_BIN}" ]]; then
  echo "  Copied to:  ${OUT_BIN}"
fi
