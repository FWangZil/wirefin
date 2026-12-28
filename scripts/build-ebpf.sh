#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BPF_SRC="${ROOT_DIR}/crates/wirefin-ebpf/ebpf/wirefin_tls.bpf.c"
OUT_DIR="${ROOT_DIR}/target/ebpf"
BPF_OBJ="${OUT_DIR}/wirefin_tls.bpf.o"

if ! command -v clang >/dev/null 2>&1; then
  echo "error: clang is required to compile wirefin_tls.bpf.c" >&2
  exit 1
fi

UNAME_M="$(uname -m)"
case "${UNAME_M}" in
  x86_64|amd64)
    TARGET_ARCH_MACRO="-D__TARGET_ARCH_x86"
    ;;
  aarch64|arm64)
    TARGET_ARCH_MACRO="-D__TARGET_ARCH_arm64"
    ;;
  *)
    echo "error: unsupported host architecture: ${UNAME_M}" >&2
    exit 1
    ;;
esac

mkdir -p "${OUT_DIR}"

echo "Compiling eBPF object (${UNAME_M}) -> ${BPF_OBJ}"
clang -O2 -g -target bpf "${TARGET_ARCH_MACRO}" \
  -Wall -Wextra -Werror \
  -c "${BPF_SRC}" -o "${BPF_OBJ}"

echo "Building wirefin-ebpf release binary"
if command -v rustup >/dev/null 2>&1; then
  RUSTC="$(rustup which --toolchain stable rustc)"
  RUSTDOC="$(rustup which --toolchain stable rustdoc)"
  CARGO="$(rustup which --toolchain stable cargo)"
  RUSTC="${RUSTC}" RUSTDOC="${RUSTDOC}" "${CARGO}" build --release --manifest-path "${ROOT_DIR}/crates/wirefin-ebpf/Cargo.toml"
else
  cargo build --release --manifest-path "${ROOT_DIR}/crates/wirefin-ebpf/Cargo.toml"
fi

echo "Done:"
echo "  BPF object: ${BPF_OBJ}"
echo "  Sidecar:    ${ROOT_DIR}/target/release/wirefin-ebpf"
