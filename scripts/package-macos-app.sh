#!/usr/bin/env bash
# Package Wirefin Desktop + CLI into a native macOS Wirefin.app bundle with official W-Fin icon.
# 将 Wirefin 桌面端与 CLI 打包为带官方图标的原生 macOS Wirefin.app（可选安装至 /Applications 或生成 .dmg）。
set -euo pipefail

TARGET_DIR=""
OUT_DIR=""
VERSION=""
DMG_NAME=""
EBPF_DIR=""
PROBE_DIR=""
SKIP_BUILD=0
INSTALL_APPS=0
MAKE_DMG=0

usage() {
  cat <<'EOF'
Wirefin macOS App Bundler / Wirefin macOS 应用打包脚本

Usage:
  ./scripts/package-macos-app.sh [options]

Options:
  --target-dir <dir>  Directory containing release binaries (default: target/release)
  --out-dir <dir>     Output directory for Wirefin.app (default: same as --target-dir)
  --version <ver>     Override CFBundleShortVersionString (default: parsed from Cargo.toml)
  --ebpf-dir <dir>    Optional directory containing Linux wirefin-ebpf-linux-* probes
  --probe-dir <dir>   Optional directory containing Linux wirefin-probe-linux-* edge probes
  --skip-build        Use already-built release binaries without invoking cargo build
  --install           Copy Wirefin.app into /Applications/Wirefin.app
  --dmg               Also create a drag-and-drop .dmg alongside Wirefin.app
  --dmg-name <file>   Override output DMG filename (default: Wirefin-<version>-macos.dmg)
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-dir) TARGET_DIR="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --version) VERSION="${2:-}"; shift 2 ;;
    --ebpf-dir) EBPF_DIR="${2:-}"; shift 2 ;;
    --probe-dir) PROBE_DIR="${2:-}"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --install) INSTALL_APPS=1; shift ;;
    --dmg) MAKE_DMG=1; shift ;;
    --dmg-name) DMG_NAME="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "$TARGET_DIR" ]]; then
  TARGET_DIR="$REPO_ROOT/target/release"
fi
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$TARGET_DIR"
fi
if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -nE 's/^version = "([^"]+)"/\1/p' "$REPO_ROOT/Cargo.toml" | head -n 1)"
  VERSION="${VERSION:-0.1.0}"
fi

DESKTOP_BIN="$TARGET_DIR/wirefin-desktop"
CLI_BIN="$TARGET_DIR/wirefin"
ICON_FILE="$REPO_ROOT/assets/brand/wirefin.icns"
PLIST_TEMPLATE="$REPO_ROOT/packaging/macos/Info.plist"

if [[ "$SKIP_BUILD" -eq 0 && ( ! -x "$DESKTOP_BIN" || ! -x "$CLI_BIN" ) ]]; then
  echo "[wirefin] Building release binaries (wirefin-desktop & wirefin-cli)..."
  if command -v rustup >/dev/null 2>&1; then
    export RUSTC="$(rustup which --toolchain stable rustc)"
    export RUSTDOC="$(rustup which --toolchain stable rustdoc)"
    CARGO_BIN="$(rustup which --toolchain stable cargo)"
  else
    CARGO_BIN="cargo"
  fi
  (cd "$REPO_ROOT" && "$CARGO_BIN" build --release -p wirefin-desktop -p wirefin-cli)
fi

if [[ ! -x "$DESKTOP_BIN" ]]; then
  echo "[wirefin] Error: missing desktop binary at $DESKTOP_BIN" >&2
  exit 1
fi
if [[ ! -f "$ICON_FILE" ]]; then
  echo "[wirefin] Error: missing icon at $ICON_FILE" >&2
  exit 1
fi

APP_BUNDLE="$OUT_DIR/Wirefin.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$DESKTOP_BIN" "$APP_BUNDLE/Contents/MacOS/wirefin-desktop"
chmod +x "$APP_BUNDLE/Contents/MacOS/wirefin-desktop"

if [[ -x "$CLI_BIN" ]]; then
  cp "$CLI_BIN" "$APP_BUNDLE/Contents/MacOS/wirefin"
  chmod +x "$APP_BUNDLE/Contents/MacOS/wirefin"
fi

cp "$ICON_FILE" "$APP_BUNDLE/Contents/Resources/wirefin.icns"

if [[ -z "$EBPF_DIR" && -d "$REPO_ROOT/dist-ebpf" ]]; then
  EBPF_DIR="$REPO_ROOT/dist-ebpf"
fi
if [[ -n "$EBPF_DIR" && -d "$EBPF_DIR" ]]; then
  EBPF_COUNT=0
  for probe in "$EBPF_DIR"/wirefin-ebpf-linux-*; do
    if [[ -f "$probe" ]]; then
      mkdir -p "$APP_BUNDLE/Contents/Resources/ebpf"
      # Install as 0644 data payload so Apple codesign treats Linux ELFs as opaque resources;
      # remote SSH /dev/shm injection sets chmod 700 on the target Linux host.
      install -m 0644 "$probe" "$APP_BUNDLE/Contents/Resources/ebpf/$(basename "$probe")"
      EBPF_COUNT=$((EBPF_COUNT + 1))
    fi
  done
  if [[ "$EBPF_COUNT" -gt 0 ]]; then
    echo "[wirefin] Bundled ${EBPF_COUNT} Linux eBPF probe(s) into Contents/Resources/ebpf/"
  fi
fi

if [[ -z "$PROBE_DIR" && -d "$REPO_ROOT/dist-probe" ]]; then
  PROBE_DIR="$REPO_ROOT/dist-probe"
fi
if [[ -n "$PROBE_DIR" && -d "$PROBE_DIR" ]]; then
  PROBE_COUNT=0
  for probe in "$PROBE_DIR"/wirefin-probe-linux-*; do
    if [[ -f "$probe" ]]; then
      mkdir -p "$APP_BUNDLE/Contents/Resources/probe"
      install -m 0644 "$probe" "$APP_BUNDLE/Contents/Resources/probe/$(basename "$probe")"
      PROBE_COUNT=$((PROBE_COUNT + 1))
    fi
  done
  if [[ "$PROBE_COUNT" -gt 0 ]]; then
    echo "[wirefin] Bundled ${PROBE_COUNT} Linux edge probe(s) into Contents/Resources/probe/"
  fi
fi

sed "s/__WIREFIN_VERSION__/$VERSION/g" "$PLIST_TEMPLATE" > "$APP_BUNDLE/Contents/Info.plist"
printf 'APPL????' > "$APP_BUNDLE/Contents/PkgInfo"

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$APP_BUNDLE/Contents/Info.plist" >/dev/null
fi

if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true
fi

echo "[wirefin] Bundled macOS app -> $APP_BUNDLE (v$VERSION)"

if [[ "$INSTALL_APPS" -eq 1 ]]; then
  rm -rf "/Applications/Wirefin.app"
  cp -R "$APP_BUNDLE" "/Applications/Wirefin.app"
  echo "[wirefin] Installed -> /Applications/Wirefin.app"
fi

if [[ "$MAKE_DMG" -eq 1 ]]; then
  DMG_FILE="${DMG_NAME:-Wirefin-${VERSION}-macos.dmg}"
  DMG_PATH="$OUT_DIR/$DMG_FILE"
  DMG_STAGE="$(mktemp -d)"
  cp -R "$APP_BUNDLE" "$DMG_STAGE/Wirefin.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  rm -f "$DMG_PATH"
  hdiutil create -volname "Wirefin" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH" >/dev/null
  rm -rf "$DMG_STAGE"
  echo "[wirefin] Created DMG -> $DMG_PATH"
fi
