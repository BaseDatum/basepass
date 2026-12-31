#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build an unsigned AppImage for Arxiph from pre-built Linux binaries.
# Local packaging only: zero GPG signing and zero release upload.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"

VERSION=""
ARCH=""
BIN_DIR=""
OUT_DIR="${REPO_ROOT}/target/linux-packages/appimage"
APPIMAGETOOL="${APPIMAGETOOL:-appimagetool}"

usage() {
  cat <<'EOF'
Usage: build-appimage.sh --bin-dir <dir> [OPTIONS]

Assemble Arxiph.AppDir and build an unsigned AppImage via appimagetool.

Options:
  --version <ver>           Release version string (default: workspace version from Cargo.toml)
  --arch <x86_64|aarch64>   Target CPU architecture (default: host architecture)
  --bin-dir <dir>           Directory containing arxiph-app, arx, arxiph, arxiph-native-host
  --out-dir <dir>           Output directory for .AppImage and .sha256
                            (default: target/linux-packages/appimage)
  --appimagetool <path>     Path to appimagetool binary (default: appimagetool on PATH)
  -h, --help                Show this help text
EOF
}

die() {
  printf 'build-appimage.sh: error: %s\n' "$*" >&2
  exit 1
}

read_workspace_version() {
  local cargo_toml="${REPO_ROOT}/Cargo.toml"
  local ver
  ver="$(awk '
    /^\[workspace\.package\]/ { in_sec=1; next }
    /^\[/ { in_sec=0 }
    in_sec && /^version[[:space:]]*=/ {
      gsub(/^[^"]*"|".*$/, "", $0)
      print $0
      exit
    }
  ' "${cargo_toml}")"
  printf '%s' "${ver:-0.1.0}"
}

detect_appimage_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *) die "unsupported host architecture '$(uname -m)'; pass --arch x86_64 or --arch aarch64" ;;
  esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || die "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --arch)
      [ $# -ge 2 ] || die "--arch requires x86_64 or aarch64"
      ARCH="$2"
      shift 2
      ;;
    --bin-dir)
      [ $# -ge 2 ] || die "--bin-dir requires a directory path"
      BIN_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [ $# -ge 2 ] || die "--out-dir requires a directory path"
      OUT_DIR="$2"
      shift 2
      ;;
    --appimagetool)
      [ $# -ge 2 ] || die "--appimagetool requires a binary path"
      APPIMAGETOOL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[ -n "${VERSION}" ] || VERSION="$(read_workspace_version)"
[ -n "${ARCH}" ] || ARCH="$(detect_appimage_arch)"
[ -n "${BIN_DIR}" ] || die "--bin-dir is required"

case "${ARCH}" in
  x86_64|aarch64) ;;
  *) die "--arch must be 'x86_64' or 'aarch64' (got '${ARCH}')" ;;
esac

if ! printf '%s' "${VERSION}" | grep -Eq '^[0-9][A-Za-z0-9.+~-]*$'; then
  die "invalid version '${VERSION}'"
fi

command -v "${APPIMAGETOOL}" >/dev/null 2>&1 || [ -x "${APPIMAGETOOL}" ] || \
  die "appimagetool not found (install appimagetool or pass --appimagetool <path>)"

BINARIES=(arxiph-app arx arxiph arxiph-native-host)
for bin in "${BINARIES[@]}"; do
  [ -f "${BIN_DIR}/${bin}" ] || die "missing required binary: ${BIN_DIR}/${bin}"
done

ICON_SIZES=(16x16 22x22 24x24 32x32 48x48 64x64 128x128 256x256 512x512)
ICON_SRC_ROOT="${REPO_ROOT}/assets/brand/out/linux/hicolor"
for size in "${ICON_SIZES[@]}"; do
  [ -f "${ICON_SRC_ROOT}/${size}/apps/arxiph.png" ] || die "missing icon: ${ICON_SRC_ROOT}/${size}/apps/arxiph.png"
done
[ -f "${ICON_SRC_ROOT}/scalable/apps/arxiph.svg" ] || die "missing scalable icon"
[ -f "${ICON_SRC_ROOT}/symbolic/apps/arxiph-symbolic.svg" ] || die "missing symbolic icon"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT
APPDIR="${TMP_ROOT}/Arxiph.AppDir"

install -d -m 0755 \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/metainfo" \
  "${APPDIR}/usr/share/arxiph/udev" \
  "${APPDIR}/usr/share/arxiph/native-messaging/chromium" \
  "${APPDIR}/usr/share/arxiph/native-messaging/firefox" \
  "${APPDIR}/usr/share/licenses/arxiph"

install -m 0755 "${SCRIPT_DIR}/AppRun" "${APPDIR}/AppRun"

for bin in "${BINARIES[@]}"; do
  install -m 0755 "${BIN_DIR}/${bin}" "${APPDIR}/usr/bin/${bin}"
done

install -m 0644 \
  "${LINUX_DIR}/desktop/com.arxiph.linux.desktop" \
  "${APPDIR}/com.arxiph.linux.desktop"
install -m 0644 \
  "${LINUX_DIR}/desktop/com.arxiph.linux.desktop" \
  "${APPDIR}/usr/share/applications/com.arxiph.linux.desktop"

install -m 0644 \
  "${LINUX_DIR}/desktop/com.arxiph.linux.metainfo.xml" \
  "${APPDIR}/usr/share/metainfo/com.arxiph.linux.metainfo.xml"

install -m 0644 \
  "${ICON_SRC_ROOT}/scalable/apps/arxiph.svg" \
  "${APPDIR}/com.arxiph.linux.svg"
ln -s "com.arxiph.linux.svg" "${APPDIR}/.DirIcon"

for size in "${ICON_SIZES[@]}"; do
  install -d -m 0755 "${APPDIR}/usr/share/icons/hicolor/${size}/apps"
  install -m 0644 \
    "${ICON_SRC_ROOT}/${size}/apps/arxiph.png" \
    "${APPDIR}/usr/share/icons/hicolor/${size}/apps/com.arxiph.linux.png"
done

install -d -m 0755 "${APPDIR}/usr/share/icons/hicolor/scalable/apps"
install -m 0644 \
  "${ICON_SRC_ROOT}/scalable/apps/arxiph.svg" \
  "${APPDIR}/usr/share/icons/hicolor/scalable/apps/com.arxiph.linux.svg"

install -d -m 0755 "${APPDIR}/usr/share/icons/hicolor/symbolic/apps"
install -m 0644 \
  "${ICON_SRC_ROOT}/symbolic/apps/arxiph-symbolic.svg" \
  "${APPDIR}/usr/share/icons/hicolor/symbolic/apps/com.arxiph.linux-symbolic.svg"

install -m 0644 \
  "${LINUX_DIR}/udev/70-arxiph-fido2.rules" \
  "${APPDIR}/usr/share/arxiph/udev/70-arxiph-fido2.rules"

install -m 0755 \
  "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  "${APPDIR}/usr/share/arxiph/native-messaging/install-native-messaging.sh"
install -m 0644 \
  "${LINUX_DIR}/native-messaging/chromium/com.arxiph.native_host.json.in" \
  "${APPDIR}/usr/share/arxiph/native-messaging/chromium/com.arxiph.native_host.json.in"
install -m 0644 \
  "${LINUX_DIR}/native-messaging/firefox/com.arxiph.native_host.json.in" \
  "${APPDIR}/usr/share/arxiph/native-messaging/firefox/com.arxiph.native_host.json.in"

install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${APPDIR}/usr/share/licenses/arxiph/LICENSE-APACHE"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${APPDIR}/usr/share/licenses/arxiph/LICENSE-MIT"

if command -v appstreamcli >/dev/null 2>&1; then
  appstreamcli validate --no-net "${APPDIR}/usr/share/metainfo/com.arxiph.linux.metainfo.xml"
fi

mkdir -p "${OUT_DIR}"
APPIMAGE_NAME="Arxiph-${VERSION}-${ARCH}.AppImage"
APPIMAGE_PATH="${OUT_DIR}/${APPIMAGE_NAME}"

ARCH="${ARCH}" "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${APPIMAGE_PATH}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "${APPIMAGE_NAME}" > "${APPIMAGE_NAME}.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "${APPIMAGE_NAME}" > "${APPIMAGE_NAME}.sha256")
fi

printf 'Built unsigned AppImage: %s\n' "${APPIMAGE_PATH}"
