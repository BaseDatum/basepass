#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build an unsigned Debian (.deb) package for CiphArx from pre-built binaries.
# Local packaging only: zero GPG signing and zero PPA/APT repository upload.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"

VERSION=""
ARCH=""
BIN_DIR=""
OUT_DIR="${REPO_ROOT}/target/linux-packages/deb"
CHROME_EXT_ID="${CIPHARX_CHROME_EXTENSION_ID:-}"

usage() {
  cat <<'EOF'
Usage: build-deb.sh --bin-dir <dir> [OPTIONS]

Stage CiphArx Linux binaries and metadata and build an unsigned .deb archive.

Options:
  --version <ver>         Package version (default: workspace version from Cargo.toml)
  --arch <amd64|arm64>    Debian target architecture (default: host architecture)
  --bin-dir <dir>         Directory containing cipharx-app, cx, cipharx, cipharx-native-host
  --out-dir <dir>         Output directory for .deb and .sha256 (default: target/linux-packages/deb)
  --chrome-ext-id <id>    32-char Chromium extension ID for native-messaging manifests
                          (or set CIPHARX_CHROME_EXTENSION_ID in the environment)
  -h, --help              Show this help text
EOF
}

die() {
  printf 'build-deb.sh: error: %s\n' "$*" >&2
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

detect_deb_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64' ;;
    aarch64|arm64) printf 'arm64' ;;
    *) die "unsupported host architecture '$(uname -m)'; pass --arch amd64 or --arch arm64" ;;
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
      [ $# -ge 2 ] || die "--arch requires amd64 or arm64"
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
    --chrome-ext-id)
      [ $# -ge 2 ] || die "--chrome-ext-id requires an extension ID"
      CHROME_EXT_ID="$2"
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
[ -n "${ARCH}" ] || ARCH="$(detect_deb_arch)"
[ -n "${BIN_DIR}" ] || die "--bin-dir is required"

case "${ARCH}" in
  amd64|arm64) ;;
  *) die "--arch must be 'amd64' or 'arm64' (got '${ARCH}')" ;;
esac

if ! printf '%s' "${VERSION}" | grep -Eq '^[0-9][A-Za-z0-9.+~:-]*$'; then
  die "invalid Debian package version '${VERSION}'"
fi

if [ -z "${CHROME_EXT_ID}" ]; then
  die "Chromium extension ID is required. Pass --chrome-ext-id <32-char-id> or set CIPHARX_CHROME_EXTENSION_ID (copy the ID from chrome://extensions or the Chrome Web Store listing)."
fi

command -v dpkg-deb >/dev/null 2>&1 || die "dpkg-deb is required to build .deb packages"

BINARIES=(cipharx-app cx cipharx cipharx-native-host)
for bin in "${BINARIES[@]}"; do
  [ -f "${BIN_DIR}/${bin}" ] || die "missing required binary: ${BIN_DIR}/${bin}"
done

ICON_SIZES=(16x16 22x22 24x24 32x32 48x48 64x64 128x128 256x256 512x512)
ICON_SRC_ROOT="${REPO_ROOT}/assets/brand/out/linux/hicolor"
for size in "${ICON_SIZES[@]}"; do
  [ -f "${ICON_SRC_ROOT}/${size}/apps/cipharx.png" ] || die "missing icon: ${ICON_SRC_ROOT}/${size}/apps/cipharx.png"
done
[ -f "${ICON_SRC_ROOT}/scalable/apps/cipharx.svg" ] || die "missing scalable icon"
[ -f "${ICON_SRC_ROOT}/symbolic/apps/cipharx-symbolic.svg" ] || die "missing symbolic icon"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT
STAGE_DIR="${TMP_ROOT}/pkg"

install -d -m 0755 \
  "${STAGE_DIR}/DEBIAN" \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/usr/share/applications" \
  "${STAGE_DIR}/usr/share/metainfo" \
  "${STAGE_DIR}/usr/lib/udev/rules.d" \
  "${STAGE_DIR}/usr/share/doc/cipharx"

for bin in "${BINARIES[@]}"; do
  install -m 0755 "${BIN_DIR}/${bin}" "${STAGE_DIR}/usr/bin/${bin}"
done

install -m 0644 \
  "${LINUX_DIR}/desktop/com.basedatum.cipharx.desktop" \
  "${STAGE_DIR}/usr/share/applications/com.basedatum.cipharx.desktop"

install -m 0644 \
  "${LINUX_DIR}/desktop/com.basedatum.cipharx.metainfo.xml" \
  "${STAGE_DIR}/usr/share/metainfo/com.basedatum.cipharx.metainfo.xml"

for size in "${ICON_SIZES[@]}"; do
  install -d -m 0755 "${STAGE_DIR}/usr/share/icons/hicolor/${size}/apps"
  install -m 0644 \
    "${ICON_SRC_ROOT}/${size}/apps/cipharx.png" \
    "${STAGE_DIR}/usr/share/icons/hicolor/${size}/apps/com.basedatum.cipharx.png"
done

install -d -m 0755 "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps"
install -m 0644 \
  "${ICON_SRC_ROOT}/scalable/apps/cipharx.svg" \
  "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/com.basedatum.cipharx.svg"

install -d -m 0755 "${STAGE_DIR}/usr/share/icons/hicolor/symbolic/apps"
install -m 0644 \
  "${ICON_SRC_ROOT}/symbolic/apps/cipharx-symbolic.svg" \
  "${STAGE_DIR}/usr/share/icons/hicolor/symbolic/apps/com.basedatum.cipharx-symbolic.svg"

install -m 0644 \
  "${LINUX_DIR}/udev/70-cipharx-fido2.rules" \
  "${STAGE_DIR}/usr/lib/udev/rules.d/70-cipharx-fido2.rules"

install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${STAGE_DIR}/usr/share/doc/cipharx/LICENSE-APACHE"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${STAGE_DIR}/usr/share/doc/cipharx/LICENSE-MIT"

bash "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  --system \
  --destdir "${STAGE_DIR}" \
  --binary-path "/usr/bin/cipharx-native-host" \
  --chrome-ext-id "${CHROME_EXT_ID}" \
  --libdir lib

cat > "${STAGE_DIR}/DEBIAN/conffiles" <<'EOF'
/etc/opt/chrome/native-messaging-hosts/com.basedatum.cipharx.native_host.json
/etc/chromium/native-messaging-hosts/com.basedatum.cipharx.native_host.json
/etc/opt/edge/native-messaging-hosts/com.basedatum.cipharx.native_host.json
/etc/BraveSoftware/Brave-Browser/native-messaging-hosts/com.basedatum.cipharx.native_host.json
EOF
chmod 0644 "${STAGE_DIR}/DEBIAN/conffiles"

install -m 0755 "${SCRIPT_DIR}/postinst" "${STAGE_DIR}/DEBIAN/postinst"
install -m 0755 "${SCRIPT_DIR}/prerm" "${STAGE_DIR}/DEBIAN/prerm"

INSTALLED_SIZE="$(du -sk "${STAGE_DIR}/usr" "${STAGE_DIR}/etc" | awk '{sum += $1} END {print sum}')"

sed \
  -e "s|@VERSION@|${VERSION}|g" \
  -e "s|@ARCH@|${ARCH}|g" \
  -e "s|@INSTALLED_SIZE@|${INSTALLED_SIZE}|g" \
  "${SCRIPT_DIR}/control.in" > "${STAGE_DIR}/DEBIAN/control"
chmod 0644 "${STAGE_DIR}/DEBIAN/control"

mkdir -p "${OUT_DIR}"
DEB_NAME="cipharx_${VERSION}_${ARCH}.deb"
DEB_PATH="${OUT_DIR}/${DEB_NAME}"

dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${DEB_PATH}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "${DEB_NAME}" > "${DEB_NAME}.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "${DEB_NAME}" > "${DEB_NAME}.sha256")
fi

printf 'Built unsigned Debian package: %s\n' "${DEB_PATH}"
