#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build an unsigned RPM (.rpm) package for CiphArx from pre-built binaries.
# Local packaging only: zero GPG signing and zero COPR/YUM repository upload.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"

VERSION=""
ARCH=""
BIN_DIR=""
OUT_DIR="${REPO_ROOT}/target/linux-packages/rpm"
CHROME_EXT_ID="${CIPHARX_CHROME_EXTENSION_ID:-}"

usage() {
  cat <<'EOF'
Usage: build-rpm.sh --bin-dir <dir> [OPTIONS]

Populate an isolated rpmbuild tree and build an unsigned .rpm package.

Options:
  --version <ver>           Package version (default: workspace version from Cargo.toml)
  --arch <x86_64|aarch64>   RPM target architecture (default: host architecture)
  --bin-dir <dir>           Directory containing cipharx-app, cx, cipharx, cipharx-native-host
  --out-dir <dir>           Output directory for .rpm and .sha256 (default: target/linux-packages/rpm)
  --chrome-ext-id <id>      32-char Chromium extension ID for native-messaging manifests
                            (or set CIPHARX_CHROME_EXTENSION_ID in the environment)
  -h, --help                Show this help text
EOF
}

die() {
  printf 'build-rpm.sh: error: %s\n' "$*" >&2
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

detect_rpm_arch() {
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
[ -n "${ARCH}" ] || ARCH="$(detect_rpm_arch)"
[ -n "${BIN_DIR}" ] || die "--bin-dir is required"

case "${ARCH}" in
  x86_64|aarch64) ;;
  *) die "--arch must be 'x86_64' or 'aarch64' (got '${ARCH}')" ;;
esac

if ! printf '%s' "${VERSION}" | grep -Eq '^[0-9][A-Za-z0-9.+~]*$'; then
  die "invalid RPM version '${VERSION}' (hyphens are disallowed in RPM Version)"
fi

if [ -z "${CHROME_EXT_ID}" ]; then
  die "Chromium extension ID is required. Pass --chrome-ext-id <32-char-id> or set CIPHARX_CHROME_EXTENSION_ID (copy the ID from chrome://extensions or the Chrome Web Store listing)."
fi

CHROME_EXT_ID="${CHROME_EXT_ID#chrome-extension://}"
CHROME_EXT_ID="${CHROME_EXT_ID%/}"
if ! printf '%s' "${CHROME_EXT_ID}" | grep -Eq '^[a-p]{32}$'; then
  die "--chrome-ext-id must be 32 lowercase characters in [a-p] (got '${CHROME_EXT_ID}')"
fi

command -v rpmbuild >/dev/null 2>&1 || die "rpmbuild is required to build .rpm packages"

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

RPM_TOPDIR="$(mktemp -d)"
trap 'rm -rf "${RPM_TOPDIR}"' EXIT

mkdir -p \
  "${RPM_TOPDIR}/BUILD" \
  "${RPM_TOPDIR}/BUILDROOT" \
  "${RPM_TOPDIR}/RPMS" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/bin" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/desktop" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/udev" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/icons" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/native-messaging/chromium" \
  "${RPM_TOPDIR}/SOURCES/cipharx-payload/native-messaging/firefox" \
  "${RPM_TOPDIR}/SPECS" \
  "${RPM_TOPDIR}/SRPMS"

PAYLOAD="${RPM_TOPDIR}/SOURCES/cipharx-payload"

for bin in "${BINARIES[@]}"; do
  install -m 0755 "${BIN_DIR}/${bin}" "${PAYLOAD}/bin/${bin}"
done

install -m 0644 "${LINUX_DIR}/desktop/com.basedatum.cipharx.desktop" "${PAYLOAD}/desktop/"
install -m 0644 "${LINUX_DIR}/desktop/com.basedatum.cipharx.metainfo.xml" "${PAYLOAD}/desktop/"
install -m 0644 "${LINUX_DIR}/udev/70-cipharx-fido2.rules" "${PAYLOAD}/udev/"

for size in "${ICON_SIZES[@]}"; do
  install -d -m 0755 "${PAYLOAD}/icons/${size}/apps"
  install -m 0644 "${ICON_SRC_ROOT}/${size}/apps/cipharx.png" "${PAYLOAD}/icons/${size}/apps/cipharx.png"
done
install -d -m 0755 "${PAYLOAD}/icons/scalable/apps" "${PAYLOAD}/icons/symbolic/apps"
install -m 0644 "${ICON_SRC_ROOT}/scalable/apps/cipharx.svg" "${PAYLOAD}/icons/scalable/apps/cipharx.svg"
install -m 0644 "${ICON_SRC_ROOT}/symbolic/apps/cipharx-symbolic.svg" "${PAYLOAD}/icons/symbolic/apps/cipharx-symbolic.svg"

install -m 0755 "${LINUX_DIR}/native-messaging/install-native-messaging.sh" "${PAYLOAD}/native-messaging/"
install -m 0644 "${LINUX_DIR}/native-messaging/chromium/com.basedatum.cipharx.native_host.json.in" "${PAYLOAD}/native-messaging/chromium/"
install -m 0644 "${LINUX_DIR}/native-messaging/firefox/com.basedatum.cipharx.native_host.json.in" "${PAYLOAD}/native-messaging/firefox/"

install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${PAYLOAD}/LICENSE-APACHE"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${PAYLOAD}/LICENSE-MIT"

SPEC_PATH="${RPM_TOPDIR}/SPECS/cipharx.spec"
sed \
  -e "s|@VERSION@|${VERSION}|g" \
  -e "s|@CHROME_EXT_ID@|${CHROME_EXT_ID}|g" \
  "${SCRIPT_DIR}/cipharx.spec.in" > "${SPEC_PATH}"

rpmbuild \
  --define "_topdir ${RPM_TOPDIR}" \
  --define "_udevrulesdir /usr/lib/udev/rules.d" \
  --target "${ARCH}" \
  -bb "${SPEC_PATH}"

mkdir -p "${OUT_DIR}"
BUILT_RPM="$(find "${RPM_TOPDIR}/RPMS" -type f -name '*.rpm' | head -n 1)"
[ -n "${BUILT_RPM}" ] || die "rpmbuild succeeded but produced no .rpm file"

RPM_NAME="$(basename "${BUILT_RPM}")"
RPM_DEST="${OUT_DIR}/${RPM_NAME}"
cp -f "${BUILT_RPM}" "${RPM_DEST}"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "${RPM_NAME}" > "${RPM_NAME}.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "${RPM_NAME}" > "${RPM_NAME}.sha256")
fi

printf 'Built unsigned RPM package: %s\n' "${RPM_DEST}"
