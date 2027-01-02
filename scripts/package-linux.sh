#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Package prebuilt Linux binaries into the stable, version-free GitHub Release assets:
#   <out-dir>/Arxiph-linux-<arch>.tar.gz   single top-level arxiph/ with arxiph-app, arx,
#                                          arxiph.desktop, arxiph.png, LICENSE-APACHE, LICENSE-MIT
#   <out-dir>/Arxiph-linux-<arch>.AppImage AppDir (AppRun -> usr/bin/arxiph-app, .desktop, icon)
#                                          built with the official appimagetool continuous release
# Both are unsigned. Any AppImage failure fails the script.
#
# Usage:
#   scripts/package-linux.sh --arch <x86_64|aarch64> --bin-dir <dir> --out-dir <dir>
#                            [--appimagetool <path>]
#
# Environment:
#   APPIMAGETOOL  path to appimagetool (default: download
#                 https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-<arch>.AppImage)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ARCH=""
BIN_DIR=""
OUT_DIR=""
APPIMAGETOOL="${APPIMAGETOOL:-}"

die() {
  printf 'package-linux.sh: error: %s\n' "$*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)
      ARCH="${2:?missing value for --arch}"
      shift 2
      ;;
    --bin-dir)
      BIN_DIR="${2:?missing value for --bin-dir}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?missing value for --out-dir}"
      shift 2
      ;;
    --appimagetool)
      APPIMAGETOOL="${2:?missing value for --appimagetool}"
      shift 2
      ;;
    -h|--help)
      sed -n '2,19p' "$0"
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

case "${ARCH}" in
  x86_64|aarch64) ;;
  *) die "--arch must be x86_64 or aarch64 (got '${ARCH}')" ;;
esac
[ -n "${BIN_DIR}" ] || die "--bin-dir is required"
[ -n "${OUT_DIR}" ] || die "--out-dir is required"

for bin in arxiph-app arx; do
  [ -x "${BIN_DIR}/${bin}" ] || die "missing executable: ${BIN_DIR}/${bin}"
done

DESKTOP_SRC="${REPO_ROOT}/platforms/linux/desktop/com.arxiph.linux.desktop"
APPRUN_SRC="${REPO_ROOT}/platforms/linux/appimage/AppRun"
ICON_SRC="${REPO_ROOT}/assets/brand/out/linux/hicolor/256x256/apps/arxiph.png"
for f in "${DESKTOP_SRC}" "${APPRUN_SRC}" "${ICON_SRC}" "${REPO_ROOT}/LICENSE-APACHE" "${REPO_ROOT}/LICENSE-MIT"; do
  [ -f "${f}" ] || die "missing packaging input: ${f}"
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

# --- tar.gz -------------------------------------------------------------------------------
PKG_DIR="${WORK_DIR}/tar/arxiph"
install -d -m 0755 "${PKG_DIR}"
install -m 0755 "${BIN_DIR}/arxiph-app" "${PKG_DIR}/arxiph-app"
install -m 0755 "${BIN_DIR}/arx" "${PKG_DIR}/arx"
sed -e 's/^Icon=.*/Icon=arxiph/' "${DESKTOP_SRC}" > "${PKG_DIR}/arxiph.desktop"
chmod 0644 "${PKG_DIR}/arxiph.desktop"
install -m 0644 "${ICON_SRC}" "${PKG_DIR}/arxiph.png"
install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${PKG_DIR}/LICENSE-APACHE"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${PKG_DIR}/LICENSE-MIT"

TARBALL="${OUT_DIR}/Arxiph-linux-${ARCH}.tar.gz"
rm -f "${TARBALL}"
tar --owner=0 --group=0 --numeric-owner -czf "${TARBALL}" -C "${WORK_DIR}/tar" arxiph
printf 'Built %s\n' "${TARBALL}"

# --- AppImage -----------------------------------------------------------------------------
if [ -z "${APPIMAGETOOL}" ]; then
  APPIMAGETOOL="${WORK_DIR}/appimagetool-${ARCH}.AppImage"
  curl -fsSL --retry 3 -o "${APPIMAGETOOL}" \
    "https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage"
  chmod +x "${APPIMAGETOOL}"
fi
[ -x "${APPIMAGETOOL}" ] || command -v "${APPIMAGETOOL}" >/dev/null 2>&1 || die "appimagetool not found: ${APPIMAGETOOL}"

APPDIR="${WORK_DIR}/Arxiph.AppDir"
install -d -m 0755 \
  "${APPDIR}/usr/bin" \
  "${APPDIR}/usr/share/applications" \
  "${APPDIR}/usr/share/icons/hicolor/256x256/apps" \
  "${APPDIR}/usr/share/licenses/arxiph"
install -m 0755 "${APPRUN_SRC}" "${APPDIR}/AppRun"
install -m 0755 "${BIN_DIR}/arxiph-app" "${APPDIR}/usr/bin/arxiph-app"
install -m 0755 "${BIN_DIR}/arx" "${APPDIR}/usr/bin/arx"
install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/com.arxiph.linux.desktop"
install -m 0644 "${DESKTOP_SRC}" "${APPDIR}/usr/share/applications/com.arxiph.linux.desktop"
install -m 0644 "${ICON_SRC}" "${APPDIR}/com.arxiph.linux.png"
install -m 0644 "${ICON_SRC}" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/com.arxiph.linux.png"
ln -s com.arxiph.linux.png "${APPDIR}/.DirIcon"
install -m 0644 "${REPO_ROOT}/LICENSE-APACHE" "${APPDIR}/usr/share/licenses/arxiph/LICENSE-APACHE"
install -m 0644 "${REPO_ROOT}/LICENSE-MIT" "${APPDIR}/usr/share/licenses/arxiph/LICENSE-MIT"

APPIMAGE="${OUT_DIR}/Arxiph-linux-${ARCH}.AppImage"
rm -f "${APPIMAGE}"
# Extract-and-run avoids needing FUSE on CI runners.
APPIMAGE_EXTRACT_AND_RUN=1 ARCH="${ARCH}" "${APPIMAGETOOL}" --no-appstream "${APPDIR}" "${APPIMAGE}"
[ -s "${APPIMAGE}" ] || die "appimagetool did not produce ${APPIMAGE}"
chmod 0755 "${APPIMAGE}"
printf 'Built %s\n' "${APPIMAGE}"
