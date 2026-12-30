#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build a local unsigned Flatpak single-file bundle (.flatpak) for CiphArx.
# Local packaging only: zero GPG signing and zero Flathub publishing.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"
MANIFEST="${SCRIPT_DIR}/com.basedatum.cipharx.yml"

OUT_DIR="${REPO_ROOT}/target/linux-packages/flatpak"
REPO_DIR="${REPO_ROOT}/target/linux-packages/flatpak-repo"
BUILD_DIR="${REPO_ROOT}/target/linux-packages/flatpak-build"
ARCH=""

usage() {
  cat <<'EOF'
Usage: build-flatpak.sh [OPTIONS]

Build a local unsigned Flatpak OSTree repo and .flatpak bundle using flatpak-builder.

Options:
  --out-dir <dir>           Output directory for .flatpak bundle and .sha256
                            (default: target/linux-packages/flatpak)
  --repo-dir <dir>          Local OSTree repository directory
                            (default: target/linux-packages/flatpak-repo)
  --build-dir <dir>         flatpak-builder working directory
                            (default: target/linux-packages/flatpak-build)
  --arch <x86_64|aarch64>   Target Flatpak architecture (default: host architecture)
  -h, --help                Show this help text
EOF
}

die() {
  printf 'build-flatpak.sh: error: %s\n' "$*" >&2
  exit 1
}

detect_flatpak_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *) die "unsupported host architecture '$(uname -m)'; pass --arch x86_64 or --arch aarch64" ;;
  esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --out-dir)
      [ $# -ge 2 ] || die "--out-dir requires a directory path"
      OUT_DIR="$2"
      shift 2
      ;;
    --repo-dir)
      [ $# -ge 2 ] || die "--repo-dir requires a directory path"
      REPO_DIR="$2"
      shift 2
      ;;
    --build-dir)
      [ $# -ge 2 ] || die "--build-dir requires a directory path"
      BUILD_DIR="$2"
      shift 2
      ;;
    --arch)
      [ $# -ge 2 ] || die "--arch requires x86_64 or aarch64"
      ARCH="$2"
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

[ -n "${ARCH}" ] || ARCH="$(detect_flatpak_arch)"

case "${ARCH}" in
  x86_64|aarch64) ;;
  *) die "--arch must be 'x86_64' or 'aarch64' (got '${ARCH}')" ;;
esac

command -v flatpak-builder >/dev/null 2>&1 || die "flatpak-builder is required to build Flatpak bundles"
command -v flatpak >/dev/null 2>&1 || die "flatpak is required to export .flatpak bundles"
[ -f "${MANIFEST}" ] || die "missing Flatpak manifest: ${MANIFEST}"

mkdir -p "${OUT_DIR}" "${REPO_DIR}" "${BUILD_DIR}"
STATE_DIR="${BUILD_DIR}/.flatpak-builder"

flatpak-builder \
  --force-clean \
  --arch="${ARCH}" \
  --state-dir="${STATE_DIR}" \
  --repo="${REPO_DIR}" \
  "${BUILD_DIR}" \
  "${MANIFEST}"

BUNDLE_NAME="com.basedatum.cipharx-${ARCH}.flatpak"
BUNDLE_PATH="${OUT_DIR}/${BUNDLE_NAME}"

flatpak build-bundle \
  --arch="${ARCH}" \
  "${REPO_DIR}" \
  "${BUNDLE_PATH}" \
  com.basedatum.cipharx

if command -v sha256sum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && sha256sum "${BUNDLE_NAME}" > "${BUNDLE_NAME}.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "${OUT_DIR}" && shasum -a 256 "${BUNDLE_NAME}" > "${BUNDLE_NAME}.sha256")
fi

printf 'Built unsigned Flatpak bundle: %s\n' "${BUNDLE_PATH}"
