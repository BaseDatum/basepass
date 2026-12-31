#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build, bundle, sign, and optionally notarize CiphArx.app for macOS.
#
# Security & signing discipline:
#   - Never reads or queries the user's login keychain for signing identities.
#   - Signs with `$CIPHARX_SIGN_IDENTITY` when explicitly provided (e.g.
#     `CIPHARX_SIGN_IDENTITY="Apple Development: ... (8H548FVL95)"` or
#     `CIPHARX_SIGN_IDENTITY="Developer ID Application: ... (8H548FVL95)"`).
#   - Falls back to ad-hoc signing (`-`) when `$CIPHARX_SIGN_IDENTITY` is unset
#     (note: macOS Touch ID Data Protection Keychain requires a real signing
#     identity + provisioning profile matching `8H548FVL95.com.cipharx.shared`;
#     ad-hoc builds surface OSStatus -34018 on Touch ID enrollment).
#   - Optional notarization (`xcrun notarytool submit --wait` + `xcrun stapler staple`)
#     runs ONLY when `CIPHARX_NOTARIZE=1` and credentials are supplied via env vars.
#
# Usage:
#   scripts/package-macos.sh [--profile debug|release] [--output <dir>] [--skip-build] [--dmg]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PROFILE="release"
OUTPUT_DIR=""
SKIP_BUILD=0
BUILD_DMG=0

while [ $# -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --output)
      OUTPUT_DIR="${2:?missing value for --output}"
      shift 2
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --dmg)
      BUILD_DMG=1
      shift
      ;;
    -h|--help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *)
      printf 'package-macos.sh: unknown option: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

case "${PROFILE}" in
  debug|release) ;;
  *)
    printf 'package-macos.sh: --profile must be debug or release (got %s)\n' "${PROFILE}" >&2
    exit 2
    ;;
esac

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
if [ -z "${OUTPUT_DIR}" ]; then
  OUTPUT_DIR="${TARGET_DIR}/macos-bundle"
fi

# Extract version from root Cargo.toml and canonical Apple identity from packaging/identity.toml.
VERSION="$(python3 - "${REPO_ROOT}/Cargo.toml" <<'PY'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
if not m:
    raise SystemExit("failed to parse workspace version from Cargo.toml")
print(m.group(1))
PY
)"
BUILD_NUMBER="${CIPHARX_BUILD_NUMBER:-1}"

eval "$(python3 - "${REPO_ROOT}/packaging/identity.toml" <<'PY'
import sys, tomllib
from pathlib import Path
data = tomllib.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
apple = data["apple"]
print(f'APPLE_TEAM_ID="{apple["team_id"]}"')
print(f'MACOS_BUNDLE_ID="{apple["macos_bundle_id"]}"')
print(f'APPLE_APP_GROUP="{apple["app_group"]}"')
print(f'APPLE_KEYCHAIN_GROUP="{apple["keychain_access_group_resolved"]}"')
PY
)"

if [ "${SKIP_BUILD}" -eq 0 ]; then
  BUILD_ARGS=(build -p cipharx-app --bin cipharx-app)
  if [ "${PROFILE}" = "release" ]; then
    BUILD_ARGS+=(--release)
  fi
  printf 'Building cipharx-app (%s)...\n' "${PROFILE}"
  CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    cargo "${BUILD_ARGS[@]}" --manifest-path "${REPO_ROOT}/Cargo.toml"
fi

APP_BIN="${TARGET_DIR}/${PROFILE}/cipharx-app"
if [ ! -x "${APP_BIN}" ]; then
  printf 'package-macos.sh: missing binary at %s\n' "${APP_BIN}" >&2
  exit 1
fi

APP_BUNDLE="${OUTPUT_DIR}/CiphArx.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RES_DIR="${CONTENTS_DIR}/Resources"

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"

cp "${APP_BIN}" "${MACOS_DIR}/cipharx-app"
chmod 755 "${MACOS_DIR}/cipharx-app"

# Bundle optional companion CLI/MCP/Native Host binaries if already built for the same profile.
for helper in cx cipharx-mcp cipharx-native-host; do
  if [ -x "${TARGET_DIR}/${PROFILE}/${helper}" ]; then
    cp "${TARGET_DIR}/${PROFILE}/${helper}" "${MACOS_DIR}/${helper}"
    chmod 755 "${MACOS_DIR}/${helper}"
  fi
done

# Stamp Info.plist with Cargo version and build number.
PLIST_TEMPLATE="${REPO_ROOT}/platforms/apple/macOS/Info.plist"
sed \
  -e "s|@CIPHARX_VERSION@|${VERSION}|g" \
  -e "s|@CIPHARX_BUILD_NUMBER@|${BUILD_NUMBER}|g" \
  "${PLIST_TEMPLATE}" > "${CONTENTS_DIR}/Info.plist"

# Copy canonical macOS icon set from assets/brand/out/macos/AppIcon.icns.
ICNS_SRC="${REPO_ROOT}/assets/brand/out/macos/AppIcon.icns"
if [ -f "${ICNS_SRC}" ]; then
  cp "${ICNS_SRC}" "${RES_DIR}/AppIcon.icns"
else
  printf 'package-macos.sh: warning: %s not found; bundle will have no custom icon\n' "${ICNS_SRC}" >&2
fi

# Copy PrivacyInfo.xcprivacy into bundle Resources.
PRIVACY_SRC="${REPO_ROOT}/platforms/apple/CipharxApp/PrivacyInfo.xcprivacy"
if [ -f "${PRIVACY_SRC}" ]; then
  cp "${PRIVACY_SRC}" "${RES_DIR}/PrivacyInfo.xcprivacy"
fi

# Embed optional provisioning profile (required by macOS for Touch ID Data Protection Keychain
# and Associated Domains when signed with Apple Development / Developer ID).
if [ -n "${CIPHARX_PROVISIONING_PROFILE:-}" ] && [ -f "${CIPHARX_PROVISIONING_PROFILE}" ]; then
  cp "${CIPHARX_PROVISIONING_PROFILE}" "${CONTENTS_DIR}/embedded.provisionprofile"
fi

# Prepare resolved entitlements for signing (replace $(AppIdentifierPrefix) with "<TEAM_ID>."
# when signing outside Xcode).
STAGE_ENTITLEMENTS="${OUTPUT_DIR}/Cipharx.resolved.entitlements"
sed \
  -e "s|\$(AppIdentifierPrefix)|${APPLE_TEAM_ID}.|g" \
  "${REPO_ROOT}/platforms/apple/macOS/Cipharx.entitlements" > "${STAGE_ENTITLEMENTS}"

SIGN_IDENTITY="${CIPHARX_SIGN_IDENTITY:-}"
if [ -n "${SIGN_IDENTITY}" ]; then
  printf 'Signing %s with identity from CIPHARX_SIGN_IDENTITY (team %s, bundle %s)...\n' \
    "${APP_BUNDLE}" "${APPLE_TEAM_ID}" "${MACOS_BUNDLE_ID}"
  codesign \
    --force \
    --deep \
    --options runtime \
    --timestamp \
    --entitlements "${STAGE_ENTITLEMENTS}" \
    --sign "${SIGN_IDENTITY}" \
    "${APP_BUNDLE}"
else
  printf 'CIPHARX_SIGN_IDENTITY not set; applying ad-hoc signature to %s (Touch ID requires a real dev/Developer ID cert).\n' \
    "${APP_BUNDLE}"
  codesign \
    --force \
    --deep \
    --sign - \
    "${APP_BUNDLE}"
fi

codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
printf 'Bundle ready: %s (version %s, bundle id %s, app group %s, keychain group %s)\n' \
  "${APP_BUNDLE}" "${VERSION}" "${MACOS_BUNDLE_ID}" "${APPLE_APP_GROUP}" "${APPLE_KEYCHAIN_GROUP}"

ARCHIVE_PATH="${OUTPUT_DIR}/CiphArx-${VERSION}-macos.zip"
if [ "${BUILD_DMG}" -eq 1 ]; then
  DMG_PATH="${OUTPUT_DIR}/CiphArx-${VERSION}-macos.dmg"
  rm -f "${DMG_PATH}"
  hdiutil create -volname "CiphArx" -srcfolder "${APP_BUNDLE}" -ov -format UDZO "${DMG_PATH}"
  if [ -n "${SIGN_IDENTITY}" ]; then
    codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
  fi
  ARCHIVE_PATH="${DMG_PATH}"
  printf 'DMG ready: %s\n' "${DMG_PATH}"
fi

# Gated notarization & stapling (only runs when explicitly enabled via env vars).
if [ "${CIPHARX_NOTARIZE:-0}" = "1" ]; then
  if [ -z "${SIGN_IDENTITY}" ]; then
    printf 'package-macos.sh: CIPHARX_NOTARIZE=1 requires CIPHARX_SIGN_IDENTITY\n' >&2
    exit 1
  fi
  if [ "${BUILD_DMG}" -eq 0 ]; then
    rm -f "${ARCHIVE_PATH}"
    ditto -c -k --keepParent "${APP_BUNDLE}" "${ARCHIVE_PATH}"
  fi

  NOTARY_ARGS=(notarytool submit "${ARCHIVE_PATH}" --wait)
  if [ -n "${CIPHARX_NOTARY_PROFILE:-}" ]; then
    NOTARY_ARGS+=(--keychain-profile "${CIPHARX_NOTARY_PROFILE}")
  elif [ -n "${CIPHARX_NOTARY_KEY_PATH:-}" ] && [ -n "${CIPHARX_NOTARY_KEY_ID:-}" ] && [ -n "${CIPHARX_NOTARY_ISSUER_ID:-}" ]; then
    NOTARY_ARGS+=(
      --key "${CIPHARX_NOTARY_KEY_PATH}"
      --key-id "${CIPHARX_NOTARY_KEY_ID}"
      --issuer "${CIPHARX_NOTARY_ISSUER_ID}"
    )
  else
    printf 'package-macos.sh: CIPHARX_NOTARIZE=1 requires CIPHARX_NOTARY_PROFILE or CIPHARX_NOTARY_KEY_PATH + CIPHARX_NOTARY_KEY_ID + CIPHARX_NOTARY_ISSUER_ID\n' >&2
    exit 1
  fi

  printf 'Submitting %s to Apple notary service...\n' "${ARCHIVE_PATH}"
  xcrun "${NOTARY_ARGS[@]}"
  xcrun stapler staple "${APP_BUNDLE}"
  if [ "${BUILD_DMG}" -eq 1 ]; then
    xcrun stapler staple "${ARCHIVE_PATH}"
  fi
  printf 'Notarization and stapling complete.\n'
fi
