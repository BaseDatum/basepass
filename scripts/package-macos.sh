#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Build, bundle, sign, and optionally notarize Arxiph.app for macOS.
#
# Security & signing discipline:
#   - Never reads or queries the user's login keychain for signing identities.
#   - Signs with `$ARXIPH_SIGN_IDENTITY` when explicitly provided (e.g.
#     `ARXIPH_SIGN_IDENTITY="Apple Development: ... (8H548FVL95)"` or
#     `ARXIPH_SIGN_IDENTITY="Developer ID Application: ... (8H548FVL95)"`).
#   - Falls back to ad-hoc signing (`-`) when `$ARXIPH_SIGN_IDENTITY` is unset
#     (note: macOS Touch ID Data Protection Keychain requires a real signing
#     identity + provisioning profile matching `8H548FVL95.com.arxiph.shared`;
#     ad-hoc builds surface OSStatus -34018 on Touch ID enrollment).
#   - Optional notarization (`xcrun notarytool submit --wait` + `xcrun stapler staple`)
#     runs ONLY when `ARXIPH_NOTARIZE=1` and credentials are supplied via env vars.
#
# Provisioning profile (optional):
#   ARXIPH_MACOS_PROFILE=/path/to/DeveloperID.provisionprofile scripts/package-macos.sh ...
#   embeds Contents/embedded.provisionprofile and derives the signed entitlements from the
#   profile (application-identifier, team-identifier, keychain-access-groups,
#   associated-domains, application-groups when granted, plus network client/server).
#   It refuses to sign if a restricted entitlement the profile does not grant is requested.
#   Defaults to ~/.arxiph-signing/Arxiph_Mac.provisionprofile when that file exists; set
#   ARXIPH_MACOS_PROFILE= (empty) to sign without a profile.
#   Without ARXIPH_MACOS_PROFILE only the network client/server and camera entitlements are signed.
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
BUILD_NUMBER="${ARXIPH_BUILD_NUMBER:-1}"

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
  BUILD_ARGS=(build -p arxiph-app --bin arxiph-app)
  if [ "${PROFILE}" = "release" ]; then
    BUILD_ARGS+=(--release)
  fi
  printf 'Building arxiph-app (%s)...\n' "${PROFILE}"
  CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    cargo "${BUILD_ARGS[@]}" --manifest-path "${REPO_ROOT}/Cargo.toml"
fi

APP_BIN="${TARGET_DIR}/${PROFILE}/arxiph-app"
if [ ! -x "${APP_BIN}" ]; then
  printf 'package-macos.sh: missing binary at %s\n' "${APP_BIN}" >&2
  exit 1
fi

APP_BUNDLE="${OUTPUT_DIR}/Arxiph.app"
CONTENTS_DIR="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RES_DIR="${CONTENTS_DIR}/Resources"

rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"

cp "${APP_BIN}" "${MACOS_DIR}/arxiph-app"
chmod 755 "${MACOS_DIR}/arxiph-app"

# Bundle optional companion CLI/MCP/Native Host binaries if already built for the same profile.
for helper in arx arxiph-mcp arxiph-native-host; do
  if [ -x "${TARGET_DIR}/${PROFILE}/${helper}" ]; then
    cp "${TARGET_DIR}/${PROFILE}/${helper}" "${MACOS_DIR}/${helper}"
    chmod 755 "${MACOS_DIR}/${helper}"
  fi
done

# Stamp Info.plist with Cargo version and build number.
PLIST_TEMPLATE="${REPO_ROOT}/platforms/apple/macOS/Info.plist"
sed \
  -e "s|@ARXIPH_VERSION@|${VERSION}|g" \
  -e "s|@ARXIPH_BUILD_NUMBER@|${BUILD_NUMBER}|g" \
  "${PLIST_TEMPLATE}" > "${CONTENTS_DIR}/Info.plist"

# Copy canonical macOS icon set from assets/brand/out/macos/AppIcon.icns.
ICNS_SRC="${REPO_ROOT}/assets/brand/out/macos/AppIcon.icns"
if [ -f "${ICNS_SRC}" ]; then
  cp "${ICNS_SRC}" "${RES_DIR}/AppIcon.icns"
else
  printf 'package-macos.sh: warning: %s not found; bundle will have no custom icon\n' "${ICNS_SRC}" >&2
fi

# Copy PrivacyInfo.xcprivacy into bundle Resources.
PRIVACY_SRC="${REPO_ROOT}/platforms/apple/ArxiphApp/PrivacyInfo.xcprivacy"
if [ -f "${PRIVACY_SRC}" ]; then
  cp "${PRIVACY_SRC}" "${RES_DIR}/PrivacyInfo.xcprivacy"
fi

# Provisioning profile and signing entitlements.
#   - With ARXIPH_MACOS_PROFILE=/path/to/x.provisionprofile: embed it as
#     Contents/embedded.provisionprofile and derive the signing entitlements from the
#     profile (decoded with `security cms -D -i`), signing with ONLY what the profile
#     allows: com.apple.application-identifier, com.apple.developer.team-identifier,
#     and keychain-access-groups / com.apple.developer.associated-domains /
#     com.apple.security.application-groups when requested and granted, plus the
#     network client/server entitlements. Refuses to sign (clear error) when a
#     restricted entitlement requested in Arxiph.entitlements is not granted by the
#     profile (or the profile is for another app/team, unreadable, or expired).
#   - Without it: keep the legacy behaviour - no embedded profile and only the
#     non-restricted (network client/server, camera) entitlements, which AMFI accepts on a
#     Developer ID bundle that carries no provisioning profile.
REQUESTED_ENTITLEMENTS="${REPO_ROOT}/platforms/apple/macOS/Arxiph.entitlements"
STAGE_ENTITLEMENTS="${OUTPUT_DIR}/Arxiph.resolved.entitlements"
DEFAULT_PROFILE_PATH="${HOME}/.arxiph-signing/Arxiph_Mac.provisionprofile"
if [ ! -f "${DEFAULT_PROFILE_PATH}" ]; then
  DEFAULT_PROFILE_PATH=""
fi
PROFILE_PATH="${ARXIPH_MACOS_PROFILE-${ARXIPH_PROVISIONING_PROFILE-${DEFAULT_PROFILE_PATH}}}"
if [ -n "${PROFILE_PATH}" ]; then
  if [ ! -f "${PROFILE_PATH}" ]; then
    printf 'package-macos.sh: provisioning profile not found: %s\n' "${PROFILE_PATH}" >&2
    exit 1
  fi
  cp "${PROFILE_PATH}" "${CONTENTS_DIR}/embedded.provisionprofile"
fi

python3 - "${REQUESTED_ENTITLEMENTS}" "${STAGE_ENTITLEMENTS}" "${APPLE_TEAM_ID}" "${MACOS_BUNDLE_ID}" "${PROFILE_PATH}" <<'PY'
import datetime, plistlib, subprocess, sys
from pathlib import Path

requested_path, out_path, team_id, bundle_id, profile_path = sys.argv[1:6]

RESTRICTED = (
    "keychain-access-groups",
    "com.apple.developer.associated-domains",
    "com.apple.security.application-groups",
)
PROFILE_ISSUED = (
    "com.apple.application-identifier",
    "com.apple.developer.team-identifier",
)
PASSTHROUGH = (
    "com.apple.security.network.client",
    "com.apple.security.network.server",
    "com.apple.security.device.camera",
)


def fail(msg):
    print(f"package-macos.sh: {msg}", file=sys.stderr)
    raise SystemExit(1)


def subst(value):
    if isinstance(value, str):
        return value.replace("$(AppIdentifierPrefix)", f"{team_id}.")
    if isinstance(value, list):
        return [subst(v) for v in value]
    if isinstance(value, dict):
        return {k: subst(v) for k, v in value.items()}
    return value


requested = subst(plistlib.loads(Path(requested_path).read_bytes()))

if not profile_path:
    mode = "no provisioning profile; restricted entitlements stripped (network + camera only)"
    resolved = {k: v for k, v in requested.items() if k in PASSTHROUGH}
else:
    proc = subprocess.run(
        ["security", "cms", "-D", "-i", profile_path], capture_output=True
    )
    if proc.returncode != 0:
        fail(
            f"failed to decode provisioning profile {profile_path}: "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    try:
        profile = plistlib.loads(proc.stdout)
    except Exception as exc:
        fail(f"failed to parse decoded provisioning profile {profile_path}: {exc}")

    granted = profile.get("Entitlements") or {}
    expected_app_id = f"{team_id}.{bundle_id}"
    app_id = granted.get("com.apple.application-identifier")
    if app_id != expected_app_id:
        fail(
            f"provisioning profile application-identifier is {app_id!r}, expected "
            f"{expected_app_id!r} (team {team_id}, bundle {bundle_id})"
        )
    profile_teams = profile.get("TeamIdentifier") or []
    if isinstance(profile_teams, str):
        profile_teams = [profile_teams]
    granted_team = granted.get("com.apple.developer.team-identifier") or team_id
    if granted_team != team_id or (profile_teams and team_id not in profile_teams):
        fail(
            f"provisioning profile is for team {profile_teams or granted_team!r}, "
            f"expected {team_id!r}"
        )
    expires = profile.get("ExpirationDate")
    if isinstance(expires, datetime.datetime):
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=datetime.timezone.utc)
        if expires < datetime.datetime.now(datetime.timezone.utc):
            fail(f"provisioning profile expired at {expires.isoformat()}Z")

    resolved = {}
    for k in PASSTHROUGH:
        if k in requested:
            resolved[k] = requested[k]
    resolved["com.apple.application-identifier"] = app_id
    resolved["com.apple.developer.team-identifier"] = granted_team

    for key in RESTRICTED:
        if key not in requested:
            continue
        if key not in granted:
            # App groups are optional: macOS does not need them, and Developer ID
            # profiles only carry them when the App Group was registered in the portal.
            if key == "com.apple.security.application-groups":
                print(
                    f"Signing entitlements: profile does not grant {key}; omitting it"
                )
                continue
            fail(
                f"provisioning profile {profile_path} does not grant restricted "
                f"entitlement {key!r} requested by {requested_path}"
            )
        req_vals = requested[key]
        if not isinstance(req_vals, list):
            req_vals = [req_vals]
        granted_vals = granted[key]
        if not isinstance(granted_vals, list):
            granted_vals = [granted_vals]
        values = []
        for want in req_vals:
            match = None
            for have in granted_vals:
                if isinstance(have, str) and isinstance(want, str):
                    # Wildcard grants ("*", "<TEAM_ID>.*", "applinks:*") cover any match.
                    if have.endswith("*") and want.startswith(have[:-1]):
                        match = want
                        break
                    # macOS app groups are sometimes team-prefixed in the profile.
                    if have == want or (
                        key == "com.apple.security.application-groups"
                        and have == f"{team_id}.{want}"
                    ):
                        match = have
                        break
                elif have == want:
                    match = have
                    break
            if match is None:
                fail(
                    f"provisioning profile {profile_path} does not grant {key} value "
                    f"{want!r} (profile grants: "
                    f"{', '.join(map(str, granted_vals)) or 'none'})"
                )
            if match not in values:
                values.append(match)
        resolved[key] = values

    for k, v in requested.items():
        if k not in resolved and k not in RESTRICTED and k not in PROFILE_ISSUED:
            resolved[k] = v
    for key in PROFILE_ISSUED:
        if key in requested and requested[key] != resolved[key]:
            fail(
                f"{requested_path} requests {key}={requested[key]!r} but the "
                f"provisioning profile grants {resolved[key]!r}"
            )
    mode = f"provisioning profile {profile_path} (uuid {profile.get('UUID', '?')})"

with Path(out_path).open("wb") as fh:
    plistlib.dump(resolved, fh, sort_keys=False)
print(f"Signing entitlements ({mode}): {', '.join(sorted(resolved))}")
PY

SIGN_IDENTITY="${ARXIPH_SIGN_IDENTITY:-}"
if [ -n "${SIGN_IDENTITY}" ]; then
  printf 'Signing %s with identity from ARXIPH_SIGN_IDENTITY (team %s, bundle %s)...\n' \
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
  printf 'ARXIPH_SIGN_IDENTITY not set; applying ad-hoc signature to %s (Touch ID requires a real dev/Developer ID cert).\n' \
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

ARCHIVE_PATH="${OUTPUT_DIR}/Arxiph-${VERSION}-macos.zip"
if [ "${BUILD_DMG}" -eq 1 ]; then
  DMG_PATH="${OUTPUT_DIR}/Arxiph-${VERSION}-macos.dmg"
  rm -f "${DMG_PATH}"
  hdiutil create -volname "Arxiph" -srcfolder "${APP_BUNDLE}" -ov -format UDZO "${DMG_PATH}"
  if [ -n "${SIGN_IDENTITY}" ]; then
    codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
  fi
  ARCHIVE_PATH="${DMG_PATH}"
  printf 'DMG ready: %s\n' "${DMG_PATH}"
fi

# Gated notarization & stapling (only runs when explicitly enabled via env vars).
if [ "${ARXIPH_NOTARIZE:-0}" = "1" ]; then
  if [ -z "${SIGN_IDENTITY}" ]; then
    printf 'package-macos.sh: ARXIPH_NOTARIZE=1 requires ARXIPH_SIGN_IDENTITY\n' >&2
    exit 1
  fi
  if [ "${BUILD_DMG}" -eq 0 ]; then
    rm -f "${ARCHIVE_PATH}"
    ditto -c -k --keepParent "${APP_BUNDLE}" "${ARCHIVE_PATH}"
  fi

  NOTARY_ARGS=(notarytool submit "${ARCHIVE_PATH}" --wait)
  if [ -n "${ARXIPH_NOTARY_PROFILE:-}" ]; then
    NOTARY_ARGS+=(--keychain-profile "${ARXIPH_NOTARY_PROFILE}")
  elif [ -n "${ARXIPH_NOTARY_KEY_PATH:-}" ] && [ -n "${ARXIPH_NOTARY_KEY_ID:-}" ] && [ -n "${ARXIPH_NOTARY_ISSUER_ID:-}" ]; then
    NOTARY_ARGS+=(
      --key "${ARXIPH_NOTARY_KEY_PATH}"
      --key-id "${ARXIPH_NOTARY_KEY_ID}"
      --issuer "${ARXIPH_NOTARY_ISSUER_ID}"
    )
  else
    printf 'package-macos.sh: ARXIPH_NOTARIZE=1 requires ARXIPH_NOTARY_PROFILE or ARXIPH_NOTARY_KEY_PATH + ARXIPH_NOTARY_KEY_ID + ARXIPH_NOTARY_ISSUER_ID\n' >&2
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
