#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Build, sign, archive, and upload Arxiph iOS (com.arxiph.ios + com.arxiph.ios.autofill)
# to App Store Connect / TestFlight using automatic cloud signing with an ASC API key.
#
# Required environment variables (unless --archive-only is passed):
#   ASC_KEY_ID       App Store Connect API Key ID (e.g. UPR597246U)
#   ASC_ISSUER_ID    App Store Connect API Issuer UUID
#   ASC_KEY_PATH     Path to the AuthKey_<KEY_ID>.p8 private key file
#
# Optional environment variables:
#   MARKETING_VERSION   CFBundleShortVersionString (default: workspace version from Cargo.toml,
#                       prerelease suffix stripped, e.g. 0.1.1-rc.1 -> 0.1.1)
#   ASC_APP_ID          App Store Connect app id (default: 6854627687); used with --beta-group
#   ASC_BETA_GROUP_ID   TestFlight beta group id to add the uploaded build to (same as --beta-group)
#   BETA_GROUP_TIMEOUT_MINUTES  How long to wait for App Store Connect processing (default: 60)
#   BUILD_NUMBER        CFBundleVersion integer (default: UTC YYYYMMDDHHMM)
#   RUST_PROFILE        release | release-small (default: release)
#   CARGO_BUILD_JOBS    Cargo parallelism (default: 6)
#   CARGO_TARGET_DIR    Cargo target directory (default: <repo>/target)
#   XCODEBUILD_JOBS     xcodebuild -jobs limit (default: 6)
#   DERIVED_DATA_PATH   Xcode DerivedData path (default: <repo>/target/apple/DerivedData-testflight)
#   ARCHIVE_PATH        Output .xcarchive path
#   EXPORT_PATH         Output export directory
#
# Usage:
#   ASC_KEY_ID=... ASC_ISSUER_ID=... ASC_KEY_PATH=... \
#     platforms/apple/Scripts/testflight.sh [OPTIONS]
#
# CI: .github/workflows/release.yml (job `testflight`, every release tag) and
# .github/workflows/apple.yml (workflow_dispatch `upload_testflight`) both run this script.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

workspace_core_version() {
    awk '
        /^\[workspace\.package\]/ { in_sec = 1; next }
        /^\[/ { in_sec = 0 }
        in_sec && /^version[[:space:]]*=/ {
            gsub(/^[^"]*"|".*$/, "", $0)
            sub(/[-+].*$/, "", $0)
            print $0
            exit
        }
    ' "${REPO_ROOT}/Cargo.toml"
}

MARKETING_VERSION="${MARKETING_VERSION:-$(workspace_core_version)}"
BUILD_NUMBER="${BUILD_NUMBER:-$(date -u +%Y%m%d%H%M)}"
RUST_PROFILE="${RUST_PROFILE:-release}"
XCODEBUILD_JOBS="${XCODEBUILD_JOBS:-6}"
TEAM_ID="${APPLE_TEAM_ID:-8H548FVL95}"
DERIVED_DATA_PATH="${DERIVED_DATA_PATH:-${REPO_ROOT}/target/apple/DerivedData-testflight}"
ARCHIVE_PATH="${ARCHIVE_PATH:-}"
EXPORT_PATH="${EXPORT_PATH:-}"
ASC_APP_ID="${ASC_APP_ID:-6854627687}"
BETA_GROUP_ID="${ASC_BETA_GROUP_ID:-}"
BETA_GROUP_TIMEOUT_MINUTES="${BETA_GROUP_TIMEOUT_MINUTES:-60}"

SKIP_RUST_BUILD=0
ARCHIVE_ONLY=0
EXPORT_LOCAL_ONLY=0
TMP_DIR=""

log() {
    printf 'testflight: %s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: platforms/apple/Scripts/testflight.sh [OPTIONS]

One-command iOS TestFlight build & upload pipeline:
  1. Build iOS Rust core XCFramework (aarch64-apple-ios + aarch64-apple-ios-sim)
  2. Generate platforms/apple/Arxiph.xcodeproj via XcodeGen
  3. Archive ArxiphApp (Release, generic/platform=iOS) with cloud signing
  4. Export and upload to App Store Connect / TestFlight
  5. Optionally wait for App Store Connect processing and add the build to a TestFlight
     beta group (--beta-group)

Options:
  --profile <release|release-small>  Rust cargo profile (default: release)
  --version <x.y.z>                  Marketing version (default: Cargo.toml workspace version, no prerelease)
  --build-number <int>               Increasing CFBundleVersion (default: UTC YYYYMMDDHHMM)
  --app-id <id>                      App Store Connect app id (default: 6854627687)
  --beta-group <id>                  After upload, add the processed build to this beta group
                                     (skipped when the group already receives every build)
  --skip-rust-build                  Reuse existing platforms/apple/Generated/ArxiphFFI.xcframework
  --archive-only                     Stop after xcodebuild archive (skip export/upload)
  --export-only                      Export signed IPA locally without uploading
  -h, --help                         Show this help text

Environment:
  ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_PATH (required for cloud signing and upload)
  ASC_APP_ID, ASC_BETA_GROUP_ID, BETA_GROUP_TIMEOUT_MINUTES (optional; see --app-id / --beta-group)
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --profile)
                [ "$#" -ge 2 ] || die "--profile requires release or release-small"
                RUST_PROFILE="$2"
                shift 2
                ;;
            --profile=*)
                RUST_PROFILE="${1#--profile=}"
                shift
                ;;
            --version)
                [ "$#" -ge 2 ] || die "--version requires an argument"
                MARKETING_VERSION="$2"
                shift 2
                ;;
            --version=*)
                MARKETING_VERSION="${1#--version=}"
                shift
                ;;
            --build-number)
                [ "$#" -ge 2 ] || die "--build-number requires an argument"
                BUILD_NUMBER="$2"
                shift 2
                ;;
            --build-number=*)
                BUILD_NUMBER="${1#--build-number=}"
                shift
                ;;
            --app-id)
                [ "$#" -ge 2 ] || die "--app-id requires an argument"
                ASC_APP_ID="$2"
                shift 2
                ;;
            --app-id=*)
                ASC_APP_ID="${1#--app-id=}"
                shift
                ;;
            --beta-group)
                [ "$#" -ge 2 ] || die "--beta-group requires an argument"
                BETA_GROUP_ID="$2"
                shift 2
                ;;
            --beta-group=*)
                BETA_GROUP_ID="${1#--beta-group=}"
                shift
                ;;
            --skip-rust-build)
                SKIP_RUST_BUILD=1
                shift
                ;;
            --archive-only)
                ARCHIVE_ONLY=1
                shift
                ;;
            --export-only)
                EXPORT_LOCAL_ONLY=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument: $1 (try --help)"
                ;;
        esac
    done
}

resolve_abs_path() {
    local p="$1"
    if [ -d "$p" ]; then
        (cd "$p" && pwd -P)
    else
        local dir base
        dir="$(cd "$(dirname "$p")" && pwd -P)"
        base="$(basename "$p")"
        printf '%s/%s\n' "$dir" "$base"
    fi
}

# Wait for App Store Connect to finish processing the uploaded build, then add it to a
# TestFlight beta group via the App Store Connect REST API. The ES256 JWT is signed with the
# same API key used for cloud signing (openssl + stdlib python; no third-party packages).
# Groups with "automatic distribution" (hasAccessToAllBuilds) already receive every build, so
# they are left untouched.
assign_beta_group() {
    local key_path="$1"
    log "adding build ${MARKETING_VERSION} (${BUILD_NUMBER}) of app ${ASC_APP_ID} to beta group ${BETA_GROUP_ID}..."
    ASC_KEY_FILE="$key_path" \
    ASC_APP_ID="$ASC_APP_ID" \
    ASC_BETA_GROUP_ID="$BETA_GROUP_ID" \
    ASC_MARKETING_VERSION="$MARKETING_VERSION" \
    ASC_BUILD_NUMBER="$BUILD_NUMBER" \
    ASC_TIMEOUT_MINUTES="$BETA_GROUP_TIMEOUT_MINUTES" \
    python3 - <<'PY'
import base64
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.appstoreconnect.apple.com/v1"
key_file = os.environ["ASC_KEY_FILE"]
key_id = os.environ["ASC_KEY_ID"]
issuer = os.environ["ASC_ISSUER_ID"]
app_id = os.environ["ASC_APP_ID"]
group_id = os.environ["ASC_BETA_GROUP_ID"]
version = os.environ["ASC_MARKETING_VERSION"]
build_number = os.environ["ASC_BUILD_NUMBER"]
deadline = time.monotonic() + int(os.environ["ASC_TIMEOUT_MINUTES"]) * 60


def log(msg):
    print(f"testflight: {msg}", file=sys.stderr, flush=True)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def der_to_raw(der):
    # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } -> fixed 64-byte r || s (JWS ES256).
    if der[0] != 0x30:
        raise ValueError("unexpected ECDSA signature encoding")
    idx = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
    raw = b""
    for _ in range(2):
        if der[idx] != 0x02:
            raise ValueError("unexpected ECDSA signature encoding")
        length = der[idx + 1]
        value = der[idx + 2 : idx + 2 + length].lstrip(b"\x00")
        raw += value.rjust(32, b"\x00")
        idx += 2 + length
    return raw


def token():
    now = int(time.time())
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    claims = {"iss": issuer, "iat": now, "exp": now + 900, "aud": "appstoreconnect-v1"}
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url(json.dumps(claims, separators=(",", ":")).encode())
    ).encode()
    der = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_file],
        input=signing_input,
        capture_output=True,
        check=True,
    ).stdout
    return signing_input.decode() + "." + b64url(der_to_raw(der))


def request(method, path, body=None, query=None):
    url = API + path
    if query:
        url += "?" + urllib.parse.urlencode(query)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token())
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            payload = resp.read()
            return resp.status, json.loads(payload) if payload else None
    except urllib.error.HTTPError as err:
        payload = err.read()
        try:
            return err.code, json.loads(payload)
        except ValueError:
            return err.code, {"raw": payload.decode(errors="replace")}


status, group = request("GET", f"/betaGroups/{group_id}")
if status != 200:
    sys.exit(f"testflight: error: GET betaGroups/{group_id} -> HTTP {status}: {json.dumps(group)}")
attrs = group["data"]["attributes"]
log(
    f"beta group '{attrs.get('name')}' internal={attrs.get('isInternalGroup')} "
    f"automatic distribution={attrs.get('hasAccessToAllBuilds')}"
)
if attrs.get("hasAccessToAllBuilds"):
    log("group automatically receives every build; nothing to add")
    sys.exit(0)

build_id = None
while True:
    status, builds = request(
        "GET",
        "/builds",
        query={
            "filter[app]": app_id,
            "filter[version]": build_number,
            "filter[preReleaseVersion.version]": version,
            "fields[builds]": "version,processingState",
            "limit": "1",
        },
    )
    if status != 200:
        sys.exit(f"testflight: error: GET builds -> HTTP {status}: {json.dumps(builds)}")
    state = None
    if builds["data"]:
        build_id = builds["data"][0]["id"]
        state = builds["data"][0]["attributes"].get("processingState")
    if state == "VALID":
        break
    if state in ("FAILED", "INVALID"):
        sys.exit(f"testflight: error: App Store Connect processing of build {build_id} ended in {state}")
    if time.monotonic() > deadline:
        sys.exit(
            f"testflight: error: build {version} ({build_number}) not processed in time "
            f"(last state: {state or 'not visible yet'})"
        )
    log(f"waiting for App Store Connect processing (state: {state or 'not visible yet'})...")
    time.sleep(30)

status, body = request(
    "POST",
    f"/betaGroups/{group_id}/relationships/builds",
    body={"data": [{"type": "builds", "id": build_id}]},
)
if status not in (200, 201, 204):
    sys.exit(
        f"testflight: error: adding build {build_id} to beta group {group_id} -> HTTP {status}: "
        f"{json.dumps(body)}"
    )
log(f"added build {build_id} to beta group {group_id}")
PY
}

main() {
    parse_args "$@"

    [ "$(uname -s)" = "Darwin" ] || die "iOS TestFlight build requires macOS"

    case "$RUST_PROFILE" in
        release|release-small) ;;
        *) die "invalid --profile '${RUST_PROFILE}' (expected release or release-small)" ;;
    esac

    if ! grep -Eq '^[0-9]+(\.[0-9]+){0,2}$' <<<"$MARKETING_VERSION"; then
        die "invalid --version '${MARKETING_VERSION}' (CFBundleShortVersionString must be up to three dot-separated integers)"
    fi

    if ! grep -Eq '^[0-9]+(\.[0-9]+)*$' <<<"$BUILD_NUMBER"; then
        die "invalid --build-number '${BUILD_NUMBER}' (must be a positive integer or dot-separated integers)"
    fi

    [ -n "${ASC_KEY_ID:-}" ] || die "ASC_KEY_ID is required"
    [ -n "${ASC_ISSUER_ID:-}" ] || die "ASC_ISSUER_ID is required"
    [ -n "${ASC_KEY_PATH:-}" ] || die "ASC_KEY_PATH is required"
    [ -f "${ASC_KEY_PATH}" ] || die "ASC_KEY_PATH file not found: ${ASC_KEY_PATH}"

    local abs_key_path
    abs_key_path="$(resolve_abs_path "${ASC_KEY_PATH}")"

    local out_root="${CARGO_TARGET_DIR}/apple"
    mkdir -p "$out_root"
    if [ -z "$ARCHIVE_PATH" ]; then
        ARCHIVE_PATH="${out_root}/Arxiph-${MARKETING_VERSION}-${BUILD_NUMBER}.xcarchive"
    fi
    if [ -z "$EXPORT_PATH" ]; then
        EXPORT_PATH="${out_root}/export-${MARKETING_VERSION}-${BUILD_NUMBER}"
    fi

    log "version=${MARKETING_VERSION} build=${BUILD_NUMBER} rust_profile=${RUST_PROFILE} team=${TEAM_ID}"

    # Step 1: Build iOS Rust core XCFrameworks sequentially (Rune-free ArxiphFFI for AutoFill
    # extension + ArxiphShared, and ArxiphRuneHost for ArxiphApp).
    if [ "$SKIP_RUST_BUILD" = "0" ]; then
        bash "${SCRIPT_DIR}/build-xcframework.sh" \
            --ios-only \
            --profile "$RUST_PROFILE" \
            --skip-xcodegen
        bash "${SCRIPT_DIR}/build-rune-xcframework.sh" \
            --profile "$RUST_PROFILE"
    else
        [ -d "${APPLE_DIR}/Generated/ArxiphFFI.xcframework" ] \
            || die "--skip-rust-build passed but ${APPLE_DIR}/Generated/ArxiphFFI.xcframework is missing"
        [ -d "${APPLE_DIR}/Generated/ArxiphRuneHost.xcframework" ] \
            || die "--skip-rust-build passed but ${APPLE_DIR}/Generated/ArxiphRuneHost.xcframework is missing"
        log "reusing existing ArxiphFFI.xcframework and ArxiphRuneHost.xcframework"
    fi

    # Step 2: Generate Xcode project cleanly from project.yml.
    bash "${SCRIPT_DIR}/generate-project.sh"

    # Step 3: Archive generic/platform=iOS with automatic cloud signing.
    [ "$ARCHIVE_ONLY" = "0" ] || [ -z "$BETA_GROUP_ID" ] || die "--beta-group cannot be combined with --archive-only"
    [ "$EXPORT_LOCAL_ONLY" = "0" ] || [ -z "$BETA_GROUP_ID" ] || die "--beta-group cannot be combined with --export-only"
    rm -rf "$ARCHIVE_PATH"
    log "archiving ArxiphApp (Release, generic/platform=iOS, -jobs ${XCODEBUILD_JOBS}) -> ${ARCHIVE_PATH}..."
    xcodebuild \
        -project "${APPLE_DIR}/Arxiph.xcodeproj" \
        -scheme ArxiphApp \
        -configuration Release \
        -destination "generic/platform=iOS" \
        -archivePath "$ARCHIVE_PATH" \
        -derivedDataPath "$DERIVED_DATA_PATH" \
        -jobs "$XCODEBUILD_JOBS" \
        DEVELOPMENT_TEAM="$TEAM_ID" \
        CODE_SIGN_STYLE=Automatic \
        MARKETING_VERSION="$MARKETING_VERSION" \
        CURRENT_PROJECT_VERSION="$BUILD_NUMBER" \
        -allowProvisioningUpdates \
        -authenticationKeyPath "$abs_key_path" \
        -authenticationKeyID "$ASC_KEY_ID" \
        -authenticationKeyIssuerID "$ASC_ISSUER_ID" \
        archive

    [ -d "$ARCHIVE_PATH" ] || die "archive was not produced at ${ARCHIVE_PATH}"

    # Both the app and the AutoFill extension must come out signed with their App Group /
    # keychain-access-group entitlements intact.
    local bundle entitlements
    for bundle in "${ARCHIVE_PATH}/Products/Applications/"*.app "${ARCHIVE_PATH}/Products/Applications/"*.app/PlugIns/*.appex; do
        [ -e "$bundle" ] || die "expected signed bundle missing from archive: ${bundle}"
        entitlements="$(codesign -d --entitlements - --xml "$bundle" 2>/dev/null || true)"
        case "$entitlements" in
            *com.apple.security.application-groups*keychain-access-groups*|*keychain-access-groups*com.apple.security.application-groups*) ;;
            *) die "${bundle} was signed without its App Group / keychain-access-groups entitlements" ;;
        esac
        log "signed with App Group + keychain-access-groups entitlements: ${bundle#"${ARCHIVE_PATH}/"}"
    done

    if [ "$ARCHIVE_ONLY" = "1" ]; then
        log "PASS: archive ready at ${ARCHIVE_PATH} (--archive-only)"
        exit 0
    fi

    # Step 4: Export & upload (or export locally with --export-only).
    TMP_DIR="$(mktemp -d "${out_root}/testflight-export.XXXXXX")"
    local export_plist="${TMP_DIR}/ExportOptions.plist"
    local destination="upload"
    if [ "$EXPORT_LOCAL_ONLY" = "1" ]; then
        destination="export"
    fi

    cat >"$export_plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>method</key>
	<string>app-store-connect</string>
	<key>destination</key>
	<string>${destination}</string>
	<key>signingStyle</key>
	<string>automatic</string>
	<key>teamID</key>
	<string>${TEAM_ID}</string>
	<key>manageAppVersionAndBuildNumber</key>
	<false/>
	<key>uploadSymbols</key>
	<true/>
	<key>testFlightInternalTestingOnly</key>
	<false/>
</dict>
</plist>
EOF

    rm -rf "$EXPORT_PATH"
    mkdir -p "$EXPORT_PATH"

    log "running xcodebuild -exportArchive (method=app-store-connect, destination=${destination})..."
    xcodebuild \
        -exportArchive \
        -archivePath "$ARCHIVE_PATH" \
        -exportPath "$EXPORT_PATH" \
        -exportOptionsPlist "$export_plist" \
        -allowProvisioningUpdates \
        -authenticationKeyPath "$abs_key_path" \
        -authenticationKeyID "$ASC_KEY_ID" \
        -authenticationKeyIssuerID "$ASC_ISSUER_ID"

    if [ "$EXPORT_LOCAL_ONLY" = "1" ]; then
        log "PASS: exported signed IPA to ${EXPORT_PATH} (version=${MARKETING_VERSION}, build=${BUILD_NUMBER})"
    else
        log "PASS: uploaded Arxiph ${MARKETING_VERSION} (${BUILD_NUMBER}) to App Store Connect / TestFlight"
        if [ -n "$BETA_GROUP_ID" ]; then
            assign_beta_group "$abs_key_path"
        fi
    fi
}

main "$@"
