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
#   MARKETING_VERSION   CFBundleShortVersionString (default: 0.1.0)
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

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

MARKETING_VERSION="${MARKETING_VERSION:-0.1.0}"
BUILD_NUMBER="${BUILD_NUMBER:-$(date -u +%Y%m%d%H%M)}"
RUST_PROFILE="${RUST_PROFILE:-release}"
XCODEBUILD_JOBS="${XCODEBUILD_JOBS:-6}"
TEAM_ID="${APPLE_TEAM_ID:-8H548FVL95}"
DERIVED_DATA_PATH="${DERIVED_DATA_PATH:-${REPO_ROOT}/target/apple/DerivedData-testflight}"
ARCHIVE_PATH="${ARCHIVE_PATH:-}"
EXPORT_PATH="${EXPORT_PATH:-}"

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

Options:
  --profile <release|release-small>  Rust cargo profile (default: release)
  --version <semver>                 Marketing version (default: 0.1.0)
  --build-number <int>               Increasing CFBundleVersion (default: UTC YYYYMMDDHHMM)
  --skip-rust-build                  Reuse existing platforms/apple/Generated/ArxiphFFI.xcframework
  --archive-only                     Stop after xcodebuild archive (skip export/upload)
  --export-only                      Export signed IPA locally without uploading
  -h, --help                         Show this help text

Environment:
  ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_PATH (required for cloud signing and upload)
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

main() {
    parse_args "$@"

    [ "$(uname -s)" = "Darwin" ] || die "iOS TestFlight build requires macOS"

    case "$RUST_PROFILE" in
        release|release-small) ;;
        *) die "invalid --profile '${RUST_PROFILE}' (expected release or release-small)" ;;
    esac

    if ! printf '%s' "$BUILD_NUMBER" | grep -Eq '^[0-9]+(\.[0-9]+)*$'; then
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
    fi
}

main "$@"
