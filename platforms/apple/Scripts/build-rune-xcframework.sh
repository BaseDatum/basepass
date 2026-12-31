#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Build iOS device (aarch64-apple-ios) and iOS Simulator (aarch64-apple-ios-sim) static libraries
# for `arxiph-ios-host` (embedding the full Rune `arxiph-app` UI via `rune::ios::view_app`) and
# assemble `platforms/apple/Generated/ArxiphRuneHost.xcframework`.
#
# Linked ONLY by `ArxiphApp` (never by `ArxiphFFI`, `ArxiphShared`, or `ArxiphCredentialProvider`
# so the AutoFill `.appex` remains 100% Rune-free and well under the 30 MiB Jetsam budget).
#
# Usage:
#   platforms/apple/Scripts/build-rune-xcframework.sh [--profile debug|release|release-small]
#                                                     [--ios-min-version 17.0]
#                                                     [--sim-only]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

IOS_DEVICE_TARGET="aarch64-apple-ios"
IOS_SIM_TARGET="aarch64-apple-ios-sim"

PROFILE="debug"
IOS_MIN_VERSION="17.0"
SIM_ONLY=0
TMP_WORK=""

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

log() {
    printf 'build-rune-xcframework: %s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

cleanup() {
    if [ -n "$TMP_WORK" ] && [ -d "$TMP_WORK" ]; then
        rm -rf "$TMP_WORK"
    fi
}
trap cleanup EXIT

while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile)
            [ "$#" -ge 2 ] || die "--profile requires debug, release, or release-small"
            PROFILE="$2"
            shift 2
            ;;
        --profile=*)
            PROFILE="${1#--profile=}"
            shift
            ;;
        --debug)
            PROFILE="debug"
            shift
            ;;
        --release)
            PROFILE="release"
            shift
            ;;
        --release-small)
            PROFILE="release-small"
            shift
            ;;
        --ios-min-version)
            [ "$#" -ge 2 ] || die "--ios-min-version requires an argument"
            IOS_MIN_VERSION="$2"
            shift 2
            ;;
        --sim-only)
            SIM_ONLY=1
            shift
            ;;
        *)
            die "unknown argument: $1"
            ;;
    esac
done

case "$PROFILE" in
    debug|release|release-small) ;;
    *) die "invalid --profile '${PROFILE}' (expected debug, release, or release-small)" ;;
esac

require_nonempty_file() {
    local path="$1"
    if [ ! -f "$path" ] || [ ! -s "$path" ]; then
        die "expected file is missing or empty: ${path}"
    fi
}

has_exported_symbol() {
    local binary_path="$1"
    local symbol_regex="$2"
    (nm -gU "$binary_path" 2>/dev/null || true) | awk -v re="$symbol_regex" '
        $0 ~ re { found = 1 }
        END { exit(found ? 0 : 1) }
    '
}

has_any_symbol() {
    local binary_path="$1"
    local symbol_regex="$2"
    (nm "$binary_path" 2>/dev/null || true) | awk -v re="$symbol_regex" '
        $0 ~ re { found = 1 }
        END { exit(found ? 0 : 1) }
    '
}

build_slice() {
    local target="$1"
    local target_dir="$2"

    local cmd=(cargo rustc -p arxiph-ios-host --lib --crate-type staticlib --target "$target")
    case "$PROFILE" in
        debug) ;;
        release) cmd+=(--release) ;;
        release-small) cmd+=(--profile release-small) ;;
    esac

    log "building arxiph-ios-host staticlib for ${target} (IPHONEOS_DEPLOYMENT_TARGET=${IOS_MIN_VERSION}, profile=${PROFILE}, CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS})..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        env "IPHONEOS_DEPLOYMENT_TARGET=${IOS_MIN_VERSION}" "${cmd[@]}"
    )

    local lib_path="${target_dir}/${target}/${PROFILE}/libarxiph_ios_host.a"
    require_nonempty_file "$lib_path"

    if ! has_exported_symbol "$lib_path" '_arxiph_ios_rune_create_view'; then
        die "missing _arxiph_ios_rune_create_view export in ${lib_path}"
    fi
    if ! has_exported_symbol "$lib_path" '_rune_ios_view_wake'; then
        die "missing _rune_ios_view_wake export in ${lib_path}"
    fi
    if has_any_symbol "$lib_path" '(^|[^A-Za-z0-9_])(_?rmcp|4rmcp|_?axum|4axum|arxiph_mcp)'; then
        die "forbidden desktop daemon symbol (rmcp/axum/arxiph_mcp) detected in ${lib_path}"
    fi
}

main() {
    [ "$(uname -s)" = "Darwin" ] || die "iOS Rune XCFramework build requires macOS"

    local target_dir="${CARGO_TARGET_DIR}"
    case "$target_dir" in
        /*) ;;
        *) target_dir="${PWD}/${target_dir}" ;;
    esac

    # Build slices strictly sequentially (one Cargo build at a time).
    if [ "$SIM_ONLY" = "0" ]; then
        build_slice "$IOS_DEVICE_TARGET" "$target_dir"
    fi
    build_slice "$IOS_SIM_TARGET" "$target_dir"

    local headers_src="${REPO_ROOT}/crates/arxiph-ios-host/include"
    require_nonempty_file "${headers_src}/ArxiphRuneHost.h"
    require_nonempty_file "${headers_src}/module.modulemap"

    mkdir -p "${target_dir}/tmp"
    TMP_WORK="$(mktemp -d "${target_dir}/tmp/arxiph-rune-xcfw.XXXXXX")"
    local headers_dir="${TMP_WORK}/headers"
    # Nest under `ArxiphRuneHost/` so `ProcessXCFramework` copies to
    # `$(BUILT_PRODUCTS_DIR)/include/ArxiphRuneHost/module.modulemap` and never collides with
    # `ArxiphFFI.xcframework`'s `include/module.modulemap`.
    mkdir -p "${headers_dir}/ArxiphRuneHost"
    cp "${headers_src}/ArxiphRuneHost.h" "${headers_dir}/ArxiphRuneHost/ArxiphRuneHost.h"
    cp "${headers_src}/module.modulemap" "${headers_dir}/ArxiphRuneHost/module.modulemap"

    local xcframework_dir="${APPLE_DIR}/Generated/ArxiphRuneHost.xcframework"
    rm -rf "$xcframework_dir"

    local ios_sim_lib="${target_dir}/${IOS_SIM_TARGET}/${PROFILE}/libarxiph_ios_host.a"
    local xcfw_args=(-library "$ios_sim_lib" -headers "$headers_dir")
    if [ "$SIM_ONLY" = "0" ]; then
        local ios_device_lib="${target_dir}/${IOS_DEVICE_TARGET}/${PROFILE}/libarxiph_ios_host.a"
        xcfw_args=(-library "$ios_device_lib" -headers "$headers_dir" "${xcfw_args[@]}")
    fi

    log "assembling ${xcframework_dir} via xcodebuild -create-xcframework..."
    xcodebuild -create-xcframework "${xcfw_args[@]}" -output "$xcframework_dir" >/dev/null
    require_nonempty_file "${xcframework_dir}/Info.plist"
    plutil -lint "${xcframework_dir}/Info.plist" >/dev/null

    log "PASS: assembled ${xcframework_dir} (profile=${PROFILE}, sim_only=${SIM_ONLY})"
}

main
