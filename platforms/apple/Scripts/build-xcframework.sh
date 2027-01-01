#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Build multi-slice iOS device (aarch64-apple-ios), iOS Simulator (aarch64-apple-ios-sim),
# and macOS (aarch64-apple-darwin) static libraries for `arxiph-ffi`, generate UniFFI 0.31
# Swift bindings (`Generated/Swift/ArxiphFFI.swift`), assemble
# `platforms/apple/Generated/ArxiphFFI.xcframework` via `xcodebuild -create-xcframework`,
# verify zero `rmcp`/`rune` symbols across all slices, and regenerate `Arxiph.xcodeproj`
# when `xcodegen` is available.
#
# Usage:
#   platforms/apple/Scripts/build-xcframework.sh [--profile debug|release|release-small]
#                                                [--ios-min-version 17.0]
#                                                [--macos-min-version 14.0]
#                                                [--skip-xcodegen]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd "${APPLE_DIR}/../.." && pwd -P)"

IOS_DEVICE_TARGET="aarch64-apple-ios"
IOS_SIM_TARGET="aarch64-apple-ios-sim"
MACOS_ARM64_TARGET="aarch64-apple-darwin"
MACOS_X86_64_TARGET="x86_64-apple-darwin"

PROFILE="debug"
IOS_MIN_VERSION="17.0"
MACOS_MIN_VERSION="14.0"
SKIP_XCODEGEN=0
IOS_ONLY=0
TMP_WORK=""

# Enforce workspace build discipline (shared macOS host).
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"

log() {
    printf 'build-xcframework: %s\n' "$*" >&2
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

usage() {
    cat <<'EOF'
Usage: platforms/apple/Scripts/build-xcframework.sh [OPTIONS]

Builds the multi-slice Rune-free, mcp-free `arxiph-ffi` XCFramework and UniFFI Swift bindings:
  1. Builds host `libarxiph_ffi.dylib` and runs `arxiph-bindgen` (`--features bindgen-cli,sync`)
     with `crates/arxiph-ffi/uniffi.toml` to emit:
       - platforms/apple/Generated/Swift/ArxiphFFI.swift
       - ArxiphFFIFFI.h + ArxiphFFIFFI.modulemap
  2. Cross-compiles `arxiph-ffi` staticlibs (`libarxiph_ffi.a`) sequentially (no `mcp`, no `rune`):
       - aarch64-apple-ios       (iOS device, min iOS 17.0)
       - aarch64-apple-ios-sim   (iOS Simulator, min iOS 17.0)
       - aarch64-apple-darwin    (macOS Apple Silicon, min macOS 14.0)
  3. Verifies UniFFI entry symbols are present and ZERO `rmcp` or `rune` symbols exist in any slice.
  4. Assembles `platforms/apple/Generated/ArxiphFFI.xcframework` via `xcodebuild -create-xcframework`.
  5. Re-runs `xcodegen generate` (unless `--skip-xcodegen`) so `Arxiph.xcodeproj` includes
     `Generated/Swift/ArxiphFFI.swift`.

Options:
  --profile <debug|release|release-small>   Cargo build profile (default: debug)
  --debug                                   Shorthand for --profile debug
  --release                                 Shorthand for --profile release
  --release-small                           Shorthand for --profile release-small
  --ios-min-version <ver>                   iOS deployment target (default: 17.0)
  --macos-min-version <ver>                 macOS deployment target (default: 14.0)
  --ios-only                                Build only iOS device + iOS Simulator slices (skip macOS slices)
  --skip-xcodegen                           Skip regenerating platforms/apple/Arxiph.xcodeproj
  -h, --help                                Show this help text
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --profile)
                [ "$#" -ge 2 ] || die "--profile requires an argument (debug, release, or release-small)"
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
            --ios-min-version=*)
                IOS_MIN_VERSION="${1#--ios-min-version=}"
                shift
                ;;
            --macos-min-version)
                [ "$#" -ge 2 ] || die "--macos-min-version requires an argument"
                MACOS_MIN_VERSION="$2"
                shift 2
                ;;
            --macos-min-version=*)
                MACOS_MIN_VERSION="${1#--macos-min-version=}"
                shift
                ;;
            --ios-only)
                IOS_ONLY=1
                shift
                ;;
            --skip-xcodegen)
                SKIP_XCODEGEN=1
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

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        die "required command not found in PATH: $1"
    fi
}

require_nonempty_file() {
    local path="$1"
    if [ ! -f "$path" ] || [ ! -s "$path" ]; then
        die "expected file is missing or empty: ${path}"
    fi
}

sha256_file() {
    local path="$1"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$path" | awk '{print $1}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$path" | awk '{print $1}'
    else
        die "neither shasum nor sha256sum found in PATH"
    fi
}

# Read nm output completely in awk so `set -o pipefail` never trips on SIGPIPE.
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

require_rust_target() {
    local target="$1"
    local installed
    installed="$(rustup target list --installed)"
    if ! printf '%s\n' "$installed" | grep -Fxq "$target"; then
        die "Rust target '${target}' is not installed (run: rustup target add ${target})"
    fi
}

build_staticlib_slice() {
    local target="$1"
    local deployment_env_name="$2"
    local deployment_env_val="$3"
    local target_dir="$4"

    # Never enable `mcp` or any desktop/Rune feature on mobile/Apple FFI slices.
    # Enable `sync` for the full mobile host app XCFramework (AutoFill-only slices omit `sync`).
    local cmd=(cargo rustc -p arxiph-ffi --features sync --lib --crate-type staticlib --target "$target")
    case "$PROFILE" in
        debug) ;;
        release) cmd+=(--release) ;;
        release-small) cmd+=(--profile release-small) ;;
    esac

    log "building arxiph-ffi staticlib for ${target} (${deployment_env_name}=${deployment_env_val}, profile=${PROFILE}, CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS})..."
    (
        cd "$REPO_ROOT"
        # Unset global SDKROOT so host proc-macros/build.rs link against macOS SDK
        # while rustc/cc select the matching Apple SDK for the target triple.
        unset SDKROOT
        env "${deployment_env_name}=${deployment_env_val}" "${cmd[@]}"
    )

    local lib_path="${target_dir}/${target}/${PROFILE}/libarxiph_ffi.a"
    require_nonempty_file "$lib_path"

    local archs expected_arch
    archs="$(lipo -archs "$lib_path")"
    case "$target" in
        x86_64-*) expected_arch="x86_64" ;;
        *) expected_arch="arm64" ;;
    esac
    if ! printf '%s\n' "$archs" | grep -Eq "(^|[[:space:]])${expected_arch}(\$|[[:space:]])"; then
        die "expected ${expected_arch} slice in ${lib_path}, found architectures: '${archs}'"
    fi

    if ! has_exported_symbol "$lib_path" '_uniffi_arxiph_ffi_fn_func_arxiph_ffi_version'; then
        die "UniFFI entry point _uniffi_arxiph_ffi_fn_func_arxiph_ffi_version missing from ${lib_path}"
    fi

    # Enforce strict Rune-free, axum-free, and rmcp-free isolation in every Apple FFI slice.
    if has_any_symbol "$lib_path" '(^|[^A-Za-z0-9_])(_?rmcp|4rmcp|_?axum|4axum|rune_kit|rune_headless|arxiph_app|arxiph_mcp)'; then
        die "forbidden rmcp/axum/rune/desktop symbol detected in ${lib_path}"
    fi
}

main() {
    parse_args "$@"

    case "$PROFILE" in
        debug|release|release-small) ;;
        *) die "invalid --profile '${PROFILE}' (expected debug, release, or release-small)" ;;
    esac

    local host_os
    host_os="$(uname -s)"
    if [ "$host_os" != "Darwin" ]; then
        die "Apple XCFramework build requires macOS (Darwin); current host is '${host_os}'"
    fi

    require_cmd cargo
    require_cmd rustc
    require_cmd rustup
    require_cmd xcodebuild
    require_cmd xcrun
    require_cmd nm
    require_cmd lipo
    require_cmd plutil

    if ! xcodebuild -version >/dev/null 2>&1; then
        die "xcodebuild is unavailable or xcode-select points to Command Line Tools instead of Xcode.app"
    fi

    if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
        die "Xcode iOS SDK (iphoneos) not found"
    fi
    if ! xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1; then
        die "Xcode iOS Simulator SDK (iphonesimulator) not found"
    fi

    require_rust_target "$IOS_DEVICE_TARGET"
    require_rust_target "$IOS_SIM_TARGET"
    if [ "$IOS_ONLY" = "0" ]; then
        require_rust_target "$MACOS_ARM64_TARGET"
        require_rust_target "$MACOS_X86_64_TARGET"
    fi

    local target_dir="${CARGO_TARGET_DIR}"
    case "$target_dir" in
        /*) ;;
        *) target_dir="${PWD}/${target_dir}" ;;
    esac

    # Step 1: Build throwaway host dylib (debug, no mcp) and generate Swift bindings via arxiph-bindgen.
    # Using `debug` for the host bindgen dylib preserves UniFFI metadata symbols (even when slice
    # profiles strip symbols) and avoids redundant host release compilation.
    local host_profile="debug"
    # Same feature set as the device/simulator staticlibs so the Swift API matches them.
    local host_build_cmd=(cargo build -p arxiph-ffi --lib --features sync)
    log "building host arxiph-ffi dylib for UniFFI bindgen (host_profile=${host_profile}, slice_profile=${PROFILE})..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        "${host_build_cmd[@]}"
    )

    local host_dylib="${target_dir}/${host_profile}/libarxiph_ffi.dylib"
    require_nonempty_file "$host_dylib"

    local bindings_dir="${target_dir}/bindings/swift"
    rm -rf "$bindings_dir"
    mkdir -p "$bindings_dir"

    log "generating Swift UniFFI bindings into ${bindings_dir}..."
    (
        cd "$REPO_ROOT"
        unset SDKROOT
        cargo run -p arxiph-ffi --features bindgen-cli,sync --bin arxiph-bindgen -- \
            generate \
            --library "$host_dylib" \
            --crate arxiph_ffi \
            --language swift \
            --config "${REPO_ROOT}/crates/arxiph-ffi/uniffi.toml" \
            --out-dir "$bindings_dir"
    )

    local swift_src="${bindings_dir}/ArxiphFFI.swift"
    local swift_hdr="${bindings_dir}/ArxiphFFIFFI.h"
    local swift_map="${bindings_dir}/ArxiphFFIFFI.modulemap"
    require_nonempty_file "$swift_src"
    require_nonempty_file "$swift_hdr"
    require_nonempty_file "$swift_map"

    # Step 2: Sequentially cross-compile staticlib slices (one Cargo build at a time).
    build_staticlib_slice "$IOS_DEVICE_TARGET" "IPHONEOS_DEPLOYMENT_TARGET" "$IOS_MIN_VERSION" "$target_dir"
    build_staticlib_slice "$IOS_SIM_TARGET" "IPHONEOS_DEPLOYMENT_TARGET" "$IOS_MIN_VERSION" "$target_dir"
    if [ "$IOS_ONLY" = "0" ]; then
        build_staticlib_slice "$MACOS_ARM64_TARGET" "MACOSX_DEPLOYMENT_TARGET" "$MACOS_MIN_VERSION" "$target_dir"
        build_staticlib_slice "$MACOS_X86_64_TARGET" "MACOSX_DEPLOYMENT_TARGET" "$MACOS_MIN_VERSION" "$target_dir"
    fi

    local ios_device_lib="${target_dir}/${IOS_DEVICE_TARGET}/${PROFILE}/libarxiph_ffi.a"
    local ios_sim_lib="${target_dir}/${IOS_SIM_TARGET}/${PROFILE}/libarxiph_ffi.a"

    mkdir -p "${target_dir}/tmp"
    TMP_WORK="$(mktemp -d "${target_dir}/tmp/arxiph-xcframework.XXXXXX")"

    local macos_lib=""
    if [ "$IOS_ONLY" = "0" ]; then
        local macos_arm64_lib="${target_dir}/${MACOS_ARM64_TARGET}/${PROFILE}/libarxiph_ffi.a"
        local macos_x86_64_lib="${target_dir}/${MACOS_X86_64_TARGET}/${PROFILE}/libarxiph_ffi.a"
        # Combine Apple Silicon + Intel macOS slices into a universal macOS static library (G27).
        mkdir -p "${TMP_WORK}/macos"
        macos_lib="${TMP_WORK}/macos/libarxiph_ffi.a"
        log "combining universal macOS staticlib (arm64 + x86_64) via lipo..."
        lipo -create "$macos_arm64_lib" "$macos_x86_64_lib" -output "$macos_lib"
        require_nonempty_file "$macos_lib"
        local macos_archs
        macos_archs="$(lipo -archs "$macos_lib")"
        if ! printf '%s\n' "$macos_archs" | grep -Eq '(^|[[:space:]])arm64($|[[:space:]])' \
            || ! printf '%s\n' "$macos_archs" | grep -Eq '(^|[[:space:]])x86_64($|[[:space:]])'; then
            die "expected universal arm64+x86_64 macOS slice, found '${macos_archs}'"
        fi
    fi

    local swift_gen_dir="${APPLE_DIR}/Generated/Swift"
    rm -rf "$swift_gen_dir"
    mkdir -p "$swift_gen_dir"
    cp "$swift_src" "${swift_gen_dir}/ArxiphFFI.swift"

    local headers_dir="${TMP_WORK}/headers"
    mkdir -p "$headers_dir"
    cp "$swift_hdr" "${headers_dir}/ArxiphFFIFFI.h"
    # Clang and Swift discover the C FFI module inside an XCFramework via `module.modulemap`.
    cp "$swift_map" "${headers_dir}/module.modulemap"

    local xcframework_dir="${APPLE_DIR}/Generated/ArxiphFFI.xcframework"
    rm -rf "$xcframework_dir"

    local xcfw_args=(
        -library "$ios_device_lib"
        -headers "$headers_dir"
        -library "$ios_sim_lib"
        -headers "$headers_dir"
    )
    if [ "$IOS_ONLY" = "0" ]; then
        xcfw_args+=(-library "$macos_lib" -headers "$headers_dir")
    fi

    log "assembling multi-slice ${xcframework_dir} via xcodebuild -create-xcframework..."
    xcodebuild -create-xcframework "${xcfw_args[@]}" -output "$xcframework_dir" >/dev/null

    require_nonempty_file "${xcframework_dir}/Info.plist"
    plutil -lint "${xcframework_dir}/Info.plist" >/dev/null

    local xcfw_ios_device=""
    local xcfw_ios_sim=""
    local xcfw_macos=""
    local candidate slice_dir

    for candidate in "${xcframework_dir}"/ios-*/libarxiph_ffi.a; do
        [ -f "$candidate" ] || continue
        slice_dir="$(basename "$(dirname "$candidate")")"
        case "$slice_dir" in
            *-simulator) xcfw_ios_sim="$candidate" ;;
            *) xcfw_ios_device="$candidate" ;;
        esac
    done

    if [ "$IOS_ONLY" = "0" ]; then
        for candidate in "${xcframework_dir}"/macos-*/libarxiph_ffi.a; do
            if [ -f "$candidate" ]; then
                xcfw_macos="$candidate"
                break
            fi
        done
    fi

    [ -n "$xcfw_ios_device" ] || die "assembled XCFramework missing iOS device slice"
    [ -n "$xcfw_ios_sim" ] || die "assembled XCFramework missing iOS Simulator slice"
    if [ "$IOS_ONLY" = "0" ]; then
        [ -n "$xcfw_macos" ] || die "assembled XCFramework missing macOS slice"
    fi

    local check_slices=("$xcfw_ios_device" "$xcfw_ios_sim")
    if [ "$IOS_ONLY" = "0" ]; then
        check_slices+=("$xcfw_macos")
    fi
    for candidate in "${check_slices[@]}"; do
        local slice_headers
        slice_headers="$(dirname "$candidate")/Headers"
        require_nonempty_file "${slice_headers}/ArxiphFFIFFI.h"
        require_nonempty_file "${slice_headers}/module.modulemap"
    done

    # Regenerate Arxiph.xcodeproj so Generated/Swift/ArxiphFFI.swift is always included.
    if [ "$SKIP_XCODEGEN" = "0" ] && command -v xcodegen >/dev/null 2>&1; then
        bash "${SCRIPT_DIR}/generate-project.sh"
    fi

    log "  ios-device:    ${xcfw_ios_device} (sha256=$(sha256_file "$xcfw_ios_device"))"
    log "  ios-simulator: ${xcfw_ios_sim} (sha256=$(sha256_file "$xcfw_ios_sim"))"
    if [ "$IOS_ONLY" = "0" ]; then
        log "  macos:         ${xcfw_macos} (sha256=$(sha256_file "$xcfw_macos"))"
        log "PASS: assembled multi-slice ${xcframework_dir} (${IOS_DEVICE_TARGET}, ${IOS_SIM_TARGET}, ${MACOS_ARM64_TARGET}+${MACOS_X86_64_TARGET})"
    else
        log "PASS: assembled iOS ${xcframework_dir} (${IOS_DEVICE_TARGET}, ${IOS_SIM_TARGET})"
    fi
}

main "$@"
