#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Cross-compile `basepass-ffi` (Rune-free, MCP-free) for Android ABIs via `cargo-ndk`,
# verify required JNI/UniFFI symbols and absence of `rmcp`/`rune` symbols, and generate
# UniFFI 0.31 Kotlin bindings via `basepass-bindgen`.
#
# Usage:
#   platforms/android/scripts/build-rust-android.sh [OPTIONS]
#
# Options:
#   --profile <debug|release>  Cargo profile (default: debug)
#   --abi <abi>                Android ABI to build; repeatable
#                              (arm64-v8a, armeabi-v7a, x86_64; default: all three)
#   --bindings-only            Skip cargo-ndk cross-compilation and generate Kotlin bindings
#                              from the host `basepass-ffi` cdylib (works without Android NDK)
#   --out-dir <dir>            jniLibs output root (default: target/android/jniLibs)
#   --bindings-dir <dir>       Kotlin bindings output root (default: target/bindings/kotlin)
#   -h, --help                 Show this help text

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd -P)"

ANDROID_MIN_SDK=26
PROFILE="debug"
BINDINGS_ONLY="false"
ABIS=()
OUT_DIR=""
BINDINGS_DIR=""

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
case "${CARGO_TARGET_DIR}" in
    /*) ;;
    *) CARGO_TARGET_DIR="${REPO_ROOT}/${CARGO_TARGET_DIR}" ;;
esac

log() { printf 'build-rust-android: %s\n' "$*" >&2; }
die() { log "error: $*"; exit 1; }

usage() {
    cat <<'EOF'
Usage: platforms/android/scripts/build-rust-android.sh [OPTIONS]

Options:
  --profile <debug|release>  Cargo profile (default: debug)
  --abi <abi>                Android ABI to build; repeatable
                             (arm64-v8a, armeabi-v7a, x86_64; default: all three)
  --bindings-only            Generate Kotlin UniFFI bindings from host cdylib only
  --out-dir <dir>            jniLibs output root (default: target/android/jniLibs)
  --bindings-dir <dir>       Kotlin bindings output root (default: target/bindings/kotlin)
  -h, --help                 Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile) [ "$#" -ge 2 ] || die "--profile requires a value"; PROFILE="$2"; shift 2 ;;
        --abi) [ "$#" -ge 2 ] || die "--abi requires a value"; ABIS+=("$2"); shift 2 ;;
        --bindings-only) BINDINGS_ONLY="true"; shift 1 ;;
        --out-dir) [ "$#" -ge 2 ] || die "--out-dir requires a value"; OUT_DIR="$2"; shift 2 ;;
        --bindings-dir) [ "$#" -ge 2 ] || die "--bindings-dir requires a value"; BINDINGS_DIR="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

case "$PROFILE" in
    debug|release) ;;
    *) die "invalid --profile '${PROFILE}' (expected debug or release)" ;;
esac

[ "${#ABIS[@]}" -gt 0 ] || ABIS=(arm64-v8a armeabi-v7a x86_64)
[ -n "$OUT_DIR" ] || OUT_DIR="${CARGO_TARGET_DIR}/android/jniLibs"
case "$OUT_DIR" in /*) ;; *) OUT_DIR="${PWD}/${OUT_DIR}" ;; esac
[ -n "$BINDINGS_DIR" ] || BINDINGS_DIR="${CARGO_TARGET_DIR}/bindings/kotlin"
case "$BINDINGS_DIR" in /*) ;; *) BINDINGS_DIR="${PWD}/${BINDINGS_DIR}" ;; esac

rust_target_for_abi() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        armeabi-v7a) echo armv7-linux-androideabi ;;
        x86_64) echo x86_64-linux-android ;;
        *) die "unsupported ABI '$1' (expected arm64-v8a, armeabi-v7a, or x86_64)" ;;
    esac
}

host_cdylib_path() {
    local profile_dir="${CARGO_TARGET_DIR}/${PROFILE}"
    case "$(uname -s)" in
        Darwin) echo "${profile_dir}/libbasepass_ffi.dylib" ;;
        Linux) echo "${profile_dir}/libbasepass_ffi.so" ;;
        MINGW*|MSYS*|CYGWIN*) echo "${profile_dir}/basepass_ffi.dll" ;;
        *) echo "${profile_dir}/libbasepass_ffi.so" ;;
    esac
}

FIRST_ANDROID_SO=""

if [ "$BINDINGS_ONLY" = "false" ]; then
    ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Library/Android/sdk}}"
    if [ -z "${ANDROID_NDK_HOME:-}" ]; then
        ANDROID_NDK_HOME="$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
    fi
    [ -n "${ANDROID_NDK_HOME}" ] && [ -d "${ANDROID_NDK_HOME}" ] \
        || die "Android NDK not found; set ANDROID_NDK_HOME or install one under \$ANDROID_HOME/ndk"
    export ANDROID_NDK_HOME

    command -v cargo-ndk >/dev/null 2>&1 \
        || die "cargo-ndk not found (install with: cargo install cargo-ndk --locked)"

    NM="$(ls "${ANDROID_NDK_HOME}"/toolchains/llvm/prebuilt/*/bin/llvm-nm 2>/dev/null | head -n 1 || true)"
    [ -x "$NM" ] || die "llvm-nm not found in NDK ${ANDROID_NDK_HOME}"

    REQUIRED_SYMBOLS=(
        JNI_OnLoad
        Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit
        basepass_android_init_keystore
        uniffi_basepass_ffi_fn_func_basepass_ffi_version
    )

    for abi in "${ABIS[@]}"; do
        rust_target="$(rust_target_for_abi "$abi")"
        log "building basepass-ffi for ${abi} (${rust_target}, API ${ANDROID_MIN_SDK}, ${PROFILE}, MCP disabled)..."
        build_cmd=(cargo ndk -t "$abi" -P "$ANDROID_MIN_SDK" build -p basepass-ffi --lib)
        [ "$PROFILE" = "release" ] && build_cmd+=(--release)
        (cd "$REPO_ROOT" && "${build_cmd[@]}")

        so="${CARGO_TARGET_DIR}/${rust_target}/${PROFILE}/libbasepass_ffi.so"
        [ -s "$so" ] || die "missing build output ${so}"

        exported="$("$NM" -D --defined-only "$so")"
        for sym in "${REQUIRED_SYMBOLS[@]}"; do
            grep -Eq "[[:space:]]T[[:space:]]+${sym}\$" <<<"$exported" \
                || die "${so} does not export required symbol ${sym}"
        done

        # Enforce mobile isolation invariant: zero `rmcp` or `rune` symbols in libbasepass_ffi.so.
        if grep -Eiq '(^|[^A-Za-z0-9_])(rmcp|rune_kit_core|rune_headless)([^A-Za-z0-9_]|$)' <<<"$exported"; then
            die "${so} unexpectedly exported forbidden desktop/MCP symbols"
        fi

        mkdir -p "${OUT_DIR}/${abi}"
        cp "$so" "${OUT_DIR}/${abi}/libbasepass_ffi.so"
        [ -n "$FIRST_ANDROID_SO" ] || FIRST_ANDROID_SO="${OUT_DIR}/${abi}/libbasepass_ffi.so"
        log "  ${abi}: verified symbols -> ${OUT_DIR}/${abi}/libbasepass_ffi.so"
    done
fi

BINDGEN_LIB="$FIRST_ANDROID_SO"
if [ -z "$BINDGEN_LIB" ]; then
    log "building host basepass-ffi cdylib for UniFFI Kotlin codegen (${PROFILE})..."
    host_build=(cargo build -p basepass-ffi --lib)
    [ "$PROFILE" = "release" ] && host_build+=(--release)
    (cd "$REPO_ROOT" && "${host_build[@]}")
    BINDGEN_LIB="$(host_cdylib_path)"
    [ -s "$BINDGEN_LIB" ] || die "missing host cdylib ${BINDGEN_LIB}"
fi

log "generating UniFFI 0.31 Kotlin bindings into ${BINDINGS_DIR}..."
mkdir -p "$BINDINGS_DIR"
(
    cd "$REPO_ROOT"
    cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- \
        generate \
        --library "$BINDGEN_LIB" \
        --language kotlin \
        --config crates/basepass-ffi/uniffi.toml \
        --out-dir "$BINDINGS_DIR"
)

GENERATED_KT="${BINDINGS_DIR}/io/basepass/ffi/basepass_ffi.kt"
[ -s "$GENERATED_KT" ] || die "expected generated Kotlin binding file missing: ${GENERATED_KT}"
log "PASS: staged Kotlin bindings at ${GENERATED_KT}"
