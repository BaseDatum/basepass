#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Cross-compile `arxiph-ffi` (Rune-free, MCP-free) for Android ABIs via `cargo-ndk`,
# verify required JNI/UniFFI symbols and absence of `rmcp`/`rune` symbols, and generate
# UniFFI 0.31 Kotlin bindings via `arxiph-bindgen`.
#
# Usage:
#   platforms/android/scripts/build-rust-android.sh [OPTIONS]
#
# Options:
#   --profile <debug|release|release-small>  Cargo profile (default: debug)
#   --abi <abi>                              Android ABI to build; repeatable
#                                            (arm64-v8a, armeabi-v7a, x86_64; default: all three)
#   --bindings-only                          Skip cargo-ndk cross-compilation and generate Kotlin bindings
#                                            from the host `arxiph-ffi` cdylib (works without Android NDK)
#   --target-dir <dir>                       Override CARGO_TARGET_DIR (default: $CARGO_TARGET_DIR or target)
#   --out-dir <dir>                          jniLibs output root (default: <target-dir>/android/jniLibs)
#   --bindings-dir <dir>                     Kotlin bindings output root (default: <target-dir>/bindings/kotlin)
#   -h, --help                               Show this help text

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd -P)"

ANDROID_MIN_SDK=26
PROFILE="debug"
BINDINGS_ONLY="false"
ABIS=()
TARGET_DIR_ARG=""
OUT_DIR=""
BINDINGS_DIR=""

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

log() { printf 'build-rust-android: %s\n' "$*" >&2; }
die() { log "error: $*"; exit 1; }

usage() {
    cat <<'EOF'
Usage: platforms/android/scripts/build-rust-android.sh [OPTIONS]

Options:
  --profile <debug|release|release-small>  Cargo profile (default: debug)
  --abi <abi>                              Android ABI to build; repeatable
                                           (arm64-v8a, armeabi-v7a, x86_64; default: all three)
  --bindings-only                          Generate Kotlin UniFFI bindings from host cdylib only
  --target-dir <dir>                       Override CARGO_TARGET_DIR (default: $CARGO_TARGET_DIR or target)
  --out-dir <dir>                          jniLibs output root (default: <target-dir>/android/jniLibs)
  --bindings-dir <dir>                     Kotlin bindings output root (default: <target-dir>/bindings/kotlin)
  -h, --help                               Show this help text
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --profile) [ "$#" -ge 2 ] || die "--profile requires a value"; PROFILE="$2"; shift 2 ;;
        --profile=*) PROFILE="${1#--profile=}"; shift 1 ;;
        --abi) [ "$#" -ge 2 ] || die "--abi requires a value"; ABIS+=("$2"); shift 2 ;;
        --abi=*) ABIS+=("${1#--abi=}"); shift 1 ;;
        --bindings-only) BINDINGS_ONLY="true"; shift 1 ;;
        --target-dir) [ "$#" -ge 2 ] || die "--target-dir requires a value"; TARGET_DIR_ARG="$2"; shift 2 ;;
        --target-dir=*) TARGET_DIR_ARG="${1#--target-dir=}"; shift 1 ;;
        --out-dir) [ "$#" -ge 2 ] || die "--out-dir requires a value"; OUT_DIR="$2"; shift 2 ;;
        --out-dir=*) OUT_DIR="${1#--out-dir=}"; shift 1 ;;
        --bindings-dir) [ "$#" -ge 2 ] || die "--bindings-dir requires a value"; BINDINGS_DIR="$2"; shift 2 ;;
        --bindings-dir=*) BINDINGS_DIR="${1#--bindings-dir=}"; shift 1 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (try --help)" ;;
    esac
done

case "$PROFILE" in
    debug|release|release-small) ;;
    *) die "invalid --profile '${PROFILE}' (expected debug, release, or release-small)" ;;
esac

if [ -n "$TARGET_DIR_ARG" ]; then
    case "$TARGET_DIR_ARG" in
        /*) CARGO_TARGET_DIR="$TARGET_DIR_ARG" ;;
        *) CARGO_TARGET_DIR="${PWD}/${TARGET_DIR_ARG}" ;;
    esac
else
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
    case "${CARGO_TARGET_DIR}" in
        /*) ;;
        *) CARGO_TARGET_DIR="${REPO_ROOT}/${CARGO_TARGET_DIR}" ;;
    esac
fi
export CARGO_TARGET_DIR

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

profile_cargo_flags() {
    case "$PROFILE" in
        debug) ;;
        release) printf '%s\n' "--release" ;;
        release-small) printf '%s\n' "--profile" "release-small" ;;
    esac
}

host_cdylib_path() {
    local profile_dir="${CARGO_TARGET_DIR}/${PROFILE}"
    case "$(uname -s)" in
        Darwin) echo "${profile_dir}/libarxiph_ffi.dylib" ;;
        Linux) echo "${profile_dir}/libarxiph_ffi.so" ;;
        MINGW*|MSYS*|CYGWIN*) echo "${profile_dir}/arxiph_ffi.dll" ;;
        *) echo "${profile_dir}/libarxiph_ffi.so" ;;
    esac
}

FIRST_ANDROID_SO=""

if [ "$BINDINGS_ONLY" = "false" ]; then
    ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Library/Android/sdk}}"
    # Priority order (Wave 7 Contract W7-S3):
    # 1. ANDROID_NDK_HOME (set by nttld/setup-ndk)
    # 2. ANDROID_NDK_ROOT
    # 3. ANDROID_NDK_LATEST_HOME
    # 4. Newest installed version under $ANDROID_HOME/ndk/*
    if [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "${ANDROID_NDK_HOME}" ]; then
        :
    elif [ -n "${ANDROID_NDK_ROOT:-}" ] && [ -d "${ANDROID_NDK_ROOT}" ]; then
        ANDROID_NDK_HOME="${ANDROID_NDK_ROOT}"
    elif [ -n "${ANDROID_NDK_LATEST_HOME:-}" ] && [ -d "${ANDROID_NDK_LATEST_HOME}" ]; then
        ANDROID_NDK_HOME="${ANDROID_NDK_LATEST_HOME}"
    else
        ANDROID_NDK_HOME="$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -n 1 || true)"
    fi
    [ -n "${ANDROID_NDK_HOME}" ] && [ -d "${ANDROID_NDK_HOME}" ] \
        || die "Android NDK not found; set ANDROID_NDK_HOME / ANDROID_NDK_ROOT or install one under \$ANDROID_HOME/ndk"
    export ANDROID_NDK_HOME

    command -v cargo-ndk >/dev/null 2>&1 \
        || die "cargo-ndk not found (install with: cargo install cargo-ndk --locked)"

    NM="$(ls "${ANDROID_NDK_HOME}"/toolchains/llvm/prebuilt/*/bin/llvm-nm 2>/dev/null | head -n 1 || true)"
    [ -x "$NM" ] || die "llvm-nm not found in NDK ${ANDROID_NDK_HOME}"

    REQUIRED_SYMBOLS=(
        JNI_OnLoad
        Java_com_basedatum_arxiph_ffi_AndroidKeystoreInit_nativeInit
        arxiph_android_init_keystore
        uniffi_arxiph_ffi_fn_func_arxiph_ffi_version
    )

    for abi in "${ABIS[@]}"; do
        rust_target="$(rust_target_for_abi "$abi")"
        log "building arxiph-ffi for ${abi} (${rust_target}, API ${ANDROID_MIN_SDK}, ${PROFILE}, sync enabled, MCP disabled)..."
        build_cmd=(cargo ndk -t "$abi" -P "$ANDROID_MIN_SDK" build -p arxiph-ffi --lib --features sync)
        while IFS= read -r flag; do
            [ -n "$flag" ] && build_cmd+=("$flag")
        done < <(profile_cargo_flags)
        (cd "$REPO_ROOT" && "${build_cmd[@]}")

        so="${CARGO_TARGET_DIR}/${rust_target}/${PROFILE}/libarxiph_ffi.so"
        [ -s "$so" ] || die "missing build output ${so}"

        exported="$("$NM" -D --defined-only "$so")"
        for sym in "${REQUIRED_SYMBOLS[@]}"; do
            grep -Eq "[[:space:]]T[[:space:]]+${sym}\$" <<<"$exported" \
                || die "${so} does not export required symbol ${sym}"
        done

        # Enforce mobile isolation invariant: zero `rmcp`, `axum`, or `rune` symbols in libarxiph_ffi.so.
        if grep -Eiq '(^|[^A-Za-z0-9_])(rmcp|axum|rune_kit_core|rune_headless)([^A-Za-z0-9_]|$)' <<<"$exported"; then
            die "${so} unexpectedly exported forbidden desktop/MCP symbols"
        fi

        mkdir -p "${OUT_DIR}/${abi}"
        cp "$so" "${OUT_DIR}/${abi}/libarxiph_ffi.so"
        [ -n "$FIRST_ANDROID_SO" ] || FIRST_ANDROID_SO="${OUT_DIR}/${abi}/libarxiph_ffi.so"
        log "  ${abi}: verified symbols -> ${OUT_DIR}/${abi}/libarxiph_ffi.so"
    done
fi

BINDGEN_LIB="$FIRST_ANDROID_SO"
if [ -z "$BINDGEN_LIB" ] || [ "$PROFILE" = "release-small" ]; then
    # `release-small` enables `strip = "symbols"`, which strips UniFFI scaffolding metadata;
    # always generate Kotlin bindings from an unstripped host debug cdylib in that case.
    BINDGEN_PROFILE="$PROFILE"
    if [ "$BINDGEN_PROFILE" = "release-small" ]; then
        BINDGEN_PROFILE="debug"
    fi
    log "building host arxiph-ffi cdylib for UniFFI Kotlin codegen (${BINDGEN_PROFILE})..."
    # Same feature set as the Android `.so` so the Kotlin API matches (camera invite scanner).
    host_build=(cargo build -p arxiph-ffi --lib --features sync)
    if [ "$BINDGEN_PROFILE" = "release" ]; then
        host_build+=(--release)
    fi
    (cd "$REPO_ROOT" && "${host_build[@]}")
    BINDGEN_LIB="$(PROFILE="$BINDGEN_PROFILE" host_cdylib_path)"
    [ -s "$BINDGEN_LIB" ] || die "missing host cdylib ${BINDGEN_LIB}"
fi

log "generating UniFFI 0.31 Kotlin bindings into ${BINDINGS_DIR}..."
mkdir -p "$BINDINGS_DIR"
(
    cd "$REPO_ROOT"
    cargo run -p arxiph-ffi --features bindgen-cli,sync --bin arxiph-bindgen -- \
        generate \
        --library "$BINDGEN_LIB" \
        --crate arxiph_ffi \
        --language kotlin \
        --config crates/arxiph-ffi/uniffi.toml \
        --out-dir "$BINDINGS_DIR"
)

GENERATED_KT="${BINDINGS_DIR}/com/basedatum/arxiph/ffi/arxiph_ffi.kt"
[ -s "$GENERATED_KT" ] || die "expected generated Kotlin binding file missing: ${GENERATED_KT}"
log "PASS: staged Kotlin bindings at ${GENERATED_KT}"
