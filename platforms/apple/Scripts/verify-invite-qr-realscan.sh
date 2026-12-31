#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Real-scan check for the animated device-invite QR: render real invite frames at the drawn
# desktop size, decode them with Apple Vision under phone-camera emulation (30 fps camera,
# 10 fps display, straddled captures blended), and reassemble the invite with the Rust decoder.
#
# Usage: platforms/apple/Scripts/verify-invite-qr-realscan.sh [out_dir] [qr_px] [blur_sigma]

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd -P)"
OUT="${1:-${REPO_ROOT}/target/invite-qr-realscan}"
QR_PX="${2:-365}"
BLUR="${3:-0.8}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
export ARXIPH_REALSCAN_DIR="${OUT}"
export ARXIPH_KEYSTORE=memory
export PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test
mkdir -p "${OUT}"

cd "${REPO_ROOT}"
cargo test -p arxiph-app --test invite_qr_realscan -- --ignored --exact render_invite_frames --nocapture
swift "${REPO_ROOT}/platforms/apple/Scripts/invite-qr-camera-decode.swift" "${OUT}" "${QR_PX}" "${BLUR}"
cargo test -p arxiph-app --test invite_qr_realscan -- --ignored --exact decode_camera_captures --nocapture
