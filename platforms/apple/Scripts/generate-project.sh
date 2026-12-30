#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT

# Generate platforms/apple/BasePass.xcodeproj reproducibly from project.yml via XcodeGen.
#
# Usage:
#   platforms/apple/Scripts/generate-project.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
APPLE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd -P)"
SPEC_PATH="${APPLE_DIR}/project.yml"

log() {
    printf 'generate-project: %s\n' "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

if ! command -v xcodegen >/dev/null 2>&1; then
    die "xcodegen not found in PATH (install via: brew install xcodegen)"
fi

if [ ! -f "$SPEC_PATH" ]; then
    die "missing XcodeGen spec: ${SPEC_PATH}"
fi

log "generating ${APPLE_DIR}/BasePass.xcodeproj from ${SPEC_PATH}..."
xcodegen generate --spec "$SPEC_PATH" --project "$APPLE_DIR"
log "PASS: generated ${APPLE_DIR}/BasePass.xcodeproj"
