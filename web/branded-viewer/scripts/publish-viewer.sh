#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Reproducible helper for previewing, publishing, and verifying BasePass's
# data-only Private Base Branded Link Viewer release (`ViewerReleaseKind::Theme`).
#
# Prerequisites:
#   - `pb` (Private Base CLI) on PATH.
#   - For `publish`: a local developer signing key outside git created via
#     `pb viewer keys create` + registered via `pb viewer keys register`
#     with `PRIVATEBASE_API_KEY` set in the environment (never committed).
#
# Usage:
#   ./web/branded-viewer/scripts/publish-viewer.sh preview
#   ./web/branded-viewer/scripts/publish-viewer.sh dry-run
#   ./web/branded-viewer/scripts/publish-viewer.sh publish [--seq N]
#   ./web/branded-viewer/scripts/publish-viewer.sh verify <branded-viewer-url>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VIEWER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
THEME_JSON="${VIEWER_DIR}/theme.json"
LOGO_LIGHT="${VIEWER_DIR}/assets/logo.png"
LOGO_DARK="${VIEWER_DIR}/assets/logo-dark.png"
FAVICON="${VIEWER_DIR}/assets/favicon.png"

PB_BIN="${PB_BIN:-pb}"

usage() {
  cat <<'EOF'
Usage: publish-viewer.sh <command> [args...]

Commands:
  preview                   Start local unsigned preview (`pb viewer preview`) on 127.0.0.1
  dry-run                   Validate & sign locally without uploading (`pb viewer publish --dry-run`)
  publish [--seq N]         Sign with local ML-DSA-65 + Ed25519 key and publish Theme release
  verify <url> [extra...]   Verify live branded viewer release, stock files, and log inclusion proof
EOF
}

require_pb() {
  if ! command -v "${PB_BIN}" >/dev/null 2>&1; then
    echo "error: Private Base CLI '${PB_BIN}' not found on PATH." >&2
    exit 1
  fi
}

require_assets() {
  for f in "${THEME_JSON}" "${LOGO_LIGHT}" "${LOGO_DARK}" "${FAVICON}"; do
    if [[ ! -f "${f}" ]]; then
      echo "error: missing required branded viewer asset: ${f}" >&2
      exit 1
    fi
  done
}

cmd="${1:-}"
if [[ -z "${cmd}" || "${cmd}" == "-h" || "${cmd}" == "--help" ]]; then
  usage
  exit 0
fi
shift

require_pb
require_assets

case "${cmd}" in
  preview)
    exec "${PB_BIN}" viewer preview \
      --theme "${THEME_JSON}" \
      --logo "${LOGO_LIGHT}" \
      --logo-dark "${LOGO_DARK}" \
      --favicon "${FAVICON}" "$@"
    ;;
  dry-run)
    exec "${PB_BIN}" viewer publish \
      --theme "${THEME_JSON}" \
      --logo "${LOGO_LIGHT}" \
      --logo-dark "${LOGO_DARK}" \
      --favicon "${FAVICON}" \
      --dry-run "$@"
    ;;
  publish)
    "${PB_BIN}" viewer publish \
      --theme "${THEME_JSON}" \
      --logo "${LOGO_LIGHT}" \
      --logo-dark "${LOGO_DARK}" \
      --favicon "${FAVICON}" "$@"
    cat <<'EOF'
Published BasePass Branded Link Viewer Theme release.
Next steps:
  1. Pin the 64-hex key ID from `pb viewer keys show` in BASEPASS_PRIVATEBASE_VIEWER_KEY_ID.
  2. Optionally set a verified custom domain hostname in BASEPASS_PRIVATEBASE_VIEWER_HOST.
  3. Verify the live URL with: ./web/branded-viewer/scripts/publish-viewer.sh verify <url>
EOF
    ;;
  verify)
    if [[ $# -lt 1 ]]; then
      echo "error: verify requires a branded viewer URL (e.g. https://privatebase.io/s/b/<app_id>/<key_id>/)" >&2
      exit 1
    fi
    exec "${PB_BIN}" viewer verify "$@"
    ;;
  *)
    echo "error: unknown command '${cmd}'" >&2
    usage >&2
    exit 1
    ;;
esac
