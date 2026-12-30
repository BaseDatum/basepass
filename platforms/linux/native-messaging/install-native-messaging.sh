#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Install or uninstall CiphArx Linux WebExtension native messaging manifests
# (`com.basedatum.cipharx.native_host.json`) for Chromium-family browsers and Firefox.
#
# Supports:
#   --system                Install to system-wide browser host directories
#   --user                  Install to per-user ($HOME) browser host directories
#   --destdir <root>        Staging root prefix (implies --system unless --user is passed)
#   --binary-path <path>    Absolute path to `cipharx-native-host`
#   --chrome-ext-id <id>    32-char Chrome extension ID (or set CIPHARX_CHROME_EXTENSION_ID)
#   --libdir <lib|lib64>    System Mozilla libdir (`lib` default; `lib64` also installs /usr/lib64/mozilla/...)
#   --uninstall             Remove installed manifests for the selected scope
#   -h, --help              Show usage information

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST_NAME="com.basedatum.cipharx.native_host.json"
CHROMIUM_TEMPLATE="${SCRIPT_DIR}/chromium/${MANIFEST_NAME}.in"
FIREFOX_TEMPLATE="${SCRIPT_DIR}/firefox/${MANIFEST_NAME}.in"

MODE=""
DESTDIR=""
BINARY_PATH=""
CHROME_EXT_ID="${CIPHARX_CHROME_EXTENSION_ID:-}"
LIBDIR="lib"
UNINSTALL=0

usage() {
  cat <<'EOF'
Usage: install-native-messaging.sh [OPTIONS]

Install CiphArx WebExtension native messaging host manifests on Linux.

Options:
  --system                Install system-wide (/etc/... and /usr/lib*/mozilla/...)
  --user                  Install for the current user ($HOME/.config/... and $HOME/.mozilla/...)
  --destdir <root>        Stage files under <root> (defaults to --system if no mode given)
  --binary-path <path>    Absolute path to cipharx-native-host binary
                          (default: /usr/bin/cipharx-native-host for --system,
                           or PATH lookup / /usr/bin/cipharx-native-host for --user)
  --chrome-ext-id <id>    32-char Chromium extension ID [a-p] (or chrome-extension://<id>/)
                          Reads CIPHARX_CHROME_EXTENSION_ID if omitted; if unset, installs
                          Firefox manifests only and prints Chromium setup guidance.
  --libdir <lib|lib64>    Mozilla system lib directory for --system installs (default: lib;
                          `lib64` installs both /usr/lib/mozilla/... and /usr/lib64/mozilla/...)
  --uninstall             Remove manifests instead of installing
  -h, --help              Show this help text
EOF
}

die() {
  printf 'install-native-messaging.sh: error: %s\n' "$*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --system)
      MODE="system"
      shift
      ;;
    --user)
      MODE="user"
      shift
      ;;
    --destdir)
      [ $# -ge 2 ] || die "--destdir requires a path argument"
      DESTDIR="$2"
      shift 2
      ;;
    --binary-path)
      [ $# -ge 2 ] || die "--binary-path requires a path argument"
      BINARY_PATH="$2"
      shift 2
      ;;
    --chrome-ext-id)
      [ $# -ge 2 ] || die "--chrome-ext-id requires an extension ID"
      CHROME_EXT_ID="$2"
      shift 2
      ;;
    --libdir)
      [ $# -ge 2 ] || die "--libdir requires lib or lib64"
      LIBDIR="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

if [ -z "${MODE}" ]; then
  if [ -n "${DESTDIR}" ]; then
    MODE="system"
  else
    MODE="user"
  fi
fi

case "${LIBDIR}" in
  lib|lib64)
    ;;
  *)
    die "--libdir must be 'lib' or 'lib64' (got '${LIBDIR}')"
    ;;
esac

# Normalize optional chrome-extension:// prefix and trailing slash when supplied.
if [ -n "${CHROME_EXT_ID}" ]; then
  CHROME_EXT_ID="${CHROME_EXT_ID#chrome-extension://}"
  CHROME_EXT_ID="${CHROME_EXT_ID%/}"
  if ! printf '%s' "${CHROME_EXT_ID}" | grep -Eq '^[a-p]{32}$'; then
    die "--chrome-ext-id must be 32 lowercase characters in [a-p] (got '${CHROME_EXT_ID}')"
  fi
fi

# Strip trailing slash from DESTDIR unless it is "/".
if [ -n "${DESTDIR}" ] && [ "${DESTDIR}" != "/" ]; then
  DESTDIR="${DESTDIR%/}"
fi

if [ "${UNINSTALL}" -eq 0 ]; then
  if [ -z "${BINARY_PATH}" ]; then
    if [ "${MODE}" = "system" ]; then
      BINARY_PATH="/usr/bin/cipharx-native-host"
    else
      BINARY_PATH="$(command -v cipharx-native-host 2>/dev/null || printf '/usr/bin/cipharx-native-host')"
    fi
  fi

  case "${BINARY_PATH}" in
    /*) ;;
    *) die "--binary-path must be an absolute path (got '${BINARY_PATH}')" ;;
  esac

  if ! printf '%s' "${BINARY_PATH}" | grep -Eq '^/[A-Za-z0-9._/+-]+$'; then
    die "--binary-path contains unsupported characters for JSON manifest rendering: '${BINARY_PATH}'"
  fi

  [ -f "${CHROMIUM_TEMPLATE}" ] || die "missing template: ${CHROMIUM_TEMPLATE}"
  [ -f "${FIREFOX_TEMPLATE}" ] || die "missing template: ${FIREFOX_TEMPLATE}"
fi

CHROMIUM_DIRS=()
FIREFOX_DIRS=()

if [ "${MODE}" = "system" ]; then
  ROOT="${DESTDIR}"
  CHROMIUM_DIRS=(
    "${ROOT}/etc/opt/chrome/native-messaging-hosts"
    "${ROOT}/etc/chromium/native-messaging-hosts"
    "${ROOT}/etc/opt/edge/native-messaging-hosts"
    "${ROOT}/etc/BraveSoftware/Brave-Browser/native-messaging-hosts"
  )
  FIREFOX_DIRS=(
    "${ROOT}/usr/lib/mozilla/native-messaging-hosts"
  )
  if [ "${LIBDIR}" = "lib64" ]; then
    FIREFOX_DIRS+=("${ROOT}/usr/lib64/mozilla/native-messaging-hosts")
  fi
else
  if [ -n "${DESTDIR}" ]; then
    USER_ROOT="${DESTDIR}"
  else
    [ -n "${HOME:-}" ] || die "HOME is not set for --user install"
    USER_ROOT="${HOME%/}"
  fi
  CHROMIUM_DIRS=(
    "${USER_ROOT}/.config/google-chrome/NativeMessagingHosts"
    "${USER_ROOT}/.config/chromium/NativeMessagingHosts"
    "${USER_ROOT}/.config/microsoft-edge/NativeMessagingHosts"
    "${USER_ROOT}/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts"
  )
  FIREFOX_DIRS=(
    "${USER_ROOT}/.mozilla/native-messaging-hosts"
  )
fi

if [ "${UNINSTALL}" -eq 1 ]; then
  for dir in "${CHROMIUM_DIRS[@]}" "${FIREFOX_DIRS[@]}"; do
    target="${dir}/${MANIFEST_NAME}"
    if [ -L "${target}" ]; then
      die "refusing to remove symlink at native messaging manifest path: ${target}"
    fi
    if [ -f "${target}" ]; then
      rm -f "${target}"
      printf 'Removed %s\n' "${target}"
    fi
  done
  exit 0
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CHROMIUM_RENDERED="${TMP_DIR}/chromium.json"
FIREFOX_RENDERED="${TMP_DIR}/firefox.json"

if [ -n "${CHROME_EXT_ID}" ]; then
  sed \
    -e "s|@BINARY_PATH@|${BINARY_PATH}|g" \
    -e "s|@CHROME_EXT_ID@|${CHROME_EXT_ID}|g" \
    "${CHROMIUM_TEMPLATE}" > "${CHROMIUM_RENDERED}"
fi

sed \
  -e "s|@BINARY_PATH@|${BINARY_PATH}|g" \
  "${FIREFOX_TEMPLATE}" > "${FIREFOX_RENDERED}"

install_manifest() {
  local src="$1"
  local dest_dir="$2"
  local dest="${dest_dir}/${MANIFEST_NAME}"

  if [ -L "${dest}" ]; then
    die "refusing to overwrite symlink at native messaging manifest path: ${dest}"
  fi

  install -d -m 0755 "${dest_dir}"
  install -m 0644 "${src}" "${dest}"
  printf 'Installed %s\n' "${dest}"
}

if [ -n "${CHROME_EXT_ID}" ]; then
  for dir in "${CHROMIUM_DIRS[@]}"; do
    install_manifest "${CHROMIUM_RENDERED}" "${dir}"
  done
else
  cat >&2 <<'EOF'
install-native-messaging.sh: notice: skipping Chromium/Chrome/Edge/Brave manifests because no extension ID was provided.
To register Chromium-family browsers, set CIPHARX_CHROME_EXTENSION_ID or pass --chrome-ext-id <32-char-id>
(copy the extension ID from chrome://extensions or the Chrome Web Store listing, or run `cx browser install`).
EOF
fi

for dir in "${FIREFOX_DIRS[@]}"; do
  install_manifest "${FIREFOX_RENDERED}" "${dir}"
done
