#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BaseDatum
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Cross-platform static & hermetic validation suite for CiphArx Linux packaging
# manifests, desktop integration files, udev rules, and native-messaging scripts.
#
# Designed to run cleanly on both macOS (Integrator Gate) and Linux CI
# (ubuntu-24.04 with desktop-file-utils and appstream installed).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/../.." && pwd)"

command -v python3 >/dev/null 2>&1 || {
  printf 'validate-manifests.sh: error: python3 is required\n' >&2
  exit 1
}

PASS_COUNT=0
pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  [PASS] %s\n' "$1"
}

fail() {
  printf '  [FAIL] %s\n' "$1" >&2
  exit 1
}

printf 'Validating CiphArx Linux manifests under %s\n' "${LINUX_DIR}"

# 1. Shell script syntax checks
BASH_SCRIPTS=(
  "${LINUX_DIR}/native-messaging/install-native-messaging.sh"
  "${LINUX_DIR}/deb/build-deb.sh"
  "${LINUX_DIR}/rpm/build-rpm.sh"
  "${LINUX_DIR}/appimage/build-appimage.sh"
  "${LINUX_DIR}/flatpak/build-flatpak.sh"
  "${LINUX_DIR}/tests/validate-manifests.sh"
)
for script in "${BASH_SCRIPTS[@]}"; do
  [ -f "${script}" ] || fail "missing script: ${script}"
  bash -n "${script}" || fail "bash -n failed: ${script}"
done
pass "All bash scripts pass bash -n (${#BASH_SCRIPTS[@]} files)"

SH_SCRIPTS=(
  "${LINUX_DIR}/deb/postinst"
  "${LINUX_DIR}/deb/prerm"
  "${LINUX_DIR}/appimage/AppRun"
)
for script in "${SH_SCRIPTS[@]}"; do
  [ -f "${script}" ] || fail "missing POSIX script: ${script}"
  sh -n "${script}" || fail "sh -n failed: ${script}"
done
pass "All POSIX maintainer/entrypoint scripts pass sh -n (${#SH_SCRIPTS[@]} files)"

# 2. Desktop Entry validation
DESKTOP_FILE="${LINUX_DIR}/desktop/com.basedatum.cipharx.desktop"
python3 - "${DESKTOP_FILE}" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
assert "SPDX-FileCopyrightText: 2026 BaseDatum" in text, "missing SPDX copyright"
assert "SPDX-License-Identifier: Apache-2.0 OR MIT" in text, "missing SPDX license"

in_entry = False
keys = {}
for raw in text.splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("[") and line.endswith("]"):
        in_entry = (line == "[Desktop Entry]")
        continue
    if in_entry:
        assert "=" in line, f"invalid desktop entry line: {line}"
        k, v = line.split("=", 1)
        assert k not in keys, f"duplicate desktop entry key: {k}"
        keys[k] = v

expected = {
    "Version": "1.5",
    "Type": "Application",
    "Name": "CiphArx",
    "Exec": "cipharx-app %u",
    "Icon": "com.basedatum.cipharx",
    "Terminal": "false",
    "Categories": "Utility;Security;",
    "StartupWMClass": "cipharx-app",
    "MimeType": "x-scheme-handler/cipharx;",
    "SingleMainWindow": "true",
    "PrefersNonDefaultGPU": "false",
}
for k, v in expected.items():
    actual = keys.get(k)
    assert actual == v, f"desktop key {k}: expected {v!r}, got {actual!r}"

for list_key in ("Categories", "Keywords", "MimeType"):
    if list_key in keys:
        assert keys[list_key].endswith(";"), f"{list_key} must end with ';'"
PY
pass "com.basedatum.cipharx.desktop required Desktop Entry v1.5 keys verified"

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "${DESKTOP_FILE}"
  pass "desktop-file-validate passed on com.basedatum.cipharx.desktop"
else
  printf '  [SKIP] desktop-file-validate not installed on host\n'
fi

# 3. AppStream metainfo XML validation
METAINFO_FILE="${LINUX_DIR}/desktop/com.basedatum.cipharx.metainfo.xml"
if command -v xmllint >/dev/null 2>&1; then
  xmllint --noout "${METAINFO_FILE}"
  pass "xmllint --noout passed on com.basedatum.cipharx.metainfo.xml"
fi

python3 - "${METAINFO_FILE}" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

path = Path(sys.argv[1])
raw = path.read_text(encoding="utf-8")
assert "SPDX-FileCopyrightText: 2026 BaseDatum" in raw, "missing SPDX copyright"
assert "SPDX-License-Identifier: Apache-2.0 OR MIT" in raw, "missing SPDX license"

root = ET.fromstring(raw)
assert root.tag == "component", f"unexpected root tag: {root.tag}"
assert root.attrib.get("type") == "desktop-application", "component type must be desktop-application"

assert root.findtext("id") == "com.basedatum.cipharx"
assert root.findtext("name") == "CiphArx"
assert root.findtext("metadata_license") == "CC0-1.0"
assert root.findtext("project_license") == "Apache-2.0 OR MIT"

launchable = root.find("launchable")
assert launchable is not None and launchable.attrib.get("type") == "desktop-id"
assert launchable.text == "com.basedatum.cipharx.desktop"

binaries = {el.text for el in root.findall("provides/binary")}
expected_bins = {"cipharx-app", "cx", "cipharx", "cipharx-native-host"}
assert expected_bins.issubset(binaries), f"missing provides/binary entries: {expected_bins - binaries}"

rating = root.find("content_rating")
assert rating is not None and rating.attrib.get("type") == "oars-1.1"

controls = {el.text for el in root.findall("recommends/control")}
assert {"keyboard", "pointing", "touch"}.issubset(controls), f"missing recommends/control: {controls}"

disp = root.find("requires/display_length")
assert disp is not None and disp.attrib.get("compare") == "ge" and disp.text == "360"

colors = {(el.attrib.get("scheme_preference"), el.text) for el in root.findall("branding/color")}
assert ("light", "#0b5d63") in colors and ("dark", "#44c4c0") in colors, f"unexpected branding colors: {colors}"
PY
pass "com.basedatum.cipharx.metainfo.xml structure and AppStream fields verified"

if command -v appstreamcli >/dev/null 2>&1; then
  appstreamcli validate --no-net "${METAINFO_FILE}"
  pass "appstreamcli validate --no-net passed on com.basedatum.cipharx.metainfo.xml"
else
  printf '  [SKIP] appstreamcli not installed on host\n'
fi

# 4. udev FIDO2 rules validation
UDEV_FILE="${LINUX_DIR}/udev/70-cipharx-fido2.rules"
python3 - "${UDEV_FILE}" <<'PY'
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8")
assert "SPDX-FileCopyrightText: 2026 BaseDatum" in text
assert "SPDX-License-Identifier: Apache-2.0 OR MIT" in text
assert 'SUBSYSTEM=="hidraw"' in text
assert 'TAG+="uaccess"' in text
assert 'MODE="0666"' not in text and 'MODE="0777"' not in text, "udev rules must not grant world-writable access"
PY
pass "udev/70-cipharx-fido2.rules verified (hidraw + uaccess, zero world-writable mode)"

# 5. Native-messaging templates & hermetic installer validation
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

sed \
  -e "s|@BINARY_PATH@|/usr/bin/cipharx-native-host|g" \
  -e "s|@CHROME_EXT_ID@|abcdefghijklmnopabcdefghijklmnop|g" \
  "${LINUX_DIR}/native-messaging/chromium/com.basedatum.cipharx.native_host.json.in" \
  > "${TMP_DIR}/chromium.json"

sed \
  -e "s|@BINARY_PATH@|/usr/bin/cipharx-native-host|g" \
  "${LINUX_DIR}/native-messaging/firefox/com.basedatum.cipharx.native_host.json.in" \
  > "${TMP_DIR}/firefox.json"

python3 -m json.tool "${TMP_DIR}/chromium.json" >/dev/null
python3 -m json.tool "${TMP_DIR}/firefox.json" >/dev/null

python3 - "${TMP_DIR}/chromium.json" "${TMP_DIR}/firefox.json" <<'PY'
import json
import sys
from pathlib import Path

c = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert c["name"] == "com.basedatum.cipharx.native_host"
assert c["type"] == "stdio"
assert c["path"] == "/usr/bin/cipharx-native-host"
assert c["allowed_origins"] == ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]
assert "allowed_extensions" not in c

f = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
assert f["name"] == "com.basedatum.cipharx.native_host"
assert f["type"] == "stdio"
assert f["path"] == "/usr/bin/cipharx-native-host"
assert f["allowed_extensions"] == ["cipharx@cipharx.com"]
assert "allowed_origins" not in f
PY
pass "Native-messaging JSON templates render to valid JSON with canonical IDs"

# Hermetic system staging test WITHOUT --chrome-ext-id (must install Firefox only, omitting Chromium)
CIPHARX_CHROME_EXTENSION_ID="" bash "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  --system \
  --destdir "${TMP_DIR}/sysroot-default" \
  --binary-path "/usr/bin/cipharx-native-host" \
  --libdir lib64 >/dev/null

# Hermetic system staging test WITH explicit --chrome-ext-id (with --libdir lib64 for RPM coverage)
bash "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  --system \
  --destdir "${TMP_DIR}/sysroot" \
  --binary-path "/usr/bin/cipharx-native-host" \
  --chrome-ext-id "ponmlkjihgfedcbaponmlkjihgfedcba" \
  --libdir lib64 >/dev/null

# Hermetic user staging test with custom Chrome extension ID
bash "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  --user \
  --destdir "${TMP_DIR}/userhome" \
  --binary-path "/opt/cipharx/cipharx-native-host" \
  --chrome-ext-id "abcdefghijklmnopabcdefghijklmnop" >/dev/null

python3 - "${TMP_DIR}/sysroot-default" "${TMP_DIR}/sysroot" "${TMP_DIR}/userhome" <<'PY'
import json
import sys
from pathlib import Path

sysroot_default = Path(sys.argv[1])
sysroot = Path(sys.argv[2])
userhome = Path(sys.argv[3])

sys_chromium = [
    "etc/opt/chrome/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
    "etc/chromium/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
    "etc/opt/edge/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
    "etc/BraveSoftware/Brave-Browser/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
]
sys_firefox = [
    "usr/lib/mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
    "usr/lib64/mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
]

# Default install without Chrome extension ID omits Chromium manifests and installs Firefox.
for rel in sys_chromium:
    assert not (sysroot_default / rel).exists(), f"unexpected Chromium manifest without ID: {rel}"
for rel in sys_firefox:
    data = json.loads((sysroot_default / rel).read_text(encoding="utf-8"))
    assert data["name"] == "com.basedatum.cipharx.native_host"
    assert data["path"] == "/usr/bin/cipharx-native-host"
    assert data["allowed_extensions"] == ["cipharx@cipharx.com"]

for rel in sys_chromium:
    data = json.loads((sysroot / rel).read_text(encoding="utf-8"))
    assert data["name"] == "com.basedatum.cipharx.native_host"
    assert data["type"] == "stdio"
    assert data["path"] == "/usr/bin/cipharx-native-host"
    assert data["allowed_origins"] == ["chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/"]

for rel in sys_firefox:
    data = json.loads((sysroot / rel).read_text(encoding="utf-8"))
    assert data["name"] == "com.basedatum.cipharx.native_host"
    assert data["type"] == "stdio"
    assert data["path"] == "/usr/bin/cipharx-native-host"
    assert data["allowed_extensions"] == ["cipharx@cipharx.com"]

usr_chromium = [
    ".config/google-chrome/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
    ".config/chromium/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
    ".config/microsoft-edge/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
    ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.basedatum.cipharx.native_host.json",
]
usr_firefox = [
    ".mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
]
for rel in usr_chromium:
    data = json.loads((userhome / rel).read_text(encoding="utf-8"))
    assert data["path"] == "/opt/cipharx/cipharx-native-host"
    assert data["allowed_origins"] == ["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"]

for rel in usr_firefox:
    data = json.loads((userhome / rel).read_text(encoding="utf-8"))
    assert data["path"] == "/opt/cipharx/cipharx-native-host"
    assert data["allowed_extensions"] == ["cipharx@cipharx.com"]
PY

bash "${LINUX_DIR}/native-messaging/install-native-messaging.sh" \
  --user \
  --destdir "${TMP_DIR}/userhome" \
  --uninstall >/dev/null

[ ! -e "${TMP_DIR}/userhome/.mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json" ] || \
  fail "uninstall did not remove user Firefox manifest"
pass "install-native-messaging.sh hermetic --system (--libdir lib64), --user, and --uninstall verified"

# 6. Flatpak YAML manifest & sandbox check
FLATPAK_FILE="${LINUX_DIR}/flatpak/com.basedatum.cipharx.yml"
python3 - "${FLATPAK_FILE}" <<'PY'
import sys
from pathlib import Path

raw = Path(sys.argv[1]).read_text(encoding="utf-8")
assert "SPDX-FileCopyrightText: 2026 BaseDatum" in raw
assert "SPDX-License-Identifier: Apache-2.0 OR MIT" in raw

def parse_minimal_yaml(text: str) -> dict:
    data = {}
    current_list_key = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if indent == 0:
            current_list_key = None
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip()
                if v:
                    if (v.startswith("'") and v.endswith("'")) or (v.startswith('"') and v.endswith('"')):
                        v = v[1:-1]
                    data[k] = v
                else:
                    data[k] = []
                    current_list_key = k
        elif indent == 2 and current_list_key in ("sdk-extensions", "finish-args") and stripped.startswith("- "):
            val = stripped[2:].strip()
            if (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
                val = val[1:-1]
            data[current_list_key].append(val)
    return data

try:
    import yaml  # type: ignore
    doc = yaml.safe_load(raw)
except ModuleNotFoundError:
    doc = parse_minimal_yaml(raw)

assert doc["id"] == "com.basedatum.cipharx"
assert doc["runtime"] == "org.freedesktop.Platform"
assert str(doc["runtime-version"]) == "24.08"
assert doc["sdk"] == "org.freedesktop.Sdk"
assert "org.freedesktop.Sdk.Extension.rust-stable" in doc["sdk-extensions"]
assert doc["command"] == "cipharx-app"

finish_args = doc["finish-args"]
required_args = [
    "--share=ipc",
    "--share=network",
    "--socket=fallback-x11",
    "--socket=wayland",
    "--device=dri",
    "--talk-name=org.freedesktop.secrets",
    "--talk-name=org.freedesktop.portal.Desktop",
]
for arg in required_args:
    assert arg in finish_args, f"missing required Flatpak finish-arg: {arg}"

forbidden_args = {
    "--filesystem=host",
    "--filesystem=home",
    "--filesystem=/",
    "--device=all",
}
for arg in finish_args:
    assert arg not in forbidden_args, f"forbidden Flatpak sandbox escape in finish-args: {arg}"

for line in raw.splitlines():
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        continue
    for bad in ("--filesystem=host", "--device=all"):
        assert bad not in stripped, f"forbidden Flatpak flag in manifest body: {bad}"
PY
pass "flatpak/com.basedatum.cipharx.yml verified (minimal sandbox, zero host/all-device escapes)"

# 7. Debian control.in & RPM cipharx.spec.in checks
python3 - "${LINUX_DIR}/deb/control.in" "${LINUX_DIR}/rpm/cipharx.spec.in" "${REPO_ROOT}" <<'PY'
import sys
from pathlib import Path

deb_control = Path(sys.argv[1]).read_text(encoding="utf-8")
rpm_spec = Path(sys.argv[2]).read_text(encoding="utf-8")
repo_root = Path(sys.argv[3])

for line in deb_control.splitlines():
    assert not line.lstrip().startswith("#"), "deb/control.in must not contain '#' comments (rejected by dpkg-deb)"

for req in (
    "Package: cipharx",
    "Version: @VERSION@",
    "Architecture: @ARCH@",
    "Section: utils",
    "Priority: optional",
    "Depends: libc6, libdbus-1-3, libudev1, libxkbcommon0, libwayland-client0 | libx11-6",
    "Recommends: gnome-keyring | kwallet6",
    "Homepage: https://cipharx.com",
    "Description:",
):
    assert req in deb_control, f"deb/control.in missing required field: {req}"

assert "SPDX-FileCopyrightText: 2026 BaseDatum" in rpm_spec
assert "SPDX-License-Identifier: Apache-2.0 OR MIT" in rpm_spec
for req in (
    "Name:",
    "cipharx",
    "Version:",
    "@VERSION@",
    "License:",
    "Apache-2.0 OR MIT",
    "URL:",
    "https://cipharx.com",
    "%description",
    "%install",
    "%files",
    "%{_libdir}/mozilla/native-messaging-hosts/com.basedatum.cipharx.native_host.json",
    "%{_udevrulesdir}/70-cipharx-fido2.rules",
):
    assert req in rpm_spec, f"rpm/cipharx.spec.in missing required entry: {req}"

icon_root = repo_root / "assets/brand/out/linux/hicolor"
for size in ("16x16", "22x22", "24x24", "32x32", "48x48", "64x64", "128x128", "256x256", "512x512"):
    p = icon_root / size / "apps/cipharx.png"
    assert p.is_file(), f"missing read-only brand icon: {p}"
assert (icon_root / "scalable/apps/cipharx.svg").is_file()
assert (icon_root / "symbolic/apps/cipharx-symbolic.svg").is_file()
PY
pass "deb/control.in, rpm/cipharx.spec.in, and all read-only brand icons verified"

# 8. Hygiene & no-publishing checks across platforms/linux/
python3 - "${LINUX_DIR}" <<'PY'
import re
import sys
from pathlib import Path

linux_dir = Path(sys.argv[1])
legacy_brand = "orchi" + "db"
forbidden_publish_patterns = [
    r"\bd" + r"put\b",
    r"\bcopr" + r"-cli\b",
    r"\bgh\s+release\s+up" + r"load\b",
    r"flatpak\s+remote-add\s+--if-not-exists\s+flat" + r"hub",
    r"\brpm" + r"sign\b",
    r"\bdpkg" + r"-sig\b",
    r"\bgpg\s+--detach-" + r"sign\b",
]

for p in sorted(linux_dir.rglob("*")):
    if not p.is_file():
        continue
    text = p.read_text(encoding="utf-8")
    assert legacy_brand not in text.lower(), f"forbidden legacy brand token found in {p}"
    if p.name == "validate-manifests.sh":
        continue
    for pat in forbidden_publish_patterns:
        assert not re.search(pat, text), f"forbidden publishing/signing command ({pat}) found in {p}"
PY
pass "Zero legacy brand strings and zero publishing/release-signing commands verified"

printf 'All Linux packaging manifest checks passed (%d checks).\n' "${PASS_COUNT}"
