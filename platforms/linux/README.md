<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Linux Packaging & Desktop Integration (`platforms/linux`)

Native Linux packaging manifests, freedesktop desktop integration, AppStream metadata,
USB FIDO2 CTAP2 `udev` rules, and WebExtension native messaging host manifests for BasePass.

> **Local Packaging Only (No Publishing / No Release Signing):** Every script in this
> directory produces unsigned local packages (`.deb`, `.rpm`, `.AppImage`, `.flatpak`) and
> SHA-256 verification checksums. PPA, COPR, Flathub, GitHub Releases publishing, and GPG
> release signing keys are intentionally out of scope.

## Canonical Identifiers & Packaged Binaries

- **Reverse-DNS Application ID:** `io.basepass.BasePass`
- **Native Messaging Host ID:** `io.basepass.native_host` (`type: "stdio"`)
- **Packaged Binaries:**
  - `basepass-app` — Rune GPU desktop application (`crates/basepass-app`)
  - `bp` and `basepass` — Command-line interface (`crates/basepass-cli`)
  - `basepass-native-host` — WebExtension native messaging bridge (`crates/basepass-native-host`)
- **Read-Only Brand Icons:** Copied from `assets/brand/out/linux/hicolor/{16x16..512x512,scalable,symbolic}/apps/`
  and installed under `io.basepass.BasePass.{png,svg}` and `io.basepass.BasePass-symbolic.svg`.
- **Zero Server Component:** BasePass is 100% client-side over Private Base
  (`pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, project `16b298ce987a15b1100107555f7a8ca2`).
  No backend daemon, custom relay, or server unit is packaged.

## Directory Layout

| Path | Purpose |
| --- | --- |
| `desktop/io.basepass.BasePass.desktop` | freedesktop Desktop Entry v1.5 launcher (`basepass-app %u`, `x-scheme-handler/basepass`) |
| `desktop/io.basepass.BasePass.metainfo.xml` | AppStream `desktop-application` metadata (`oars-1.1`, Faience `#0b5d63`/`#44c4c0` branding) |
| `udev/70-basepass-fido2.rules` | Seat-local `TAG+="uaccess"` udev rules for USB FIDO2 CTAP2 `/dev/hidraw*` security keys |
| `native-messaging/chromium/io.basepass.native_host.json.in` | Chromium-family (Chrome, Chromium, Brave, Edge) native messaging manifest template |
| `native-messaging/firefox/io.basepass.native_host.json.in` | Firefox native messaging manifest template (`basepass@basepass.app`) |
| `native-messaging/install-native-messaging.sh` | System (`--system` / `--destdir`) and per-user (`--user`) native messaging installer |
| `deb/{control.in,postinst,prerm,build-deb.sh}` | Unsigned Debian/Ubuntu `.deb` (`amd64` / `arm64`) staging and build script |
| `rpm/{basepass.spec.in,build-rpm.sh}` | Unsigned Fedora/RHEL/openSUSE `.rpm` (`x86_64` / `aarch64`) spec and build script |
| `appimage/{AppRun,build-appimage.sh}` | Unsigned portable `AppImage` (`x86_64` / `aarch64`) staging and build script |
| `flatpak/{io.basepass.BasePass.yml,build-flatpak.sh}` | Minimal-sandbox Flatpak manifest (`org.freedesktop.Platform//24.08`) and local bundle builder |
| `tests/validate-manifests.sh` | Cross-platform (macOS + Linux) manifest, XML, JSON, YAML, shell, and hermetic installer validator |

## Building Linux Binaries

Build the Linux workspace binaries first (enable `--features fido2` on `basepass-app` when
`libudev-dev` is present and USB FIDO2 CTAP2 hardware unlock is desired):

```bash
CARGO_BUILD_JOBS=4 cargo build --release \
  -p basepass-app --features basepass-app/fido2 \
  -p basepass-cli \
  -p basepass-native-host
```

## Local Packaging Commands

### 1. Debian / Ubuntu (`.deb`)

```bash
bash platforms/linux/deb/build-deb.sh \
  --version 0.1.0 \
  --arch amd64 \
  --bin-dir target/release \
  --out-dir target/linux-packages/deb
```

### 2. Fedora / RHEL / openSUSE (`.rpm`)

```bash
bash platforms/linux/rpm/build-rpm.sh \
  --version 0.1.0 \
  --arch x86_64 \
  --bin-dir target/release \
  --out-dir target/linux-packages/rpm
```

### 3. AppImage (`.AppImage`)

```bash
bash platforms/linux/appimage/build-appimage.sh \
  --version 0.1.0 \
  --arch x86_64 \
  --bin-dir target/release \
  --out-dir target/linux-packages/appimage
```

### 4. Flatpak (`.flatpak`)

```bash
bash platforms/linux/flatpak/build-flatpak.sh \
  --arch x86_64 \
  --out-dir target/linux-packages/flatpak \
  --repo-dir target/linux-packages/flatpak-repo
```

#### Flatpak Sandbox & Native Messaging Note

`flatpak/io.basepass.BasePass.yml` enforces a strict minimal sandbox:
- **Allowed:** `--share=ipc`, `--share=network`, `--socket=fallback-x11`, `--socket=wayland`,
  `--device=dri`, `--talk-name=org.freedesktop.secrets`, `--talk-name=org.freedesktop.portal.Desktop`.
- **Forbidden:** No broad host filesystem access and no raw all-device access.
- **Browser Native Messaging:** Sandboxed Flatpak apps do not write directly into host `/etc` or
  browser profile directories. For Flatpak browsers and host browsers, native messaging uses the
  xdg-desktop-portal WebExtensions portal (`org.freedesktop.portal.WebExtensions`), or users can
  install the host-side manifests via `install-native-messaging.sh --user` or `bp browser install`.

## Native Messaging & FIDO2 Hardware Key Setup

Install per-user WebExtension native messaging manifests (overriding the development Chrome
extension ID `bapebapebapebapebapebapebapebape` with your unpacked/published extension ID):

```bash
bash platforms/linux/native-messaging/install-native-messaging.sh \
  --user \
  --binary-path /usr/bin/basepass-native-host \
  --chrome-ext-id <32-char-chrome-extension-id>
```

For manual USB FIDO2 CTAP2 setup (already installed automatically by `.deb` and `.rpm` packages):

```bash
sudo install -m 0644 platforms/linux/udev/70-basepass-fido2.rules /etc/udev/rules.d/70-basepass-fido2.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=hidraw
```

## Validation

Run the cross-platform manifest validation suite (executes on both macOS and Linux CI):

```bash
bash platforms/linux/tests/validate-manifests.sh
```
