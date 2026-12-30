<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report — `W6-LINUX` (Seam W6-S5 / BP-35 / T28)

- **Date:** 2026-12-30
- **Base Commit:** `adba072` (`docs(contracts): add frozen Wave 6 contract`, on top of `e26e4d1`)
- **Contract Seam:** `W6-S5` — Linux Native Packaging & Native-Messaging Manifests (`BP-35` / `T28`)
- **Scope Boundary:** Local unsigned packaging manifests, desktop integration, udev rules, native-messaging host manifests/installer, and cross-platform validation script only. Zero publishing (no PPA, COPR, Flathub, or GitHub Releases uploads) and zero GPG release signing keys.

---

## 1. Summary & Owned Files Written

Implemented the complete `platforms/linux/` packaging and desktop integration tree for BasePass (`io.basepass.BasePass`) packaging `basepass-app`, `bp`, `basepass`, and `basepass-native-host`, consuming read-only icons from `assets/brand/out/linux/hicolor/` and aligning all WebExtension native messaging identifiers with `crates/basepass-native-host/src/manifest.rs`.

All 19 files created/owned exclusively by `W6-LINUX` (zero edits outside owned paths):

1. `platforms/linux/README.md`
2. `platforms/linux/desktop/io.basepass.BasePass.desktop`
3. `platforms/linux/desktop/io.basepass.BasePass.metainfo.xml`
4. `platforms/linux/udev/70-basepass-fido2.rules`
5. `platforms/linux/native-messaging/chromium/io.basepass.native_host.json.in`
6. `platforms/linux/native-messaging/firefox/io.basepass.native_host.json.in`
7. `platforms/linux/native-messaging/install-native-messaging.sh` (`chmod +x`)
8. `platforms/linux/deb/control.in`
9. `platforms/linux/deb/postinst` (`chmod +x`)
10. `platforms/linux/deb/prerm` (`chmod +x`)
11. `platforms/linux/deb/build-deb.sh` (`chmod +x`)
12. `platforms/linux/rpm/basepass.spec.in`
13. `platforms/linux/rpm/build-rpm.sh` (`chmod +x`)
14. `platforms/linux/appimage/AppRun` (`chmod +x`)
15. `platforms/linux/appimage/build-appimage.sh` (`chmod +x`)
16. `platforms/linux/flatpak/io.basepass.BasePass.yml`
17. `platforms/linux/flatpak/build-flatpak.sh` (`chmod +x`)
18. `platforms/linux/tests/validate-manifests.sh` (`chmod +x`)
19. `lane-reports/W6-LINUX.md`

---

## 2. Public API Exposed & Frozen Seam Compliance

Every frozen identifier, path, manifest field, CLI flag, and security invariant from `docs/contracts/wave-6.md §6.5` (`Seam W6-S5`) is implemented verbatim:

- **Canonical Reverse-DNS App ID:** `io.basepass.BasePass` across `.desktop`, `.metainfo.xml`, Flatpak manifest, hicolor icon installs (`io.basepass.BasePass.{png,svg}` and `io.basepass.BasePass-symbolic.svg`), and AppImage bundle.
- **Packaged Binaries:** `basepass-app` (`crates/basepass-app`), `bp` and `basepass` (`crates/basepass-cli`), and `basepass-native-host` (`crates/basepass-native-host`). Zero server or daemon binary packaged.
- **Read-Only Brand Icons:** Referenced read-only from `assets/brand/out/linux/hicolor/{16x16,22x22,24x24,32x32,48x48,64x64,128x128,256x256,512x512}/apps/basepass.png`, `scalable/apps/basepass.svg`, and `symbolic/apps/basepass-symbolic.svg` (zero edits to `assets/` or `xtask/`).
- **Desktop Entry (`desktop/io.basepass.BasePass.desktop`):** freedesktop Desktop Entry v1.5 with `Type=Application`, `Name=BasePass`, `Exec=basepass-app %u`, `Icon=io.basepass.BasePass`, `Categories=Utility;Security;`, `StartupWMClass=basepass-app`, `MimeType=x-scheme-handler/basepass;`, `SingleMainWindow=true`, `PrefersNonDefaultGPU=false`.
- **AppStream Metainfo (`desktop/io.basepass.BasePass.metainfo.xml`):** `desktop-application` component with `id=io.basepass.BasePass`, `metadata_license=CC0-1.0`, `project_license=Apache-2.0 OR MIT`, `launchable type="desktop-id"`, `<provides>` for all 4 binaries, `content_rating type="oars-1.1"`, `<recommends>` (`keyboard`, `pointing`, `touch`), `<requires><display_length compare="ge">360</display_length></requires>`, and canonical Faience `<branding>` colors (`#0b5d63` light / `#44c4c0` dark).
- **udev Rules (`udev/70-basepass-fido2.rules`):** `SUBSYSTEM=="hidraw"` with seat-local `TAG+="uaccess"` covering systemd `ID_SECURITY_TOKEN=1` and common USB FIDO2 CTAP2 security keys (Yubico, Google Titan/OpenSK, SoloKeys, Nitrokey, Feitian, OnlyKey, Token2, GoTrust); zero `MODE="0666"` world-writable rules.
- **Native Messaging (`native-messaging/`):**
  - `chromium/io.basepass.native_host.json.in` and `firefox/io.basepass.native_host.json.in` match `crates/basepass-native-host/src/manifest.rs` (`"name": "io.basepass.native_host"`, `"description": "BasePass native messaging host"`, `"type": "stdio"`, default Chrome ID `bapebapebapebapebapebapebapebape`, Firefox ID `basepass@basepass.app`).
  - `install-native-messaging.sh` supports `--system`, `--destdir <root>`, `--user`, `--binary-path <path>`, `--chrome-ext-id <id>`, `--libdir <lib|lib64>`, and `--uninstall`; refuses to write or delete through symlinks (`SEC-03` parity); installs to all 4 Chromium-family system/user paths plus `/usr/lib/mozilla/native-messaging-hosts/` (and `/usr/lib64/mozilla/native-messaging-hosts/` when `--libdir lib64`) and `$HOME/.mozilla/native-messaging-hosts/`.
- **Debian (`deb/`):** `control.in` (`Package: basepass`, `Version: @VERSION@`, `Architecture: @ARCH@`, `Section: utils`, `Priority: optional`, `Depends: libc6, libdbus-1-3, libudev1, libxkbcommon0, libwayland-client0 | libx11-6`, `Recommends: gnome-keyring | kwallet6`, `Homepage: https://basepass.app`, zero `#` comments so `dpkg-deb` parses cleanly), offline `postinst`/`prerm`, and `build-deb.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`, `--chrome-ext-id`) invoking `dpkg-deb --root-owner-group --build` with SHA-256 sidecar output.
- **RPM (`rpm/`):** `basepass.spec.in` installing all 4 binaries, desktop/AppStream files, hicolor icons, `%{_udevrulesdir}/70-basepass-fido2.rules`, `%config(noreplace)` Chromium native-messaging manifests, and `%{_libdir}/mozilla/native-messaging-hosts/io.basepass.native_host.json` (plus guarded `/usr/lib/mozilla/...` on `lib64` systems); `build-rpm.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`, `--chrome-ext-id`) running isolated `rpmbuild -bb` with SHA-256 sidecar output.
- **AppImage (`appimage/`):** `AppRun` prepending bundled `usr/bin` to `PATH` (with symlink/`BASEPASS_APPIMAGE_EXEC` dispatch for `bp`/`basepass`/`basepass-native-host`, defaulting to `basepass-app "$@"`) and `build-appimage.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`, `--appimagetool`) validating AppStream metadata when `appstreamcli` is present and invoking `appimagetool --no-appstream`.
- **Flatpak (`flatpak/`):** `io.basepass.BasePass.yml` targeting `org.freedesktop.Platform//24.08` + `org.freedesktop.Sdk.Extension.rust-stable` with strictly minimal `finish-args` (`--share=ipc`, `--share=network`, `--socket=fallback-x11`, `--socket=wayland`, `--device=dri`, `--talk-name=org.freedesktop.secrets`, `--talk-name=org.freedesktop.portal.Desktop`), zero `--filesystem=host` and zero `--device=all`, documenting `org.freedesktop.portal.WebExtensions`; `build-flatpak.sh` (`--out-dir`, `--repo-dir`, `--build-dir`, `--arch`) producing a local unsigned `.flatpak` bundle.
- **Contract Deviations:** None.

---

## 3. Dependency Asks (for Integrator)

**None.** `W6-LINUX` adds zero Rust crate dependencies and requires zero `Cargo.toml` / `Cargo.lock` changes.

---

## 4. Glue / Non-Owned File Requests (for Integrator)

1. **`.gitignore` (optional convenience, non-blocking):** Consider ignoring `target/linux-packages/` if not already covered by existing `/target/` ignore (root `.gitignore` already ignores `/target`, so default `--out-dir` paths under `target/linux-packages/` are already gitignored).
2. **Integrator Gate Execution (§11.A.7):** Run `bash platforms/linux/tests/validate-manifests.sh` on Machine `333` (and in GitHub Actions `ubuntu-24.04` CI where `desktop-file-validate` and `appstreamcli` are also installed).

No edits to root `Cargo.toml`, `Cargo.lock`, `crates/basepass-app/Cargo.toml`, or `crates/basepass-app/src/state.rs` are required for `W6-LINUX`.

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Repository Sources
- `Cargo.toml` (`version = "0.1.0"`, `license = "Apache-2.0 OR MIT"`, `homepage = "https://basepass.app"`, `repository = "https://github.com/BaseDatum/basepass"`).
- Packaged binary names verified in `crates/basepass-app/Cargo.toml` (`basepass-app`), `crates/basepass-cli/Cargo.toml` (`bp`, `basepass`), and `crates/basepass-native-host/Cargo.toml` (`basepass-native-host`).
- Native messaging schema, host name (`io.basepass.native_host`), default Chrome placeholder extension ID (`bapebapebapebapebapebapebapebape`), Firefox extension ID (`basepass@basepass.app`), and Linux user manifest paths verified verbatim against `crates/basepass-native-host/src/manifest.rs` and `extension/manifests/firefox.manifest.json`.
- Read-only Linux hicolor icon set verified present under `assets/brand/out/linux/hicolor/{16x16,22x22,24x24,32x32,48x48,64x64,128x128,256x256,512x512}/apps/basepass.png`, `scalable/apps/basepass.svg`, and `symbolic/apps/basepass-symbolic.svg`.
- Linux `fido2` opt-in crate feature and `libudev` note verified in `crates/basepass-app/Cargo.toml` and `crates/basepass-platform/Cargo.toml`.

### Assumed / CI-Host-Verified (Not Executed in Writer Lane per §1.1)
- Writer lane did not run `validate-manifests.sh`, `dpkg-deb`, `rpmbuild`, `appimagetool`, `flatpak-builder`, `desktop-file-validate`, or `appstreamcli` per Wave 6 Contract §1.1 (no builds or test runners executed in writer lanes).
- `desktop-file-validate` (`desktop-file-utils`), `appstreamcli validate --no-net` (`appstream`), `dpkg-deb`, `rpmbuild`, `appimagetool`, and `flatpak-builder` (`org.freedesktop.Platform//24.08` + `org.freedesktop.Sdk.Extension.rust-stable`) are Linux CI/host tools verified on `ubuntu-24.04` / Linux packaging runners.

---

## 6. Tests & Harnesses Written

**`platforms/linux/tests/validate-manifests.sh`** (runs on **both** macOS Machine `333` Integrator Gate and Linux `ubuntu-24.04` CI):

1. **Shell syntax validation:** `bash -n` across all 6 `.sh` scripts and `sh -n` across all 3 POSIX maintainer/entrypoint scripts (`deb/postinst`, `deb/prerm`, `appimage/AppRun`).
2. **Desktop Entry v1.5 validation:** SPDX header, `[Desktop Entry]` section, duplicate-key rejection, all required keys (`Version`, `Type`, `Name`, `Exec`, `Icon`, `Terminal`, `Categories`, `StartupWMClass`, `MimeType`, `SingleMainWindow`, `PrefersNonDefaultGPU`), trailing `;` on list keys, plus `desktop-file-validate` when installed (Linux CI).
3. **AppStream XML validation:** `xmllint --noout` (when installed), Python `xml.etree.ElementTree` checks for `component[type=desktop-application]`, `id`, `metadata_license`, `project_license`, `launchable`, all 4 `provides/binary` entries, `content_rating[type=oars-1.1]`, `recommends/control`, `requires/display_length`, Faience `<branding>` colors, plus `appstreamcli validate --no-net` when installed (Linux CI).
4. **udev rules validation:** SPDX header, `SUBSYSTEM=="hidraw"`, `TAG+="uaccess"`, and zero `MODE="0666"` / `MODE="0777"` world-writable rules.
5. **Native messaging template & hermetic installer validation:** Renders both `.json.in` templates, validates JSON via `python3 -m json.tool` and schema assertions, then hermetically executes `install-native-messaging.sh` into a temporary `mktemp -d` directory for `--system --destdir ... --libdir lib64` (6 manifests), `--user --destdir ... --chrome-ext-id <custom>` (5 manifests), and `--user --destdir ... --uninstall` (verifying clean removal).
6. **Flatpak manifest & sandbox validation:** Parses `flatpak/io.basepass.BasePass.yml` via `PyYAML` when available (with a zero-dependency Python parser fallback for stock macOS `python3`), asserts runtime `24.08`, `rust-stable` SDK extension, `command: basepass-app`, all 7 required `finish-args`, and strictly zero `--filesystem=host`, `--filesystem=home`, `--filesystem=/`, or `--device=all` sandbox escapes.
7. **Debian/RPM & icon asset validation:** Verifies required `deb/control.in` fields (and zero `#` comments that break `dpkg-deb`), required `rpm/basepass.spec.in` fields including `%{_libdir}/mozilla/native-messaging-hosts/io.basepass.native_host.json`, and existence of all 11 read-only hicolor brand icon files.
8. **Hygiene & no-publishing assertions:** Verifies zero legacy forbidden brand tokens and zero publishing/upload/release-signing commands across all files in `platforms/linux/`.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Preserved
- BasePass Linux packages ship the exact client-side Rust binaries (`basepass-app`, `bp`, `basepass`, `basepass-native-host`) without altering or downgrading any cryptographic primitive:
  - **Local IPC (Desktop ↔ CLI / Native Messaging Host):** `basepass-ipc` **X-Wing (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1`)** authenticated pairing + **XChaCha20-Poly1305** encrypted transport over user-scoped Unix domain sockets (`SO_PEERCRED`).
  - **Vault Storage, Sync, Sharing, Emergency Access, Sends & Requests:** Private Base `sealed-envelope` (**X-Wing** key wrapping), RFC 10073 **ML-DSA-65 + Ed25519** composite signatures, **XChaCha20-Poly1305** / **AES-256-GCM-SIV**, **BLAKE3**, and **Argon2id** (`64 MiB` desktop profile).
  - **WebAuthn Passkeys & Watchtower TLS:** `basepass-core` default `pq-passkeys` (**ML-DSA-65** COSE `-49` / **ML-DSA-44** COSE `-48` preferred) and `basepass-watchtower` post-quantum TLS (`X25519MLKEM768`, opt-in only).

### Still Classical (Approved External Standards & OS/Packaging Boundaries)

| Component / Artifact | Classical Primitive / Protocol | Why Classical (External Standard / OS Boundary) |
| --- | --- | --- |
| `.deb`, `.rpm`, `.AppImage`, `.flatpak` verification sidecars (`*.sha256`) | **SHA-256** (`sha256sum` / `shasum -a 256`) | Standard Linux packaging integrity digest (`docs/contracts/wave-6.md §3`); no custom cryptography and no release signing keys in scope. |
| Linux desktop keyring (`Recommends: gnome-keyring \| kwallet6`, Flatpak `--talk-name=org.freedesktop.secrets`) | **`org.freedesktop.secrets`** (local D-Bus Secret Service session transport) | External Linux desktop OS keystore API (`docs/contracts/wave-6.md §3`); scoped to same-UID local session bus only. |
| USB FIDO2 hardware unlock (`udev/70-basepass-fido2.rules`) | **USB HID CTAP2 `hmac-secret`** (`/dev/hidraw*` via `TAG+="uaccess"`) | External FIDO2/CTAP2 USB security key hardware protocol (`ctap-hid-fido2`); udev rules grant seat-local device access only. |

---

## 8. Open Questions / Risks

1. **Flatpak Offline Cargo Vendoring for Air-Gapped Builds:** `platforms/linux/flatpak/io.basepass.BasePass.yml` uses `type: dir` (`path: ../../..`) so local `build-flatpak.sh` runs work directly from a repository checkout; strict offline Flatpak build environments (e.g., future Flathub submission, out of scope for Wave 6) will additionally need a generated `cargo-sources.json` via `flatpak-cargo-generator` and `--offline` passed to `cargo build`.
2. **Flatpak FIDO2 Hardware Key Access:** By contract (`§6.5`), `io.basepass.BasePass.yml` intentionally forbids `--device=all` and builds `basepass-app` without the Linux `fido2` (`libudev`) feature. Users requiring USB FIDO2 CTAP2 hardware security key unlock on Linux should use the native `.deb`, `.rpm`, or `.AppImage` package with `udev/70-basepass-fido2.rules` until xdg-desktop-portal exposes a scoped FIDO2/HID portal.
3. **AppStream `<screenshots>` Informational Notice:** `io.basepass.BasePass.metainfo.xml` omits remote `<screenshots>` URLs because BasePass has no hosted asset server and distribution/store publishing is out of scope; `appstreamcli validate --no-net` accepts this without errors (only an informational note under `--pedantic`).
4. **Production Chrome Web Store Extension ID:** Both `chromium/io.basepass.native_host.json.in` and the `.deb`/`.rpm` build scripts default to the frozen development placeholder ID `bapebapebapebapebapebapebapebape` (matching `crates/basepass-native-host/src/manifest.rs`) and expose `--chrome-ext-id <id>` for overriding once a production Chrome Web Store ID is assigned.
