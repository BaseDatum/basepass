<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 6 Contract

Status: **frozen for wave 6 (2026-12-30)**.
Base commit: `e26e4d1` (`e26e4d1c2e78db420e61c63c94ba6e3d3fb535db` on `main` of `https://github.com/BaseDatum/basepass`; Wave 5 integrated and verified with 562/562 Rust workspace tests passing, 32/32 extension tests passing, 12/12 web portal tests passing, 15/15 web E2E tests passing, 27/27 Apple `BasePassUnitTests` passing on iOS Simulator, `clippy` clean, `wasm32` + `aarch64-apple-ios` + `aarch64-apple-ios-sim` clean, `privatebase@f51b6f8f` pinned uniformly across all 11 crates with `mcp` off by default, and 26/26 headless Rune scenes verified).
Board tasks covered: **CI-MATRIX** (cross-OS GitHub Actions matrix for all Wave 5 `NOT RUN (ENV)` targets), **BP-40 / T33** (`W6-SECURITY` — `docs/threat-model.md`, 4 `cargo-fuzz` parser suites, findings table), **DEPS** (`W6-DEPS` — eliminate BasePass-owned `cargo audit` advisories via `ssh-key 0.7.1` / `ssh-agent-lib 0.7.0-rc.0` / `rsa 0.10.0` + documented ignores for upstream `zbus`/`zvariant`), **BP-32 & BP-42 leftovers** (`W6-APPLE-PERF` — 30 MiB AutoFill/passkey extension peak RSS simulator harness + Rune app launch tests on iOS Simulator and macOS), **BP-35 / T28** (`W6-LINUX` — `.deb`/`.rpm`/`AppImage`/`Flatpak`/`.desktop`/AppStream/native-messaging build scripts and manifests), **PHONE-UI** (`W6-PHONE-UI` — Rune compact `< 640 pt` phone layouts for all remaining feature views + accessibility pass).
Explicitly out of scope: distribution, production code signing, notarization, App Store / Play Store / Microsoft Store / Flathub / PPA / COPR / crates.io publishing (**T37**, **T38**). All signing identities, release keystores, and publishing tokens remain out of scope; the Wave 6 goal is a fully built, fuzzed, audited, memory-budgeted, and cross-platform CI-verified app.

---

## 1. How Wave 6 Works (Swarm Rules)

1. **Six parallel writer lanes** write source, workflows, fuzz harnesses, packaging manifests, docs, and tests simultaneously in `/Users/sky/Develop/skymoore/basepass`. **Writers never compile and never run `cargo`, `rustc`, `gradle`, `xcodebuild`, `xcodegen`, `swift`, `dpkg-deb`, `rpmbuild`, `flatpak-builder`, `appimagetool`, `npm`/`pnpm`/`bun` builds, test runners, or any mutating `git` command** (no `add`, `commit`, `stash`, `checkout`, `reset`, `push`).
2. **Read-only upstream checkouts:** `/Users/sky/Develop/BaseDatum/privatebase` and `/Users/sky/Develop/misc/rune` are strictly **READ-ONLY**. Never modify files or run builds there. Inspect pinned upstream files via `git -C /Users/sky/Develop/BaseDatum/privatebase show f51b6f8f:<path>`.
3. **Disjoint file ownership:** Each lane writes **only** the files and directories listed in Section 5. If a lane needs a change outside its owned paths (including root `Cargo.toml`, `Cargo.lock`, `.gitignore`, `crates/basepass-app/Cargo.toml`, or `crates/basepass-app/src/state.rs`), it records the exact diff/request in its lane report.
4. **Never touch `xtask/`, `assets/`, or generated token files:** `assets/brand/**`, `xtask/**`, `tokens/basepass.tokens.json`, `extension/tokens/basepass.css`, `web/tokens/basepass.css`, `platforms/apple/BasePassTokens/**`, and `platforms/android/tokens/BasePassTokens.kt` are strictly **read-only** inputs. Copy or reference them; never edit them.
5. **Lane reports:** Every lane finishes by writing `lane-reports/W6-<LANE>.md` using the mandatory template in Section 10 (including **Dependency Asks**, **Glue / Non-Owned File Requests**, and **Post-Quantum** sections).
6. **Root `Cargo.toml`, `Cargo.lock`, `.gitignore`, `crates/basepass-app/Cargo.toml`, and `crates/basepass-app/src/state.rs` belong exclusively to the Integrator.** Lanes that own a leaf crate manifest (`W6-DEPS` owns `crates/basepass-ssh/Cargo.toml`; `W6-APPLE-PERF` owns `crates/basepass-ffi/Cargo.toml`; `W6-SECURITY` owns standalone `fuzz/Cargo.toml`) may reference existing workspace deps (`<crate>.workspace = true`) or exact verified versions from Section 8.
7. **Single Integrator:** Wires root `Cargo.toml` (`exclude = ["fuzz"]`, workspace dep entries if requested), `Cargo.lock`, `.gitignore` (`fuzz/target/`, `fuzz/artifacts/`, `fuzz/corpus/`, `target/apple/`), `crates/basepass-app/Cargo.toml` (dev-dep `getrandom` for `W6-DEPS` + target-gating desktop-only deps and `[[bin]] name = "basepass-ios-sim"` for `W6-APPLE-PERF`), and `crates/basepass-app/src/state.rs` (appending the new `RESPONSIVE_SCENES` entries from `W6-PHONE-UI` into `SCENES`); runs every runnable step of the Integrator Gate (Section 11) on Machine `333` (`aarch64-apple-darwin`) strictly one `cargo` build at a time (`CARGO_BUILD_JOBS=4`); honestly records every CI-only / host-absent step; writes `lane-reports/W6-INTEGRATION.md`; commits logically by area; and pushes `main`.

---

## 2. Global Rules (Binding on Every Lane)

Every owner rule below is binding on every writer lane and the integrator without exception:

1. **Post-quantum wherever possible; never downgrade a PQ or hybrid primitive:** Every protocol controlled by BasePass (local IPC, shared vaults, Emergency Access guardian envelopes & signatures, Travel Mode audit manifests, Watchtower TLS, Branded Link Viewer release signatures, Request link X-Wing submissions, and website passkeys when the RP advertises ML-DSA) MUST use hybrid post-quantum primitives (Section 3). Never replace X-Wing with bare X25519 or ML-DSA-65 + Ed25519 with bare Ed25519.
2. **Zero server component:** BasePass is 100% client-side over Private Base client SDK crates. Send and Request pages are served by Private Base (Branded Link Viewer). Never add a backend server, custom relay, hosted API, control-plane admin call, secret key, or server deployment anywhere (including in CI workflows or Linux packages).
   - The **only** embedded Private Base key anywhere in BasePass is the public publishable key **`pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`** (public project ID `16b298ce987a15b1100107555f7a8ca2`).
   - All client configuration environment variables MUST use the **`BASEPASS_PRIVATEBASE_*`** prefix exclusively.
   - `basepass-mcp` remains strictly local `stdio` / loopback HTTP only; `basepass-ssh` remains strictly local Unix socket / Windows named pipe.
3. **Every platform (Linux, macOS, Windows, iOS, Android, plus `wasm32`):** Gate every OS-specific API and dependency behind `#[cfg(...)]` and `[target.'cfg(...)'.dependencies]`. Mobile FFI (`basepass-ffi`) MUST pull **zero** desktop crates (`rune`, `rmcp`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`, `basepass-win-plugin`) and MUST NEVER enable `mcp`.
4. **Memory safety (`forbid(unsafe_code)` except explicitly allowed FFI):**
   - `#![forbid(unsafe_code)]` is mandatory on all 14 pure-Rust crates: `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, and `basepass-ssh` (including all new binaries/tests inside `basepass-app`, such as `src/bin/basepass-ios-sim.rs` and `tests/apple_rune_launch.rs`!).
   - Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) may use `#![deny(unsafe_code)]` with locally scoped `#[allow(unsafe_code)]` and mandatory `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`). In `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`, write `#![forbid(unsafe_code)]` (it calls only safe `FfiVaultHandle` Rust methods!).
5. **No panics, no silent stubs:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`. Zero `.unwrap()` or `.expect()` outside `#[cfg(test)]` / integration tests / fuzz harnesses. Zero `todo!()`, `unimplemented!()`, or fake implementations that pretend to perform crypto, storage, authentication, or RSS/launch measurements.
6. **Reuse libraries and never hand-roll crypto:** Reuse `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-ipc`, `basepass-platform`, `basepass-ffi`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, `basepass-agent`, `basepass-ssh`, Private Base crates, and verified crates/SDKs in Section 8. Never hand-roll ciphers, KDFs, MACs, or CBOR/COSE/WebAuthn signature encoders.
7. **Agent seats always need explicit owner approval:** `basepass-mcp` and `desktop/ipc_server.rs` remain strictly fail-closed (`IpcRequest::ApproveAgentDisclosure`, single-field extraction, `DenyAllApprover`).
8. **Bitwarden import keeps working:** All 5 Bitwarden import formats (unencrypted JSON, password-protected encrypted JSON PBKDF2/Argon2id, account-restricted JSON detection, personal/org CSV, attachments ZIP) and all 31 `basepass-import` tests MUST keep passing with zero regressions — and all 5 Bitwarden parsers MUST be fuzzed in `W6-SECURITY`.
9. **Never weaken or ignore tests:** Zero `#[ignore]` committed, zero assertions removed or relaxed across all 562 existing Rust tests, 32 extension tests, 12 web portal tests, 15 web E2E tests, and 27 Apple XCTests.
10. **Secret hygiene:** All Rust secret material lives in `basepass_crypto::secret::{SecretString, SecretBytes, SecretBox}` or `zeroize::Zeroizing<T>` with redacted `Debug`/`Display`. CI logs, RSS benchmark outputs, launch test logs, and Linux packaging scripts MUST NEVER print secrets, passwords, private keys, or `#1` link fragments.
11. **Isolate Rune:** `rune`, `rune-kit-core`, and `rune-headless` remain strictly confined to `crates/basepass-app` and `crates/basepass-theme`. Every other crate (including `basepass-ffi`, `basepass-win-plugin`, `basepass-wasm`, `basepass-store`, `basepass-cli`, `basepass-ssh`, and `fuzz/`) MUST remain 100% Rune-free.
12. **Brand palette & license header:** Start every new `.rs`, `.swift`, `.kt`, `.ts`, `.sh`, `.py`, `.yml`, `.xml`, `.desktop`, `.spec` (commented) file with:
    ```text
    SPDX-FileCopyrightText: 2026 BaseDatum
    SPDX-License-Identifier: Apache-2.0 OR MIT
    ```
    Never write `orchidb` anywhere (the platform is **Private Base**). Use canonical Faience tokens (`#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`). Zero Carnelian accents, zero Unicode UI emojis, and pair every status indicator with icon + text (WCAG 1.4.1).
13. **Mandatory `rune` skill for Rune lanes (`W6-APPLE-PERF`, `W6-PHONE-UI`, and Integrator):** Before writing any code touching `crates/basepass-app/`, these lanes MUST read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` and follow every Rune invariant:
    - `App::strict_keys(true)` / `rt.key_warnings()` empty
    - `assert_clean_frame` with 0 overflows (including `390x844`, `320x568` phone floor, `820x1180` tablet, `1180x740` desktop, and `2.0x` system text scale!)
    - `!rt.animating()` and `poll() == false` at rest (0% idle CPU)
    - `.min_h(0.0)` on every ancestor above `.scroll(...)` / `.virtual_rows(...)`
    - `>= 44 pt` (`MOBILE_TOUCH_TARGET_PT`) touch targets on Compact/Medium viewports
    - Complete accessibility semantics (`role`, `label`, `a11y_selected`, `focusable(true)`, `press_on_return(true)`, `Tx::announce(..., LiveRegion::Polite)` on state/pane transitions)

### 2.1 Decided Wave 5 Carry-Forwards & Rulings (Binding in Wave 6)

1. **Wave 5 `W5-INTEGRATION` Gaps Closed Directly in Wave 6:**
   - **All 7 `NOT RUN (ENV)` host-absent targets** (`Android NDK/Gradle/Robolectric/API 26 & 34 emulators`, `Windows 11 MSVC/basepass-win-plugin/unsigned dev MSIX`, `Linux secret-service/fido2/desktop E2E`, `cargo-deny`, `Playwright chromium-extension & Firefox`, `macOS/iOS Simulator CI`) -> owned by **`W6-CI-MATRIX`**.
   - **5 `cargo audit` advisories found in `W5-INTEGRATION §7`:**
     - `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`) and `RUSTSEC-2023-0071` (`rsa 0.9.10`) -> **ELIMINATED locally** by **`W6-DEPS`** via `ssh-key 0.7.1`, `ssh-agent-lib 0.7.0-rc.0`, `rsa 0.10.0`, `sha2 0.11.3`.
     - `RUSTSEC-2026-0740`, `RUSTSEC-2026-0724` (`zbus 4.4.0`), and `RUSTSEC-2026-0741` (`zvariant 4.2.0`) -> **UNFIXABLE locally** (transitive via `BaseDatum/privatebase@f51b6f8f` -> `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0`); documented ignores with exact root-cause & removal criteria in `deny.toml` and `.cargo/audit.toml` by **`W6-DEPS`**.
   - **BP-40 / T33 canonical `docs/threat-model.md` & `cargo-fuzz` parser harnesses** -> owned by **`W6-SECURITY`** (`docs/security/threat-model.md` from Wave 5 remains read-only archival input; `docs/threat-model.md` is the canonical consolidated threat model + fuzzing findings table).
   - **BP-32 & BP-42 Apple AutoFill 30 MiB peak RSS harness & Rune macOS/iOS Simulator launch tests** -> owned by **`W6-APPLE-PERF`**.
   - **BP-35 / T28 Linux native packaging manifests & browser native-messaging manifests** -> owned by **`W6-LINUX`**.
   - **W4/W5 Compact Phone `< 640 pt` missing feature layouts, unreachable `inspector_view`s (incl. `SEC-10` Export Vault), `AuditTrail` table overflow at `390 pt`, `W4-INTEGRATION §7 #25/#26`, `lock/vault-meta` `320 pt` overflow, and accessibility pass** -> owned by **`W6-PHONE-UI`**.
2. **Standalone `rune::run` for iOS Simulator Launch (`W6-APPLE-PERF`):** Because `basepass-app` is `#![forbid(unsafe_code)]` and `rune` MUST stay confined to `basepass-app` + `basepass-theme`, the Rune iOS Simulator launch test uses Rune's standalone `App::run` binary path (`crates/basepass-app/src/bin/basepass-ios-sim.rs`, verified against `anomalyco/rune@9f5126a:IOS.md`) which requires **zero `unsafe` code** (`#[unsafe(no_mangle)]` is NOT needed!), packages into an `.app` bundle with `UIApplicationSceneManifest` -> `RuneIosSceneDelegate`, and launches directly on the iOS Simulator via `xcrun simctl install` + `xcrun simctl launch`.
3. **Single Canonical Linux Reverse-DNS App ID (`W6-LINUX`):** **`io.basepass.BasePass`** (aligning with `io.basepass.native_host` in `crates/basepass-native-host/src/manifest.rs` and `io.basepass.app` in `platforms/apple/project.yml`). All `.desktop`, AppStream `.metainfo.xml`, and Flatpak files use `io.basepass.BasePass`.
4. **Canonical `basepass-ssh` Prerelease Pin (`W6-DEPS`):** As of `2026-12-30`, `ssh-agent-lib = "0.7.0-rc.0"` is the only `ssh-agent-lib` version compatible with `ssh-key 0.7` / `rsa 0.10` / `signature 3` (verified on crates.io). `W6-DEPS` pins `ssh-agent-lib = "0.7.0-rc.0"` and `ssh-key = "0.7.1"` and documents the single-line bump to `"0.7.0"` once upstream tags final.

---

## 3. Post-Quantum Mandate (Binding on Every Lane)

BasePass is post-quantum wherever it controls the protocol. Reuse `basepass-crypto`, `basepass-ipc`, `basepass-wasm`, and Private Base's `sealed-envelope` / `link-core` primitives; add zero new PQ crates and roll zero custom crypto.

- **Key exchange & recipient wrapping:** **X-Wing (`X25519 + ML-KEM-768`)** via `basepass_crypto::recipient`, `basepass-ipc` (`KEM_ALG_XWING_V1 = 0x01`), and `link_core::seal_collect_submission`. **Never bare X25519.**
- **BasePass-authored & developer-authored signatures:** **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures via `basepass_crypto::signature` / `sealed_envelope::sign_composite` / `link_core::{sign_viewer_release, verify_viewer_release}`. **Never Ed25519 alone.**
- **Symmetric / hashing / KDF (Grover-safe 256-bit):** `XChaCha20-Poly1305`, `AES-256-GCM-SIV` (inside Private Base), `BLAKE3` (with `zeroize`), `Argon2id` (`64 MiB` desktop / `19 MiB` mobile via `KdfTargetProfile::MobileLowMemory` in `basepass-ffi`).
- **Website & OS passkeys (`W6-APPLE-PERF`, `W6-SECURITY`, `W6-CI-MATRIX`):** Keep `basepass-core`'s default `pq-passkeys` feature active (`ML-DSA-65` COSE `-49` and `ML-DSA-44` COSE `-48` preferred whenever advertised by the RP). **`W6-APPLE-PERF`'s 30 MiB RSS harness MUST exercise BOTH `ML-DSA-65` (`-49`) and `ES256` (`-7`) passkey ceremonies** so the 30 MiB memory budget is proven under real post-quantum keygen + signing!
- **Watchtower HIBP TLS (`W6-SECURITY`, `W6-CI-MATRIX`):** `basepass-watchtower::hibp` (`rustls` + `aws_lc_rs` + `prefer-post-quantum` prioritizing `X25519MLKEM768`, opt-in only, `Add-Padding: true`).
- **Approved Classical Exceptions (must be documented in every lane's "Post-Quantum" report section):**
  - **OpenSSH & Git signing (`W6-DEPS`, `W6-SECURITY`):** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and RFC 8332 RSA `rsa-sha2-256` / `rsa-sha2-512` (SHA-1 `ssh-rsa` strictly rejected; `rsa 0.10.0` + `crypto-bigint 0.7.12` eliminates Marvin Attack `RUSTSEC-2023-0071` and constant-time timing bug `RUSTSEC-2026-0387`).
  - **External OS WebAuthn / Passkey & Keystore APIs (`W6-APPLE-PERF`, `W6-CI-MATRIX`, `W6-LINUX`, `W6-SECURITY`):** Apple Secure Enclave / Data Protection Keychain, Android `AndroidKeyStore` AES-256-GCM + `BiometricPrompt`, Windows Hello / CNG TPM KSP / `webauthn.dll`, Linux `org.freedesktop.secrets` (`secret-service` / `gnome-keyring`), and classical `ES256 (-7)` / `EdDSA (-8)` / `RS256 (-257)` fallback when an external RP does not advertise ML-DSA.
  - **External import/export & HIBP/TOTP specs (`W6-SECURITY`):** Bitwarden EncString v2 (AES-256-CBC + HMAC-SHA256 / PBKDF2-SHA256 / Argon2id), KeePass KDBX4, 1Password 1PUX, Proton Pass ZIP, Dashlane JSON, FIDO CXF JSON, RFC 6238/4226 TOTP (`HMAC-SHA1` legacy), HIBP 5-char `SHA-1` range prefix.
  - **Packaging & CI verification hashes (`W6-LINUX`, `W6-CI-MATRIX`):** `SHA-256` digests in `.deb` `md5sums`/checksums, RPM `%files`, Flatpak manifest sources, and GitHub Action 40-char Git commit SHAs (git object identity; no custom crypto).

---

## 4. Private Base Pin (`f51b6f8f`) & Upstream Asks

Verified `HEAD` at `/Users/sky/Develop/BaseDatum/privatebase` remains **`f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`** (identical across all 11 Private Base workspace entries in root `Cargo.toml`, with `mcp` **disabled** by default). Do **not** change this pin in Wave 6.

### 4.1 Upstream Private Base Asks (Tracked for `BaseDatum/privatebase` Post-`f51b6f8f`)

Do **not** invent Private Base APIs that do not exist at `f51b6f8f`. Wave 6 carries forward and expands the exact upstream asks from `lane-reports/W5-INTEGRATION.md §9`:

1. **Upgrade `secret-service` / `zbus` / `zvariant` in `encrypted-sqlite` (`keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` + `zvariant 4.2.0`):** Resolves the final 3 `cargo audit` advisories (`RUSTSEC-2026-0740`, `RUSTSEC-2026-0724`, `RUSTSEC-2026-0741`) on Linux D-Bus Secret Service. Until upstream bumps to `zbus >= 5.19.2` / `zvariant >= 5.15.2` (or migrates `keyring` to `oo7`), `W6-DEPS` documents scoped ignores in `deny.toml` and `.cargo/audit.toml`.
2. **Feature-gate `axum` / `relay-server` out of `privatebase-sync-engine`:** Reduces mobile `.xcframework` / `.so` binary size and iOS AutoFill extension RSS footprint (`W6-APPLE-PERF`).
3. **Harmonize all-zero passkey PRF rejection (`E2006` vs `E7204`):** `PrivateBase::unlock_with_passkey_prf` returns `E7204` on an all-zero PRF output before reaching `E2006` (`W5-INTEGRATION §9`).
4. **Heap-allocate `ML-DSA-65` keygen temporaries (`Box<...>`):** Prevents stack overflows on default 512 KiB Apple/Android extension threads so `basepass-ffi::run_on_pq_stack` (4 MiB worker thread) can be retired (`W5-INTEGRATION §9`).
5. **Custom-domain `ViewerReleaseKind::Bundle` (v1.1) + `/.well-known/{apple-app-site-association,assetlinks.json}` hosting + Wave 3/4 engine ergonomics:** Carried forward from Wave 5 Contract §4.2 (non-blocking for Wave 6).

---

## 5. Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

Every file path below belongs to **exactly one** lane or the Integrator. Zero overlap across all 6 writer lanes and the Integrator.

| Lane | Tasks | Rune UI? | Exclusive Owned Paths | Owns `Cargo.toml`? |
|---|---|---|---|---|
| **W6-CI-MATRIX** | CI Matrix | **No** | `.github/workflows/**` (replacing/expanding `ci.yml` + modular workflows), `e2e/web/playwright.config.ts`, `e2e/web/playwright/extension_firefox.spec.ts`, `platforms/android/app/build.gradle.kts`, `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt`, `lane-reports/W6-CI-MATRIX.md` | No *(edits `platforms/android/app/build.gradle.kts` to add Robolectric `4.14.1`)* |
| **W6-SECURITY** | **BP-40 / T33** | **No** | `docs/threat-model.md`, `fuzz/**` (`fuzz/Cargo.toml`, `fuzz/README.md`, `fuzz/fuzz_targets/{import_parsers,ipc_framing,cbor_authdata,share_link_decoding}.rs`, `fuzz/corpus/**`), `lane-reports/W6-SECURITY.md` | `fuzz/Cargo.toml` *(standalone `[workspace]` package)* |
| **W6-DEPS** | Advisory Fixes | **No** | `crates/basepass-ssh/Cargo.toml`, `crates/basepass-ssh/src/{keys.rs,git.rs,agent.rs}`, `crates/basepass-ssh/tests/ssh_agent_integration.rs`, `crates/basepass-app/tests/e2e_desktop_rune.rs` *(strictly the `OsRng` -> `UnwrapErr(SysRng)` update for `ssh-key 0.7`)*, `deny.toml`, `.cargo/audit.toml`, `lane-reports/W6-DEPS.md` | `crates/basepass-ssh/Cargo.toml` |
| **W6-APPLE-PERF** | **BP-32 & BP-42** | **Yes** *(mandatory `.agents/skills/rune/SKILL.md` for macOS & iOS Sim launch tests)* | `crates/basepass-ffi/Cargo.toml`, `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`, `crates/basepass-app/src/bin/basepass-ios-sim.rs`, `crates/basepass-app/tests/apple_rune_launch.rs`, `platforms/apple/project.yml`, `platforms/apple/Scripts/{phys_footprint.py,measure-autofill-rss.sh,test-rune-launch.sh}`, `platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`, `platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift`, `lane-reports/W6-APPLE-PERF.md` | `crates/basepass-ffi/Cargo.toml` *(requests `crates/basepass-app/Cargo.toml` target-gating & `[[bin]]` glue from Integrator)* |
| **W6-LINUX** | **BP-35 / T28** | **No** | `platforms/linux/**` (`README.md`, `desktop/**`, `udev/**`, `native-messaging/**`, `deb/**`, `rpm/**`, `appimage/**`, `flatpak/**`, `tests/validate-manifests.sh`), `lane-reports/W6-LINUX.md` | No |
| **W6-PHONE-UI** | Phone UI & A11y | **Yes** *(mandatory `.agents/skills/rune/SKILL.md`)* | `crates/basepass-app/src/responsive_state.rs`, `crates/basepass-app/src/views/{workspace.rs,responsive.rs,sidebar.rs,lock_screen.rs,audit.rs,watchtower.rs,shared_vaults.rs,import_export.rs,passkeys.rs,sends.rs,requests.rs,seats.rs}`, `crates/basepass-app/tests/responsive_headless.rs`, `lane-reports/W6-PHONE-UI.md` | No *(requests `SCENES` registration in `crates/basepass-app/src/state.rs` from Integrator)* |
| **Integrator** | Integration & Glue | **Yes** *(mandatory `.agents/skills/rune/SKILL.md`)* | Root `Cargo.toml`, `Cargo.lock`, `.gitignore`, `crates/basepass-app/Cargo.toml`, `crates/basepass-app/src/state.rs`, `lane-reports/W6-INTEGRATION.md` | Root `Cargo.toml` + `crates/basepass-app/Cargo.toml` |

> **Zero-overlap verification:**
> - **Root workspace & `basepass-app/Cargo.toml`:** Owned strictly by `Integrator` so `W6-DEPS` (dev-dep `getrandom`), `W6-APPLE-PERF` (iOS target-gating + `basepass-ios-sim` bin), `W6-SECURITY` (`exclude = ["fuzz"]`), and `W6-PHONE-UI` (`state.rs` `SCENES`) never collide.
> - **`crates/basepass-app/tests/`:** `W6-DEPS` touches ONLY `e2e_desktop_rune.rs` (lines using `ssh_key::rand_core::OsRng`); `W6-APPLE-PERF` adds ONLY `apple_rune_launch.rs`; `W6-PHONE-UI` owns ONLY `responsive_headless.rs`. Zero overlap!
> - **`crates/basepass-ffi/`:** `W6-APPLE-PERF` touches ONLY `Cargo.toml` and new `src/bin/basepass-autofill-rss-bench.rs` (zero edits to existing `src/*.rs` UniFFI surface).
> - **`platforms/apple/`:** `W6-APPLE-PERF` is the sole writer in `platforms/apple/` (leaving `BasePassTokens/**` strictly read-only).
> - **`platforms/android/` & `e2e/web/`:** `W6-CI-MATRIX` is the sole writer of `platforms/android/app/build.gradle.kts`, `RobolectricServicesUnitTest.kt`, `e2e/web/playwright.config.ts`, and `e2e/web/playwright/extension_firefox.spec.ts`.
> - **`platforms/linux/`:** `W6-LINUX` is the sole writer.
> - **`docs/threat-model.md` & `fuzz/`:** `W6-SECURITY` is the sole writer (`docs/security/threat-model.md` remains untouched read-only Wave 5 archive).
> - **`deny.toml` & `.cargo/audit.toml`:** `W6-DEPS` is the sole writer (`W6-CI-MATRIX` runs `cargo-deny` and `cargo audit` against them without editing them).

---

## 6. Frozen Cross-Lane Seams & Exact Signatures

All Rust, Swift, Kotlin, TypeScript, YAML, and Shell interfaces below were verified directly against the repository at `e26e4d1`, `~/.cargo/registry`, `index.crates.io`, `anomalyco/rune@9f5126a`, and `BaseDatum/privatebase@f51b6f8f`. Lanes MUST NOT rename, remove, or alter any frozen symbol, path, or contract requirement.

---

### Seam W6-S1 — Cross-Platform GitHub Actions CI Matrix (`W6-CI-MATRIX`)

Owned exclusively by `W6-CI-MATRIX`: `.github/workflows/**`, `e2e/web/playwright.config.ts`, `e2e/web/playwright/extension_firefox.spec.ts`, `platforms/android/app/build.gradle.kts`, `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt`.

#### 6.1.1 Mandatory Action SHA Pinning (Every `uses:` MUST Pin Exact 40-Char SHA)

Every single `uses:` step in `.github/workflows/*.yml` MUST use one of these verified 40-character commit SHAs (verified via `git ls-remote` on `2026-12-30`) with a trailing version comment, and explicit minimal `permissions:` (`contents: read` at workflow/job level):

```yaml
actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3 # v4
actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830 # v4
actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4
dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1 # stable
Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2
reactivecircus/android-emulator-runner@a421e43855164a8197daf9d8d40fe71c6996bb0d # v2
taiki-e/install-action@fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd # v2
EmbarkStudios/cargo-deny-action@bb119f768ea239e765aeaef5769558d4f21213aa # v2
gradle/actions@ed408507eac070d1f99cc633dbcf757c94c7933a # v4
```

> Zero mutable tags (`@v4`, `@v2`, `@main`, `@stable`) are allowed anywhere under `.github/workflows/`. If `W6-CI-MATRIX` uses any subpath action (e.g., `gradle/actions/setup-gradle@ed408507eac070d1f99cc633dbcf757c94c7933a` or `actions/cache/restore@0057852bfaa89a56745cba8c7296529d2fc39830`), it MUST pin the exact same 40-char commit SHA.

#### 6.1.2 Required CI Workflows & Jobs

Organize cleanly under `.github/workflows/` (either modular files `ci.yml`, `android.yml`, `windows.yml`, `apple.yml`, `security-and-web.yml` or consolidated `ci.yml` + platform workflows; all triggered on `push` to `main`, `pull_request`, and `workflow_dispatch`, with `concurrency:` cancel-in-progress on PRs):

1. **Linux Rust + Secret Service + FIDO2 + Desktop E2E + Linux Manifest Validation (`ubuntu-24.04`):**
   - Install system packages: `pkg-config libdbus-1-dev libudev-dev libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev gnome-keyring dbus-x11 desktop-file-utils appstream`.
   - Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo clippy -p basepass-agent --features mcp --all-targets -- -D warnings`.
   - Run `dbus-run-session -- bash -c '...'` executing:
     - `cargo test --workspace --no-fail-fast`
     - `cargo test -p basepass-platform --features fido2` (verifying `secret-service` + `fido2` HID compilation & unit tests under live D-Bus)
     - `cargo check -p basepass-app --features fido2 --all-targets`
     - `cargo test -p basepass-app --test app_headless --test views_headless --test desktop_headless --test w4_views_headless --test responsive_headless --test e2e_desktop_rune`
     - `cargo test -p basepass-cli --test e2e_desktop_cli`
     - `cargo test -p basepass-store --test e2e_desktop_vault --test branded_viewer --test store_sync_history`
     - `cargo test -p basepass-agent --no-default-features` and `cargo test -p basepass-agent --features mcp`
     - `bash platforms/linux/tests/validate-manifests.sh` (from `W6-LINUX`)
   - WASM32 cross-check & clippy (`wasm32-unknown-unknown` for `basepass-crypto`, `basepass-core`, `basepass-ipc`, `basepass-wasm`, `basepass-watchtower --no-default-features`).
   - Fuzz compile check: `cargo check --manifest-path fuzz/Cargo.toml` (verifies all 4 `W6-SECURITY` fuzz targets stay compiling with workspace crates; does NOT require nightly `libfuzzer` runtime on default PR unless nightly fuzz job runs).
2. **Android Gradle + NDK (`aarch64`/`armv7`/`x86_64`) + Robolectric + Emulator API 26 & 34 (`ubuntu-24.04`):**
   - **Build & Robolectric JVM job:**
     - `dtolnay/rust-toolchain` with targets `aarch64-linux-android,armv7-linux-androideabi,x86_64-linux-android`.
     - `taiki-e/install-action` installing `cargo-ndk@4.1.2`.
     - `actions/setup-java` (`distribution: temurin`, `java-version: '17'`).
     - Export `ANDROID_NDK_HOME` from `${ANDROID_NDK_LATEST_HOME:-$ANDROID_HOME/ndk/*}`.
     - Run `bash platforms/android/scripts/build-android-ffi.sh --profile debug` (building `libbasepass_ffi.so` for `arm64-v8a`, `armeabi-v7a`, `x86_64` at API `26` + UniFFI Kotlin bindings via `basepass-bindgen`).
     - Bootstrap Gradle wrapper if absent (`bash platforms/android/scripts/bootstrap-wrapper.sh`) and run `./gradlew :app:assembleDebug :app:testDebugUnitTest` (executing both `AutofillAndPolicyUnitTest` and new `RobolectricServicesUnitTest`).
     - Upload `app-debug.apk` & `app-debug-androidTest.apk` (`./gradlew :app:assembleDebugAndroidTest`) as job artifacts (no signing).
   - **Android Emulator Instrumented Test matrix (`api-level: [26, 34]`):**
     - `target: default` for API `26`, `target: google_apis` for API `34`, `arch: x86_64`, `ram-size: 2048M`.
     - Uses `reactivecircus/android-emulator-runner@a421e43855164a8197daf9d8d40fe71c6996bb0d` (KVM enabled on `ubuntu-24.04` or `macos-15` fallback; enable KVM group permission on Linux runner) to run `./gradlew :app:connectedDebugAndroidTest`.
   - **Required `platforms/android/app/build.gradle.kts` & Robolectric unit test additions (owned by `W6-CI-MATRIX`):**
     - In `platforms/android/app/build.gradle.kts`: enable `testOptions { unitTests.isIncludeAndroidResources = true }` and add `testImplementation("org.robolectric:robolectric:4.14.1")` + `testImplementation("androidx.test:core:1.6.1")`.
     - Add `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt` (`@RunWith(RobolectricTestRunner::class)`, `@Config(sdk = [26, 34])`) verifying:
       - `MainActivity` sets `WindowManager.LayoutParams.FLAG_SECURE`.
       - `BasePassAutofillService` and `BasePassCredentialProviderService` declare required system permissions (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`) in merged manifest and `applicationInfo.flags` has `FLAG_ALLOW_BACKUP == 0`.
       - `AutofillDomainResolver` and `BackupExclusionPolicy` behave identically under Android runtime shadows at API 26 and API 34.
3. **Windows 11 MSVC + `basepass-win-plugin` + Unsigned Dev MSIX (`windows-latest` / `windows-2025`):**
   - `dtolnay/rust-toolchain` (`stable`, `x86_64-pc-windows-msvc`).
   - Run `cargo test -p basepass-win-plugin --all-targets`.
   - Run `cargo test --workspace --no-fail-fast` (or core + desktop crates verifying full Windows compilation/tests).
   - Run `pwsh -NoProfile -ExecutionPolicy Bypass -File platforms/windows/scripts/build-dev-msix.ps1 -Configuration debug -Arch x64` (note: omit `-Sign` so an **unsigned dev MSIX** is produced via Windows SDK `MakeAppx.exe`; verify the `.msix` archive exists and upload as artifact with `retention-days: 7`).
4. **macOS & iOS Simulator (`macos-15`):**
   - `dtolnay/rust-toolchain` with targets `aarch64-apple-ios,aarch64-apple-ios-sim`.
   - Install `xcodegen` via Homebrew (`brew install xcodegen` if absent).
   - Cross-check `basepass-ffi` for `aarch64-apple-ios` & `aarch64-apple-ios-sim` + verify zero `rmcp`/`rune`/desktop deps in `basepass-ffi`.
   - Run `bash platforms/apple/Scripts/build-xcframework.sh --profile debug` + `xcodegen generate --spec platforms/apple/project.yml`.
   - Run `xcodebuild test` for `BasePassUnitTests` (including `W6-APPLE-PERF`'s `AutoFillMemoryBudgetTests`) on iOS Simulator with `CODE_SIGNING_ALLOWED=NO`.
   - Run `bash platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` (enforcing `< 30 MiB` peak RSS gate from `W6-APPLE-PERF`; upload `target/apple/autofill-rss-report.json`).
   - Run `bash platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim` (running `W6-APPLE-PERF`'s Rune app launch tests on macOS and iOS Simulator).
5. **Supply-Chain Security (`cargo-deny` + `cargo audit`) (`ubuntu-24.04`):**
   - `EmbarkStudios/cargo-deny-action@bb119f768ea239e765aeaef5769558d4f21213aa` running `check all` against repo `deny.toml` (licenses, bans, sources, advisories).
   - `taiki-e/install-action` installing `cargo-audit@0.22.1`, then `cargo audit` (respecting `.cargo/audit.toml` written by `W6-DEPS`, failing on any unignored vulnerability!).
   - Workflow-level static check asserting every `uses:` across `.github/workflows/*.yml` is SHA-pinned (40 hex chars).
6. **Playwright Web & Browser Extension (`chromium-extension`, Firefox, WebKit) (`ubuntu-24.04`):**
   - `actions/setup-node` (`node-version: '22'` or `'24'`).
   - Build `extension` (`npm --prefix extension ci` or `node extension/scripts/build.mjs`) and `web` (`node web/scripts/build.mjs`).
   - Run `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts`.
   - In `e2e/web/`: `npm ci` (or `npm install --no-audit --no-fund`) + `npx playwright install --with-deps chromium firefox webkit` + `npx playwright test --project=chromium-extension --project=chromium-portals --project=firefox-portals --project=firefox-extension --project=webkit-portals`.
   - **Required Playwright Firefox additions (owned by `W6-CI-MATRIX`):**
     - Update `e2e/web/playwright.config.ts` to add BOTH:
       - `firefox-portals` (`testMatch: /portals_browser\.spec\.ts/`, `use: { ...devices['Desktop Firefox'] }`)
       - `firefox-extension` (`testMatch: /extension_firefox\.spec\.ts/`, `use: { ...devices['Desktop Firefox'] }`)
     - Add `e2e/web/playwright/extension_firefox.spec.ts`: verifies Firefox bundle (`extension/dist/firefox/manifest.json` Gecko ID `basepass@basepass.app`, `strict_min_version`, strict CSP, zero `<all_urls>`, `content.js` zero-secret isolation) AND executes a live Playwright Firefox browser page against the local login/passkey/cross-origin-iframe fixture (`e2e/web/fixtures/`) exercising the Firefox content-script autofill/passkey/iframe-refusal flow (using Firefox's MV3/content-script injection in Playwright since Playwright Firefox does not support `--load-extension`, clearly documented in the spec header!).

---

### Seam W6-S2 — Threat Model (`docs/threat-model.md`) & `cargo-fuzz` Parser Suite (`W6-SECURITY`, BP-40 / T33)

Owned exclusively by `W6-SECURITY`: `docs/threat-model.md`, `fuzz/**` (`fuzz/Cargo.toml`, `fuzz/README.md`, `fuzz/fuzz_targets/{import_parsers,ipc_framing,cbor_authdata,share_link_decoding}.rs`, `fuzz/corpus/**`).

#### 6.2.1 Canonical Threat Model (`docs/threat-model.md`)

Consolidate and expand `docs/security/threat-model.md` (read-only Wave 5 baseline) into **`docs/threat-model.md`** covering **every** BP-40 / T33 trust boundary explicitly:

1. **System Architecture & Zero-Server Boundary:** Client-only over `BaseDatum/privatebase@f51b6f8f`; publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` only; Private Base relay sees only sealed ciphertext.
2. **Trust Boundary 1 — Local Vault & Key Hierarchy (`basepass-crypto`, `basepass-store`):** `Argon2id` (`64 MiB` desktop / `19 MiB` mobile), `VaultedDatabase` key eviction & `Zeroizing` on lock/sleep/background, `ItemKey` AAD binding (`vault_id || item_id || format_version`), `ReceiveAndPark` stale-member quarantine, `.pbevidence` compliance receipts.
3. **Trust Boundary 2 — Hardware & Passkey Unlock (`basepass-platform`, `basepass-store`):** M22 passkey PRF double-ceremony, all-zero PRF rejection (`E2006`/`E7204`), `uv=true` enforcement (`E2007`), OS hardware keystores (Apple Secure Enclave, Android Keystore + `BiometricPrompt`, Windows Hello / CNG TPM, Linux `secret-service` + FIDO2 CTAP2).
4. **Trust Boundary 3 — Send & Request Links + Branded Link Viewer (`basepass-wasm`, `web/`, `link-core`):** `#1` fragment bearer entropy & scrubbing, `LinkMode::Collect` `pk_req` pinning + X-Wing responder sealing, Private Base Branded Link Viewer Threats `T1–T10` (honest v1 `ViewerReleaseKind::Theme` trust model; universal/app-link mitigation for `T5`).
5. **Trust Boundary 4 — Local IPC & Native Messaging (`basepass-ipc`, `basepass-native-host`):** OS peer-PID/UID/codesign authentication (`SO_PEERCRED` / `LOCAL_PEERPID` / `GetNamedPipeClientProcessId`), X-Wing (`KEM_ALG_XWING_V1`) pairing, 4-byte length-prefixed framing bounds (`MAX_FRAME_BYTES`), replay & nonce counters.
6. **Trust Boundary 5 — SSH Agent & Git Commit Signing (`basepass-ssh`):** RFC 8332 RSA-SHA2 (`rsa-sha2-256`/`rsa-sha2-512`), strict SHA-1 `ssh-rsa` rejection, `ssh-key 0.7.1` + `rsa 0.10.0` + `crypto-bigint 0.7.12` (remediating `RUSTSEC-2023-0071` & `RUSTSEC-2026-0387`).
7. **Trust Boundary 6 — AI Agent Seats & Local MCP Server (`basepass-agent`, `basepass-mcp`):** `stdio`/loopback-only transport, fail-closed `IpcRequest::ApproveAgentDisclosure`, cloud-model warning banner, single-field disclosure, `DenyAllApprover`, ML-DSA-65 + Ed25519 signed audit receipts, `rmcp` isolation.
8. **Trust Boundary 7 — MV3 Browser Extension (`extension/`):** Zero-secret content script, Closed Shadow DOM autofill menu, `navigator.userActivation?.isActive` user-gesture gating, cross-origin iframe phishing refusal, WebAuthn `passkey_hook.ts` PRF + `getAuthenticatorData()`, concealed clipboard copy.
9. **Trust Boundary 8 — Platform AutoFill & Passkey Extensions (`platforms/apple/`, `platforms/android/`, `basepass-win-plugin`):** iOS/macOS App Group & Keychain Access Group isolation + 30 MiB RSS DoS boundary, Android `FLAG_SECURE` + `allowBackup=false` + `AutofillDomainResolver` trusted-browser allowlist, Windows 11 `IPluginAuthenticator` COM / `webauthn.dll` CTAP2 CBOR parsing boundary.
10. **Trust Boundary 9 — Rune Desktop/Mobile UI & Watchtower (`basepass-app`, `basepass-watchtower`):** Secure input / clipboard auto-clear / IME & a11y secret redaction, Linux Wayland/X11 screen-capture disclosure, Watchtower opt-in HIBP `k`-anonymity over `X25519MLKEM768` TLS with `Add-Padding: true`.
11. **Trust Boundary 10 — Untrusted Import Parsers & Supply Chain (`basepass-import`, `deny.toml`, `.cargo/audit.toml`):** Untrusted vault exports (ZIP bombs, deep JSON nesting, pathological KDF parameters, malformed CSV/KDBX4/CXF), dependency provenance & `zbus`/`zvariant` upstream tracking.
12. **Mandatory Fuzzing & Parser Hardening Findings Table:** Markdown table with columns `| ID | Target / Parser | Input Vector / Class | Current Guard / Behavior | Severity | Status | Evidence / File:Line |` recording every real audited/discovered parser boundary, bound check, or finding across all 4 fuzz suites (minimum 12 concrete rows covering all 4 parser families, explicitly calling out ZIP decompression limits, KDF memory/iteration caps, frame length caps, CBOR recursion/allocation bounds, and link fragment bounds).

#### 6.2.2 Standalone `fuzz/` Crate (`cargo-fuzz` + `libfuzzer-sys 0.4.13`)

Create `fuzz/Cargo.toml` with its own `[workspace]` table (so root workspace builds stay unaffected; Integrator adds `"fuzz"` to root `[workspace].exclude`):

```toml
# fuzz/Cargo.toml
[package]
name = "basepass-fuzz"
version = "0.0.0"
publish = false
edition = "2024"

[package.metadata]
cargo-fuzz = true

[workspace]
members = ["."]

[dependencies]
arbitrary = { version = "1.4.2", features = ["derive"] }
basepass-core = { path = "../crates/basepass-core" }
basepass-import = { path = "../crates/basepass-import" }
basepass-ipc = { path = "../crates/basepass-ipc" }
basepass-native-host = { path = "../crates/basepass-native-host" }
basepass-wasm = { path = "../crates/basepass-wasm" }
basepass-win-plugin = { path = "../crates/basepass-win-plugin" }
ciborium = "0.2.2"
libfuzzer-sys = "0.4.13"
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
passkey-types = "0.6.1"
```

**Exact 4 `[[bin]]` targets (`test = false`, `doc = false`, `bench = false`) and verified Rust entrypoints they MUST call:**

1. **`import_parsers` (`fuzz/fuzz_targets/import_parsers.rs`):**
   - Dispatches on `data[0] % 12` (skipping empty inputs; bounding zip/KDF inputs to `<= 256 KiB` so fuzzing stays fast and exercises error paths cleanly) across EVERY `basepass-import` parser:
     - `basepass_import::bitwarden::parse_bitwarden_json(body, vault_id, now_ms)`
     - `basepass_import::bitwarden::parse_bitwarden_encrypted_json(body, &pw, vault_id, now_ms)`
     - `basepass_import::bitwarden::parse_bitwarden_csv(body, vault_id, now_ms)`
     - `basepass_import::bitwarden::parse_bitwarden_zip(body, Some(&pw), vault_id, now_ms)`
     - `basepass_import::keepass::import_kdbx(body, Some(&pw), None, vault_id, now_ms)`
     - `basepass_import::onepassword::import_1pux(body, vault_id, now_ms)`
     - `basepass_import::proton::import_proton_zip(body, vault_id, now_ms)`
     - `basepass_import::dashlane::import_dashlane_json(body, vault_id, now_ms)`
     - `basepass_import::dashlane::import_dashlane_csv(body, vault_id, now_ms)`
     - `basepass_import::cxf::import_cxf_json(body, vault_id, now_ms)`
     - `basepass_import::browser_csv::import_browser_csv(body, BrowserFlavor::AutoDetect, vault_id, now_ms)`
     - `basepass_import::csv_generic::parse_generic_csv(body, vault_id, now_ms)`
   - Asserts: zero panics, zero unbounded allocations, deterministic error return on malformed inputs.
2. **`ipc_framing` (`fuzz/fuzz_targets/ipc_framing.rs`):**
   - Exercises BOTH framing codecs:
     - `basepass_ipc::codec::{parse_length_prefix, decode_payload, decode_frame, FrameDecoder}` — both one-shot and arbitrary multi-chunk streaming pushes (`decoder.push(chunk)` + `while let Ok(Some(_)) = decoder.try_decode_next() {}`).
     - `basepass_native_host::framing::read_native_frame(&mut std::io::Cursor::new(data))` (4-byte native-endian WebExtension stdio framing).
   - Asserts: zero panics, `FrameDecoder::buffered_len()` never exceeds cap after rejection, round-trip stability on valid frames.
3. **`cbor_authdata` (`fuzz/fuzz_targets/cbor_authdata.rs`):**
   - Exercises WebAuthn/CTAP2 CBOR and `authData` parsers:
     - `passkey_types::ctap2::AuthenticatorData::from_slice(body)` (or `TryFrom<&[u8]>` verified against `passkey-types 0.6.1`).
     - `ciborium::from_reader::<ciborium::Value, _>(std::io::Cursor::new(body))` extracting `"authData"` byte strings from arbitrary CBOR attestation objects and passing them to `AuthenticatorData` decoding.
     - `passkey_crypto::coset::CoseKey::from_slice(body)` (`coset::CborSerializable`).
     - `basepass_win_plugin::ctap::{extract_origin_from_ctap_make_credential, extract_origin_from_ctap_get_assertion, decode_ctap_make_credential_to_ipc, decode_ctap_get_assertion_to_ipc}`.
   - Asserts: zero panics, zero infinite loops, strict rejection of truncated RP ID hashes / invalid COSE headers.
4. **`share_link_decoding` (`fuzz/fuzz_targets/share_link_decoding.rs`):**
   - Exercises Send/Request share link fragment & bundle decoding:
     - `basepass_wasm::viewer::{parse_link_fragment_json, open_send_bundle_at_json, inspect_request_manifest_with_password_json, seal_request_submission_json}` (treating UTF-8 slices safely via `std::str::from_utf8` / `String::from_utf8_lossy`).
     - `link_core::{decode_link_url, decode_rows_document, validate_theme}`.
   - Asserts: zero panics, zero secret leaks in error strings.

Also include minimal valid + adversarial seed corpus files under `fuzz/corpus/<target>/` (small `< 1 KiB` fixtures, zero real secrets) and `fuzz/README.md` with exact `cargo fuzz run` commands and CI smoke-fuzz instructions.

---

### Seam W6-S3 — Dependency Advisory Remediation & Documented Ignores (`W6-DEPS`)

Owned exclusively by `W6-DEPS`: `crates/basepass-ssh/Cargo.toml`, `crates/basepass-ssh/src/{keys.rs,git.rs,agent.rs}`, `crates/basepass-ssh/tests/ssh_agent_integration.rs`, `crates/basepass-app/tests/e2e_desktop_rune.rs` (only `OsRng` migration lines), `deny.toml`, `.cargo/audit.toml`.

#### 6.3.1 Verified Local Remediation in `crates/basepass-ssh` (Eliminates 2 of 5 Advisories)

Upgrading `crates/basepass-ssh` eliminates **`RUSTSEC-2026-0387`** (`crypto-bigint 0.5.5` -> `0.7.12` >= `0.7.6`) AND **`RUSTSEC-2023-0071`** (`rsa 0.9.10` -> `0.10.0` >= `0.10.0`) completely from the entire BasePass dependency tree!

Exact verified `crates/basepass-ssh/Cargo.toml` dependency changes (preserve all other existing dependencies — `async-trait`, `basepass-platform`, `futures`, `hex`, `serde`, `tokio-util`, target-gated `interprocess`/`nix`/`widestring`, and dev-deps `privatebase`/`tempfile`/`uuid` — verbatim!):
```toml
# [dependencies] — upgraded entries only:
rsa = { version = "0.10.0", default-features = false, features = ["std", "pkcs1v15"] }
sha2 = "0.11.3"
ssh-agent-lib = "0.7.0-rc.0"
ssh-key = { version = "0.7.1", features = [
    "std",
    "encryption",
    "ed25519",
    "ecdsa",
    "p256",
    "p384",
    "p521",
    "rsa",
    "rand_core",
] }

# [dev-dependencies] — replace `ssh-key = { version = "0.6.7", features = ["getrandom"] }` with:
getrandom = { version = "0.4.4", features = ["sys_rng"] }
```

**Exact verified API changes in `ssh-key 0.7.1` / `rsa 0.10.0` / `ssh-agent-lib 0.7.0-rc.0`:**
1. **`rsa 0.10.0` types & signing (`crates/basepass-ssh/src/keys.rs`):**
   - `rsa::RsaPrivateKey` was renamed to **`rsa::PrivateKey`** (and `rsa::RsaPublicKey` -> `rsa::PublicKey`; `rsa::pkcs1v15::SigningKey` uses `sha2::Sha256` / `sha2::Sha512` from `sha2 0.11.3`).
   - `ssh-key 0.7.1` implements `signature::Signer<ssh_key::Signature>` directly for **`(&RsaKeypair, Option<HashAlg>)`** with `Some(HashAlg::Sha256)` and `Some(HashAlg::Sha512)` (and rejects `None`/SHA-1 because the `sha1` feature is NOT enabled!) AND fixes the `ssh-key 0.6.7` `[p, p]` CRT bug in `TryFrom<&RsaKeypair> for rsa::PrivateKey`.
   - **Mandatory preserved public surface (`crates/basepass-ssh/src/lib.rs`):** MUST keep all existing re-exports and signatures intact (`SshAgentError`, `BasePassSshAgent`, `SshApprovalGate`, `SshSignApprovalRequest`, `SshPublicKeyEntry`, `SshSignPurpose`, `SshSignedBlob`, `classify_ssh_sign_payload`, `compute_ssh_fingerprint`, `parse_vault_ssh_public_key`, `sign_ssh_payload`, `sign_git_sshsig`, `verify_git_sshsig`, `render_allowed_signers`, `render_git_ssh_signing_config`, `SshAgentEndpoint`, `SshAgentServerHandle`, `default_ssh_agent_endpoint`) and MUST continue rejecting SHA-1 `ssh-rsa`!
2. **`rand_core 0.10.1` RNG migration (`crates/basepass-ssh/tests/ssh_agent_integration.rs` & `crates/basepass-app/tests/e2e_desktop_rune.rs`):**
   - `ssh-key 0.7.1` depends on `rand_core 0.10.1`, which removed `rand_core::OsRng`.
   - Use **`getrandom::SysRng`** (requires `getrandom = { version = "0.4.4", features = ["sys_rng"] }` in `[dev-dependencies]`):
     - For `PrivateKey::random(&mut rng, ...)` (takes `CryptoRng`): pass **`&mut ssh_key::rand_core::UnwrapErr(getrandom::SysRng)`**.
     - For `PrivateKey::encrypt(&mut rng, passphrase)` (takes `TryCryptoRng`): pass **`&mut getrandom::SysRng`**.
   - `W6-DEPS` applies this exact update to `crates/basepass-ssh/tests/ssh_agent_integration.rs` and `crates/basepass-app/tests/e2e_desktop_rune.rs` (lines using `basepass_ssh::ssh_key::rand_core::OsRng`) and requests `getrandom = { version = "0.4.4", features = ["sys_rng"] }` in `crates/basepass-app/Cargo.toml` `[dev-dependencies]` from the Integrator!
3. **`ssh-agent-lib 0.7.0-rc.0` compatibility (`crates/basepass-ssh/src/agent.rs`):**
   - `Session`, `Identity`, `SignRequest`, `PublicCredential`, `proto::signature::{RSA_SHA2_256, RSA_SHA2_512}`, and `AgentError` remain source-compatible with `ssh-key 0.7` and `signature 3`. Verify trait bounds & `ssh_key::PublicKey` / `KeyData` conversions cleanly.

#### 6.3.2 Documented Ignores for Unfixable Upstream Advisories (`deny.toml` & `.cargo/audit.toml`)

The remaining 3 advisories originate **exclusively** inside `BaseDatum/privatebase@f51b6f8f` (`encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` + `zvariant 4.2.0`) and CANNOT be fixed without an upstream Private Base release:

| Advisory ID | Crate & Version | Upstream Patched | Root Cause Chain | Risk & Mitigation | Removal Trigger |
|---|---|---|---|---|---|
| **`RUSTSEC-2026-0740`** | `zbus 4.4.0` | `^5.19.2` / `>= 6.10.0` | `basepass-store`/`basepass-ffi`/`basepass-platform` -> `encrypted-sqlite` (`privatebase@f51b6f8f`) -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` | Linux D-Bus peer DoS only; local session bus (`org.freedesktop.secrets`) is same-UID local only; no remote network surface; macOS/Windows/iOS/Android/wasm32 unaffected | Remove when `BaseDatum/privatebase` bumps `secret-service`/`keyring` to `zbus >= 5.19.2` (or `oo7`) |
| **`RUSTSEC-2026-0724`** | `zbus 4.4.0` | `^5.19.1` / `>= 6.9.0` | Same `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` chain | Unknown D-Bus header field disconnects client; fail-closed on Linux local session bus only; no secret disclosure | Same upstream Private Base bump |
| **`RUSTSEC-2026-0741`** | `zvariant 4.2.0` | `>= 5.15.2` | Same `encrypted-sqlite` -> `keyring 3.6.3` -> `secret-service 4.0.0` -> `zbus 4.4.0` -> `zvariant 4.2.0` chain | Untrusted GVariant `Value` memory/panic DoS; BasePass only talks to the user's local session `org.freedesktop.secrets` daemon on Linux | Same upstream Private Base bump (`zvariant >= 5.15.2`) |

- **`deny.toml` (`cargo-deny` v2 config):**
  - Keep `version = 2`, strict license allowlist, git source allowlist (`BaseDatum/privatebase`, `anomalyco/rune`).
  - Add `[advisories].ignore` using `cargo-deny` v2 structured entries `{ id = "RUSTSEC-2026-0740", reason = "..." }`, `{ id = "RUSTSEC-2026-0724", reason = "..." }`, `{ id = "RUSTSEC-2026-0741", reason = "..." }` (NO ignores for `RUSTSEC-2026-0387` or `RUSTSEC-2023-0071` — those MUST be gone!).
  - Review `[bans]` so `cargo deny check bans` passes cleanly on the workspace (documenting any unavoidable Private Base duplicate versions in `[bans].skip` with comments if needed).
- **`.cargo/audit.toml` (`cargo-audit 0.22.1` config):**
  ```toml
  # SPDX-FileCopyrightText: 2026 BaseDatum
  # SPDX-License-Identifier: Apache-2.0 OR MIT

  [advisories]
  ignore = [
      # Transitive via BaseDatum/privatebase@f51b6f8f -> encrypted-sqlite -> keyring 3.6.3 -> secret-service 4.0.0 -> zbus 4.4.0 (Linux local D-Bus only).
      "RUSTSEC-2026-0740",
      "RUSTSEC-2026-0724",
      # Transitive via same chain -> zvariant 4.2.0 (Linux local D-Bus only).
      "RUSTSEC-2026-0741",
  ]
  ```

---

### Seam W6-S4 — Apple AutoFill 30 MiB Peak RSS Harness & Rune Launch Tests (`W6-APPLE-PERF`, BP-32 & BP-42, Rune Lane)

Owned exclusively by `W6-APPLE-PERF`: `crates/basepass-ffi/Cargo.toml`, `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`, `crates/basepass-app/src/bin/basepass-ios-sim.rs`, `crates/basepass-app/tests/apple_rune_launch.rs`, `platforms/apple/project.yml`, `platforms/apple/Scripts/{phys_footprint.py,measure-autofill-rss.sh,test-rune-launch.sh}`, `platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`, `platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift`.

#### 6.4.1 AutoFill/Passkey Extension 30 MiB Peak RSS Simulator Harness (`BP-32`)

Modeled directly on Private Base's proven `scripts/mobile/{measure-ios-extension-ram.sh,phys_footprint.py}`:

1. **Hard Budget Constant:** `pub const AUTOFILL_MEMORY_BUDGET_BYTES: u64 = 31_457_280;` (**30 MiB**). Both `ri_lifetime_max_phys_footprint` (Apple's exact Jetsam OOM accounting metric) AND `ri_resident_size` MUST stay strictly `<= 31_457_280` bytes across the full AutoFill + Passkey lifecycle!
   - **Exact verified `basepass-ffi` Rust APIs consumed by `basepass-autofill-rss-bench` (read-only from `crates/basepass-ffi/src/{vault,types}.rs`):**
     ```rust
     FfiVaultHandle::open_mobile(db_path: String, vault_name: String) -> Result<Arc<Self>, FfiError>;
     FfiVaultHandle::configure_master_password_mobile(&self, password: String) -> Result<(), FfiError>;
     FfiVaultHandle::unlock_with_password(&self, password: String) -> Result<(), FfiError>;
     FfiVaultHandle::lookup_for_uri(&self, uri: String) -> Result<Vec<FfiCredentialMatch>, FfiError>;
     FfiVaultHandle::reveal_credential(&self, item_id: String, now_unix_secs: u64) -> Result<FfiCredentialSecret, FfiError>;
     FfiVaultHandle::generate_totp(&self, item_id: String, now_unix_secs: u64) -> Result<FfiTotpCode, FfiError>;
     FfiVaultHandle::passkey_make_credential_with_client_data_hash(&self, req: FfiPasskeyCreateWithHashRequest, now_ms: i64) -> Result<FfiPasskeyCreateResponse, FfiError>;
     FfiVaultHandle::passkey_get_assertion_with_client_data_hash(&self, req: FfiPasskeyAssertionWithHashRequest, now_ms: i64) -> Result<FfiPasskeyAssertionResponse, FfiError>;
     FfiVaultHandle::lock(&self) -> Result<(), FfiError>;
     FfiVaultHandle::close(&self);
     ```
2. **`crates/basepass-ffi/Cargo.toml` + `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`:**
   - Add opt-in feature `rss-bench = []` and `[[bin]] name = "basepass-autofill-rss-bench" path = "src/bin/basepass-autofill-rss-bench.rs" doc = false required-features = ["rss-bench"]` (zero new crate dependencies; strictly Rune-free & `mcp`-free; `#![forbid(unsafe_code)]`).
   - CLI interface (exact flags):
     ```text
     basepass-autofill-rss-bench --db <path> --scenario <seed|autofill> [--hold-file <path>] [--items <N>]
     ```
   - `seed` scenario: opens vault via `FfiVaultHandle::open_mobile`, configures `19 MiB` mobile Argon2id master password via `configure_master_password_mobile`, seeds realistic autofill credentials (`--items`, default `250`, including logins with TOTP + PQ `ML-DSA-65` and classical `ES256` passkeys via `passkey_make_credential_with_client_data_hash`), calls `lock()`, `close()`.
   - `autofill` scenario (the exact `.appex` hot path): opens seeded vault via `FfiVaultHandle::open_mobile`, unlocks via `unlock_with_password` (`19 MiB` Argon2id), executes `lookup_for_uri`, `reveal_credential`, `generate_totp`, `passkey_make_credential_with_client_data_hash` (COSE `-49` `ML-DSA-65` AND COSE `-7` `ES256`), `passkey_get_assertion_with_client_data_hash` (both PQ `ML-DSA-65` and `ES256`), calls `lock()` and `close()`.
   - Prints exactly one sentinel line to stdout:
     ```text
     BASEPASS_RSS_READY pid=<pid> scenario=<seed|autofill> matched=<count> pq_alg=-49 classical_alg=-7
     ```
     Then waits until `--hold-file` is removed (or 15 s safety timeout) so the host script can sample Mach `proc_pid_rusage(RUSAGE_INFO_V4)`. Never prints passwords, TOTP codes, or keys!
3. **`platforms/apple/Scripts/phys_footprint.py` & `platforms/apple/Scripts/measure-autofill-rss.sh`:**
   - `phys_footprint.py`: calls macOS `libSystem.B.dylib` `proc_pid_rusage(pid, RUSAGE_INFO_V4=4, ...)` via `ctypes` and prints JSON `{"pid": ..., "phys_footprint_bytes": ..., "lifetime_max_phys_footprint_bytes": ..., "resident_size_bytes": ...}`.
   - `measure-autofill-rss.sh`:
     - CLI: `--profile <release-small|release|debug>` (default `release-small`), `--budget-bytes <int>` (default `31457280`), `--out <json-path>` (default `target/apple/autofill-rss-report.json`).
     - Builds `basepass-autofill-rss-bench` for `aarch64-apple-ios-sim` with `CARGO_BUILD_JOBS=4`, ad-hoc signs with `codesign --force --sign -`, boots/reuses an available iOS Simulator via `xcrun simctl`, spawns `xcrun simctl spawn <udid> <bin> ...` for `seed` and `autofill`, samples peak `lifetime_max_phys_footprint_bytes` and `resident_size_bytes` via `phys_footprint.py`, writes `target/apple/autofill-rss-report.json`, prints a concise human table, and **exits non-zero** if `autofill` peak exceeds `budget-bytes`.
4. **`platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`:**
   - XCTest in `BasePassUnitTests` measuring in-process `task_vm_info.phys_footprint` (`TASK_VM_INFO` via `Darwin.Mach`) before, during, and after `CredentialProviderEngine` password + TOTP + pre-hashed PQ (`-49`) & classical (`-7`) passkey fill ceremonies using `LiveFfiVaultClient` on an ephemeral simulator temp vault, asserting `peakPhysFootprint <= 31_457_280` bytes (30 MiB) and verifying memory drops cleanly after `lock()`/`shutdown()`.

#### 6.4.2 Rune App Launch Tests on macOS and iOS Simulator (`BP-42`, Rune Lane)

1. **`crates/basepass-app/src/bin/basepass-ios-sim.rs` (`#![forbid(unsafe_code)]`):**
   - Standalone iOS Simulator launch binary built directly on `rune::App::run` (`anomalyco/rune@9f5126a:IOS.md` Standalone model — **zero `unsafe`**, **zero `#[unsafe(no_mangle)]`**, keeps `rune` strictly inside `basepass-app`!).
   - Boots `basepass_app::build_app(AppState::from_scene("responsive-phone-list"))` (or `BASEPASS_LAUNCH_SCENE` env var, default `"responsive-phone-list"`) using `rune::run` / `App::run` with `strict_keys(true)` so launching on iOS Simulator renders the real Rune Faience mobile UI!
   - Requests from Integrator in `crates/basepass-app/Cargo.toml`:
     - Move desktop-only crates (`basepass-ssh`, `basepass-ipc`, `basepass-platform` `ipc`/`fido2`, `basepass-import`, `basepass-watchtower`) behind `[target.'cfg(not(any(target_os = "ios", target_os = "android")))'.dependencies]` (OR keep `basepass-ios-sim` behind a clean target-gated module/feature `ios-sim` that renders the Rune mobile shell without desktop-only IPC/SSH symbols). *Exact ruling: to keep desktop code churn near zero, `W6-APPLE-PERF` designs `basepass-ios-sim.rs` cleanly using `basepass_theme` + `rune` + `rune_kit_core` (plus `basepass_app::responsive_state` / `views` if target-gated, OR a lightweight `#![forbid(unsafe_code)]` `ios-sim` feature in `crates/basepass-app/Cargo.toml` that builds ONLY the iOS-compatible Rune UI shell on `aarch64-apple-ios-sim` without compiling `basepass-ssh`/`interprocess`/`arboard`!).*
     - **Verified exact `basepass-app/Cargo.toml` glue requested from Integrator:**
       ```toml
       [[bin]]
       name = "basepass-ios-sim"
       path = "src/bin/basepass-ios-sim.rs"
       required-features = ["ios-sim"]

       [features]
       ios-sim = []
       ```
       With `[target.'cfg(not(target_os = "ios"))'.dependencies]` scoping `basepass-ipc`, `basepass-ssh`, `basepass-platform`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-store`, and `#[cfg(not(target_os = "ios"))]` gating desktop-only modules in `basepass-app/src/lib.rs` (or `basepass-ios-sim.rs` directly importing `basepass_theme`, `rune`, `rune_kit_core`, `basepass_core` with zero desktop-only deps when `target_os = "ios"`!). Specify the exact minimal `#[cfg]` lines in `lane-reports/W6-APPLE-PERF.md` §4!
2. **`crates/basepass-app/tests/apple_rune_launch.rs` (`#![forbid(unsafe_code)]`, macOS Rune launch test):**
   - Integration test compiled and run on macOS (`#[cfg(target_os = "macos")]` for live process spawn + cross-platform headless launch verification):
     - Verifies the compiled `basepass-app` binary launches cleanly on macOS with `--list-scenes` (verifying exit 0 and all Wave 4 + Wave 6 compact scenes listed), `--scene workspace-dark --size 1180x740 --tree ...`, and `--scene responsive-phone-list --size 390x844 --tree ...` with exit code `0`, 0 panics, 0 key warnings, and non-empty tree output.
     - Verifies a headless `Runtime` launch at macOS desktop (`1180x740`) and iOS Simulator iPhone (`390x844` with iPhone safe area `[59.0, 0.0, 34.0, 0.0]`) settles in `< 20` frames with 0 overflows, 0 key warnings, `!rt.animating()`, and `poll() == false` at rest.
3. **`platforms/apple/Scripts/test-rune-launch.sh`:**
   - CLI: `--macos`, `--ios-sim`, or both.
   - `--macos`: builds `basepass-app` (with `--features tooling` on macOS), runs `cargo test -p basepass-app --test apple_rune_launch`, and verifies `basepass-app` launches cleanly on macOS (`--list-scenes`, `--scene workspace-dark --tree`, `--scene responsive-phone-list --tree`).
   - `--ios-sim`: builds `basepass-ios-sim` for `aarch64-apple-ios-sim` (`--features ios-sim`), assembles a valid Simulator `.app` bundle (`target/apple/BasePassRuneSim.app`) containing `Info.plist` with `CFBundleIdentifier = io.basepass.rune.sim`, `UIApplicationSceneManifest` -> `UISceneDelegateClassName = RuneIosSceneDelegate`, `CADisableMinimumFrameDurationOnPhone = true`, ad-hoc signs it, boots/reuses an iOS Simulator via `xcrun simctl`, runs `xcrun simctl install` + `xcrun simctl launch --terminate-running-process <udid> io.basepass.rune.sim`, verifies the launched PID stays alive (`kill -0` / `simctl spawn ...` / no crash report in `~/Library/Logs/DiagnosticReports/`), captures a simulator screenshot (`xcrun simctl io <udid> screenshot target/apple/rune-ios-sim-launch.png`), and terminates cleanly via `xcrun simctl terminate`!
4. **`platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift` + `platforms/apple/project.yml`:**
   - Adds `BasePassRuneLaunchUITests` covering iOS Simulator and macOS `XCUIApplication().launch()` smoke test (asserting `app.wait(for: .runningForeground, timeout: 15)`, non-zero window frame, and presence of lock/vault accessibility root).
   - Updates `platforms/apple/project.yml` to register `AutoFillMemoryBudgetTests.swift` and `BasePassRuneLaunchUITests.swift`, and fixes the Wave 5 `W5-SEAM-REVIEW §2.3` `TEST_HOST` multiplatform setting (`TEST_HOST[sdk=iphonesimulator*]` / `TEST_HOST[sdk=iphoneos*]` vs macOS) so `BasePassUnitTests` builds cleanly for both iOS Simulator and macOS.

---

### Seam W6-S5 — Linux Native Packaging & Native-Messaging Manifests (`W6-LINUX`, BP-35 / T28)

Owned exclusively by `W6-LINUX`: `platforms/linux/**`. Build scripts & manifests ONLY — **zero publishing, zero PPA/COPR/Flathub upload, zero GPG release signing keys**.

Canonical identifiers (frozen across all Linux artifacts):
- **Reverse-DNS App ID:** `io.basepass.BasePass`
- **Binaries packaged:** `basepass-app` (GUI), `bp` & `basepass` (CLI from `basepass-cli`), `basepass-native-host` (WebExtension native-messaging host)
- **Icons source (read-only!):** `assets/brand/out/linux/hicolor/{16x16,22x22,24x24,32x32,48x48,64x64,128x128,256x256,512x512}/apps/basepass.png`, `scalable/apps/basepass.svg`, `symbolic/apps/basepass-symbolic.svg`
- **Native-messaging host name:** `io.basepass.native_host` (`io.basepass.native_host.json`), `"type": "stdio"`, Chrome extension placeholder origin `"chrome-extension://bapebapebapebapebapebapebapebape/"` (overridable via `--chrome-ext-id`), Firefox extension ID `"basepass@basepass.app"` (matching `crates/basepass-native-host/src/manifest.rs`!).

Required directory layout under `platforms/linux/`:
1. **`desktop/io.basepass.BasePass.desktop`:** Valid freedesktop Desktop Entry v1.5 (`Type=Application`, `Name=BasePass`, `Exec=basepass-app %u`, `Icon=io.basepass.BasePass`, `Categories=Utility;Security;`, `StartupWMClass=basepass-app`, `MimeType=x-scheme-handler/basepass;`, `SingleMainWindow=true`, `PrefersNonDefaultGPU=false`).
2. **`desktop/io.basepass.BasePass.metainfo.xml`:** Valid AppStream `desktop-application` metainfo XML (`id=io.basepass.BasePass`, `metadata_license=CC0-1.0`, `project_license=Apache-2.0 OR MIT`, `launchable type="desktop-id"`, `provides` binaries, `content_rating type="oars-1.1"`, `<recommends><control>keyboard</control><control>pointing</control><control>touch</control></recommends>`, `<requires><display_length compare="ge">360</display_length></requires>`).
3. **`udev/70-basepass-fido2.rules`:** Standard `TAG+="uaccess"` udev rule template/documentation for USB FIDO2 CTAP2 security keys (`SUBSYSTEM=="hidraw"`).
4. **`native-messaging/`:**
   - `chromium/io.basepass.native_host.json.in` (`@BINARY_PATH@`, `@CHROME_EXT_ID@` template with `"allowed_origins": ["chrome-extension://@CHROME_EXT_ID@/"]`)
   - `firefox/io.basepass.native_host.json.in` (`@BINARY_PATH@` template with `"allowed_extensions": ["basepass@basepass.app"]`)
   - `install-native-messaging.sh`: POSIX/bash installer supporting `--system` (or `--destdir <root>` for packaging!), `--user`, `--binary-path <path>`, `--chrome-ext-id <id>`, installing into:
     - System paths: `/etc/opt/chrome/native-messaging-hosts/`, `/etc/chromium/native-messaging-hosts/`, `/etc/opt/edge/native-messaging-hosts/`, `/etc/BraveSoftware/Brave-Browser/native-messaging-hosts/`, `/usr/lib/mozilla/native-messaging-hosts/` (plus `/usr/lib64/mozilla/native-messaging-hosts/` when `--libdir lib64` for RPM!).
     - User paths: `$HOME/.config/{google-chrome,chromium,microsoft-edge,BraveSoftware/Brave-Browser}/NativeMessagingHosts/` and `$HOME/.mozilla/native-messaging-hosts/`.
5. **`deb/`:**
   - `control.in` (`Package: basepass`, `Version: @VERSION@`, `Architecture: @ARCH@` (`amd64`/`arm64`), `Section: utils`, `Priority: optional`, `Depends: libc6, libdbus-1-3, libudev1, libxkbcommon0, libwayland-client0 | libx11-6`, `Recommends: gnome-keyring | kwallet6`, `Homepage: https://basepass.app`)
   - `postinst`, `prerm` (updating icon cache & desktop database cleanly; zero network calls)
   - `build-deb.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`): stages `DEBIAN/` + `/usr/bin/{basepass-app,bp,basepass,basepass-native-host}` + desktop/metainfo/hicolor icons + native-messaging manifests, runs `dpkg-deb --root-owner-group --build`. No upload/signing.
6. **`rpm/`:**
   - `basepass.spec.in` (clean RPM spec installing binaries, icons, desktop/metainfo, udev rule, and system native-messaging manifests including `%{_libdir}/mozilla/native-messaging-hosts/io.basepass.native_host.json`)
   - `build-rpm.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`): populates `rpmbuild` tree and builds unsigned `.rpm`. No upload/signing.
7. **`appimage/`:**
   - `AppRun` (sets `PATH` for bundled `bp`/`basepass`/`basepass-native-host`, launches `basepass-app "$@"`)
   - `build-appimage.sh` (`--version`, `--arch`, `--bin-dir`, `--out-dir`): assembles `BasePass.AppDir` with `.desktop`, `io.basepass.BasePass.svg`, `AppRun`, icons, metainfo, and invokes `appimagetool --no-appstream` (or validates AppStream first). No upload/signing.
8. **`flatpak/`:**
   - `io.basepass.BasePass.yml`: Flatpak manifest (`runtime: org.freedesktop.Platform`, `runtime-version: '24.08'`, `sdk: org.freedesktop.Sdk`, `sdk-extensions: [org.freedesktop.Sdk.Extension.rust-stable]`, `command: basepass-app`, minimal sandbox `finish-args`: `--share=ipc`, `--share=network`, `--socket=fallback-x11`, `--socket=wayland`, `--device=dri`, `--talk-name=org.freedesktop.secrets`, `--talk-name=org.freedesktop.portal.Desktop`, **ZERO `--filesystem=host`**, **ZERO `--device=all`**!). Includes clear note on Flatpak native-messaging via `org.freedesktop.portal.WebExtensions`.
   - `build-flatpak.sh` (`--out-dir`, `--repo-dir`): invokes `flatpak-builder` to build a local unsigned `.flatpak` bundle. No Flathub publishing.
9. **`tests/validate-manifests.sh` & `README.md`:**
   - `validate-manifests.sh`: runs on BOTH macOS (Machine `333` Integrator Gate!) and Linux CI! Validates:
     - All `.sh` scripts pass `bash -n`.
     - `io.basepass.BasePass.desktop` has valid `[Desktop Entry]` keys (plus `desktop-file-validate` if installed).
     - `io.basepass.BasePass.metainfo.xml` is well-formed XML via `xmllint --noout` or `python3 xml.etree.ElementTree` (plus `appstreamcli validate` if installed).
     - Both native-messaging JSON templates render to valid JSON via `python3 -m json.tool` with exact `"name": "io.basepass.native_host"`, `"type": "stdio"`, and matching Chrome/Firefox extension IDs.
     - `io.basepass.BasePass.yml` parses cleanly via Python/YAML and asserts NO `--filesystem=host` or `--device=all` sandbox escape!
     - `control.in` and `basepass.spec.in` contain required packaging fields and zero `orchidb` references.
     - Zero publishing/upload commands (`dput`, `copr-cli`, `gh release upload`, `flatpak remote-add --if-not-exists flathub` push).

---

### Seam W6-S6 — Compact Phone Layouts & Accessibility Pass (`W6-PHONE-UI`, Rune Lane)

Owned exclusively by `W6-PHONE-UI`: `crates/basepass-app/src/responsive_state.rs`, `crates/basepass-app/src/views/{workspace.rs,responsive.rs,sidebar.rs,lock_screen.rs,audit.rs,watchtower.rs,shared_vaults.rs,import_export.rs,passkeys.rs,sends.rs,requests.rs,seats.rs}`, `crates/basepass-app/tests/responsive_headless.rs`.

**MANDATORY:** Read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` before writing a single line!

#### 6.6.1 Exact Gaps Closed Across All Compact Phone Views (`< 640 pt`)

1. **Compact Phone Layout & Inspector Reachability for ALL 8 Non-List Feature Views (`responsive.rs`, `workspace.rs`, and all 8 view files):**
   - Currently `responsive.rs:206-214` embeds the raw desktop `main_pane` with no way to push `MobilePane::Detail` to see `detail_el` (`inspector_view`), leaving `ImportExport`'s Export Vault form (`SEC-10`), Watchtower finding inspector, Shared Vaults RBAC/rotation inspector, Passkeys PQ/classical details, Sends bearer URL/QR inspector, Requests submission inbox, Agent Seats scope/receipt inspector, and Audit Trail inspector completely unreachable on `< 640 pt` phones!
   - **Frozen contract solution:**
     - **Exact frozen Rust view signatures (`W6-PHONE-UI`):**
       ```rust
       // Preserved desktop signatures (100% unchanged for LayoutClass::Expanded):
       pub fn sidebar::view(unlocked: &ZeroizingVaultState, k: &Kit) -> El;
       pub fn audit::view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn watchtower::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn shared_vaults::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn import_export::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn passkeys::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn sends::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn requests::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn seats::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;

       // New Wave 6 compact (< 640 pt) phone & touch-drawer entrypoints called by workspace::view:
       pub fn sidebar::compact_view(unlocked: &ZeroizingVaultState, k: &Kit) -> El;
       pub fn audit::compact_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn watchtower::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn shared_vaults::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn import_export::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn passkeys::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El;
       pub fn sends::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn requests::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       pub fn seats::compact_main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El;
       ```
     - **Compact phone behavior per view:**
       - **`audit::compact_view`:** Replaces the 4-column desktop `Table` (whose `72 + 110 + 88 + 120 = 390 pt` minimum widths overflow `390x844` phones!) with a vertical scrollable card list (`.min_h(0.0)` above `.scroll(...)`, zero horizontal overflow at `390 pt` AND `320 pt`!) where each audit event card has a `>= 44 pt` row target, WCAG 1.4.1 icon+text status badge, and pushes `MobilePane::Detail` (plus a header `"Inspector"` button) to show `audit::inspector_view`.
       - **`watchtower`**, **`shared_vaults`**, **`import_export`**, **`passkeys`**, **`sends`**, **`requests`**, **`seats`:** In Compact phone mode (`< 640 pt`), stack wide multi-column header/filter rows vertically (`.min_w(0.0)`, `.truncate().shrink()` on long titles/IDs), ensure every interactive card/button/chip is `>= 44 pt` (`MOBILE_TOUCH_TARGET_PT`), and wire BOTH item/card tap AND a clear top-bar/section `"Inspector"` / `"Export Vault"` / `"Details"` button (`key: "responsive/open-inspector-btn"`) that calls `s.responsive.open_detail()` AND `tx.announce("Opened <section> details", LiveRegion::Polite)`.
     - **Context-aware `MobilePane::Detail` topbar (`responsive.rs`):** When `!is_item_list_nav(unlocked.nav)` on `MobilePane::Detail`, omit the item-specific `responsive/actions-btn` (`...` Copy/Favorite/Trash sheet button) so non-item inspectors never show irrelevant login actions.
2. **Wave 4 Integration §7 Visual Polish Carry-Forwards:**
   - **`sidebar.rs` (`W4-INTEGRATION §7 #25`):** Add `pub fn compact_view(unlocked: &ZeroizingVaultState, k: &Kit) -> El` (used inside phone/tablet `Drawer`) that omits `.show_shortcut()` (`⌘L` desktop shortcut hint) and uses `>= 44 pt` touch row height for every nav row. Desktop `sidebar::view` retains `.show_shortcut()`.
   - **`lock_screen.rs` (`W4-APP-RESPONSIVE §8.2`):** Add `.min_w(0.0)` and `.truncate().shrink()` on `lock/vault-meta` row children so `320x568` narrow phone viewports render with **0 horizontal overflow**.
   - **`responsive.rs` (`W4-INTEGRATION §7 #26`):** On Medium tablet split (`820x1180`), give the detail header title `.min_w(0.0).grow(1.0)` and wrap/compact trailing action chips so item titles are not aggressively truncated to a few characters.
3. **Accessibility Pass (WCAG 2.1 AA / Mobile Touch & Screen-Reader Discipline):**
   - Every interactive element in Compact/Medium views (`responsive.rs`, `sidebar.rs`, `lock_screen.rs`, and all 8 compact feature views) enforces `>= 44.0 pt` (`MOBILE_TOUCH_TARGET_PT`) hit target height/width.
   - Every button, tab, row, filter chip, and modal trigger carries explicit `.label(...)`, `.role(...)` / widget semantics, `.focusable(true)`, `.press_on_return(true)`, and `.a11y_selected(...)` where stateful.
   - Dynamic pane/tab/drawer/sheet transitions call `tx.announce(..., LiveRegion::Polite)` (verified Rune `9f5126a` API: `Tx::announce(&mut self, text: impl Into<String>, how: LiveRegion)`).
   - Live status banners (toast, empty states, audit/watchtower status) set `.live_region(LiveRegion::Polite)` and pair icon + text (WCAG 1.4.1 — never color alone).
   - **Dynamic Type / `2.0x` System Text Scale Reflow:** Every compact phone scene (`390x844`) MUST render cleanly under `rt.set_system_text_scale(2.0)` (verified Rune `9f5126a` API) with **0 overflows**, **0 key warnings**, and `!rt.animating()` at rest!

#### 6.6.2 New Frozen Named Headless Scenes (`responsive_state.rs`)

Add **4 new deterministic compact phone scenes** to `RESPONSIVE_SCENES` in `crates/basepass-app/src/responsive_state.rs` (preserving the 4 existing Wave 4 scenes at indices `0..4` so existing tests keep passing; Integrator appends these 4 entries to `state::SCENES` in `crates/basepass-app/src/state.rs`):

| Scene Name | Target `--size` | `NavSection` & Initial State |
|---|---|---|
| `responsive-phone-watchtower` | `390x844` | `NavSection::Watchtower`, `MobilePane::List`, `MobileTab::Watchtower` |
| `responsive-phone-import-export` | `390x844` | `NavSection::ImportExport`, `MobilePane::List`, `MobileTab::Security` (verifies `"Export Vault"` inspector push -> `MobilePane::Detail`) |
| `responsive-phone-audit` | `390x844` | `NavSection::AuditTrail`, `MobilePane::List`, `MobileTab::Security` (verifies compact card list replaces 4-col desktop table with 0 overflow!) |
| `responsive-phone-passkeys` | `390x844` | `NavSection::Passkeys`, `MobilePane::List`, `MobileTab::Security` (verifies PQ `ML-DSA-65` + Classical passkey cards + inspector push) |

#### 6.6.3 Expanded Headless Verification (`crates/basepass-app/tests/responsive_headless.rs`)

Keep all existing Wave 4 assertions intact (never weaken a single assertion!) and add tests covering:
- All **8** `RESPONSIVE_SCENES` across Dark, Light, and Increased Contrast at `390x844` / `820x1180` AND `1180x740`.
- All **8** non-list `NavSection`s (`Watchtower`, `SharedVaults`, `ImportExport`, `Passkeys`, `Sends`, `Requests`, `AgentSeats`, `AuditTrail`) on `390x844` (with iPhone safe area `[47.0, 0.0, 34.0, 0.0]`) AND `320x568` phone floor: assert 0 overflows, 0 key warnings, pushing `MobilePane::Detail` renders the section's `inspector_view` (including Export Vault in `ImportExport`!), and popping back returns to `MobilePane::List`.
- `lock_screen` at `320x568` narrow phone width: 0 overflows on `lock/vault-meta`.
- `sidebar::compact_view` inside phone `Drawer`: 0 `⌘L` shortcut labels painted and every nav row `>= 44 pt` tall.
- **`2.0x` System Text Scale Accessibility Test:** Set `rt.set_system_text_scale(2.0)` on phone list, detail, watchtower, import-export, audit, and lock screen at `390x844`, settle, assert `assert_clean_frame` (0 overflows, 0 key warnings), `!rt.animating()`, and `poll() == false` at rest.

---

## 7. Acyclic Crate Dependency DAG (Wave 6 Additions)

- **`basepass-ssh`** *(updated by `W6-DEPS`)* -> upgrades `ssh-key` (`0.7.1`), `ssh-agent-lib` (`0.7.0-rc.0`), `rsa` (`0.10.0`), `sha2` (`0.11.3`), dev-dep `getrandom` (`0.4.4`, `sys_rng`). Removes `crypto-bigint 0.5.5` and `rsa 0.9.10` from the entire workspace DAG! Remains `#![forbid(unsafe_code)]` and 100% Rune-free.
- **`basepass-ffi`** *(updated by `W6-APPLE-PERF`)* -> adds opt-in feature `rss-bench` + binary `basepass-autofill-rss-bench` with **zero new crate dependencies**. Remains 100% free of `rune`, `rmcp`, `basepass-ipc`, `basepass-ssh`, `basepass-win-plugin`, and all desktop crates.
- **`basepass-app`** *(updated by `W6-APPLE-PERF`, `W6-PHONE-UI`, `W6-DEPS`, Integrator)* -> adds dev-dep `getrandom` (`0.4.4`, `sys_rng`), optional `ios-sim` feature + `basepass-ios-sim` binary (`#![forbid(unsafe_code)]`), and compact phone layouts. `basepass-app` and `basepass-theme` remain the **only** crates depending on `rune` / `rune-kit-core` / `rune-headless`.
- **`fuzz/` (`basepass-fuzz`)** *(added by `W6-SECURITY`)* -> standalone excluded `[workspace]` depending downward on `basepass-core`, `basepass-import`, `basepass-ipc`, `basepass-native-host`, `basepass-wasm`, `basepass-win-plugin`, `link-core`, `ciborium`, `passkey-types`, `passkey-crypto`, `libfuzzer-sys`, `arbitrary`. **100% Rune-free**, never depended on by any workspace crate.
- **`platforms/linux/**` & `.github/workflows/**`** -> sit strictly above workspace binaries with zero reverse Rust crate edges.

---

## 8. Verified Third-Party Crate, Action & Tooling Versions

All versions and 40-char commit SHAs below were verified directly on `2026-12-30` against `~/.cargo/registry`, `Cargo.lock`, `index.crates.io`, `git ls-remote`, `BaseDatum/privatebase@f51b6f8f`, `anomalyco/rune@9f5126a`, or Machine `333` host tools. Use these **exact** versions and SHAs — never invent alternatives:

### 8.1 Rust Crates & Platform Dependencies

| Crate / Package | Exact Verified Version / Features | Verified Source | Consuming Lane(s) |
|---|---|---|---|
| `ssh-key` | `0.7.1` (`features = ["std", "encryption", "ed25519", "ecdsa", "p256", "p384", "p521", "rsa", "rand_core"]`) | `index.crates.io` (`0.7.1`) & `~/.cargo/registry/cache/ssh-key-0.7.0.crate` | `W6-DEPS` |
| `ssh-agent-lib` | `0.7.0-rc.0` | `index.crates.io` (depends on `ssh-key ^0.7`, `signature ^3`) | `W6-DEPS` |
| `rsa` | `0.10.0` (`default-features = false`, `features = ["std", "pkcs1v15"]`) | `Cargo.lock` & `~/.cargo/registry/cache/rsa-0.10.0.crate` | `W6-DEPS` |
| `sha2` | `0.11.3` | `index.crates.io` & `ssh-key 0.7.1` (`^0.11`) | `W6-DEPS` |
| `crypto-bigint` *(transitive)* | `0.7.12` (`>= 0.7.6`, resolves `RUSTSEC-2026-0387`) | `Cargo.lock` (`elliptic-curve 0.14.3` -> `crypto-bigint 0.7.12`) | `W6-DEPS` |
| `getrandom` *(dev-dep)* | `0.4.4` (`features = ["sys_rng"]`) | `~/.cargo/registry/cache/getrandom-0.4.4.crate` | `W6-DEPS`, Integrator |
| `libfuzzer-sys` | `0.4.13` | `index.crates.io` | `W6-SECURITY` |
| `arbitrary` | `1.4.2` (`features = ["derive"]`) | `~/.cargo/registry/cache/arbitrary-1.4.2.crate` | `W6-SECURITY` |
| `ciborium` | `0.2.2` | `Cargo.lock` | `W6-SECURITY` |
| `passkey-types` / `passkey-crypto` | `0.6.1` / `0.1.2` (`default-features = false, features = ["rust-crypto"]`) | Root `Cargo.toml` & `Cargo.lock` | `W6-SECURITY` |
| `rune` / `rune-kit-core` / `rune-headless` | `anomalyco/rune` `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"` | Root `Cargo.toml` | `W6-APPLE-PERF`, `W6-PHONE-UI`, Integrator |
| `BaseDatum/privatebase` *(all 11 crates)* | `rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c"` (`mcp` OFF by default) | Root `Cargo.toml` & `/Users/sky/Develop/BaseDatum/privatebase` | All lanes |
| `org.robolectric:robolectric` | `4.14.1` (JVM Android SDK 26..35 shadows) | Maven Central / Android AGP 9.0.1 + SDK 35 support | `W6-CI-MATRIX` |
| `cargo-ndk` *(CI tool)* | `4.1.2` | `privatebase@f51b6f8f:.github/workflows/mobile-cross.yml` & `index.crates.io` | `W6-CI-MATRIX` |
| `cargo-audit` *(CI & local tool)* | `0.22.1` | Machine `333` (`cargo-audit --version`) | `W6-CI-MATRIX`, `W6-DEPS`, Integrator |
| `@playwright/test` | `^1.52.0` (`e2e/web/package.json`) | `e2e/web/package.json` | `W6-CI-MATRIX` |

### 8.2 Verified 40-Character GitHub Action Commit SHAs (`W6-CI-MATRIX`)

Verified directly via `git ls-remote` on `2026-12-30` (every single SHA is exactly 40 lowercase hex characters):

| Action | Exact Verified 40-Char Commit SHA | Tag / Branch |
|---|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | `v4` |
| `actions/setup-node` | `49933ea5288caeca8642d1e84afbd3f7d6820020` | `v4` |
| `actions/setup-java` | `cf277c60eb25467037889841efdb72551f06f6c3` | `v4` |
| `actions/cache` | `0057852bfaa89a56745cba8c7296529d2fc39830` | `v4` |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4` |
| `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | `v4` |
| `dtolnay/rust-toolchain` | `e3de266d830a87de7ef0d2a8fd0427848d6e58f1` | `stable` |
| `Swatinem/rust-cache` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | `v2` |
| `reactivecircus/android-emulator-runner` | `a421e43855164a8197daf9d8d40fe71c6996bb0d` | `v2` |
| `taiki-e/install-action` | `fe39cc19c8f6b1bc171c48a13a5da942d7cdecbd` | `v2` |
| `EmbarkStudios/cargo-deny-action` | `bb119f768ea239e765aeaef5769558d4f21213aa` | `v2` |
| `gradle/actions` | `ed408507eac070d1f99cc633dbcf757c94c7933a` | `v4` |

---

## 9. Named Headless Rune Scenes (26 Existing + 4 New Wave 6 Compact Phone Scenes)

All **26 existing named scenes** in `crates/basepass-app/src/state.rs:2010` MUST remain 100% intact with zero regressions:

1. Wave 2 core (8): `lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`.
2. Wave 3 views (6): `views-totp`, `views-generator`, `views-attachments`, `views-sends`, `views-sends-qr`, `views-requests`.
3. Wave 3 desktop (4): `desktop-quick-access`, `desktop-security`, `desktop-ctap-prompt`, `desktop-ipc-approval`.
4. Wave 4 views (4): `views-watchtower`, `views-shared-vaults`, `views-import-export`, `views-passkeys`.
5. Wave 4 responsive (4): `responsive-phone-list` (`390x844`), `responsive-phone-detail` (`390x844`), `responsive-phone-drawer` (`390x844`), `responsive-tablet-split` (`820x1180`).
6. **Wave 6 new compact phone scenes (4, added by `W6-PHONE-UI` in `RESPONSIVE_SCENES` & wired into `state::SCENES` by Integrator — total 30 scenes):**
   - `responsive-phone-watchtower` (`390x844`)
   - `responsive-phone-import-export` (`390x844`)
   - `responsive-phone-audit` (`390x844`)
   - `responsive-phone-passkeys` (`390x844`)

Integrator visual & headless regression verification:
```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p basepass-app --test app_headless --test views_headless --test desktop_headless \
  --test w4_views_headless --test responsive_headless --test e2e_desktop_rune --test apple_rune_launch
```
Plus CLI `--scene` / `--tree` / `--snap` inspection on the 4 new Wave 6 phone scenes (`390x844`) and updated `responsive-phone-drawer` (`390x844`) & `responsive-tablet-split` (`820x1180`) using `--features tooling`!

---

## 10. Mandatory Lane Report Template (`lane-reports/W6-<LANE>.md`)

Every writer lane MUST finish by writing `lane-reports/W6-<LANE>.md` with these exact 8 sections:

1. **Summary & Owned Files Written** (exact file paths created/modified)
2. **Public API Exposed & Frozen Seam Compliance** (confirming every signature, SHA, path, and budget in Section 6)
3. **Dependency Asks (for Integrator)** (exact verified crate/tool versions, features, and target manifests — zero unverified versions!)
4. **Glue / Non-Owned File Requests (for Integrator)** (exact diffs needed in root `Cargo.toml`, `.gitignore`, `crates/basepass-app/Cargo.toml`, `crates/basepass-app/src/state.rs`)
5. **APIs & Tool Versions Verified vs Assumed** (honestly distinguishing verified local source/registry vs CI-only hosts)
6. **Tests & Harnesses Written** (exact test names, target platforms, and invariants asserted — noting which run on Machine `333` vs GitHub Actions CI)
7. **Post-Quantum** (mandatory: list all PQ/hybrid primitives exercised or preserved AND a "Still Classical" table listing every classical primitive touched and the external standard/OS-hardware reason)
8. **Open Questions / Risks**

---

## 11. Integrator Gate (Mandatory Before Commit & Push)

All Cargo commands MUST use `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, run strictly **one build at a time** (never parallel cargo builds, never whole-workspace `--release`), and never wait on `/tmp/theuth-build.lock`.

### A. Steps That MUST Run & Pass on Machine `333` (`aarch64-apple-darwin`)

1. **Manifest, Pin & Glue Wiring:**
   - Verify all 11 Private Base crates in root `Cargo.toml` stay pinned to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` with `mcp` OFF by default, and add `"fuzz"` to `[workspace].exclude`.
   - Update `.gitignore` with `fuzz/target/`, `fuzz/artifacts/`, `target/apple/` (keep minimal seed `fuzz/corpus/` tracked!).
   - Wire `crates/basepass-app/Cargo.toml` (`getrandom = { version = "0.4.4", features = ["sys_rng"] }` dev-dep; `ios-sim` feature + `basepass-ios-sim` bin + target-gating) and `crates/basepass-app/src/state.rs` (4 new Wave 6 `RESPONSIVE_SCENES` entries -> 30 total scenes).
2. **Dependency Audit & Advisory Verification (`W6-DEPS`):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -i crypto-bigint
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo tree -i rsa
   cargo audit
   ```
   - MUST verify `crypto-bigint 0.5.5` and `rsa 0.9.10` are **100% GONE** from `Cargo.lock`!
   - `cargo audit` MUST exit **`0`** (zero unignored vulnerabilities; only the 3 documented upstream `zbus`/`zvariant` ignores in `.cargo/audit.toml`).
3. **Full Workspace Build, Tests, Clippy & Formatting:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test --workspace --no-fail-fast < /dev/null
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-ssh
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-app --test responsive_headless --test e2e_desktop_rune --test apple_rune_launch
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-agent --features mcp --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
4. **Fuzz Package Compile Check (`W6-SECURITY`):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target/fuzz-check cargo check --manifest-path fuzz/Cargo.toml
   ```
   - Verify all 4 fuzz targets compile cleanly (`import_parsers`, `ipc_framing`, `cbor_authdata`, `share_link_decoding`) and `docs/threat-model.md` contains every BP-40 trust boundary + the findings table.
5. **WASM32 & iOS Cross-Checks + `basepass-ffi` Isolation:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios-sim
   ```
   - Verify `basepass-ffi` still has **zero** `rune`, `rmcp`, `basepass-ssh`, `basepass-ipc`, `basepass-win-plugin`, or desktop crates.
6. **Apple Peak RSS 30 MiB Gate & Rune macOS/iOS Simulator Launch (`W6-APPLE-PERF`):**
   ```bash
   bash platforms/apple/Scripts/build-xcframework.sh --profile debug
   xcodegen generate --spec platforms/apple/project.yml
   xcodebuild -project platforms/apple/BasePass.xcodeproj -scheme BasePassApp \
     -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO \
     -only-testing:BasePassUnitTests test
   bash platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small
   bash platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim
   ```
   - Record exact measured peak `phys_footprint` and `resident_size` (in bytes and MiB) against the `30 MiB` (`31_457_280` B) ceiling in `lane-reports/W6-INTEGRATION.md`!
7. **Linux Manifest Static Validation (`W6-LINUX`) & Workflow SHA Pin Validation (`W6-CI-MATRIX`):**
   ```bash
   bash platforms/linux/tests/validate-manifests.sh
   python3 -c 'import glob, re, sys
   bad = []
   for f in sorted(glob.glob(".github/workflows/*.yml")):
       for i, line in enumerate(open(f), 1):
           m = re.search(r"uses:\s*([^\s#]+)", line)
           if m and not re.search(r"@[0-9a-f]{40}$", m.group(1)):
               bad.append(f"{f}:{i}: {m.group(1)}")
   assert not bad, "Unpinned actions:\n" + "\n".join(bad)
   print("All GitHub Actions SHA-pinned OK")'
   ```
8. **Web & Extension Zero-Install Regression Suite:**
   ```bash
   node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts
   ```
9. **Static Hygiene Gate:** 0 `.unwrap()`/`.expect()` outside tests/fuzz, 0 `todo!()`/`unimplemented!()`, 0 `#[ignore]`, 0 `orchidb`, `#![forbid(unsafe_code)]` intact on all 14 pure-Rust crates (including `basepass-ios-sim.rs`), only public publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`.

### B. CI-Matrix-Only Steps (Run in GitHub Actions; Honestly Noted on Machine `333`)

- **Android Gradle + `cargo-ndk` + Robolectric + API 26/34 Emulators** -> runs in GitHub Actions `android` workflow (`NOT RUN (ENV)` locally on Machine `333` without Android NDK/`cargo-ndk`).
- **Windows 11 MSVC + `basepass-win-plugin` COM + Unsigned Dev MSIX (`MakeAppx.exe`)** -> runs in GitHub Actions `windows` workflow (`NOT RUN (ENV)` locally on macOS; cross-platform `cargo test -p basepass-win-plugin` runs locally!).
- **Linux `secret-service` / `gnome-keyring` / `fido2` + `dpkg-deb` / `rpmbuild` / `appimagetool` / `flatpak-builder`** -> runs in GitHub Actions `linux` workflow (`validate-manifests.sh` runs locally!).
- **`cargo-deny` (`EmbarkStudios/cargo-deny-action`)** -> runs in GitHub Actions `security` workflow (manual `deny.toml` TOML parse & license check runs locally if `cargo-deny` is not installed).
- **Real-Browser Playwright (`chromium-extension`, `firefox-portals`, `firefox-extension`, `webkit-portals`)** -> runs in GitHub Actions `web-e2e` workflow (`e2e/web/tests/*.test.ts` runs locally!).
- **Nightly `cargo fuzz run` libFuzzer execution** -> requires nightly Rust + `cargo-fuzz`; compile-check runs locally & in PR CI.

---

## 12. Resolved Decisions & Known Risks

1. **`ssh-agent-lib = "0.7.0-rc.0"` prerelease pin (`W6-DEPS`):** Necessary to eliminate `RUSTSEC-2023-0071` (`rsa 0.9.10`) and `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`) today while `ssh-agent-lib 0.7.0` final is pending. Zero security regression; trivial 1-line bump once `0.7.0` final publishes.
2. **Upstream `zbus 4.4.0` / `zvariant 4.2.0` advisories (`W6-DEPS`):** Cannot be patched via `[patch.crates-io]` because `zbus 4 -> 5` and `zvariant 4 -> 5` are major breaking upgrades inside `secret-service 4.0.0` pulled by `privatebase@f51b6f8f`. Documented cleanly in `deny.toml`, `.cargo/audit.toml`, `docs/threat-model.md`, and Section 4.1 Upstream Asks.
3. **30 MiB AutoFill Extension RSS Margin (`W6-APPLE-PERF`):** Mobile `Argon2id` uses `19 MiB` (`KdfTargetProfile::MobileLowMemory`), leaving `~11 MiB` for SQLite page cache, `basepass-ffi`, and `ML-DSA-65` passkey signing. Using `--profile release-small` (`opt-level = "z"`, `lto = "thin"`) and running `ML-DSA-65` on a dedicated worker thread / dropping `Argon2id` memory immediately after unlock keeps peak `phys_footprint` below `30 MiB`. If the Integrator observes peak `phys_footprint` approaching `28–30 MiB`, reduce SQLite `PRAGMA cache_size` on mobile handles or document the exact delta alongside Upstream Ask #2 (`axum` feature-gating) and #4 (heap-allocated `ML-DSA-65` temporaries).
4. **Playwright Firefox Extension Loading (`W6-CI-MATRIX`):** Unlike Chromium's `--load-extension`, Playwright's stock Firefox driver does not expose a stable unsigned temporary-addon CLI flag across releases. `extension_firefox.spec.ts` validates the built Firefox MV3 manifest/bundle AND exercises the Firefox content-script autofill/passkey/iframe guards live in Playwright Desktop Firefox — explicitly documenting this browser harness detail rather than faking a green test.
5. **Rune iOS Simulator Launch (`W6-APPLE-PERF`):** Target-gating desktop-only crates (`basepass-ssh`, `basepass-ipc`, `arboard`, `ctap-hid-fido2`) in `crates/basepass-app/Cargo.toml` keeps `basepass-ios-sim` compiling cleanly for `aarch64-apple-ios-sim` under `#![forbid(unsafe_code)]` while keeping `rune` strictly confined to `basepass-app` and `basepass-theme`.
