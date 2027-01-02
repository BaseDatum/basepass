<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 5 Contract

Status: **frozen for wave 5 (2026-12-30)**.
Base commit: `9dd9a22` (`9dd9a2210159b8eaa648d256eb8858ead5255dda`) on `main` of `https://github.com/BaseDatum/basepass` (Wave 4 integrated and verified; 459/459 Rust workspace tests passing, 20/20 extension tests passing, `clippy` clean, `wasm32` and `aarch64-apple-ios` checks passing, `store_sync_history` passing on `privatebase@f51b6f8f`, `rmcp` isolated exclusively to `basepass-mcp` / opt-in `basepass-agent/mcp`, and 26/26 headless Rune scenes verified).
Board tasks covered: **T25** (`W5-APPLE`), **T26** (`W5-ANDROID`), **T27** (`W5-WIN-PLUGIN`), **T32** (`W5-WEB-PORTALS`), **T33** (`W5-SEC-AUDIT` + Wave 4 Seam Review §3 extension security polish), **T34** (`W5-E2E-DESKTOP`), **T35** (`W5-E2E-MOBILE`), **T36** (`W5-E2E-WEB`).
Explicitly out of scope: distribution, code signing, notarization, and store submission (**T28**, **T37**, **T38**). All signing team IDs, provisioning profiles, release keystores, and MSIX publishers remain explicit placeholders in Wave 5.

---

## 1. How Wave 5 Works (Swarm Rules)

1. **Eight parallel writer lanes** write source, configs, docs, and tests simultaneously in `/Users/sky/Develop/skymoore/basepass`. **Writers never compile and never run `cargo`, `rustc`, `gradle`, `xcodebuild`, `xcodegen`, `swift`, `npm`/`pnpm`/`bun` builds, test runners, or any mutating `git` command** (no `add`, `commit`, `stash`, `checkout`, `reset`, `push`).
2. **Read-only upstream checkout:** `/Users/sky/Develop/BaseDatum/privatebase` is strictly **READ-ONLY**. Never modify files or run `cargo`, `gradle`, or `swift` there. Inspect files at the pinned revision via `git -C /Users/sky/Develop/BaseDatum/privatebase show f51b6f8f:<path>`.
3. **Disjoint file ownership:** Each lane writes **only** the files and directories listed in Section 5. If a lane needs a change outside its owned paths (including root `Cargo.toml`, `Cargo.lock`, `.gitignore`, `crates/basepass-store/src/lib.rs`, or security findings in non-owned files), it records the exact request in its lane report.
4. **Never touch `xtask/`, `assets/`, or generated token files:** `assets/brand/**`, `xtask/**`, `tokens/basepass.tokens.json`, `extension/tokens/basepass.css`, `web/tokens/basepass.css`, `platforms/apple/BasePassTokens/**`, and `platforms/android/tokens/BasePassTokens.kt` are strictly **read-only** inputs. Copy/import from them; never edit them.
5. **Lane reports:** Every lane finishes by writing `lane-reports/W5-<LANE>.md` using the mandatory template in Section 10 (including **Dependency Asks**, **Glue / Non-Owned Findings**, and **Post-Quantum** sections).
6. **Root `Cargo.toml` and `Cargo.lock` belong exclusively to the integrator.** Lanes that own a crate `Cargo.toml` (`W5-WIN-PLUGIN` owns `crates/basepass-win-plugin/Cargo.toml`) may reference existing workspace deps (`<crate>.workspace = true`) or exact verified versions from Section 8; lanes that do not own a crate's `Cargo.toml` list any dependency ask in their lane report.
7. **Single integrator:** Wires root `Cargo.toml` (keeping all 11 Private Base crates pinned to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` with `mcp` off by default), wires `crates/basepass-store/src/lib.rs` (`pub mod viewer_branding;`) and any integrator-owned security/polish fixes from `W5-SEC-AUDIT`, updates `.gitignore` for generated Xcode/Gradle/XCFramework/Playwright artifacts, runs every runnable step of the Integrator Gate (Section 11) on Machine `333` (`aarch64-apple-darwin`), honestly records every host-absent Android/Windows/`cargo-deny` step, commits logically by area, and pushes `main`.

---

## 2. Global Rules (Binding on Every Lane)

Every owner rule below is binding on every writer lane and the integrator without exception:

1. **Post-quantum wherever possible; never downgrade a PQ or hybrid primitive:** Every protocol controlled by BasePass (local IPC, shared vaults, Emergency Access guardian envelopes & signatures, Travel Mode audit manifests, Watchtower TLS, Branded Link Viewer release signatures, Request link X-Wing submissions, and website passkeys when the RP advertises ML-DSA) MUST use hybrid post-quantum primitives (Section 3). Never replace X-Wing with bare X25519 or ML-DSA-65 + Ed25519 with bare Ed25519.
2. **Zero server component:** BasePass is 100% client-side over Private Base client SDK crates. Never add a backend server, custom relay, hosted API, control-plane admin call, secret key, or server deployment.
   - The **only** embedded Private Base key anywhere in BasePass (Rust, Swift, Kotlin, TypeScript, web bundles, or docs) is the public publishable key **`pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`** (for public project ID `16b298ce987a15b1100107555f7a8ca2`).
   - All client configuration environment variables MUST use the **`BASEPASS_PRIVATEBASE_*`** prefix exclusively (`BASEPASS_PRIVATEBASE_APP_ID`, `BASEPASS_PRIVATEBASE_PUBLISHABLE_KEY`, `BASEPASS_PRIVATEBASE_REGION`, `BASEPASS_PRIVATEBASE_ENVIRONMENT`, `BASEPASS_PRIVATEBASE_AUTH_ISSUER`, `BASEPASS_PRIVATEBASE_JWKS_URL`, and new Wave 5 viewer branding vars `BASEPASS_PRIVATEBASE_VIEWER_KEY_ID` / `BASEPASS_PRIVATEBASE_VIEWER_HOST`).
   - `basepass-mcp` remains strictly local `stdio` / loopback HTTP only; `basepass-ssh` remains strictly local Unix socket / Windows named pipe; test HTTP servers inside `e2e/web/` are strictly ephemeral loopback `127.0.0.1` test fixtures (never shipped as product code).
3. **Every platform (Linux, macOS, Windows, iOS, Android, plus `wasm32`):** Gate every OS-specific API and dependency behind `#[cfg(...)]` and `[target.'cfg(...)'.dependencies]`. Mobile FFI (`basepass-ffi`) MUST pull **zero** desktop crates (`rune`, `rmcp`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`) and MUST NEVER enable the `mcp` feature.
4. **Memory safety (`forbid(unsafe_code)` except explicitly allowed FFI):**
   - `#![forbid(unsafe_code)]` is mandatory on all 14 pure-Rust crates: `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, and `basepass-ssh`.
   - Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) may use `#![deny(unsafe_code)]` with locally scoped `#[allow(unsafe_code)]` and mandatory `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`). In `basepass-win-plugin`, every `unsafe` block MUST be behind `#[cfg(windows)]` (non-Windows targets compile with zero `unsafe`).
5. **No panics, no silent stubs:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`. Zero `.unwrap()` or `.expect()` outside `#[cfg(test)]` / integration tests. Zero `todo!()`, `unimplemented!()`, or fake implementations that pretend to perform crypto, storage, authentication, or Windows/Apple/Android credential ceremonies.
6. **Reuse libraries and never hand-roll crypto:** Reuse `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-ipc`, `basepass-platform`, `basepass-ffi`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, `basepass-agent`, `basepass-ssh`, Private Base crates (`privatebase`, `link-core`, `sealed-envelope`, `encrypted-sqlite`), and verified crates/SDKs in Section 8. Never hand-roll ciphers, KDFs, MACs, CBOR/COSE/WebAuthn signature encoders, or custom link crypto.
7. **Agent seats always need explicit owner approval:** `basepass-mcp` and `desktop/ipc_server.rs` remain strictly fail-closed (`IpcRequest::ApproveAgentDisclosure` with cloud-model warning banner, single-field extraction, `DenyAllApprover` when desktop IPC is unreachable). There is no auto-approve flag.
8. **Bitwarden import keeps working:** All five Bitwarden import formats (unencrypted JSON, password-protected encrypted JSON PBKDF2/Argon2id, account-restricted JSON detection, personal/org CSV, attachments ZIP) and all 31 `basepass-import` tests + CLI/UI Bitwarden flows MUST continue passing with zero regressions and be covered in Desktop E2E (`W5-E2E-DESKTOP`).
9. **Never weaken or ignore tests:** Zero `#[ignore]` committed, zero assertions removed or relaxed across all 459 existing Rust tests and 20 existing extension tests.
10. **Secret hygiene:** All Rust secret material lives in `basepass_crypto::secret::{SecretString, SecretBytes, SecretBox}` or `zeroize::Zeroizing<T>` with redacted `Debug`/`Display`. Swift/Kotlin/TS code MUST never log passwords, TOTP codes, private keys, pairing keys, `#1` link fragments, or raw `FfiCredentialSecret` payloads (`os.Logger` uses `.private` or omits secrets; Android never logs to `Log.*` and sets `FLAG_SECURE` + backup exclusions). Never cache secrets in browser extension content scripts or `localStorage`/`sessionStorage`.
11. **Isolate Rune:** `rune`, `rune-kit-core`, and `rune-headless` remain strictly confined to `crates/basepass-app` and `crates/basepass-theme`. Every other crate (including `basepass-ffi`, `basepass-win-plugin`, `basepass-wasm`, `basepass-store`, `basepass-cli`) MUST remain 100% Rune-free.
12. **Brand palette & license header:** Start every new `.rs`, `.swift`, `.kt`, `.java`, `.ts`, `.mjs`, `.css`, `.sh`, `.ps1`, `.yml`, `.xml` (commented) file with:
    ```text
    SPDX-FileCopyrightText: 2026 BaseDatum
    SPDX-License-Identifier: Apache-2.0 OR MIT
    ```
    Never write `orchidb` anywhere (the platform is **Private Base**). Use canonical Faience tokens (`#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`) from `basepass-theme`, `BasePassTokens.swift`, `BasePassTokens.kt`, `web/tokens/basepass.css`, or `extension/tokens/basepass.css`. Zero Carnelian accents, zero Unicode UI emojis, and pair every status indicator with icon + text (WCAG 1.4.1).
13. **Mandatory `rune` skill for Rune UI lanes (`W5-E2E-DESKTOP` and Integrator):** Before writing any code in `crates/basepass-app/tests/` (or touching Rune views during integration), these lanes MUST read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` and follow every headless Rune testing invariant: `App::strict_keys(true)` / `rt.key_warnings()` empty, `assert_clean_frame` with 0 overflows, `!rt.animating()` and `poll() == false` at rest, `rt.settle_all()` before snapshot assertions, and bounded virtual-list fill loops on 10k vaults.

### 2.1 Decided Wave 4 Rulings & Deferred Items (Binding in Wave 5)

1. **Private Base Pin `f51b6f8f` & Off-by-Default `mcp` Feature:** All 11 Private Base crates remain pinned to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`. `mcp` stays **OFF** by default in root `Cargo.toml`, `basepass-agent`, `basepass-app`, `basepass-ffi`, `basepass-wasm`, `basepass-cli`, and `basepass-win-plugin`, and **ON** only in `basepass-mcp` (plus opt-in `cargo test -p basepass-agent --features mcp`).
2. **Private Base Branded Link Viewer (`ViewerReleaseKind::Theme`):** Per `privatebase@f51b6f8f:docs/contracts/branded-link-viewer.md`, Private Base v1 serves developer-signed **data-only theme releases** (`ViewerReleaseKind::Theme` at `/s/b/<app_id>/<key_id>/`) over Private Base's audited stock Send/Request viewer bundle (`ViewerReleaseKind::Bundle` is reserved and rejected with `E7825` in v1). `W5-WEB-PORTALS` MUST build directly on `link_core::{validate_theme, sign_viewer_release, verify_viewer_release}` and `privatebase::BrandedViewerPin` — never invent a custom server or claim v1 `Bundle` upload support.
3. **Single `windows` Major Version (`0.62.2`):** `Cargo.lock` and `privatebase@f51b6f8f` both pin **`windows = "0.62.2"`** (`windows-core = "0.62.2"`, `windows-implement = "0.60.2"`, `windows-interface = "0.59.3"`). `W5-WIN-PLUGIN` MUST align with `windows = "0.62.2"` (NOT `0.101.0`) so `cargo tree -d` remains clean.
4. **Wave 4 Seam Review §3 Carry-Forward Disposition:**
   - **Items §3.1–§3.4 (Extension security & functional polish):** Fixed directly by **`W5-SEC-AUDIT`** in its owned `extension/src/` files (`passkey_hook.ts` PRF + `getAuthenticatorData()`, `content/index.ts` `navigator.userActivation?.isActive`, `background/index.ts` `basepass-fill-active` command, `popup/index.ts` concealed `CLIPBOARD_COPY`) with regression tests in `extension/tests/security_hardening.test.ts`.
   - **Item §3.5 (`safari.manifest.json` `"persistent": false`):** Preserved as-is in Wave 5 because `extension/tests/manifests_and_safari.test.ts:73` explicitly asserts `safari.background.persistent === false` (listed in `W5-SEC-AUDIT` non-owned findings for owner decision on Safari 15.4–16.3 vs 16.4+ compatibility).
   - **Item §3.6 (Compact phone `< 640 pt` right-hand inspector reachability in `crates/basepass-app/src/views/responsive.rs` + `W4-INTEGRATION §7` minor visual polish):** Out of scope for writer lanes (preserving `basepass-app/src/` freeze); logged by `W5-SEC-AUDIT` / `W5-E2E-DESKTOP` for the Integrator or post-Wave-5 polish.
   - **Host-Absent Wave 4 Gate Items (`W4-INTEGRATION §8`):** Android NDK (`aarch64-linux-android-clang`), `cargo-ndk`, `cargo-deny`, and native Windows/Linux hosts remain absent on Machine `333`. Wave 5 explicitly adds `cargo-audit` (`0.22.1`, **present on Machine `333`**!) to the gate, adds full XcodeGen/Swift/iOS-Simulator validation (`Xcode 26.0` + `XcodeGen 2.46.0` **present on Machine `333`**!), and structures Android/Windows steps honestly as compile-only / static validation / "source written, not run".

---

## 3. Post-Quantum Mandate (Binding on Every Lane)

BasePass is post-quantum wherever it controls the protocol. Reuse `basepass-crypto`, `basepass-ipc`, `basepass-wasm`, and Private Base's `sealed-envelope` / `link-core` primitives; add zero new PQ crates and roll zero custom crypto.

- **Key exchange & recipient wrapping** (local desktop/Windows-plugin IPC pairing & sessions, shared vault wrapping, Emergency Access guardian envelopes, Request link responder submissions `CollectManifestV1.request_key`): **X-Wing (`X25519 + ML-KEM-768`)** via `basepass_crypto::recipient`, `basepass-ipc` (`KEM_ALG_XWING_V1 = 0x01`), and `link_core::seal_collect_submission`. **Never bare X25519.**
- **BasePass-authored & developer-authored signatures** (Branded Link Viewer theme releases `ViewerReleaseV1`, Send/Request manifests, Emergency Access transitions, Travel Mode audit manifests, `.pbevidence` compliance packs, agent audit receipts): **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures via `basepass_crypto::signature` / `sealed_envelope::sign_composite` / `link_core::{sign_viewer_release, verify_viewer_release}`. **Never Ed25519 alone.**
- **Symmetric / hashing / KDF (Grover-safe 256-bit):** `XChaCha20-Poly1305`, `AES-256-GCM-SIV` (inside Private Base), `BLAKE3` (with `zeroize`), `Argon2id` (`64 MiB` desktop / `19 MiB` mobile via `KdfTargetProfile::MobileLowMemory` in `basepass-ffi`).
- **Website & OS passkeys (`W5-APPLE`, `W5-ANDROID`, `W5-WIN-PLUGIN`, `W5-SEC-AUDIT`):** Keep `basepass-core`'s default `pq-passkeys` feature active (`ML-DSA-65` COSE `-49` and `ML-DSA-44` COSE `-48` preferred whenever advertised by the RP in `pubKeyCredParams` / CTAP2 `authenticatorGetInfo.algorithms`; classical fallback only when the RP does not offer ML-DSA).
- **Watchtower HIBP TLS (`W5-E2E-DESKTOP`, `W5-SEC-AUDIT`):** `basepass-watchtower::hibp` (`rustls` + `aws_lc_rs` + `prefer-post-quantum` prioritizing `X25519MLKEM768`, opt-in only, `Add-Padding: true`).
- **Approved Classical Exceptions (must be documented in every lane's "Post-Quantum" report section):**
  - **OS hardware keystores & biometric APIs (`W5-APPLE`, `W5-ANDROID`, `W5-WIN-PLUGIN`):** Apple Secure Enclave / Data Protection Keychain (`SecAccessControlCreateWithFlags` + `kSecAttrAccessGroup`), Android `AndroidKeyStore` AES-256-GCM + `BiometricPrompt.CryptoObject`, Windows Hello / CNG TPM KSP / DPAPI wrap BasePass's 256-bit local wrapping secrets as OS hardware defense-in-depth.
  - **External OS WebAuthn / Passkey Protocols (`W5-APPLE`, `W5-ANDROID`, `W5-WIN-PLUGIN`, `W5-SEC-AUDIT`):** Apple `ASAuthorization` / `ASCredentialProviderViewController`, Android `androidx.credentials.CredentialProviderService` (API 34+), and Windows 11 `IPluginAuthenticator` / `webauthn.dll` (CTAP2 CBOR + Windows operation-request signature verification) use classical `ES256 (-7)` / `EdDSA (-8)` / `RS256 (-257)` when an external RP or OS broker does not offer ML-DSA.
  - **OpenSSH & Git signing (`W5-E2E-DESKTOP`, `W5-SEC-AUDIT`):** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and RSA `rsa-sha2-256` / `rsa-sha2-512` (SHA-1 `ssh-rsa` strictly rejected).
  - **External import/export & HIBP/TOTP specs (`W5-E2E-DESKTOP`, `W5-SEC-AUDIT`):** Bitwarden EncString v2, KeePass KDBX4, FIDO CXF JSON, RFC 6238/4226 TOTP (`HMAC-SHA1` legacy fallback), HIBP 5-char `SHA-1` range prefix (confined strictly to `basepass-watchtower::hibp`).
  - **Branded Link Viewer file digests (`W5-WEB-PORTALS`):** `ViewerReleaseFile.sha256` uses `SHA-256` (256-bit, Grover-safe 128-bit collision/preimage resistance) as frozen by `link_core::viewer_release`, alongside `BLAKE3` for `viewer_release_digest` and `ML-DSA-65 + Ed25519` for `SignedViewerReleaseV1`.

---

## 4. Private Base Pin (`f51b6f8f`) & Upstream Asks

Verified `HEAD` and `origin/main` at `/Users/sky/Develop/BaseDatum/privatebase` is **`f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`** (identical to the current BasePass pin at `9dd9a22`). Keep all 11 Private Base entries in root `[workspace.dependencies]` pinned to this single exact revision with `mcp` **disabled** by default:

```toml
# Root Cargo.toml (Integrator only — single exact rev across all 11 Private Base crates)
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c", default-features = false }
evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c" }
```

### 4.1 Verified Existing `privatebase@f51b6f8f` APIs Used in Wave 5

- **Branded Link Viewer Theme & Release (`link_core::{viewer_theme, viewer_release}`, re-exported at `link_core::*`):**
  - `VIEWER_RELEASE_MAGIC = *b"PBVREL01"`, `VIEWER_RELEASE_SIG_CONTEXT = b"privatebase.v1.link-viewer.release"`, `VIEWER_THEME_SCHEMA_V1 = 1`, `VIEWER_MAX_THEME_JSON_BYTES = 32_768`, `VIEWER_MAX_LOGO_BYTES = 131_072`, `VIEWER_MAX_FAVICON_BYTES = 16_384`, `VIEWER_MAX_RELEASE_BYTES = 327_680`.
  - `ViewerReleaseKind::{Theme, Bundle}`, `ViewerFileRole::{ThemeJson, Logo, LogoDark, Favicon}`, `ViewerReleaseFile`, `ViewerReleaseV1`, `SignedViewerReleaseV1`, `ViewerFont::{System, Serif, Mono, Rounded}`, `ViewerThemeTokens`, `ViewerThemeLogo`, `ViewerThemeLinks`, `ViewerThemeV1`.
  - `VIEWER_ALL_TOKENS` (exact 19 CSS custom properties from `crates/link-viewer/web/viewer.css`), `VIEWER_COPY_KEYS` (exact 10 plain-text copy keys covering both `send.*` and `request.*` plus `footer.text`), `VIEWER_MIN_CONTRAST_RATIO = 4.5`.
  - `validate_theme(bytes: &[u8], files: &[ViewerReleaseFile]) -> Result<ViewerThemeV1, LinkError>`, `viewer_key_id(vk: &HybridVerifyingKey) -> [u8; 32]`, `sign_viewer_release(sk: &HybridSigningKey, body: &ViewerReleaseV1) -> Result<SignedViewerReleaseV1, LinkError>`, `verify_viewer_release(s: &SignedViewerReleaseV1, app_id: &[u8; 16], key_id: &[u8; 32]) -> Result<ViewerReleaseV1, LinkError>`, `viewer_release_digest(s: &SignedViewerReleaseV1) -> [u8; 32]`, `check_viewer_file(f: &ViewerReleaseFile, bytes: &[u8]) -> Result<(), LinkError>`, `sha256_digest(bytes: &[u8]) -> [u8; 32]`.
- **Hosted & Branded Viewer URL Resolution (`privatebase::{BrandedViewerPin, LinkConfig}` & `PrivateBase::{set_link_config, link_config}`):**
  - `LinkConfig { link_base, hosted_viewer_host: Option<String>, branded_viewer: Option<BrandedViewerPin>, ... }`.
  - Produces `https://privatebase.io/s/b/<app_id_hex32>/<key_id_hex64>/` (or `https://<hosted_viewer_host>/s/b/<app_id_hex32>/<key_id_hex64>/` when a custom domain is active). Both `LinkMode::View` (Send) and `LinkMode::Collect` (Request) inherit this base when `link_base: None` on the per-link options!
  - Refuses setting both `branded_viewer` and a non-default `link_base` with `E7824` (`LinkBrandedViewerInvalid`).
- **Apple Keychain Access Group Sharing (`privatebase::{AppleKeychainSharing, KeychainAccessGroup, KeychainSharingRole, configure_apple_keychain_sharing, apple_keychain_sharing}`):**
  - Already wrapped cleanly in `basepass-ffi::keychain::{configure_apple_keychain_sharing, current_apple_keychain_sharing, FfiKeychainSharingRole, FfiAppleKeychainSharing}` (`APPLE_APP_GROUP_ID = "group.io.basepass.vault"`, `APPLE_KEYCHAIN_ACCESS_GROUP_SUFFIX = "io.basepass.shared"`).
- **Android Keystore JNI Initialization (`encrypted_sqlite::{JNI_OnLoad, init_android_keystore, init_android_keystore_raw}`):**
  - Already exported from `basepass-ffi/src/android_jni.rs` as `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit` and `basepass_android_init_keystore`.
- **Reference Mobile Adapter Patterns (Read-Only Reference in `privatebase/sdks/`):**
  - `sdks/swift/Sources/PrivateBase/{AppleBiometricProvider.swift, PasskeyAuthenticatorApple.swift, RecoveryPlatformKeyApple.swift}`
  - `sdks/kotlin/android/src/main/kotlin/io/privatebase/AndroidBiometricProvider.kt`, `sdks/kotlin/android/src/main/java/io/privatebase/{PasskeyAuthenticatorAndroid.kt, RecoveryPlatformKeyAndroid.kt}`, `sdks/kotlin/android/build.gradle.kts` (including the UniFFI 0.31 `u16` checksum mask workaround `mozilla/uniffi-rs#2939`).
- **Off-by-Default `mcp` Feature (`agent-seat`, `privatebase`, `ffi-bindings`):**
  - Keeps `basepass-ffi`, `basepass-app`, `basepass-wasm`, `basepass-cli`, and default `basepass-agent` 100% `rmcp`-free.

### 4.2 Upstream Private Base Asks (Never Invent Missing Upstream APIs)

Do **not** invent Private Base APIs that do not exist at `f51b6f8f`. Track these explicit asks for `BaseDatum/privatebase`:

1. **Feature-gate `axum` / `relay-server` out of `privatebase-sync-engine` for mobile/desktop clients:** Carried forward from `W4-INTEGRATION §5.2` (`privatebase@f51b6f8f:crates/sync-engine/Cargo.toml` unconditionally depends on `axum` and `relay-server`, pulling `axum v0.8.9` into `basepass-ffi` and `basepass-app`). Adding an off-by-default feature on `sync-engine` will shrink mobile `.xcframework` and `.so` sizes and reduce iOS AutoFill extension RSS.
2. **Custom-domain `ViewerReleaseKind::Bundle` support (Branded Link Viewer v1.1):** At `f51b6f8f`, `ViewerReleaseKind::Bundle` is reserved and rejected with `E7825`; only data-only `ViewerReleaseKind::Theme` releases are accepted on `privatebase.io` and custom domains. Custom JS/HTML Send/Request portals (`web/send/`, `web/request/`) can only be served by Private Base on an app custom domain once v1.1 enables `ViewerReleaseKind::Bundle` (until then, BasePass uses signed `ViewerReleaseKind::Theme` on Private Base and uses `web/send/` + `web/request/` for offline verification / self-hosted static deployments).
3. **Custom-domain `/.well-known/apple-app-site-association` & `/.well-known/assetlinks.json` hosting:** Per `branded-link-viewer.md §13 Q16`, native universal/app link opening of `/s/b/*` on custom domains is the strongest mitigation against targeted web-viewer substitution (Threat T5) and requires upstream custom-domain association-file hosting.
4. **Carried-forward Wave 3/4 engine ergonomics (non-blocking for Wave 5):**
   - `agent-seat` cross-process seat persistence (`AgentSeat::open` / `open_or_create`).
   - Non-tombstoning local replica purge helper (`PrivateBase::purge_local_replica_without_tombstone`) for Travel Mode (`T39`).
   - Virtual Device timed dead-man's-switch escrow release for Emergency Access (`T40`).
   - `.privatebase-backup` v2 with sealed `.blobs` attachments (to retire `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING`).
   - Target-aware desktop `fido2` feature split in `privatebase-native` (macOS/Windows native vs Linux `libudev` HID).

---

## 5. Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

Every file path below belongs to **exactly one** lane or the integrator. Zero overlap across all 8 lanes and the integrator.

| Lane | Tasks | Rune UI? | Exclusive Owned Paths | Owns `Cargo.toml`? |
|---|---|---|---|---|
| **W5-APPLE** | **T25** | **No** *(Swift/SwiftUI host shell + `.appex` over Rune-free `basepass-ffi`; zero `rune` in `.appex`)* | `platforms/apple/project.yml`, `platforms/apple/Config/**`, `platforms/apple/Scripts/**`, `platforms/apple/BasePassShared/**`, `platforms/apple/BasePassApp/**`, `platforms/apple/BasePassCredentialProvider/**`, `platforms/apple/README.md` | No *(read-only `platforms/apple/BasePassTokens/**`; never edit `extension/safari/**` or `platforms/apple/Tests/**`)* |
| **W5-ANDROID** | **T26** | **No** *(Kotlin Android host + `AutofillService` + API 34+ `CredentialProviderService` over `basepass-ffi`)* | `platforms/android/settings.gradle.kts`, `platforms/android/build.gradle.kts`, `platforms/android/gradle.properties`, `platforms/android/gradle/wrapper/**`, `platforms/android/scripts/**`, `platforms/android/app/build.gradle.kts`, `platforms/android/app/proguard-rules.pro`, `platforms/android/app/src/main/**`, `platforms/android/README.md` | No *(read-only `platforms/android/tokens/BasePassTokens.kt`; never edit `src/test/**` or `src/androidTest/**`)* |
| **W5-WIN-PLUGIN** | **T27** | **No** | `crates/basepass-win-plugin/**` (`Cargo.toml`, `src/**`, `tests/**`), `platforms/windows/**` (`AppxManifest.xml`, `scripts/build-dev-msix.ps1`, `README.md`) | `crates/basepass-win-plugin/Cargo.toml` |
| **W5-WEB-PORTALS** | **T32** | **No** | `web/branded-viewer/**`, `web/send/**`, `web/request/**`, `web/well-known/**`, `web/scripts/**`, `web/tests/**`, `web/package.json`, `web/tsconfig.json`, `web/README.md`, `crates/basepass-store/src/viewer_branding.rs`, `crates/basepass-store/tests/branded_viewer.rs`, `crates/basepass-wasm/tests/branded_viewer_theme.rs` | `web/package.json` *(never edit `web/tokens/basepass.css` or `crates/basepass-store/src/lib.rs`)* |
| **W5-SEC-AUDIT** | **T33** + W4-SR §3.1–§3.4 | **No** | `docs/security/threat-model.md`, `extension/src/shared/messages.ts`, `extension/src/background/index.ts`, `extension/src/background/service.ts`, `extension/src/content/index.ts`, `extension/src/content/passkey_hook.ts`, `extension/src/popup/index.ts`, `extension/tests/security_hardening.test.ts` | No *(lists findings in non-owned files for Integrator)* |
| **W5-E2E-DESKTOP** | **T34** | **Yes** *(mandatory `.agents/skills/rune/SKILL.md` for headless Rune desktop E2E)* | `crates/basepass-app/tests/e2e_desktop_rune.rs`, `crates/basepass-cli/tests/e2e_desktop_cli.rs`, `crates/basepass-store/tests/e2e_desktop_vault.rs` | No *(uses existing crate deps/dev-deps)* |
| **W5-E2E-MOBILE** | **T35** | **No** | `platforms/apple/Tests/**` (`BasePassUnitTests/**`, `BasePassUITests/**`), `platforms/android/app/src/test/**`, `platforms/android/app/src/androidTest/**`, `crates/basepass-ffi/tests/e2e_mobile_ffi.rs` | No |
| **W5-E2E-WEB** | **T36** | **No** | `e2e/web/**` (`package.json`, `tsconfig.json`, `playwright.config.ts`, `tests/**`, `playwright/**`, `fixtures/**`, `README.md`) | `e2e/web/package.json` |
| **Integrator** | Integration & Glue | **Yes** *(mandatory `rune` skill if applying any `basepass-app` fix)* | Root `Cargo.toml`, `Cargo.lock`, `.gitignore`, `crates/basepass-store/src/lib.rs`, `crates/basepass-store/src/sends/mod.rs` & `requests/mod.rs` *(only if wiring optional branded base default)*, `deny.toml`, plus any non-owned security fixes flagged by `W5-SEC-AUDIT` | Root `Cargo.toml` |

> **Zero-overlap guarantees:**
> - **Apple (`platforms/apple/`):** `W5-APPLE` owns `project.yml`, `Config/`, `Scripts/`, `BasePassShared/`, `BasePassApp/`, `BasePassCredentialProvider/`, `README.md`. `W5-E2E-MOBILE` owns `Tests/` (`BasePassUnitTests/`, `BasePassUITests/`). `BasePassTokens/` is read-only (`xtask`). `extension/safari/` is untouched.
> - **Android (`platforms/android/`):** `W5-ANDROID` owns root Gradle files, `app/build.gradle.kts`, `app/src/main/**`, `scripts/`, `README.md`. `W5-E2E-MOBILE` owns `app/src/test/**` and `app/src/androidTest/**`. `tokens/BasePassTokens.kt` is read-only (`xtask`).
> - **Web & Extension:** `W5-WEB-PORTALS` owns `web/**` (except read-only `web/tokens/basepass.css`), `crates/basepass-store/src/viewer_branding.rs`, `crates/basepass-store/tests/branded_viewer.rs`, and `crates/basepass-wasm/tests/branded_viewer_theme.rs`. `W5-SEC-AUDIT` owns `docs/security/threat-model.md`, the 6 specific `extension/src/` files (`shared/messages.ts`, `background/{index,service}.ts`, `content/{index,passkey_hook}.ts`, `popup/index.ts`), and `extension/tests/security_hardening.test.ts`. `W5-E2E-WEB` owns `e2e/web/**` exclusively.
> - **Desktop crates:** `W5-E2E-DESKTOP` creates **only** three new integration test files (`e2e_desktop_rune.rs`, `e2e_desktop_cli.rs`, `e2e_desktop_vault.rs`); zero product source files modified.
> - **Windows plugin:** `W5-WIN-PLUGIN` is the sole writer of `crates/basepass-win-plugin/**` and `platforms/windows/**`.

---

## 6. Frozen Cross-Lane Seams & Exact Signatures

All Rust, Swift, Kotlin, and TypeScript types, constants, and signatures below were verified directly against the current repository at `9dd9a22` and `privatebase@f51b6f8f`. Lanes MUST NOT rename, remove, or alter any frozen symbol or wire literal.

---

### Seam W5-S0 — Frozen Existing `basepass-ffi` UniFFI (`0.31.0`) Surface (Read-Only Consumed by `W5-APPLE`, `W5-ANDROID`, `W5-E2E-MOBILE`)

Verified directly against `crates/basepass-ffi/{uniffi.toml, src/{lib,vault,types,callbacks,keychain,config,error,android_jni}.rs}` at `9dd9a22`. **No writer lane modifies `crates/basepass-ffi/src/`.**

- **UniFFI config (`crates/basepass-ffi/uniffi.toml`):**
  - Swift: `module_name = "BasePassFFI"`, `ffi_module_name = "BasePassFFIFFI"`, `generate_module_map = true`.
  - Kotlin: `package_name = "io.basepass.ffi"`, `cdylib_name = "basepass_ffi"`, `android = true`, rename **`"FfiVaultHandle.close" = "shutdown"`**.
  - Bindgen binary: `cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate --library <lib> --language <swift|kotlin> --out-dir <dir> --config crates/basepass-ffi/uniffi.toml`.
- **Top-level exported functions:**
  - `basepass_ffi_version() -> String` *(Swift: `basepassFfiVersion()`, Kotlin: `basepassFfiVersion()`)*
  - `default_client_config() -> FfiClientConfig` *(Swift: `defaultClientConfig()`, Kotlin: `defaultClientConfig()` — note `resolve_client_config` is Rust-only and NOT `#[uniffi::export]`!)*
  - `configure_apple_keychain_sharing(access_group: String, role: FfiKeychainSharingRole) -> Result<(), FfiError>` *(Swift: `configureAppleKeychainSharing(accessGroup:role:)`)*
  - `current_apple_keychain_sharing() -> Option<FfiAppleKeychainSharing>` *(Swift: `currentAppleKeychainSharing()`)*
  - `register_platform_key_store(store: Option<Box<dyn FfiPlatformKeyStore>>)` *(Swift: `registerPlatformKeyStore(store:)`, Kotlin: `registerPlatformKeyStore(store)`)*
- **`FfiVaultHandle` (`#[uniffi::export(async_runtime = "tokio")]`):**
  - `open_mobile(db_path: String, vault_name: String) -> Result<Arc<FfiVaultHandle>, FfiError>` *(async constructor)*
  - `is_locked(&self) -> bool` *(sync)*
  - `lock(&self) -> Result<(), FfiError>` *(sync)*
  - `configure_master_password_mobile(&self, password: String) -> Result<(), FfiError>` *(sync; `19 MiB, t=4, p=1` Argon2id)*
  - `unlock_with_password(&self, password: String) -> Result<(), FfiError>` *(sync)*
  - `configure_biometric_mobile(&self, current_password: String, prompt: String, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>` *(sync)*
  - `unlock_with_biometric(&self, prompt: String, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>` *(sync)*
  - `enroll_passkey_prf(&self, gate_id: String, display_name: String, rp_id: String, authenticator: Box<dyn FfiPasskeyAuthenticator>, current_password: Option<String>) -> Result<(), FfiError>` *(sync)*
  - `unlock_with_passkey_prf(&self, gate_id: String, display_name: String, rp_id: String, authenticator: Box<dyn FfiPasskeyAuthenticator>) -> Result<(), FfiError>` *(sync)*
  - `lookup_for_uri(&self, uri: String) -> Result<Vec<FfiCredentialMatch>, FfiError>` *(async)*
  - `reveal_credential(&self, item_id: String, now_unix_secs: u64) -> Result<FfiCredentialSecret, FfiError>` *(async)*
  - `generate_totp(&self, item_id: String, now_unix_secs: u64) -> Result<FfiTotpCode, FfiError>` *(async)*
  - `passkey_make_credential(&self, req: FfiPasskeyCreateRequest, now_ms: i64) -> Result<FfiPasskeyCreateResponse, FfiError>` *(async)*
  - `passkey_get_assertion(&self, req: FfiPasskeyAssertionRequest) -> Result<FfiPasskeyAssertionResponse, FfiError>` *(async)*
  - `close(&self)` *(async; Swift `await handle.close()`, Kotlin `suspend fun shutdown()`)*
- **Callback interfaces (`#[uniffi::export(callback_interface)]` — exact method signatures):**
  - `FfiBiometricProvider`: `is_available() -> bool`, `seal_secret(label: String, prompt: String, secret: Vec<u8>) -> Result<Vec<u8>, FfiError>`, `unseal_secret(label: String, prompt: String, sealed: Vec<u8>) -> Result<Vec<u8>, FfiError>`, `delete_secret(label: String) -> Result<(), FfiError>`
  - `FfiPasskeyAuthenticator`: `supports_prf() -> bool`, `create_credential_json(request_json: String) -> Result<String, FfiError>`, `get_assertion_json(request_json: String) -> Result<String, FfiError>`
  - `FfiPlatformKeyStore`: `is_available() -> bool`, `store_item(label: String, value: Vec<u8>) -> Result<(), FfiError>`, `load_item(label: String) -> Result<Option<Vec<u8>>, FfiError>`, `delete_item(label: String) -> Result<(), FfiError>`
- **Records & Errors:**
  - `FfiKeychainSharingRole::{Owner, Reader}`, `FfiAppleKeychainSharing { access_group, role }`, `FfiClientConfig { app_id, publishable_key, region, environment, auth_issuer, jwks_url }`
  - `FfiCredentialMatch { item_id, vault_id, title, username, primary_domain, has_totp, has_passkey }`
  - `FfiCredentialSecret { item_id, username, password, totp_code, totp_remaining_secs }`
  - `FfiTotpCode { code, remaining_secs, period_secs }`
  - `FfiPasskeyCreateRequest { origin, rp_id, rp_name, user_id, user_name, user_display_name, challenge, pub_key_cred_params, user_verification_required, user_verified }`
  - `FfiPasskeyCreateResponse { credential_id, attestation_object, client_data_json, algorithm }`
  - `FfiPasskeyAssertionRequest { origin, rp_id, challenge, allow_credential_ids, user_verification_required, user_verified }`
  - `FfiAndroidAssetLinkProof { package_name, signing_cert_sha256, asset_links_json }`
  - `FfiPasskeyCreateAndroidNativeRequest { rp_id, rp_name, user_id, user_name, user_display_name, challenge, pub_key_cred_params, user_verification_required, user_verified, asset_link_proof }` and `FfiPasskeyAssertionAndroidNativeRequest { rp_id, challenge, allow_credential_ids, user_verification_required, user_verified, asset_link_proof }` (native Android callers; Digital Asset Links verified in Rust before any ceremony). `user_verified` is `true` only after a fresh biometric or master-password unlock in the host; `false` yields `UV = 0` and fails closed when UV is required.
  - `FfiPasskeyAssertionResponse { credential_id, authenticator_data, client_data_json, signature, user_handle }`
  - `FfiError::{Locked, InvalidCredentials { detail }, NotFound { detail }, Platform { detail }, Passkey { detail }, Internal { detail }}`
- **Android JNI symbols (`crates/basepass-ffi/src/android_jni.rs`):**
  - `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit(env, class, context) -> jboolean` (matching Kotlin `io.basepass.ffi.AndroidKeystoreInit` with `@JvmStatic external fun nativeInit(context: Context): Boolean`)
  - `basepass_android_init_keystore(vm: *mut c_void, context: *mut c_void) -> i32`
  - Re-exported `JNI_OnLoad` (`encrypted_sqlite::JNI_OnLoad`).

---

### Seam W5-S1 — Apple Multiplatform Xcode Host & AutoFill / Passkey Extension (`W5-APPLE`, T25)

**Reproducible project generation:** `platforms/apple/project.yml` using **XcodeGen `2.46.0`** (verified installed on Machine `333`!). Generated `.xcodeproj` lives at `platforms/apple/BasePass.xcodeproj` (gitignored, generated reproducibly via `platforms/apple/Scripts/generate-project.sh`).

#### 6.1.1 Mandatory Targets & Bundle Identifiers (`platforms/apple/project.yml`)
- **Deployment targets:** iOS `17.0` (passkey autofill & `ASCredentialProviderViewController`; PRF runtime-gated `#available(iOS 18.0, macOS 15.0, *)`), macOS `14.0`, Swift `5.9` / `6.0` language mode compatible with Swift `6.2`.
- **Signing placeholders (`platforms/apple/Config/Signing.xcconfig`):**
  - `DEVELOPMENT_TEAM = ` *(empty placeholder — NEVER commit a real Apple Team ID or provisioning profile!)*
  - `CODE_SIGN_STYLE = Automatic`
  - `BASEPASS_BUNDLE_ID_PREFIX = io.basepass`
  - `BASEPASS_APP_GROUP = group.io.basepass.vault`
  - `BASEPASS_KEYCHAIN_ACCESS_GROUP_SUFFIX = io.basepass.shared`
- **Targets declared in `project.yml`:**
  1. **`BasePassShared`** (static/embedded Swift framework or shared sources compiled into App + Extension + Tests):
     - Imports `BasePassTokens` (local SwiftPM package `platforms/apple/BasePassTokens`, read-only!) and `BasePassFFI` (`Generated/BasePassFFI.xcframework` + `Generated/Swift/BasePassFFI.swift`).
     - **`BasePassAppGroup.swift`**: resolves shared container URL via `FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.io.basepass.vault")` (with graceful simulator/unsigned dev fallback inside Application Support when unsigned!), computes `vaultDatabasePath(name:)`, resolves the runtime Keychain access group from `Bundle.main.object(forInfoDictionaryKey: "BasePassKeychainAccessGroup")` (stripping/rejecting any unexpanded `$(...)` before calling `configureAppleKeychainSharing(accessGroup:role:)`).
     - **`BasePassAppleBiometricProvider.swift`**: conforms to `BasePassFFI.FfiBiometricProvider` using `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, ...)` + `LAContext` + `kSecAttrAccessGroup` (reusing the proven pattern from `privatebase/sdks/swift/Sources/PrivateBase/AppleBiometricProvider.swift`, strictly matching `basepass-ffi`'s 4-method `FfiBiometricProvider` protocol: `isAvailable()`, `sealSecret(label:prompt:secret:)`, `unsealSecret(label:prompt:sealed:)`, `deleteSecret(label:)`).
     - **`BasePassApplePasskeyAuthenticator.swift`**: conforms to `BasePassFFI.FfiPasskeyAuthenticator` over `ASAuthorizationPlatformPublicKeyCredentialProvider`, advertising `supportsPrf() -> Bool` (`#available(iOS 18.0, macOS 15.0, *)`) and implementing `createCredentialJson(requestJson:)` / `getAssertionJson(requestJson:)` off the main thread via `DispatchSemaphore` + `ASAuthorizationController` (matching `PasskeyAuthenticatorApple.swift`).
     - **`BasePassApplePlatformKeyStore.swift`**: conforms to `BasePassFFI.FfiPlatformKeyStore` over synchronizable iCloud Keychain (`kSecAttrSynchronizable = kCFBooleanTrue`, `kSecAttrAccessibleAfterFirstUnlock`) for restore-only platform recovery keys.
     - **`VaultCoordinator.swift`**: `actor` wrapping `FfiVaultHandle` (managing `open_mobile`, `lock`, `unlock_with_password`, `unlock_with_biometric`, `lookup_for_uri`, `reveal_credential`, `generate_totp`, `passkey_make_credential`, `passkey_get_assertion`, and `close`), with protocol abstraction **`BasePassVaultClient`** so `W5-E2E-MOBILE` XCTest unit tests can test both mocked and live `FfiVaultHandle` flows!
  2. **`BasePassApp`** (`application`, supportedDestinations `[iOS, macOS]`, bundle ID `io.basepass.app`):
     - Startup calls `configureAppleKeychainSharing(accessGroup: resolvedGroup, role: .owner)` (when signed with resolved prefix) and `registerPlatformKeyStore(store: BasePassApplePlatformKeyStore())` before opening any vault.
     - SwiftUI host shell (`BasePassAppMain.swift`, `VaultHostView.swift`, `PrivacyShieldOverlay.swift`) styled strictly with `BasePassTokens` (Faience dark/light/contrast), `scenePhase` / `willResignActive` privacy shield that obscures secrets and locks the vault on backgrounding, and a `RuneHostBridge` seam prepared for embedding `RuneHostView` (`ios/RuneView`).
     - Entitlements (`BasePassApp.entitlements`): App Sandbox (macOS), App Group `group.io.basepass.vault`, Keychain Access Group `$(AppIdentifierPrefix)io.basepass.shared`, Associated Domains placeholder (`webcredentials:basepass.app` commented/configurable via xcconfig).
  3. **`BasePassCredentialProvider`** (`app-extension`, supportedDestinations `[iOS, macOS]`, bundle ID `io.basepass.app.credential-provider`, embedded in `BasePassApp`):
     - **ZERO `rune` dependencies** — links ONLY `BasePassFFI.xcframework` + `BasePassTokens` + `BasePassShared` to stay strictly `< 25–30 MiB` iOS AutoFill RSS!
     - Startup calls `configureAppleKeychainSharing(accessGroup: resolvedGroup, role: .reader)` (read-only extension role!).
     - **`CredentialProviderViewController.swift`** subclassing `ASCredentialProviderViewController`:
       - Password & TOTP AutoFill: `prepareCredentialList(for serviceIdentifiers:)`, `provideCredentialWithoutUserInteraction(for credentialRequest:)`, `prepareInterfaceToProvideCredential(for credentialRequest:)` — maps `ASCredentialServiceIdentifier` (`.domain` / `.URL`) to `lookup_for_uri`, authenticates via Face ID / Touch ID (`BasePassAppleBiometricProvider`) or Master Password fallback sheet, reveals password + optional TOTP (`reveal_credential` / `generate_totp`), and completes with `ASPasswordCredential`.
       - Passkey AutoFill & Creation (iOS 17+ / macOS 14+): handles `ASPasskeyCredentialRequest` (`passkey_get_assertion` -> `ASPasskeyAssertionCredential(userHandle:clientDataHash:authenticatorData:signature:relyingParty:credentialID:)`) and `prepareInterfaceForPasskeyRegistration` / `ASPasskeyRegistrationCredential` (`passkey_make_credential` -> `ASPasskeyRegistrationCredential(relyingParty:clientDataHash:credentialID:attestationObject:)`).
       - `ASCredentialIdentityStore` helper (`CredentialIdentitySync.swift`) for saving/replacing `ASPasswordCredentialIdentity` and `ASPasskeyCredentialIdentity` entries.
       - `Info.plist`: `NSExtensionPointIdentifier = com.apple.authentication-services-credential-provider-ui`, `NSExtensionPrincipalClass = $(PRODUCT_MODULE_NAME).CredentialProviderViewController`, `ASCredentialProviderExtensionCapabilities` (`ProvidesPasswords = true`, `ProvidesPasskeys = true`, `ProvidesOneTimeCodes = true`, `ShowsConfigurationUI = true`).
       - Entitlements (`BasePassCredentialProvider.entitlements`): App Sandbox, App Group `group.io.basepass.vault`, Keychain Access Group `$(AppIdentifierPrefix)io.basepass.shared`.
  4. **Test targets declared in `project.yml`** (source files owned by `W5-E2E-MOBILE`, Section 6.7!):
     - `BasePassUnitTests` (`bundle.unit-test`, sources: `Tests/BasePassUnitTests`)
     - `BasePassUITests` (`bundle.ui-testing`, sources: `Tests/BasePassUITests`)
- **XCFramework & Bindings Build Script (`platforms/apple/Scripts/build-xcframework.sh`):**
  - Follows `privatebase/scripts/sdk/build-swift-ios.sh` discipline: respects `CARGO_BUILD_JOBS=4` and `CARGO_TARGET_DIR`, builds `basepass-ffi` staticlibs (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-apple-darwin` — NEVER enabling `mcp`!), runs `basepass-bindgen` (`--features bindgen-cli`) to emit `Generated/Swift/BasePassFFI.swift` + `BasePassFFIFFI.h` + `module.modulemap`, assembles `Generated/BasePassFFI.xcframework` via `xcodebuild -create-xcframework`, and verifies zero `rmcp`/`rune` symbols.

#### 6.1.2 Frozen Swift Seam Names (Shared Between `W5-APPLE` & `W5-E2E-MOBILE`)
```swift
public protocol BasePassVaultClient: Sendable {
    func isLocked() async -> Bool
    func lock() async throws
    func unlockWithPassword(_ password: String) async throws
    func lookupForUri(_ uri: String) async throws -> [CredentialCandidate]
    func revealCredential(itemId: String, nowUnixSecs: UInt64) async throws -> RevealedCredential
    func generateTotp(itemId: String, nowUnixSecs: UInt64) async throws -> GeneratedTotp
    func passkeyMakeCredential(_ request: PasskeyCreateInput, nowMs: Int64) async throws -> PasskeyCreateOutput
    func passkeyGetAssertion(_ request: PasskeyAssertionInput) async throws -> PasskeyAssertionOutput
    func close() async
}

public struct BasePassAppGroupConfig: Sendable, Equatable {
    public static let appGroupIdentifier = "group.io.basepass.vault"
    public static let keychainAccessGroupSuffix = "io.basepass.shared"
    public static func validateResolvedAccessGroup(_ candidate: String) -> Bool
    public static func resolveContainerURL(fileManager: FileManager) -> URL?
    public static func vaultDatabaseURL(vaultName: String, baseDirectory: URL) -> URL
}

public enum CredentialServiceMapper {
    /// Normalize an Apple domain or URL service identifier into an HTTPS URI for `lookup_for_uri`.
    public static func uriForServiceIdentifier(identifier: String, isDomain: Bool) -> String?
}
```

---

### Seam W5-S2 — Android Gradle Host, `AutofillService` & API 34+ `CredentialProviderService` (`W5-ANDROID`, T26)

#### 6.2.1 Verified Gradle / Kotlin / AndroidX Versions (Aligned with `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts`)
- **Gradle:** `9.1+` (host has `Gradle 9.9.1`, JDK `17` bytecode target `JvmTarget.JVM_17`).
- **Android Gradle Plugin (AGP):** `com.android.application` version **`9.0.1`** (built-in Kotlin support; or explicit Kotlin **`2.1.20`** when needed for pure JVM unit test modules).
- **SDK Levels:** `compileSdk = 35`, `targetSdk = 35`, `minSdk = 26` (Android 8.0+ for `AutofillService`; `CredentialProviderService` gated at API 34 / Android 14+ via `@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)` + runtime `Build.VERSION.SDK_INT >= 34`).
- **Verified Dependencies (`platforms/android/app/build.gradle.kts`):**
  - `net.java.dev.jna:jna:5.17.0@aar` (provides `libjnidispatch.so` for UniFFI)
  - `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2`
  - `org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2`
  - `androidx.credentials:credentials:1.5.0`
  - `androidx.credentials:credentials-play-services-auth:1.5.0`
  - `androidx.work:work-runtime-ktx:2.10.0`
  - `androidx.startup:startup-runtime:1.2.0`
  - `com.google.android.gms:play-services-auth-blockstore:16.4.0`
  - `androidx.core:core-ktx:1.15.0` *(note: verify availability in Gradle online CI; keep core-ktx minimal)*
  - `androidx.appcompat:appcompat:1.7.0`
  - `androidx.biometric:biometric:1.1.0` *(optional; `BasePassAndroidBiometricProvider` may use standard framework `android.hardware.biometrics.BiometricPrompt` API 28+ directly just like `privatebase/sdks/kotlin/android/src/main/kotlin/io/privatebase/AndroidBiometricProvider.kt`, requiring zero extra dependency!)*
- **UniFFI 0.31 `u16` Checksum Mask Workaround (`mozilla/uniffi-rs#2939`):**
  - `platforms/android/app/build.gradle.kts` staging task MUST apply the exact Private Base workaround regex when staging `io/basepass/ffi/basepass_ffi.kt`:
    ```kotlin
    rawText.replace(
        Regex("""if \(lib\.(uniffi_[A-Za-z0-9_]+_checksum_[A-Za-z0-9_]+)\(\) != (\d+)\)"""),
        "if ((lib.$1() and 0xFFFF) != $2)",
    )
    ```
  - Also adds `platforms/android/tokens` as a read-only Kotlin source dir (importing `app.basepass.tokens.BasePassTokens` without copying or modifying `BasePassTokens.kt`!).

#### 6.2.2 Mandatory Android Components (`platforms/android/app/src/main/`)
- **Package & Application ID:** `namespace = "app.basepass.android"`, `applicationId = "app.basepass.android"` (dev signing uses standard Android debug keystore; release signing config left as explicit env-var placeholder).
- **JNI Keystore Bridge (`app/src/main/kotlin/io/basepass/ffi/AndroidKeystoreInit.kt`):**
  - Exact package `io.basepass.ffi` and object `AndroidKeystoreInit` with `@JvmStatic external fun nativeInit(context: Context): Boolean` matching `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit` in `crates/basepass-ffi/src/android_jni.rs:50`!
  - Loads `"basepass_ffi"` via `System.loadLibrary("basepass_ffi")` and initializes `encrypted-sqlite`'s `AndroidKeyStore` before any vault opens.
- **Application & Privacy Hardening (`BasePassApplication.kt`, `MainActivity.kt`, `AndroidManifest.xml`, `res/xml/data_extraction_rules.xml`, `res/xml/full_backup_content.xml`):**
  - `BasePassApplication.onCreate()` invokes `AndroidKeystoreInit.init(applicationContext)` and registers `BasePassAndroidPlatformKeyStore` (`registerPlatformKeyStore`).
  - `MainActivity` sets `window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)` before `setContentView`, locks the vault in `onStop` / background lifecycle callback, and renders a Faience-themed host shell using `app.basepass.tokens.BasePassTokens` ready to embed `dev.rune.RuneView`.
  - **`AndroidManifest.xml`**: `android:allowBackup="false"`, `android:dataExtractionRules="@xml/data_extraction_rules"`, `android:fullBackupContent="@xml/full_backup_content"`.
  - **`res/xml/data_extraction_rules.xml` & `res/xml/full_backup_content.xml`**: explicitly exclude all vault SQLite files, `-wal`, `-shm`, `.privatebase-lock`, and account sidecars from BOTH `<cloud-backup>` and `<device-transfer>`!
- **Platform Adapters (`app/src/main/kotlin/app/basepass/adapters/`):**
  - `BasePassAndroidBiometricProvider.kt`: implements `io.basepass.ffi.FfiBiometricProvider` (`isAvailable()`, `sealSecret(label, prompt, secret)`, `unsealSecret(label, prompt, sealed)`, `deleteSecret(label)`) using `AndroidKeyStore` 256-bit `AES/GCM/NoPadding` + `setInvalidatedByBiometricEnrollment(true)` + `android.hardware.biometrics.BiometricPrompt` `CryptoObject` (matching `AndroidBiometricProvider.kt` pattern, zero secret logging).
  - `BasePassAndroidPasskeyAuthenticator.kt`: implements `io.basepass.ffi.FfiPasskeyAuthenticator` over `androidx.credentials.CredentialManager` (`CreatePublicKeyCredentialRequest` / `GetPublicKeyCredentialOption`).
  - `BasePassAndroidPlatformKeyStore.kt`: implements `io.basepass.ffi.FfiPlatformKeyStore` over Play Services Block Store (`com.google.android.gms:play-services-auth-blockstore:16.4.0`) with clean `isAvailable() == false` fallback on de-Googled devices.
- **`BasePassAutofillService.kt` (API 26+, `android.permission.BIND_AUTOFILL_SERVICE`):**
  - Parses `AssistStructure` via pure helper `AssistStructureParser.kt` (unit-testable on JVM without an emulator!), extracts `webDomain` (verifying browser package against an explicit trusted browser allowlist!) or Android `androidapp://<packageName>` URI, calls `FfiVaultHandle.lookupForUri` / `revealCredential` (requiring unlock authentication intent when locked — never returning plaintext while locked!), builds `FillResponse` datasets (and inline IME suggestions on API 30+), and handles `onSaveRequest` safely.
- **`BasePassCredentialProviderService.kt` (API 34+, `androidx.credentials.provider.CredentialProviderService`, `android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE`):**
  - Handles `onBeginGetCredentialRequest` (passwords via `BeginGetPasswordOption` + passkeys via `BeginGetPublicKeyCredentialOption`), `onBeginCreateCredentialRequest` (`BeginCreatePasswordCredentialRequest` + `BeginCreatePublicKeyCredentialRequest`), and `onClearCredentialStateRequest`.
  - Delegates authentication + passkey `make_credential` / `get_assertion` to `CredentialProviderActivity.kt` (also `FLAG_SECURE`), using `FfiVaultHandle.passkeyMakeCredential` / `passkeyGetAssertion` (preferring PQ ML-DSA when advertised by RP, classical fallback otherwise), and returns `CreatePublicKeyCredentialResponse` / `GetCredentialResponse` with valid WebAuthn JSON.
  - Registers `res/xml/credential_provider.xml` declaring `android.credentials.TYPE_PASSWORD_CREDENTIAL` and `androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL`.
- **Rust Build Script (`platforms/android/scripts/build-rust-android.sh`):**
  - Invokes `cargo-ndk` (`-t arm64-v8a -t armeabi-v7a -t x86_64 -P 26 build -p basepass-ffi --lib`) — NEVER enabling `mcp`! — checks exported symbols (`JNI_OnLoad`, `Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`, `basepass_android_init_keystore`, `uniffi_basepass_ffi_*`), runs `basepass-bindgen --language kotlin`, and stages outputs under `target/android/jniLibs/<abi>/libbasepass_ffi.so` and `target/bindings/kotlin/`.

#### 6.2.3 Frozen Kotlin Seam Names (Shared Between `W5-ANDROID` & `W5-E2E-MOBILE`)
```kotlin
package app.basepass.android.vault

interface BasePassVaultGateway {
    fun isLocked(): Boolean
    fun lock()
    fun unlockWithPassword(password: String)
    suspend fun lookupForUri(uri: String): List<CredentialCandidate>
    suspend fun revealCredential(itemId: String, nowUnixSecs: Long): RevealedCredential
    suspend fun generateTotp(itemId: String, nowUnixSecs: Long): GeneratedTotp
    suspend fun passkeyMakeCredential(req: PasskeyCreateInput, nowMs: Long): PasskeyCreateOutput
    suspend fun passkeyGetAssertion(req: PasskeyAssertionInput): PasskeyAssertionOutput
    suspend fun shutdown()
}

object AutofillDomainResolver {
    /** Trusted browser package names allowed to supply a `webDomain` from AssistStructure. */
    val TRUSTED_BROWSER_PACKAGES: Set<String>
    fun resolveTargetUri(packageName: String, webDomain: String?, webScheme: String?): String?
}

object BackupExclusionPolicy {
    val EXCLUDED_DATABASE_PATTERNS: List<String>
    fun isSensitiveVaultFile(filename: String): Boolean
}
```

---

### Seam W5-S3 — Windows 11 Passkey Plugin Authenticator & Dev MSIX (`W5-WIN-PLUGIN`, T27)

Owned exclusively by `W5-WIN-PLUGIN`: `crates/basepass-win-plugin/**` and `platforms/windows/**`.
**Safety rule:** `#![deny(unsafe_code)]` at crate root (`crates/basepass-win-plugin/src/lib.rs`). All `unsafe` FFI/COM code MUST be strictly confined inside `#[cfg(windows)]` modules (`com_server.rs`, `webauthn_dll.rs`) with narrow item/block `#[allow(unsafe_code)]` and explicit `// SAFETY:` comments. Non-Windows builds (`macOS`, `Linux`, `wasm32`) compile cleanly with **zero `unsafe`** and run full cross-platform unit + protocol tests!

#### 6.3.1 Verified Dependencies (`crates/basepass-win-plugin/Cargo.toml`)
Aligned with `Cargo.lock` and `privatebase@f51b6f8f` (**zero duplicate major versions**):
```toml
[dependencies]
async-trait = "0.1.92"
base64.workspace = true
basepass-core.workspace = true
basepass-crypto.workspace = true
basepass-ipc.workspace = true
basepass-platform = { workspace = true, features = ["ipc"] }
ciborium = "0.2.2"
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio.workspace = true
uuid.workspace = true
zeroize.workspace = true

[target.'cfg(windows)'.dependencies]
windows = { version = "0.62.2", features = [
    "Win32_Foundation",
    "Win32_Security_Credentials",
    "Win32_System_Com",
    "Win32_System_LibraryLoader",
    "Win32_System_Ole",
    "Win32_System_Threading",
    "Win32_UI_WindowsAndMessaging",
    "Security_Credentials_UI",
] }
windows-core = "0.62.2"

[dev-dependencies]
tempfile = "3.27.0"
```
*(Why dynamic `LoadLibraryW`/`GetProcAddress` against `webauthn.dll`? Verified against `windows-0.62.2` and `windows-0.101.0` on disk: Microsoft's Windows 11 24H2+ `webauthnplugin.h` / `pluginauthenticator.h` symbols are not yet generated into `windows` crate bindings. Loading `webauthn.dll` exports dynamically via `Win32_System_LibraryLoader` compiles cleanly on Windows 10/11 SDKs AND degrades gracefully with `WinPluginError::UnsupportedWindowsBuild` on pre-24H2 Windows instead of failing process startup!)*

#### 6.3.2 Frozen Constants, Wire Types & Cross-Platform Protocol Seam (`crates/basepass-win-plugin/src/`)
```rust
/// Canonical BasePass Windows 11 Passkey Plugin COM CLSID (matches `platforms/windows/AppxManifest.xml`).
pub const BASEPASS_PLUGIN_CLSID_STR: &str = "6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04";

/// Canonical Microsoft `IPluginAuthenticator` COM Interface ID (`pluginauthenticator.h`).
pub const IID_IPLUGIN_AUTHENTICATOR_STR: &str = "d26bcf6f-b54c-43ff-9f06-d5bf148625f7";

/// Canonical BasePass Windows Passkey Plugin AAGUID (16 bytes, non-zero, RFC 4122 v4).
pub const BASEPASS_WIN_PLUGIN_AAGUID: [u8; 16] = [
    0x6e, 0x8b, 0x9c, 0x42, 0x4f, 0x1a, 0x4b, 0x7d,
    0x9a, 0x2e, 0x3c, 0x5d, 0x7e, 0x9f, 0x1b, 0x04,
];

/// Pairing credentials filename under `<config_dir>/basepass/` via `PairedCredentialFile`.
pub const WIN_PLUGIN_PAIRING_FILENAME: &str = "win-plugin-ipc-pairing.json";

/// Display name registered with Windows Settings -> Accounts -> Passkeys -> Advanced options.
pub const BASEPASS_PLUGIN_DISPLAY_NAME: &str = "BasePass";

/// Errors returned by the Windows 11 WebAuthn passkey plugin host.
/// Preserves existing `WinPluginError::UnsupportedPlatform` variant!
#[derive(Debug, Error)]
pub enum WinPluginError {
    #[error("Windows WebAuthn passkey plugin is unavailable on this platform")]
    UnsupportedPlatform,
    #[error("Windows 11 24H2+ webauthn.dll plugin API is unavailable on this OS build")]
    UnsupportedWindowsBuild,
    #[error("Windows COM / Win32 call failed (HRESULT 0x{hresult:08x}): {detail}")]
    Win32 { hresult: u32, detail: String },
    #[error("invalid CTAP2 CBOR plugin payload: {0}")]
    InvalidCbor(String),
    #[error("Windows plugin request signature verification failed: {0}")]
    InvalidRequestSignature(String),
    #[error("BasePass desktop vault is locked or unpaired: {0}")]
    VaultUnavailable(String),
    #[error("passkey operation cancelled or denied by user")]
    UserCancelled,
    #[error("local IPC bridge error: {0}")]
    Ipc(String),
}

/// Report whether the current compilation target supports the Windows 11 passkey plugin.
#[must_use]
pub const fn is_supported_target() -> bool {
    cfg!(target_os = "windows")
}

/// Platform-agnostic CTAP2 `authenticatorGetInfo` CBOR builder (used by `WebAuthNPluginAddAuthenticator`).
/// Advertises `FIDO_2_0`, `FIDO_2_1`, BasePass AAGUID, `rk = true`, `uv = true`, `prf`/`hmac-secret`,
/// and COSE algorithms preferring PQ ML-DSA-65 (`-49`) / ML-DSA-44 (`-48`) followed by ES256 (`-7`),
/// EdDSA (`-8`), RS256 (`-257`).
pub fn encode_authenticator_get_info_cbor() -> Result<Vec<u8>, WinPluginError>;

/// Pure CTAP2 CBOR request/response translation bridging Windows `WEBAUTHN_PLUGIN_OPERATION_REQUEST`
/// payloads onto BasePass's frozen `IpcRequest::{PasskeyCreate, PasskeyGet}` &
/// `IpcResponse::{PasskeyCreated, PasskeyAssertion}` (testable on macOS/Linux/Windows!).
pub fn decode_ctap_make_credential_to_ipc(
    origin: &str,
    cbor_bytes: &[u8],
) -> Result<basepass_ipc::IpcRequest, WinPluginError>;

pub fn encode_ipc_passkey_created_to_ctap(
    resp: &basepass_ipc::IpcResponse,
) -> Result<Vec<u8>, WinPluginError>;

pub fn decode_ctap_get_assertion_to_ipc(
    origin: &str,
    cbor_bytes: &[u8],
) -> Result<basepass_ipc::IpcRequest, WinPluginError>;

pub fn encode_ipc_passkey_assertion_to_ctap(
    resp: &basepass_ipc::IpcResponse,
) -> Result<Vec<u8>, WinPluginError>;

/// Async bridge trait abstracting `basepass-ipc` transport so `PluginAuthenticatorHandler`
/// is 100% unit-testable on macOS/Linux without a Windows COM runtime.
#[async_trait::async_trait]
pub trait DesktopPasskeyBridge: Send + Sync {
    async fn status(&self) -> Result<PluginLockStatus, WinPluginError>;
    async fn make_credential(&self, req: basepass_ipc::IpcRequest) -> Result<basepass_ipc::IpcResponse, WinPluginError>;
    async fn get_assertion(&self, req: basepass_ipc::IpcRequest) -> Result<basepass_ipc::IpcResponse, WinPluginError>;
}
```

#### 6.3.3 Windows-Only Modules (`#[cfg(windows)]`) & Dev MSIX (`platforms/windows/`)
- `crates/basepass-win-plugin/src/webauthn_dll.rs` (`#[cfg(windows)]`): dynamic loader for `webauthn.dll` resolving `WebAuthNPluginAddAuthenticator`, `WebAuthNPluginRemoveAuthenticator`, `WebAuthNPluginGetAuthenticatorState`, `WebAuthNPluginAuthenticatorAddCredentials`, `WebAuthNPluginAuthenticatorRemoveCredentials`, `WebAuthNPluginAuthenticatorRemoveAllCredentials`, `WebAuthNPluginPerformUserVerification`, `WebAuthNPluginFreeAddAuthenticatorResponse`; defines `#[repr(C)]` FFI structs matching Microsoft's `webauthnplugin.h` / `pluginauthenticator.h` with documented `// SAFETY:` invariants on every pointer/slice conversion.
- `crates/basepass-win-plugin/src/com_server.rs` (`#[cfg(windows)]`): `IPluginAuthenticator` COM vtable (`IID_IPLUGIN_AUTHENTICATOR_STR`) + `IClassFactory` registered via `CoRegisterClassObject` for `BASEPASS_PLUGIN_CLSID_STR`, forwarding `MakeCredential`, `GetAssertion`, `CancelOperation`, and `GetLockStatus` to `IpcDesktopPasskeyBridge` (paired via `PairedCredentialFile::default_for(WIN_PLUGIN_PAIRING_FILENAME)` over `basepass_platform::ipc::AuthenticatedClientChannel` — fail-closed if desktop app is locked or unpaired!).
- `crates/basepass-win-plugin/src/ipc_bridge.rs`: cross-platform `IpcDesktopPasskeyBridge` over `basepass_platform::ipc::{default_ipc_endpoint, AuthenticatedClientChannel, PairedCredentialFile}` (never touches vault SQLite directly; delegates all passkey signing and owner approval to `basepass-app` over X-Wing local IPC).
- `platforms/windows/AppxManifest.xml`: dev MSIX manifest declaring:
  - Placeholder identity (`Name="BaseDatum.BasePass.Dev"`, `Publisher="CN=BasePass-Dev-Placeholder"`, `Version="0.1.0.0"`), `TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.26100.0" MaxVersionTested="10.0.26100.0"`.
  - `<com:Extension Category="windows.comServer">` registering `<com:Class Id="6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04" .../>` matching `BASEPASS_PLUGIN_CLSID_STR` verbatim!
  - `rescap:Capability Name="runFullTrust"`.
- `platforms/windows/scripts/build-dev-msix.ps1`: reproducible local self-signed dev MSIX packager (`MakeAppx.exe` + local dev cert via `New-SelfSignedCertificate`, clearly marked dev-only, no production signing keys) + `platforms/windows/README.md`.

---

### Seam W5-S4 — Branded Send & Request Viewers Served by Private Base (`W5-WEB-PORTALS`, T32)

**Zero server component.** Uses what Private Base `f51b6f8f` **already provides** for serving branded link viewers (`ViewerReleaseKind::Theme` + `BrandedViewerPin` + `pb viewer publish` / `pb viewer verify`), paired with static offline-verifiable Send/Request preview bundles built on `basepass-wasm` `viewer.rs` and read-only `web/tokens/basepass.css`.

#### 6.4.1 Private Base Branded Link Viewer Theme Release (`web/branded-viewer/`)
- **`web/branded-viewer/theme.json`** (UTF-8 NFC, strictly valid under `link_core::validate_theme`):
  - `"schema": 1`, `"app_name": "BasePass"`, `"font": "system"`.
  - `"tokens"`: defines all 19 allowed `VIEWER_ALL_TOKENS` for both `"light"` and `"dark"` mapped directly from BasePass's canonical Faience tokens (`tokens/basepass.tokens.json` / `web/tokens/basepass.css`):
    - Light: `--bg: "#e8dcc8"`, `--surface: "#f2eadb"`, `--surface-alt: "#dfd2bc"`, `--border: "#cbbba0"`, `--text: "#1a1612"`, `--muted: "#635749"`, `--accent: "#0b5d63"`, `--accent-hover: "#08494e"`, `--accent-active: "#064449"`, `--accent-fg: "#f2eadb"`, `--ok-fg: "#246334"`, `--ok-bg: "#2463341c"`, `--info-fg: "#435366"`, `--info-bg: "#4353661c"`, `--err-fg: "#a32428"`, `--err-bg: "#a324281c"`, `--radius-lg: "12px"`, `--radius-md: "8px"`, `--radius-sm: "6px"`.
    - Dark: `--bg: "#12100e"`, `--surface: "#1a1612"`, `--surface-alt: "#211c17"`, `--border: "#332b24"`, `--text: "#e8dcc8"`, `--muted: "#9c8d77"`, `--accent: "#44c4c0"`, `--accent-hover: "#63d2ce"`, `--accent-active: "#35aba7"`, `--accent-fg: "#12100e"`, `--ok-fg: "#5bc277"`, `--ok-bg: "#5bc27724"`, `--info-fg: "#8fa8c2"`, `--info-bg: "#8fa8c224"`, `--err-fg: "#eb5e63"`, `--err-bg: "#eb5e6326"`, `--radius-lg: "12px"`, `--radius-md: "8px"`, `--radius-sm: "6px"`.
  - `"logo": { "alt": "BasePass" }`.
  - `"links": { "home": "https://basepass.app", "help": "https://basepass.app/help" }`.
  - `"copy"`: `"en"` table populating all 10 allowed `VIEWER_COPY_KEYS` (`send.title`, `send.subtitle`, `send.open_button`, `send.gone_title`, `request.title`, `request.subtitle`, `request.submit_button`, `request.success_title`, `request.success_message`, `footer.text`) within exact char limits (`<= 80` titles/buttons, `<= 240` body/footer) and zero control characters.
- **`web/branded-viewer/assets/`**: PNG logo (`logo.png`, `logo-dark.png`, `<= 131_072` bytes each) and favicon (`favicon.png`, `<= 16_384` bytes) copied/adapted from `assets/brand/out/extension/icon-128.png` and `icon-32.png` (valid PNG magic bytes `89 50 4E 47 0D 0A 1A 0A`; **zero SVG**, per Private Base I1!).
- **`web/branded-viewer/scripts/publish-viewer.sh`**: reproducible script invoking `pb viewer preview`, `pb viewer publish --theme web/branded-viewer/theme.json --logo ... --logo-dark ... --favicon ...`, and `pb viewer verify <url>` (uses developer's local key outside git; never commits any private signing key!).
- **`crates/basepass-wasm/tests/branded_viewer_theme.rs`**: Rust integration test loading `web/branded-viewer/theme.json` and `web/branded-viewer/assets/*.png`, asserting:
  1. `link_core::validate_theme(&theme_bytes, &release_files)` succeeds (`Ok(theme)` with `app_name == "BasePass"` and WCAG AA contrast `>= 4.5:1` on all checked pairs).
  2. `link_core::check_viewer_file` succeeds for `ThemeJson`, `Logo`, `LogoDark`, `Favicon`.
  3. Full ML-DSA-65 + Ed25519 signing & verification round-trip via `basepass_crypto::sealed_envelope::generate_signing_key`, `link_core::viewer_key_id`, `link_core::sign_viewer_release`, and `link_core::verify_viewer_release` against `DEFAULT_PRIVATEBASE_APP_ID_BYTES`, plus tamper rejection (wrong `app_id`, wrong `key_id`, mutated byte).

#### 6.4.2 Client `BrandedViewerPin` Config Seam (`crates/basepass-store/src/viewer_branding.rs` + `crates/basepass-store/tests/branded_viewer.rs`)
Integrator adds `pub mod viewer_branding;` and re-exports to `crates/basepass-store/src/lib.rs`:
```rust
use privatebase::{BrandedViewerPin, LinkConfig};
use crate::{PrivateBaseProjectConfig, StoreError};

/// Environment variable setting the 64-hex developer viewer signing key ID pin (`BASEPASS_PRIVATEBASE_*`).
pub const ENV_PRIVATEBASE_VIEWER_KEY_ID: &str = "BASEPASS_PRIVATEBASE_VIEWER_KEY_ID";

/// Environment variable setting an optional custom hosted viewer domain (bare hostname, e.g. `send.basepass.app`).
pub const ENV_PRIVATEBASE_VIEWER_HOST: &str = "BASEPASS_PRIVATEBASE_VIEWER_HOST";

/// Client-side Private Base Branded Link Viewer configuration (public pin + optional custom host; zero secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrandedViewerConfig {
    /// 64-char lowercase hex hybrid verifying key ID from `pb viewer keys create` (`None` until published).
    pub key_id: Option<String>,
    /// Optional bare custom hostname (`hosted_viewer_host`, e.g. `"send.basepass.app"`).
    pub hosted_viewer_host: Option<String>,
}

impl BrandedViewerConfig {
    #[must_use]
    pub fn from_env() -> Self;
    #[must_use]
    pub fn from_env_with<F: FnMut(&str) -> Option<String>>(lookup: F) -> Self;
    /// Build a validated [`privatebase::LinkConfig`] using `project_cfg.app_id` and this viewer config,
    /// leaving `link_base` at default so Private Base's `effective_link_base` produces
    /// `https://privatebase.io/s/b/<app_id>/<key_id>/` or `https://<host>/s/b/<app_id>/<key_id>/`.
    pub fn to_privatebase_link_config(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<LinkConfig, StoreError>;
    /// Compute the expected viewer base URL string (for diagnostics, Send/Request previews, and verification).
    pub fn resolved_viewer_base_url(
        &self,
        project_cfg: &PrivateBaseProjectConfig,
    ) -> Result<String, StoreError>;
}
```

#### 6.4.3 Static Branded Send & Request Portal Bundles & `.well-known` Templates (`web/send/`, `web/request/`, `web/well-known/`, `web/package.json`, `web/scripts/build.mjs`)
- **Purpose & honest positioning:** Provides zero-server static HTML/CSS/TS bundles importing read-only `web/tokens/basepass.css` and `basepass-wasm` `viewer.rs` exports (`parse_link_fragment_json`, `open_send_bundle_at_json`, `inspect_request_manifest_with_password_json`, `seal_request_submission_json`) for offline/local verification, self-hosted static deployment, and readiness for Private Base v1.1 custom-domain `ViewerReleaseKind::Bundle`. Clearly documents that on `privatebase.io` / Private Base custom domains today, Private Base serves its stock audited viewer styled by BasePass's signed `web/branded-viewer/theme.json` release (`ViewerReleaseKind::Theme`).
- **Mandatory security headers & invariants (verified by `web/tests/*.test.ts` and `W5-E2E-WEB`):**
  - Strict `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self' https: wss:; font-src 'none'; form-action 'none'; base-uri 'none'`), plus documented response headers (`frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Robots-Tag: noindex, nofollow`).
  - Scrubs `window.location.hash` immediately after parsing `#1...` via `history.replaceState(null, "", location.pathname + location.search)`.
  - Zero `innerHTML` with untrusted/decrypted strings (`textContent` exclusively); zero `localStorage`/`sessionStorage`; zero secret logging.
  - `web/scripts/build.mjs` compiles `web/send/` & `web/request/` into `web/dist/{send,request}/` (preferring `esbuild` with `bun build` fallback, matching `extension/scripts/build.mjs`), copies read-only `web/tokens/basepass.css`, and stamps SHA-384 SRI hashes into built `index.html` + `BUILD-MANIFEST.json`.
  - `web/well-known/apple-app-site-association.template.json` (`webcredentials` + `applinks` with `<TEAM_ID>` placeholder) and `web/well-known/assetlinks.json.template` (`delegate_permission/common.handle_all_urls` + `delegate_permission/common.get_login_creds` for `app.basepass.android` with `<SHA256_CERT_FINGERPRINT>` placeholder).
  - Unit tests in `web/tests/*.test.ts` runnable via `node --experimental-strip-types --test web/tests/*.test.ts` and `bun test web/tests`.

---

### Seam W5-S5 — Security Review, Threat Model & Extension Hardening (`W5-SEC-AUDIT`, T33 + W4-SR §3.1–§3.4)

Owned exclusively by `W5-SEC-AUDIT`:
- `docs/security/threat-model.md`
- `extension/src/shared/messages.ts`
- `extension/src/background/index.ts`
- `extension/src/background/service.ts`
- `extension/src/content/index.ts`
- `extension/src/content/passkey_hook.ts`
- `extension/src/popup/index.ts`
- `extension/tests/security_hardening.test.ts`

#### 6.5.1 Mandatory Structure of `docs/security/threat-model.md`
1. **System Architecture & Zero-Server Trust Boundaries** (confirming zero BasePass server, only public publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, `BASEPASS_PRIVATEBASE_*` env prefix, client-side Private Base SDKs).
2. **Cryptographic & Post-Quantum Threat Model** (`basepass-crypto` `ItemKey` AAD `vault_id||item_id||key_ver` / payload AAD `vault_id||item_id||item_type||rev`, `VaultedDatabase` key eviction `E7201` + `ReceiveAndPark`, M22 `PasskeyPrfKeyGate` double-ceremony `E2006`/`E2007`, X-Wing local IPC & Emergency Access, ML-DSA-65 + Ed25519 composite signatures, Travel Mode zero-tombstone local purge, HIBP k-anonymity + `Add-Padding: true` over PQ TLS, and complete Classical Exception Register).
3. **Inter-Process & Extension Boundaries** (`basepass-ipc` `SO_PEERCRED`/`LOCAL_PEERCRED`/Windows SID DACL + `PersistentIpcServerStore` + `PairedCredentialFile`, `basepass-ssh` RFC 8332 no-SHA-1 + per-use approval, `basepass-mcp` fail-closed `DenyAllApprover` + cloud-model warning, browser extension zero-secret content script & Closed Shadow DOM & iframe origin isolation).
4. **Web Portal & Branded Link Viewer Trust Model** (exact truthful claim from `branded-link-viewer.md §3` T1–T10: theme signing vs host-served JS trust, `pb viewer verify`, `#1` fragment scrubbing, `CollectManifestV1` X-Wing `pk_req` pinning, `sk_req` never leaving requester vault).
5. **5-Platform OS Surface & Honest Capability Disclosures** (Linux, macOS, Windows 11 MSIX COM plugin & `webauthn.dll` request signature validation, iOS AutoFill RSS & App Group / Keychain Access Group `Owner`/`Reader`, Android `FLAG_SECURE` + `data_extraction_rules.xml` + trusted browser allowlist, Rune `TextInput::secure` / a11y / IME redaction & `exclude_from_capture` N/A on Linux).
6. **Supply-Chain & Static Hygiene Audit** (`cargo-audit` / `deny.toml` license policy, `#![forbid(unsafe_code)]` inventory across all 18 crates, `rmcp` isolation verification).
7. **Findings Register (Fixed in Owned Files vs Open Findings in Non-Owned Files for Integrator)** — every finding MUST carry ID (`SEC-01`, …), severity (`Critical`/`High`/`Medium`/`Low`/`Info`), exact `file:line`, concrete exploit scenario, and exact fix.

#### 6.5.2 Mandatory Security Fixes Inside `W5-SEC-AUDIT`'s Owned Extension Files (from `W4-SEAM-REVIEW §3.1–§3.4`)
1. **`extension/src/content/index.ts:252,274`:** Replace hardcoded `userGesture: true` with `Boolean((navigator as Navigator & { userActivation?: { isActive?: boolean } }).userActivation?.isActive ?? false)` (retaining graceful compatibility when `navigator.userActivation` is unavailable in unit-test shims via explicit test-seam helper).
2. **`extension/src/content/passkey_hook.ts:139,222-260`:**
   - Extract optional `pk.extensions?.prf?.eval?.first` and `pk.extensions?.prf?.eval?.second` (converting `BufferSource` -> base64url no-pad) into `prfEvalFirstB64` / `prfEvalSecondB64` on both create and get bridge options.
   - Implement `getAuthenticatorData()` in `buildPublicKeyCredentialFromCreate` by returning `authenticatorDataB64` if supplied OR extracting `authData` bytes from the CBOR-encoded `attestationObject` (minimal pure-TS CBOR map lookup for `"authData"` bstr, failing safely to empty `ArrayBuffer` only on malformed input).
3. **`extension/src/background/index.ts:96-102`:** Handle `"basepass-fill-active"` in `ext.commands.onCommand` by querying the active tab (`ext.tabs?.query({ active: true, currentWindow: true })`), verifying a valid `https://` (or loopback) URL, and triggering a safe user-gesture-authorized fill flow (or opening the popup when locked / multiple matches exist — never silently auto-filling cross-origin iframes).
4. **`extension/src/shared/messages.ts`, `extension/src/background/service.ts` & `extension/src/popup/index.ts:404-411`:**
   - Add `{ readonly type: "POPUP_COPY_GENERATED"; readonly value: string; readonly clearAfterSecs?: number }` to `PopupToBackgroundMessage` in `extension/src/shared/messages.ts`.
   - Handle `POPUP_COPY_GENERATED` in `BackgroundService.handleMessage` (`extension/src/background/service.ts`) by sending `clipboard_copy` (`concealed: true`, `clear_after_secs: msg.clearAfterSecs ?? 30`) through `NativeHostBridge` -> desktop IPC.
   - Update `extension/src/popup/index.ts:404-411` so the generated password/passphrase Copy button dispatches `{ type: "POPUP_COPY_GENERATED", value: latestGeneratedValue, clearAfterSecs: 30 }` first and falls back to `navigator.clipboard?.writeText(latestGeneratedValue)` only when desktop IPC is unavailable, displaying an honest status banner.
5. **`extension/tests/security_hardening.test.ts`:** Regression tests covering all 4 fixes while keeping all 20 existing extension tests in `extension/tests/*.test.ts` 100% passing!

---

### Seam W5-S6 — Desktop End-to-End Test Suite (`W5-E2E-DESKTOP`, T34)

**Mandatory:** Read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` before writing `e2e_desktop_rune.rs`!
Owned exclusively by `W5-E2E-DESKTOP` (three new integration test files; zero edits to product source files):
1. **`crates/basepass-app/tests/e2e_desktop_rune.rs`** (`#![forbid(unsafe_code)]`):
   - Full headless Rune E2E user journeys over `basepass_app::build_app` + `Runtime` with `strict_keys(true)` and `assert_clean_frame`:
     - Lock -> unlock -> search/filter -> detail conceal/reveal -> concealed clipboard copy countdown -> `Cmd+L` & `PowerEvent::Sleep` / `ScreenLock` immediate `ZeroizingVaultState` drop & painted-text scrub.
     - Quick Access overlay open -> query -> conceal check -> Escape dismiss.
     - Full Wave 4 v1 views journey: Watchtower offline audit + opt-in HIBP guard + jump-to-item -> Shared Vaults isolation notice + invite dialog Escape + `.pbevidence` -> Import/Export Bitwarden preview + account-restricted detection + commit + source-byte zeroization -> Passkeys PQ `ML-DSA-65` vs classical filter.
     - Responsive desktop/tablet/phone viewport transitions (`1180x740`, `820x1180`, `390x844`) asserting 0 duplicate keys, 0 overflows, `!rt.animating()`, and `poll() == false` at rest.
     - Platform `#[cfg(target_os = "macos")]`, `#[cfg(target_os = "linux")]`, and `#[cfg(target_os = "windows")]` capability & shortcut assertions (verifying `cfg`-gated behavior compiles on all 3 desktop OSes without `#[ignore]`).
2. **`crates/basepass-cli/tests/e2e_desktop_cli.rs`** (`#![forbid(unsafe_code)]`):
   - End-to-end `bp` CLI journeys (using real `BasePassVault` with `QuickstartKeystore::InMemoryTest` + ephemeral `TempDir`, never touching host keychain or network):
     - Vault create -> master password unlock (`--no-ipc` ephemeral `BP_SESSION`, zero disk session files) -> `add` / `list` / `get` (concealed by default, revealed only with `--reveal`/`--field`) -> `bp read bp://...` -> `bp inject` (atomic `0600` output, fail-closed on missing ref) -> `bp run` (secret injected via env only, never argv, stdout/stderr masked with `<concealed by BasePass>`).
     - `bp health` offline Watchtower audit (zero network, zero plaintext passwords in output).
     - `bp import` (Bitwarden unencrypted JSON + Bitwarden encrypted JSON + account-restricted Bitwarden error + `--dry-run`) and `bp export` (KDBX4 round-trip + CXF + `.privatebase-backup` v1 warning).
     - Local IPC pairing (`PairedCredentialFile`) + authenticated X-Wing session + `IpcRequest::SshSign` / `basepass-ssh` Git `SSHSIG` sign & verify round-trip (verifying RSA SHA-1 rejection and locked-vault fail-closed behavior).
     - `#[cfg(unix)]` (`0o700` dir / `0o600` file permission assertions) and `#[cfg(windows)]` (`format_windows_acl_principal` / named-pipe endpoint format assertions).
3. **`crates/basepass-store/tests/e2e_desktop_vault.rs`** (`#![forbid(unsafe_code)]`):
   - Full multi-feature vault E2E: key-evicting lock (`E7201`) + `ReceiveAndPark` -> multi-device CRDT sync + losing password history retention -> Shared Vault RBAC (`Owner`/`Admin`/`Editor`/`Viewer`) + eviction `VaultItemKey` rotation + offline `.pbevidence` verification -> Send create/open/revoke + Request create/seal/unwrap/import -> Travel Mode zero-tombstone purge & re-sync -> PQ Emergency Access invite/confirm/request/veto/wait-expiry/open (`X-Wing` + `ML-DSA-65 + Ed25519`).

---

### Seam W5-S7 — Mobile End-to-End Test Suite (`W5-E2E-MOBILE`, T35)

Owned exclusively by `W5-E2E-MOBILE` (zero overlap with `W5-APPLE` or `W5-ANDROID` product sources!):
1. **`crates/basepass-ffi/tests/e2e_mobile_ffi.rs`** *(runs directly on Machine `333` in `cargo test -p basepass-ffi`!)*:
   - End-to-end mobile FFI journeys over `FfiVaultHandle::open_mobile` / `from_vault`:
     - `19 MiB` low-memory Argon2id master password configure -> lock -> wrong password rejection -> unlock -> biometric enroll/unlock via `FfiBiometricProvider` -> M22 Passkey PRF enroll/unlock & `E2006`/`E2007` enforcement via `FfiPasskeyAuthenticator` -> `FfiPlatformKeyStore` registration.
     - eTLD+1 URI lookup (`lookup_for_uri`), secret-redacted `reveal_credential` + `generate_totp` (`Debug` never leaks password/code), PQ `ML-DSA-65` + classical `ES256` `passkey_make_credential` / `passkey_get_assertion` with monotone `sign_count`.
     - Apple Keychain Access Group validation (`configure_apple_keychain_sharing` rejecting empty / `$(AppIdentifierPrefix)` unexpanded placeholders; `FfiKeychainSharingRole::{Owner, Reader}`).
     - `FfiClientConfig` / `default_client_config()` verifying public publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` and zero secret keys.
     - Memory discipline check: `FfiVaultHandle::close()` drops handles cleanly without leaking unlocked secrets.
2. **`platforms/apple/Tests/BasePassUnitTests/**` & `platforms/apple/Tests/BasePassUITests/**`** *(XCTest & XCUITest sources compiled/run against `BasePass.xcodeproj` when XcodeGen + XCFramework are built; written against frozen Seam W5-S1 `BasePassVaultClient`, `BasePassAppGroupConfig`, `CredentialServiceMapper`)*:
   - `BasePassSharedTests.swift`: tests App Group container/path resolution, unexpanded `$(...)` Keychain access group rejection, `CredentialServiceMapper` domain/URL normalization, `BasePassTokens` dark/light/contrast palette parity, and `VaultCoordinator` lock/unlock/lookup/reveal/TOTP/passkey ceremonies using a mock `BasePassVaultClient`.
   - `BasePassCredentialProviderTests.swift`: tests password, TOTP, and passkey fill flows (and locked-vault fail-closed behavior) in `BasePassCredentialProvider`.
   - `BasePassMobileUITests.swift` (`XCUITest`): iOS Simulator UI flow covering launch, privacy shield on background, unlock flow, vault search/detail, and dynamic type / `2.0x` text scale accessibility labels.
3. **`platforms/android/app/src/test/**` & `platforms/android/app/src/androidTest/**`** *(JUnit 4 JVM unit tests + AndroidX instrumented tests written to run on API 26 & API 34 emulators against frozen Seam W5-S2 `BasePassVaultGateway`, `AutofillDomainResolver`, `BackupExclusionPolicy`)*:
   - `app/src/test/kotlin/app/basepass/android/AutofillAndPolicyUnitTest.kt`: tests `AutofillDomainResolver` trusted browser allowlist (rejecting spoofed `webDomain` from untrusted apps!), `BackupExclusionPolicy` sensitive file matching, and `BasePassTokens` Faience color tokens.
   - `app/src/androidTest/kotlin/app/basepass/android/BasePassInstrumentedE2ETest.kt`: Android API 26/34 instrumented test verifying `AndroidKeystoreInit`, `FLAG_SECURE` window flag on `MainActivity`, `allowBackup == false` + `data_extraction_rules.xml` presence, `BasePassAutofillService` + `BasePassCredentialProviderService` manifest registration & permission guards (`BIND_AUTOFILL_SERVICE`, `BIND_CREDENTIAL_PROVIDER_SERVICE`), and `19 MiB` mobile unlock + passkey flow.

---

### Seam W5-S8 — Browser Extension & Web Portals End-to-End Test Suite (`W5-E2E-WEB`, T36)

Owned exclusively by `W5-E2E-WEB`: `e2e/web/**` (`package.json`, `tsconfig.json`, `playwright.config.ts`, `tests/**`, `playwright/**`, `fixtures/**`, `README.md`).

- **Decided Dual-Layer Test Architecture (Explicit Contract Choice):**
  1. **Zero-Install Runnable Suite (`e2e/web/tests/*.test.ts` — `node:test` + `node:assert/strict`, runnable via `node --experimental-strip-types --test` AND `bun test` on Machine `333` with zero `npm install`!):**
     - `extension_bundle_e2e.test.ts`: verifies built `extension/dist/{chrome,firefox,edge,safari}/` bundles exist, stay strictly under `1.5 MiB` gzipped, contain valid MV3 manifests (PNG icons on Chrome/Edge, Gecko ID `basepass@basepass.app` on Firefox, strict CSP, zero `<all_urls>`), contain zero vault/secret storage or `WasmIpcClient` inside `content.js`, and exercise the full `BackgroundService` + `NativeHostBridge` + `ContentController` autofill, TOTP, passkey (`userGesture` + PRF), and cross-origin iframe refusal flows end-to-end.
     - `web_portals_e2e.test.ts`: starts an ephemeral loopback `127.0.0.1` `node:http` test server serving `web/dist/{send,request}/` (or source fallback) and `web/branded-viewer/` with the exact Private Base `/s/*` & `/s/r/*` security headers (`CSP`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`), fetches pages over HTTP, verifies headers + SRI hashes + Faience CSS token linkage + `theme.json` schema compliance (all 19 tokens, 10 copy keys, PNG magic bytes, zero SVG), and verifies Send decrypt / burn-after-read / password gating & Request X-Wing submission framing with zero plaintext in URLs or server logs.
  2. **Real-Browser Playwright Suite (`e2e/web/playwright/*.spec.ts` + `e2e/web/playwright.config.ts` + `e2e/web/package.json` pinning `@playwright/test: ^1.52.0` / compatible with host Playwright CLI `1.61.0`):**
     - `extension_chromium.spec.ts`: launches Chromium with `--load-extension=<repo>/extension/dist/chrome` against a local login/passkey/cross-origin-iframe fixture (`e2e/web/fixtures/`), verifies Closed Shadow DOM autofill menu, explicit-gesture fill, and cross-origin iframe phishing refusal.
     - `portals_browser.spec.ts`: opens Send and Request portal pages in Chromium & WebKit against the ephemeral loopback fixture server, asserts zero CSP console errors, `#1` URL fragment scrubbing after parse, light/dark Faience styling, Send unlock/reveal, and Request sealed submission with zero plaintext on the wire.
     - Run by Integrator when `e2e/web/node_modules/@playwright/test` is installed; otherwise type-checked / syntax-checked and honestly reported as `"Playwright specs written; runnable node:test E2E suite executed; real-browser Playwright awaits local npm install @playwright/test"`.

---

## 7. Acyclic Crate Dependency DAG (Wave 5 Additions)

- **`basepass-win-plugin`** *(implemented in Wave 5)* -> `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-platform` (`features = ["ipc"]`), `ciborium` (`0.2.2`), `base64`, `serde`, `serde_json`, `thiserror`, `tokio`, `uuid`, `zeroize`, `async-trait` (`0.1.92`), plus `#[target.'cfg(windows)'.dependencies]` `windows` (`0.62.2`) & `windows-core` (`0.62.2`). Strictly `#![deny(unsafe_code)]` with `unsafe` confined to `#[cfg(windows)]` FFI/COM modules. 100% Rune-free; never depended upon by `basepass-ffi` or `basepass-wasm`.
- **`basepass-store`** -> adds pure module `viewer_branding.rs` using existing `privatebase` (`BrandedViewerPin`, `LinkConfig`) and `basepass-store` deps (**zero new dependencies**). Remains `#![forbid(unsafe_code)]` and 100% Rune-free.
- **`basepass-wasm`** -> **unchanged dependency graph** (`tests/branded_viewer_theme.rs` reuses existing `link-core` and `basepass_crypto::sealed_envelope`). Remains `#![forbid(unsafe_code)]`, 100% Rune-free, and 100% `rmcp`-free.
- **`basepass-ffi`** -> **unchanged dependency graph** (`tests/e2e_mobile_ffi.rs` reuses existing dev-deps). Remains 100% free of `rune`, `rmcp`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`, and `basepass-win-plugin`.
- **`basepass-app` & `basepass-cli`** -> **unchanged dependency graphs** (new `e2e_desktop_*.rs` integration tests use existing deps/dev-deps). `basepass-app` and `basepass-theme` remain the **only** crates depending on `rune` / `rune-kit-core` / `rune-headless`.
- **Native host shells (`platforms/apple/`, `platforms/android/`, `platforms/windows/`) & Web (`web/`, `e2e/web/`)** -> sit strictly above `basepass-ffi`, `basepass-win-plugin`, `basepass-wasm`, and `extension/` with zero reverse edges into Rust crates.

---

## 8. Verified Third-Party Crate & Tooling Versions

All versions below were verified directly against `Cargo.lock`, `privatebase@f51b6f8f`, `~/.cargo/registry/src/`, or Machine `333` host tools on `2026-12-30`. Use these exact versions — never invent alternatives:

| Crate / Tool | Exact Version / Features | Verified Source | Consuming Lane(s) |
|---|---|---|---|
| `windows` *(Rust)* | `0.62.2` (`Win32_Foundation`, `Win32_Security_Credentials`, `Win32_System_Com`, `Win32_System_LibraryLoader`, `Win32_System_Ole`, `Win32_System_Threading`, `Win32_UI_WindowsAndMessaging`, `Security_Credentials_UI`) | `Cargo.lock` & `~/.cargo/registry/src/.../windows-0.62.2/Cargo.toml` & `privatebase@f51b6f8f/Cargo.toml:265` | `W5-WIN-PLUGIN` |
| `windows-core` *(Rust)* | `0.62.2` | `Cargo.lock` & `windows-0.62.2` | `W5-WIN-PLUGIN` |
| `ciborium` *(Rust)* | `0.2.2` | `Cargo.lock:1694` | `W5-WIN-PLUGIN` |
| `async-trait` *(Rust)* | `0.1.92` | `crates/basepass-store/Cargo.toml` | `W5-WIN-PLUGIN` |
| `uniffi` *(Rust)* | `0.31.0` (`features = ["tokio"]`, `bindgen-cli = ["uniffi/cli"]`) | Root `Cargo.toml:104`, `crates/basepass-ffi/Cargo.toml` | `W5-APPLE`, `W5-ANDROID`, `W5-E2E-MOBILE` |
| `rune` / `rune-kit-core` / `rune-headless` | `anomalyco/rune` `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"` | Root `Cargo.toml:56-79` | `W5-E2E-DESKTOP`, Integrator |
| `Xcode` / `Swift` | `Xcode 26.0` (`17A324`), `Swift 6.2`, iOS Simulators `18.6` & `26.0` | Machine `333` (`xcodebuild -version`, `xcrun simctl`) | `W5-APPLE`, `W5-E2E-MOBILE`, Integrator |
| `XcodeGen` | `2.46.0` | Machine `333` (`xcodegen --version`) | `W5-APPLE`, Integrator |
| `Android Gradle Plugin (AGP)` | `9.0.1` (`com.android.application`, built-in Kotlin, `compileSdk = 35`, `minSdk = 26`, JDK `17` target) | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:38` | `W5-ANDROID`, `W5-E2E-MOBILE` |
| `Gradle` | `9.9.1` (host installed; `gradle-wrapper.properties` targets `9.1.0+` / `9.9.1`) | Machine `333` (`gradle --version`) & `privatebase` | `W5-ANDROID` |
| `Kotlin` | `2.1.20` (AGP `9.0.1` built-in Kotlin / JVM unit tests) | `privatebase@f51b6f8f:sdks/kotlin/build.gradle.kts:20` | `W5-ANDROID`, `W5-E2E-MOBILE` |
| `androidx.credentials` | `1.5.0` (`credentials` + `credentials-play-services-auth`) | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:345-346` | `W5-ANDROID`, `W5-E2E-MOBILE` |
| `net.java.dev.jna:jna` | `5.17.0@aar` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:58,331` | `W5-ANDROID` |
| `kotlinx-coroutines-{core,android}` | `1.10.2` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:60,332` | `W5-ANDROID`, `W5-E2E-MOBILE` |
| `androidx.work:work-runtime-ktx` | `2.10.0` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:339` | `W5-ANDROID` |
| `androidx.startup:startup-runtime` | `1.2.0` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:341` | `W5-ANDROID` |
| `play-services-auth-blockstore` | `16.4.0` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:335` | `W5-ANDROID` |
| `androidx.test:{core,runner}` / `ext:junit` | `1.6.1` / `1.6.2` / `1.2.1`, `junit:junit:4.13.2` | `privatebase@f51b6f8f:sdks/kotlin/android/build.gradle.kts:348-353` | `W5-E2E-MOBILE` |
| `cargo-ndk` & Android NDK | **Not installed on Machine `333`** *(unverified locally; script targets `cargo-ndk >= 3.5`, Android NDK r26+/r27+, API `26`)* | Machine `333` check (`cargo-ndk: missing`) | `W5-ANDROID` |
| `Node` / `Bun` / `pnpm` | `Node v26.13.1`, `Bun 1.4.2`, `pnpm 11.25.0` | Machine `333` check | `W5-WEB-PORTALS`, `W5-SEC-AUDIT`, `W5-E2E-WEB` |
| `Playwright` | CLI `1.61.0` at `/opt/homebrew/bin/playwright` (`chromium-1254`, `webkit-2413` cached); `@playwright/test` npm pkg **not in default `NODE_PATH`** | Machine `333` check | `W5-E2E-WEB` |
| `typescript` / `esbuild` *(npm)* | `typescript ^5.8.3`, `esbuild ^0.25.2` (with `bun build` fallback) | `extension/package.json` | `W5-WEB-PORTALS`, `W5-E2E-WEB` |
| `cargo-audit` / `cargo-deny` | `cargo-audit 0.22.1` (**installed**); `cargo-deny` (**not installed on Machine `333`**) | Machine `333` check | `W5-SEC-AUDIT`, Integrator |

---

## 9. Named Headless Rune Scenes (Mandatory Preservation & E2E Coverage)

All **26 existing named scenes** registered in `crates/basepass-app/src/state.rs:2010` (`SCENES`) MUST remain 100% intact with zero regressions (0 duplicate sibling keys under `App::strict_keys(true)`, 0 layout overflows, 0 animating frames and `poll() == false` at rest):

1. Wave 2 core (8): `lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`.
2. Wave 3 views (6): `views-totp`, `views-generator`, `views-attachments`, `views-sends`, `views-sends-qr`, `views-requests`.
3. Wave 3 desktop (4): `desktop-quick-access`, `desktop-security`, `desktop-ctap-prompt`, `desktop-ipc-approval`.
4. Wave 4 views (4): `views-watchtower`, `views-shared-vaults`, `views-import-export`, `views-passkeys`.
5. Wave 4 responsive (4): `responsive-phone-list` (`390x844`), `responsive-phone-detail` (`390x844`), `responsive-phone-drawer` (`390x844`), `responsive-tablet-split` (`820x1180`).

Wave 5 adds **no** new mandatory scenes to `state::SCENES` (keeping `crates/basepass-app/src/` frozen across writer lanes). Instead, **`W5-E2E-DESKTOP`** exercises full multi-step interactive journeys across these scenes and state machines inside `crates/basepass-app/tests/e2e_desktop_rune.rs` (including all 4 polarity/contrast modes, `390x844` phone / `820x1180` tablet / `1180x740` desktop viewports, `PowerEvent::Sleep` & `Cmd+L` lock zeroization, Quick Access, Watchtower, Shared Vaults, Bitwarden Import/Export, and Passkeys).

Integrator scene regression verification:
```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo test -p basepass-app --test app_headless --test views_headless --test desktop_headless --test w4_views_headless --test responsive_headless --test e2e_desktop_rune
```
*(Plus `--scene` `--tree` `--snap` CLI verification if the Integrator modifies any Rune view while addressing a non-owned `W5-SEC-AUDIT` finding.)*

---

## 10. Mandatory Lane Report Template (`lane-reports/W5-<LANE>.md`)

Every writer lane MUST finish by writing `lane-reports/W5-<LANE>.md` with these exact 8 sections:

1. **Summary & Owned Files Written** (exact file paths created/modified/deleted)
2. **Public API Exposed & Frozen Seam Compliance** (confirming every signature/identifier in Section 6)
3. **Dependency Asks (for Integrator)** (exact crate/npm/Gradle/SPM versions, features, and target manifests — zero unverified versions!)
4. **Glue / Non-Owned File Requests (for Integrator)** (exact lines needed in integrator-owned files such as `Cargo.toml`, `.gitignore`, `crates/basepass-store/src/lib.rs`, or non-owned security findings for `W5-SEC-AUDIT`)
5. **APIs & Tool Versions Verified vs Assumed** (honestly distinguishing verified local source/tools vs platform SDKs not runnable on Machine `333` such as Android NDK / Windows 11 `webauthn.dll` / Playwright npm module)
6. **Tests Written** (exact test names, target platforms, and invariants asserted — explicitly noting which run on Machine `333` vs Android emulator / Windows 11 runner)
7. **Post-Quantum** (mandatory: list all PQ/hybrid primitives used AND a "Still Classical" table listing every classical primitive touched and the external standard/OS-hardware reason)
8. **Open Questions / Risks**

---

## 11. Integrator Gate (Mandatory Before Commit & Push)

All Cargo commands MUST use `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, run strictly **one build at a time** (never parallel cargo builds, never whole-workspace `--release`), and never wait on `/tmp/theuth-build.lock`.

Host profile for Machine `333` (`aarch64-apple-darwin`): **HAS** Rust `1.101.0`, iOS targets (`aarch64-apple-ios`, `aarch64-apple-ios-sim`), `wasm32-unknown-unknown`, `Xcode 26.0`, `Swift 6.2`, `XcodeGen 2.46.0`, `Node v26.13.1`, `Bun 1.4.2`, `cargo-audit 0.22.1`, Playwright CLI `1.61.0` (without `node_modules/@playwright/test`). **DOES NOT HAVE** Android NDK (`aarch64-linux-android-clang`), `cargo-ndk`, `cargo-deny`, or a native Windows 11 runner.

### A. Steps That MUST Run & Pass on Machine `333`

1. **Manifest, Pin & Glue Wiring:**
   - Verify all 11 Private Base crates in root `Cargo.toml` remain pinned to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` with `mcp` OFF by default.
   - Export `pub mod viewer_branding;` (and re-exports) in `crates/basepass-store/src/lib.rs`.
   - Update `.gitignore` for generated Apple/Android/Web/E2E build outputs (`platforms/apple/BasePass.xcodeproj/`, `platforms/apple/Generated/`, `platforms/android/.gradle/`, `platforms/android/build/`, `platforms/android/app/build/`, `web/dist/`, `e2e/web/playwright-report/`, `e2e/web/test-results/`).
   - Review `W5-SEC-AUDIT`'s non-owned findings and apply any Critical/High fixes before running gates.
2. **Workspace Check & Full Rust Tests (Including New Wave 5 E2E & Branded Viewer Tests):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test --workspace --no-fail-fast < /dev/null
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-store --test store_schema --test store_sync_history --test branded_viewer --test e2e_desktop_vault
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-wasm --test branded_viewer_theme
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-ffi --test ffi_facade --test e2e_mobile_ffi
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-win-plugin
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-app --test e2e_desktop_rune
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-cli --test e2e_desktop_cli < /dev/null
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-agent --no-default-features
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-agent --features mcp
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-watchtower --no-default-features
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-wasm --features standalone-sync
   ```
3. **Clippy & Formatting (Zero Warnings):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy -p basepass-agent --features mcp --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
4. **WASM32 Cross-Check & Clippy:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown
   CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-wasm --features standalone-sync --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings
   ```
5. **iOS / Apple Native Verification (`Xcode 26.0` + `XcodeGen 2.46.0` + `basepass-ffi`):**
   - Cross-check `basepass-ffi` for iOS device & Simulator + verify `rmcp` and desktop-crate isolation:
     ```bash
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios
     CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios-sim
     ```
   - Verify `cargo tree -p basepass-ffi -e normal -i <dep>` returns zero matches for `rmcp`, `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`, `basepass-win-plugin`.
   - Generate `platforms/apple/BasePass.xcodeproj` via `xcodegen generate --spec platforms/apple/project.yml`.
   - Build `BasePassFFI.xcframework` via `bash platforms/apple/Scripts/build-xcframework.sh --profile debug` (sequential, `CARGO_BUILD_JOBS=4`) and run unsigned simulator build & Swift unit tests (`CODE_SIGNING_ALLOWED=NO`):
     ```bash
     xcodebuild -project platforms/apple/BasePass.xcodeproj -scheme BasePassApp -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
     xcodebuild -project platforms/apple/BasePass.xcodeproj -scheme BasePassApp -destination 'platform=iOS Simulator,name=iPhone 16' CODE_SIGNING_ALLOWED=NO test-without-building || true
     ```
     *(If Simulator launch or `BasePassTokens` swift-test is faster/more deterministic, also verify `swift build --package-path platforms/apple/BasePassTokens` and run `BasePassUnitTests` cleanly; record exact Xcode destination & test counts in `W5-INTEGRATION.md`!)*
6. **Extension, Web Portals & Web E2E (`Node v26.13.1` / `Bun 1.4.2`):**
   ```bash
   npx tsc --noEmit -p extension/tsconfig.json
   node --experimental-strip-types --test extension/tests/*.test.ts
   bun test extension/tests
   node extension/scripts/build.mjs
   node web/scripts/build.mjs
   node --experimental-strip-types --test web/tests/*.test.ts
   bun test web/tests
   node --experimental-strip-types --test e2e/web/tests/*.test.ts
   bun test e2e/web/tests
   ```
7. **Supply-Chain & Static Hygiene Audit:**
   - Run `cargo audit` (installed `0.22.1` on Machine `333`; record advisory results honestly — note if offline DB fetch is blocked).
   - Verify: 0 `.unwrap()`/`.expect()` outside tests, 0 `todo!()`/`unimplemented!()`, 0 `#[ignore]`, 0 `orchidb`, `#![forbid(unsafe_code)]` intact on all 14 pure-Rust crates, `unsafe` in `basepass-win-plugin` confined strictly to `#[cfg(windows)]` with `// SAFETY:` comments, only public publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e` present, and `BASEPASS_PRIVATEBASE_*` env prefix everywhere.

### B. Compile-Only / Source-Written Steps (Must Be Stated Honestly in `lane-reports/W5-INTEGRATION.md`)

8. **Android (`W5-ANDROID` + `W5-E2E-MOBILE` Android sources):**
   - Machine `333` has **NO Android NDK** (`aarch64-linux-android-clang` missing) and **NO `cargo-ndk`**.
   - **What Integrator runs here:** Static manifest/XML validation (`xmllint` on `AndroidManifest.xml`, `data_extraction_rules.xml`, `full_backup_content.xml`, `credential_provider.xml`), Gradle script syntax / Kotlin symbol cross-check against `crates/basepass-ffi/src/android_jni.rs` (`Java_io_basepass_ffi_AndroidKeystoreInit_nativeInit`) and `uniffi.toml` (`shutdown`), plus UniFFI Kotlin binding codegen via `cargo run -p basepass-ffi --features bindgen-cli --bin basepass-bindgen -- generate --language kotlin ...` against host `libbasepass_ffi.dylib`!
   - **What Integrator MUST state honestly as `NOT RUN (ENV — no Android NDK / cargo-ndk / emulator on Machine 333)`:** `cargo-ndk` `libbasepass_ffi.so` cross-compilation, `./gradlew assembleDebug`, `./gradlew testDebugUnitTest`, and API 26/34 instrumented tests (`connectedDebugAndroidTest`).
9. **Windows 11 Passkey Plugin (`W5-WIN-PLUGIN`):**
   - **What Integrator runs here:**
     - Native macOS `cargo test -p basepass-win-plugin` (all cross-platform CBOR `authenticatorGetInfo`, CTAP2 <-> `basepass-ipc` translation, mock `DesktopPasskeyBridge`, and error-mapping tests).
     - `xmllint --noout platforms/windows/AppxManifest.xml` verifying XML validity and exact CLSID match (`6e8b9c42-4f1a-4b7d-9a2e-3c5d7e9f1b04`).
     - Compile-only check attempt (if `x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc` cross-check works without MSVC link libs — e.g. `cargo check -p basepass-win-plugin --target x86_64-pc-windows-msvc`; if `windows-msvc` C build scripts like `ring`/`blake3` require MSVC `cl.exe`, state that honestly!).
   - **What Integrator MUST state honestly as `NOT RUN (ENV — macOS host, no Windows 11 24H2+ / MSVC runner)`:** Windows COM `IPluginAuthenticator` registration, `webauthn.dll` `WebAuthNPluginAddAuthenticator` runtime call, and `MakeAppx.exe` dev MSIX sideloading.
10. **`cargo-deny` & Real-Browser Playwright (`@playwright/test`):**
    - **`cargo-deny`:** Not installed on Machine `333`; perform manual `cargo metadata` license check verifying all new direct crates (`windows 0.62.2`, `windows-core 0.62.2`, `ciborium 0.2.2`) are `MIT OR Apache-2.0` / `Apache-2.0` (allowed in `deny.toml`) and record `NOT RUN (ENV) / MANUAL PASS`.
    - **Playwright real-browser specs (`e2e/web/playwright/*.spec.ts`):** If `e2e/web/node_modules/@playwright/test` is absent on Machine `333`, run `node:test` + `bun test` on `e2e/web/tests/*.test.ts` (MUST PASS!) and state honestly that real-browser Playwright specs are `"source written, not run (awaiting npm install @playwright/test in CI)"`.
11. **Write `lane-reports/W5-INTEGRATION.md`, commit cleanly by logical area, and push `main`.**

---

## 12. Unresolved Questions / Open Decisions (With Recommended Answers)

1. **Private Base Branded Link Viewer signing key provisioning (`W5-WEB-PORTALS`):**
   - `web/branded-viewer/theme.json` and `BrandedViewerConfig` are ready to publish, but generating the real production developer signing key (`pb viewer keys create`), registering its public half in the Private Base console, and publishing release `seq = 1` (`pb viewer publish`) require owner control of the BasePass Private Base account (`16b298ce987a15b1100107555f7a8ca2`) and a paid plan (`E7827`).
   - **Recommended answer:** Ship `BrandedViewerConfig` with `key_id: None` by default in Wave 5 (configurable immediately via `BASEPASS_PRIVATEBASE_VIEWER_KEY_ID` and `BASEPASS_PRIVATEBASE_VIEWER_HOST`), validate `theme.json` + PNG logos + ML-DSA-65/Ed25519 signing/verification deterministically in `crates/basepass-wasm/tests/branded_viewer_theme.rs`, and pin the live 64-hex `key_id` once the owner runs `pb viewer keys create` & `pb viewer publish`.
2. **Future `basepass-ffi` ergonomics for Apple `ASCredentialIdentityStore` bulk sync & background `sync_for_at_most` (`W5-APPLE` / `W5-ANDROID`):**
   - Current `FfiVaultHandle` supports all on-demand AutoFill & Passkey ceremonies (`lookup_for_uri`, `reveal_credential`, `generate_totp`, `passkey_make_credential`, `passkey_get_assertion`) without modifying `crates/basepass-ffi/src/`. Proactive QuickType bar population (`ASCredentialIdentityStore.replaceCredentialIdentities`) and `BGAppRefreshTask` / `WorkManager` bounded sync will benefit from adding `list_credential_identities()` and `sync_for_at_most(timeout_ms)` to `basepass-ffi` in a follow-up PR.
   - **Recommended answer:** Keep `basepass-ffi` frozen in Wave 5 so all 3 mobile lanes (`W5-APPLE`, `W5-ANDROID`, `W5-E2E-MOBILE`) target a 100% verified, zero-churn FFI ABI; wire `CredentialIdentitySync` on top of `FfiCredentialMatch` and add bulk enumeration + bounded sync in a clean follow-up once mobile dev builds are live.
3. **`extension/manifests/safari.manifest.json` `"persistent": false` alongside `"service_worker"` (`W4-SEAM-REVIEW §3.5`):**
   - `extension/tests/manifests_and_safari.test.ts:73` currently asserts `safari.background.persistent === false`, while Safari 16.4+ warns when `persistent` appears next to `service_worker`.
   - **Recommended answer:** Keep `"persistent": false` during Wave 5 so existing tests stay untouched without weakening assertions; if targeting Safari 17+ only, remove `"persistent"` and update the assertion in one explicit post-Wave-5 commit.
4. **Compact phone `< 640 pt` right-hand inspector access (`W4-SEAM-REVIEW §3.6`) & tablet title truncation (`W4-INTEGRATION §7`):**
   - On `< 640 pt` phones, the four Wave 4 feature views (`Watchtower`, `Shared Vaults`, `Import/Export`, `Passkeys`) render `main_pane` without a header trigger calling `state.responsive.open_detail()` to reveal their `inspector_view` (including the Export Vault form).
   - **Recommended answer:** Keep `crates/basepass-app/src/` frozen across Wave 5 writer lanes to preserve zero-overlap discipline; track as a small Integrator / post-Wave-5 Rune polish patch verified with `--snap` at `390x844` and `820x1180`.
5. **Playwright npm install in CI vs zero-install `node:test` on Machine `333` (`W5-E2E-WEB`):**
   - Machine `333` has the `playwright 1.61.0` CLI and cached Chromium/WebKit browsers, but `@playwright/test` is not installed in `node_modules`.
   - **Recommended answer:** Run `e2e/web/tests/*.test.ts` (`node:test` + `bun test` against real built extension bundles and an ephemeral loopback HTTP portal fixture) as the mandatory Machine `333` gate, and ship `e2e/web/playwright/*.spec.ts` ready for `npm ci && npx playwright test` in CI.
