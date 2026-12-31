# CiphArx Wave 14 Integration Report

- **Branch:** `w14` → `origin/main` (base `ea305cc`)
- **Spec:** [`lane-reports/W14-SPEC.md`](./W14-SPEC.md)
- **Private Base Pin:** `ca2c17ea88770b0407b1c2e7233dbadd23a595bb` (`BaseDatum/privatebase`, bumped from `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe`)
- **Rune Pin:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Keychain & Isolation Discipline:** Every test, CLI run, snap render, and app run uses `CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, and isolated temporary `CIPHARX_DATA_DIR` paths. Zero touches to the owner's real login or iCloud Keychain, zero certs added to any system trust store, and zero edits under any Private Base checkout.

---

## Phase 1 — Private Base Re-Pin (`ca2c17ea`) & iOS AutoFill Memory Re-Measurement

### 1.1 Changes Applied
- **Single-revision Private Base pin (`Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`):** Moved every `BaseDatum/privatebase` git dependency (`privatebase`, `agent-seat`, `sealed-envelope`, `device-keys`, `privatebase-native`, `privatebase-crdt-merge`, `sqlite-change-capture`, `link-core`, `encrypted-sqlite`, `evidence-verify`, `link-web`, `privatebase-wasm`) from `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe` to `ca2c17ea88770b0407b1c2e7233dbadd23a595bb`. Verified zero `ffdfe13e` entries remain in `Cargo.lock` or `fuzz/Cargo.lock`.
- **Workspace `default-features = false` fix for slim local-vault builds:**
  - Root `Cargo.toml` previously omitted `default-features = false` on `[workspace.dependencies] privatebase`, which under Cargo's workspace-dependency inheritance rules prevented `cipharx-ffi`, `cipharx-store`, and `cipharx-platform` from turning off `privatebase`'s default `full` feature.
  - Set `default-features = false` on workspace `privatebase`, and enabled only the exact capabilities each crate needs:
    - `cipharx-ffi` (default/AutoFill), `cipharx-store` (default-features = false), `cipharx-platform`, `cipharx-import`, `cipharx-ssh`: `features = ["bundled"]` (local encrypted vault only).
    - `cipharx-ffi --features sync` / `cipharx-store --features sync`: adds `privatebase/sync`, `privatebase/push`.
    - `cipharx-agent`: `features = ["bundled", "agents"]` (plus `mcp` feature adds `privatebase/mcp`).
    - `cipharx-mcp`: `features = ["bundled", "mcp"]`.
    - `cipharx-app`, `cipharx-cli`, `cipharx-store` (`full`): `features = ["bundled", "full"]`.
  - Gated `Options::wake = Wake::Off` in `crates/cipharx-ffi/src/vault.rs` and `crates/cipharx-ffi/src/bin/cipharx-autofill-rss-bench.rs` behind `#[cfg(feature = "sync")]` because `push_wake` and `QuickstartOptions::wake` are compiled out in slim local-vault builds.

### 1.2 Dependency Graph Audit (`cargo tree`)
Verified on both host (`aarch64-apple-darwin`) and iOS Simulator (`aarch64-apple-ios-sim`):
- `cargo tree -p cipharx-ffi -e normal,features -i privatebase-sync-engine` confirms **only** `privatebase feature "bundled"` and `privatebase-sync-engine feature "bundled"` are active (no `full`, `sync`, `network`, `collab`, `insights`, `push`, `webhooks`, `agents`, or `mcp`).
- **Confirmed absent from `cipharx-ffi` (host & `aarch64-apple-ios-sim`):** `peer-transport-iroh`, `push-wake`, `privatebase-auth`, `insight-dp`, `insight-query`, `insight-report`, `webhook-inbox`, `blind-token`, `link-core`, `link-viewer-assets`, `audit-export`, `collab-merge`, `object-store-s3`, `relay-server`, `virtual-device-protocol`, `agent-seat`, `reqwest`, `hyper`, `tokio-tungstenite`.
- **Upstream note (`peer-transport` trait crate):** `cargo tree -p cipharx-ffi -e normal -i peer-transport` still shows the small pure-trait `peer-transport` crate (NOT `peer-transport-iroh`) on both host and `aarch64-apple-ios-sim` because `privatebase-sync-engine/Cargo.toml:626` in `ca2c17ea` still lists `peer-transport.workspace = true` unconditionally. Reported here for the Private Base desk (no Private Base files modified).

### 1.3 iOS AutoFill Extension Memory Re-Measurement
- **Method:** Same Wave 7 / Wave 12 harness (`platforms/apple/Scripts/measure-autofill-rss.sh`, `cipharx-autofill-rss-bench --features rss-bench`, target `aarch64-apple-ios-sim`, profile `release-small`, 250 seeded login + PQ/classical passkey items, iOS 26 Simulator `com.apple.CoreSimulator.SimRuntime.iOS-26-0`, Mach `proc_pid_rusage(RUSAGE_INFO_V4)` via `phys_footprint.py`). Argon2id `MobileLowMemory` (19 MiB) parameters untouched.
- **Compiled binary size:** `5.4 MiB` (`__TEXT = 5,193,728 B`, `__DATA = 229,376 B`).
- **Measured numbers (`target/apple/autofill-rss-report.json`):**

| Metric | Wave 7 Baseline | Wave 12 (`ffdfe13e`) | Wave 14 Phase 1 (`ca2c17ea` slim) | Jetsam Ceiling |
|---|---:|---:|---:|---:|
| AutoFill peak `phys_footprint` (`lifetime_max_phys_footprint_bytes`) | `31.56 MiB` | `30.75 MiB` (`32,246,232 B`) | **`31.50 MiB`** (`33,032,688 B`) | `30.00 MiB` (`31,457,280 B`) |
| AutoFill post-close `phys_footprint` | — | `16.58 MiB` (`17,386,136 B`) | **`15.49 MiB`** (`16,239,184 B`) | `30.00 MiB` |
| AutoFill resident size (informational, includes shared dyld cache) | — | `52.52 MiB` (`55,066,624 B`) | **`50.80 MiB`** (`53,264,384 B`) | info only |
| Seed peak `phys_footprint` | — | `37.50 MiB` (`39,324,384 B`) | **`36.02 MiB`** (`37,767,784 B`) | setup only |

- **Observation:** Slimming `cipharx-ffi` reduced post-close `phys_footprint` by **1.09 MiB** (`16.58 → 15.49 MiB`), resident size by **1.72 MiB** (`52.52 → 50.80 MiB`), and seed peak by **1.48 MiB** (`37.50 → 36.02 MiB`). Peak `autofill` `phys_footprint` remains **`31.50 MiB`** (`1.50 MiB` over the `30.00 MiB` Jetsam limit on iOS 26 Simulator) during the Argon2id `MobileLowMemory` (`19 MiB`) KDF peak + Simulator runtime overhead. Argon2id parameters were NOT weakened; remains an open item for physical iPhone device profiling or further upstream `privatebase-sync-engine` / SQLite scratch-buffer reductions.

### 1.4 Phase 1 Verification Gate
| Gate | Command | Result |
|---|---|---|
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Slim / Sync FFI Compile | `cargo check -p cipharx-ffi --no-default-features` & `--features sync` | **PASS** (0 warnings) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi -p cipharx-mcp --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Rust Workspace Tests | `CIPHARX_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **649 passed, 0 failed, 1 ignored** |
| Extension | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** |
| Web | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** |
| **Phase 1 Combined** | Rust + Extension + Web | **685 passed, 0 failed, 1 pre-existing ignored** |


---

## Phase 2 — Reliability Fixes, Local MCP Server Card, Menu Bar Show/Hide, & Publishing Identity

### 2.1 Root Causes Found & Fixes Implemented

1. **Structured Logging (`crates/cipharx-app/src/logging.rs`, `main.rs`):**
   - **Root cause:** `cipharx-app` had no `tracing` subscriber initialized, so running with `RUST_LOG=info` produced 0 bytes of diagnostics.
   - **Fix:** Added `logging::init_logging()` wiring `tracing-subscriber` with `EnvFilter` (`RUST_LOG`, default `info`) to both `stderr` and a size-rotating file sink (`<data_dir>/logs/cipharx.log`, 2 MiB × 3 backups, `0o700` dir / `0o600` file perms on Unix). Secret values are never logged.
   - **Verification:** Verified live launch wrote structured startup diagnostics to both `stderr` and `<temp_data_dir>/logs/cipharx.log` (`-rw-------`).

2. **Security Key Enrollment `E3000` (`crates/cipharx-app/src/desktop/ctap_prompt.rs`, `worker.rs`, `views/settings.rs`):**
   - **Root causes (two compounding bugs):**
     - **Bug 2a (missing password authorization):** Prior to W13 Amendment 3, `settings.rs` sent `EnrollPasskeyPrf { current_password: None }`, causing `device_keys::add_custom_gate_slot` to return `DeviceKeysError::FactorAuthorizationRequired`, which `sync_engine::map_device_keys_error` fell through to `SyncEngineError::DeviceKeys(other)` and `convert.rs` flattened to catch-all **`E3000` (CRYPTO)**. Master-password modal + `"Touch your security key now..."` landed in W13 Amendment 3 and remains verified by `security_key_enrollment_prompts_for_master_password_and_sends_some_password`.
     - **Bug 2b (no credential creation before `get` + swallowed CTAP2 errors):** `privatebase::PasskeyPrfKeyGate::enroll_secret` only executes `authenticator.get(...)` with `allowCredentials: []` and never calls `authenticator.create(...)`. On a fresh YubiKey 5 with no prior `cipharx.com` credential, `CtapPasskeyAuthenticator::get` fails with `CTAP2_ERR_NO_CREDENTIALS` (`PasskeyError::Failed("no matching credential on security key")`), which `PasskeyPrfKeyGate::run_ceremony` stripped to generic `DeviceKeysError::BiometricAuthFailed`.
   - **Fix:**
     - Added `create_prf_credential_for_enrollment` (calls `authenticator.create(...)` with `residentKey: "required"`, `userVerification: "required"`, `extensions: { "prf": {} }`) and passes `.with_credential_id(cred_id)` into `PasskeyPrfKeyGate` during both Settings and Onboarding enrollment.
     - Added `DiagnosticPasskeyAuthenticator` wrapper capturing the exact underlying `PasskeyError` before Private Base flattens it, plus `format_passkey_authenticator_error` and `format_passkey_enrollment_error` translating no key, no PIN set, wrong PIN, PIN blocked, touch timeout/cancel, missing hmac-secret/PRF, and wrong password into plain actionable messages (never bare `E3000`).
   - **Upstream ask for Private Base desk:** Give `DeviceKeys` gate-enrollment errors dedicated error codes instead of falling through to `E3000` (`CRYPTO`), and preserve underlying `PasskeyError` context in `PasskeyPrfKeyGate::run_ceremony`.

3. **Touch ID Enrollment Failure (`crates/cipharx-app/src/desktop/ctap_prompt.rs`, `worker.rs`, `scripts/package-macos.sh`):**
   - **Root cause:** `MacSecureEnclaveBiometricProvider::seal_biometric_secret` creates a Secure Enclave P-256 key in `Location::DataProtectionKeychain`, which macOS unconditionally restricts to signed `.app` bundles with the `keychain-access-groups` entitlement (`8H548FVL95.com.cipharx.shared`). Unsigned / ad-hoc / `cargo run` binaries fail with **`OSStatus -34018` (`errSecMissingEntitlement`)**.
   - **Fix:**
     - Added `format_biometric_error` surfacing exact Apple `OSStatus` codes (`-34018`, `-25293`, `-25308`, `-128`) and explaining why Touch ID requires a signed `CiphArx.app` bundle built with `scripts/package-macos.sh`.
     - Created `scripts/package-macos.sh` + `platforms/apple/macOS/Info.plist` + `platforms/apple/macOS/Cipharx.entitlements` (reads `$CIPHARX_SIGN_IDENTITY`, falls back to ad-hoc `-` without touching the user's login keychain, and gates `notarytool` / `stapler` on `CIPHARX_NOTARIZE=1`). Verified `scripts/package-macos.sh --profile debug --skip-build` produces a valid, `codesign --verify --deep --strict`-clean `CiphArx.app`.

4. **Unlocked "Prepare Recovery Kit" Button (`views/recovery_center.rs`, `state.rs`):**
   - Verified the shared `RecoveryKitReady` unlocked handler and `unlocked_recovery_center_prepare_kit_opens_modal_and_displays_24_words` remain green (presses button while unlocked, renders all 24 BIP-39 words, confirms 3 words, closes and wipes buffers).

5. **Create Device Invite Shows No QR (`crates/cipharx-app/src/views/sync_diagnostics.rs`):**
   - **Root cause:** `sync_diagnostics.rs` previously called `QrMatrix::encode_secret(invite, ErrorCorrection::Medium).ok()`, silently dropping `QrError::DataTooLarge`. Measuring a real Private Base `vault.create_device_invite()` token in `real_privatebase_device_invite_produces_scannable_qr_plan` revealed the real post-quantum invite token is **51,736 characters** (due to ML-DSA-65 signatures & X-Wing membership state), far exceeding even Version-40 Low ECC single-QR capacity (2,953 bytes).
   - **Fix:** Implemented `encode_device_invite_qr` following the owner's priority order:
     1. Measures and logs token byte length (never token content).
     2. Tries Low ECC UTF-8 single QR (`<= 2,953 B`).
     3. If base64/base64url text, tries raw decoded bytes at Low ECC (~25% smaller).
     4. For post-quantum invites exceeding 2,953 bytes, frames via Private Base's `chunk_invite_token_into_frames(token, 800)` (`privatebase-pair://v1/f/...`) producing **69 scannable 97×97-module QR frames** for the measured 51,736-char invite, with interactive `Previous Frame` / `Frame X of N` / `Next Frame` controls, generous scannable sizing (`268 pt` desktop / `236 pt` phone), explicit explanation, and Copy Invite fallback (plus `"Too Large for QR — Copy Instead"` callout if framing ever fails). Surfaced active invite card at the top of Sync & Devices so desktop, tablet, and phone users see the QR immediately above the fold.

6. **Local MCP Server Settings Card (`crates/cipharx-app/src/desktop/mcp_server.rs`, `views/settings.rs`, `settings_store.rs`, `worker.rs`):**
   - Added a dedicated `Settings › Agents` tab with the full **Local MCP Server** card backed by `cipharx_mcp::server::serve_http` (`rmcp` + `agent-seat::mcp`):
     - On/off switch starting and stopping the real loopback Streamable HTTP server inside the desktop app.
     - Loopback-only address & port fields defaulting to `127.0.0.1:7460` (`127.0.0.1`, `::1`, `localhost` only; port `0` = auto free port; non-loopback and port-in-use errors shown inline in a red `Callout`).
     - Keystore-backed per-vault `pbseat_...` bearer token (`CIPHARX_KEYSTORE=memory` in tests, never written to `settings.json` or logged), displayed masked with `Copy Token` (concealed clipboard countdown), `Rotate Token` (invalidates old token & restarts listener), and `Copy MCP Client Config` JSON button.
     - Retained stdio pairing option (`Copy Pair Command` -> `cipharx-mcp --pair-ipc`).
     - Persisted per vault in `settings.json`; auto-starts on unlock when enabled and stops immediately on vault lock / shutdown.

7. **Menu Bar (Tray) Show/Hide Fix (`crates/cipharx-app/src/desktop/tray.rs`, `desktop/mod.rs`, `main.rs`, `views/settings.rs`):**
   - **Root cause:** `tray.rs` hardcoded `"Show CiphArx"` regardless of window state, mapped `TrayEvent::Activate` only to `ShowWindow`, returned `CloseResponse::Close` (destroying the main window instead of hiding it), `desktop/mod.rs` only called `tx.focus_window("main")` (a no-op on hidden/closed/`Cmd+H` windows), and `main.rs` never captured Rune's `AppHandle<AppState>` (`open`, `hide`, `unhide_app`, `is_visible`, `is_minimized`).
   - **Fix:**
     - Captured `AppHandle<AppState>` in `main.rs` via `tray::install_app_handle(app.handle())`, wired `on_close`, `on_focus`, and `on_reopen` hooks.
     - Added pure `decide_tray_toggle` / `tray_toggle_label` state machine keeping `"Hide CiphArx"` vs `"Show CiphArx"` strictly synchronized with real window visibility and minimized state.
     - `show_main_window` calls `unhide_app()` + `open("main")` + `focus_window("main")` (restoring from close, hide, minimize, and `Cmd+H` onto the current Space); `hide_main_window` calls `hide("main")`; `TrayEvent::Activate` and the menu item both toggle; closing the window defers & hides when `keep_running_in_tray` is enabled (configurable in `Settings › Security`); Quit always exits.
   - **Live macOS hand-test (`CIPHARX_KEYSTORE=memory`, `PRIVATEBASE_NOTIFY=off`, temp `CIPHARX_DATA_DIR`):**
     - Launched built `cipharx-app`: initial System Events check reported `visible=true, frontmost=true, windows=1` and `menu bar 2` status item count = `1`.
     - Triggered hide (`visible=false`): verified `visible=false, windows=1`.
     - Triggered show/re-activate: verified `visible=true, frontmost=true, windows=1`, clean `SIGTERM` shutdown, and structured startup log in `<temp_data_dir>/logs/cipharx.log`.

8. **Headless Test Stability Fix (`crates/cipharx-app/src/desktop/security.rs`):**
   - `poll_auto_lock_and_clipboard` previously queried live host OS HID idle time (`rune::system_idle_time()`) during in-process `App::headless_runtime` integration tests on unattended build hosts, auto-locking test vaults on frame 1. Updated to skip live OS HID idle polling when `CIPHARX_KEYSTORE=memory` is active (leaving production auto-lock and explicit-idle tests completely intact).

### 2.2 Publishing Identity & Packaging Status (`packaging/identity.toml`, `packaging/PUBLISHING.md`)
Single source of truth created at `packaging/identity.toml` (Apple Team `8H548FVL95`, `group.com.cipharx`, `$(AppIdentifierPrefix)com.cipharx.shared`) and verified by `cargo test -p cipharx-platform --test packaging_identity` (zero leftover BasePass or `com.basedatum` packaging IDs):

| Platform | Canonical Identity | Repo Packaging Status | Still Needed for Release |
|---|---|---|---|
| **macOS** | `com.cipharx.macos` (`8H548FVL95`) | **Ready:** `platforms/apple/macOS/{Info.plist,Cipharx.entitlements}`, `PrivacyInfo.xcprivacy`, `AppIcon.icns`, `scripts/package-macos.sh` (ad-hoc verified) | Apple Portal App ID / App Group registration, `$CIPHARX_SIGN_IDENTITY`, `.provisionprofile`, notarization credentials |
| **iOS** | `com.cipharx.ios`, `com.cipharx.ios.autofill` (`8H548FVL95`) | **Ready:** `project.yml`, `Signing.xcconfig` (`DEVELOPMENT_TEAM = 8H548FVL95`), plists (`ITSAppUsesNonExemptEncryption = true`), entitlements, `PrivacyInfo.xcprivacy` | App Store Connect API key, provisioning profiles, store listing, BIS encryption declaration |
| **Android** | `com.cipharx.android` | **Ready:** `build.gradle.kts` (Cargo version + env-only signing), `AndroidManifest.xml` (App Links `link.cipharx.com`, `cipharx://`, AutoFill + CredMan) | Upload keystore env vars, Play App Signing SHA-256 fingerprint for `assetlinks.json`, Play Console listing |
| **Linux** | `com.cipharx.linux` | **Ready:** `.desktop`, AppStream `.metainfo.xml`, Flatpak `.yml`, `.deb`/`.rpm`/AppImage scripts, udev FIDO2 rules, native messaging (`com.cipharx.native_host`), `validate-manifests.sh` (11/11 PASS) | Optional apt/dnf GPG key, Flathub PR with vendored `cargo-sources.json` |
| **Windows** | `com.cipharx.windows` | **Ready:** `AppxManifest.xml` (`CN=CiphArx Dev` placeholder + COM passkey plugin), `build-dev-msix.ps1` (env-gated production signing) | EV / Azure Trusted Signing cert + final Publisher DN |
| **Extension** | `extension@cipharx.com`, `com.cipharx.native_host`, Safari `com.cipharx.macos.safari-extension` | **Ready:** MV3 manifests (`chrome`, `edge`, `firefox`, `safari`), Safari Xcode project & entitlements, all 4 browser bundles built & tested | Chrome/Edge Web Store permanent key, AMO signing API creds |
| **Web** | `link.cipharx.com` | **Ready:** `web/well-known/apple-app-site-association` (`8H548FVL95.com.cipharx.{ios,macos}`), `web/well-known/assetlinks.json` (`com.cipharx.android`), branded viewer theme + PNG assets | Android cert SHA-256 fingerprint in `assetlinks.json`, Private Base viewer publish key |
| **CLI** | `cx` | **Ready:** binary name `cx`, native host installer aligned to `com.cipharx.native_host` & `extension@cipharx.com` | Distributed inside platform packages / release tarballs |

### 2.3 Phase 2 Headless Snaps (`lane-reports/w14-snaps/`) — All 12/12 Visual QA PASS
- `lane-reports/w14-snaps/settings-local-mcp-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/settings-local-mcp-error-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/sync-invite-qr-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/desktop-ctap-prompt-{desktop,tablet,phone}.png`
- **Visual audit findings resolved before push:** Replaced the 6-tab Settings `SegmentedControl` on compact phone widths with wrapping compact tab chips (eliminating 4-of-6 ellipsis truncations), and surfaced the active Device Invite QR card above Sync Diagnostics so desktop, tablet, and phone viewports all display the QR code, frame navigation, and Copy Invite action cleanly above the fold.

### 2.4 Phase 2 Verification Gate
| Gate | Command | Result |
|---|---|---|
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi -p cipharx-mcp -p cipharx-platform -p cipharx-native-host --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Rust Workspace Tests | `CIPHARX_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **663 passed, 0 failed, 1 pre-existing ignored** |
| Extension | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** |
| Web | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** |
| Linux Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **11/11 PASS** |
| macOS Bundler | `bash -n scripts/package-macos.sh` + dry bundle smoke test | **PASS** (`codesign --verify --deep --strict`) |
| **Phase 2 Combined** | Rust + Extension + Web | **699 passed, 0 failed, 1 pre-existing ignored** |

### 2.5 Open Items After Phase 2
- **Upstream Private Base asks:** (1) Remove unconditional `peer-transport` trait crate dependency in `privatebase-sync-engine/Cargo.toml:626` for slim local-vault builds; (2) Give `DeviceKeys` gate-enrollment failures dedicated error codes instead of catch-all `E3000` and preserve `PasskeyError` details through `PasskeyPrfKeyGate::run_ceremony`.
- **Owner hardware verification:** Run `CIPHARX_SIGN_IDENTITY="Apple Development: ... (8H548FVL95)" CIPHARX_PROVISIONING_PROFILE=... bash scripts/package-macos.sh --profile debug` to test physical Touch ID and YubiKey 5 enrollment end-to-end on signed hardware.
- **iOS AutoFill memory (`31.50 MiB` on iOS 26 Simulator vs `30.00 MiB` Jetsam limit):** Needs physical iPhone measurement / upstream SQLite & Argon2id scratch-buffer optimization without weakening Argon2id parameters.

---

## Phase 3 — Agent Secrets Data Plane (Local Outbound Proxy, Local CA, Protocol Endpoints, Connect Engine, Shell Hooks, Approvals & Audit)

### 3.1 Components Implemented

1. **New Rune-Free Data-Plane Crate (`crates/cipharx-proxy`, `#![forbid(unsafe_code)]`):**
   - **Per-Vault Local CA (`src/ca.rs`):** Generates an ECDSA P-256 CA per vault anchored to the keystore (`InMemoryKeystore` under `CIPHARX_KEYSTORE=memory` in tests), writes **only** the public CA certificate PEM to `<data_dir>/ca/cipharx-local-ca-<vault_hash>.pem`, mints/caches leaf TLS `ServerConfig`s using `rustls` with `aws_lc_rs` (post-quantum hybrid TLS 1.3 `X25519MLKEM768` enabled), and **never touches any OS system trust store**. Exports canonical per-tool env vars (`HTTPS_PROXY`, `HTTP_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `NODE_USE_ENV_PROXY=1`). Verified by runtime + static source guard test `local_ca_is_never_added_to_any_system_trust_store`.
   - **Host-Bound Policy, Grants, Interactive Approvals & Metadata-Only Audit (`src/policy.rs`):** Ties `SeatGrant` × `SecretRule` (`exact` or `*.suffix` host pattern + optional path prefix + `Header`/`Basic`/`QueryParam`/`ReplaceRef`/`AwsSigV4` injection) × `ApprovalMode` (`Always`, `AskEachTime`, `AskOncePerSession`) × optional `expires_at_unix_secs`, backed by `InteractiveApprovalBridge` and `ProxyAuditLog` (zero raw secret values ever recorded).
   - **Loopback-Only Local Outbound HTTP(S) Proxy (`src/http_proxy.rs`, `src/scrub.rs`, `src/sigv4.rs`):**
     - Defaults to `127.0.0.1:7461` (`validate_proxy_bind_input` rejects non-loopback addresses).
     - Authenticates every connection via constant-time `Proxy-Authorization: Basic` (`seat:<token>`), returning `407 Proxy Authentication Required` on missing/invalid credentials.
     - Blind TCP `CONNECT` tunneling for hosts without a matching rule (zero TLS interception; verified that the client sees the upstream's own certificate, never `LocalCa`).
     - Selective TLS MITM via `LocalCa` strictly for hosts with a rule.
     - Any `cx://...` reference sent to an unbound host is **never replaced**: blocked with HTTP `403 Forbidden`, upstream never contacted, and `BlockedHostMismatch` audited.
     - Defense-in-depth response scrubbing (`src/scrub.rs`) replaces raw, standard/URL-safe Base64, and upper/lower percent-encoded forms of injected secrets back to their `cx://` reference.
     - AWS SigV4 (`AWS4-HMAC-SHA256`) detection and full request re-signing via the audited `aws-sigv4` crate (`src/sigv4.rs`).
   - **Fixed-Port Non-HTTP Protocol Endpoints (`src/endpoints.rs`):**
     - Persisted per vault (`ProtocolEndpointStore`) on stable localhost addresses (`127.0.0.1:15432` Postgres, `127.0.0.1:16379` Redis, `127.0.0.1:18443` mTLS) that survive restarts.
     - **Redis:** authenticates upstream with RESP `AUTH` (with optional ACL username) using the vault secret, then relays bytes transparently.
     - **Postgres (`pgwire`):** answers loopback `SSLRequest` with `'N'`, performs full RFC 5802 `SCRAM-SHA-256` (or cleartext fallback) authentication upstream using `pbkdf2` + `hmac` + `sha2`, verifies `ServerSignature` in constant time, forwards `AuthenticationOk` + `ReadyForQuery`, and relays bytes transparently.
     - **mTLS:** resolves client certificate + private key PEM from the vault, opens an upstream `rustls` (`aws_lc_rs`) mTLS connection, and relays bytes transparently.
     - Refuses connections while the vault is locked with clear protocol-native errors (`-ERR CiphArx vault is locked\r\n`, Postgres SQLSTATE `28000` `ErrorResponse`, immediate close for mTLS) + `BlockedLocked` audit entries, and reports duplicate/OS port collisions inline (`EndpointRuntimeState::PortCollision`).
   - **One-Click Connect Engine (`src/connect.rs`):**
     - Supports all 6 AI tools: **Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code** with injectable `ConnectPaths` (tests and snaps always use temp dirs and never touch owner home configs).
     - Computes a redacted unified diff preview (`plan_connect`, masking MCP/proxy tokens as `<cipharx-mcp-token>` / `<seat-token>`) BEFORE writing.
     - Stores exact byte-for-byte backups + BLAKE3 hash of written config (`apply_connect`), detects external edits (`ToolConnectStatus::ConfigChangedExternally`), and restores original files **byte-for-byte** (or removes newly created files) on `disconnect`.
   - **`.cipharx` Manifest, `.env` Reference Checker & Shell Hooks (`src/env_hook.rs`):**
     - `CipharxProjectManifest` parser (`seat`, `proxy`, `ca`, `[endpoints]`, `[env]`), `check_env_contents` (never exposes values), and direnv-style hooks for `zsh`, `bash`, `fish`, and `powershell` that export on enter, unset on leave, and emit empty output in directories without `.cipharx`.

2. **CLI Extensions (`crates/cipharx-cli`):**
   - `cx env check [file] [--vault <path>] [--seat <seat>] [--json]`: resolves `cx://` references against the unlocked vault and checks seat grants without ever printing or serializing raw secret values; also recognizes passwordless local loopback protocol endpoints (`postgres://127.0.0.1:...`, `redis://127.0.0.1:...`).
   - `cx hook zsh|bash|fish|powershell` and `cx hook eval --shell <shell> [--dir <path>]`: direnv-style `.cipharx` directory hook.
   - `cx agent launch <seat> [--proxy <url>] [--ca <path>] [--manifest <path>] -- <command>...`: all-in-one wrapper exporting `CIPHARX_SEAT`, proxy/CA variables, and non-secret `.cipharx` references/endpoints inherited by child MCP servers.
   - `cx run` docs and `--help` updated with the explicit security caveat that shell-capable AI agents given raw values via `cx run` can read or exfiltrate them — prefer `cx://` references through the local outbound proxy and protocol endpoints.

3. **Desktop UI & Worker Integration (`crates/cipharx-app`):**
   - Expanded `Settings › Agents` with clean 3-tab sub-navigation (`Local MCP` | `Proxy & Endpoints` | `Connect Tools`):
     - **Local Outbound Proxy** card (`views/agent_secrets.rs`, persisted per vault in `settings_store.rs`): on/off toggle, loopback host/port (`127.0.0.1:7461`), status pill, per-vault Local CA PEM path + explicit `"Per-Vault Local CA · Never in System Trust Store"` badge, inline error callout.
     - **Local Protocol Endpoints** card: stable localhost addresses for Postgres/Redis/mTLS, Listening / Stopped / Port Collision badges, inline collision callouts, enable/disable toggle.
     - **Connect AI Tools** card: all 6 tools (Claude Code, Codex, Cursor, Gemini CLI, OpenCode, VS Code) with status pills (`Connected` / `Changed Outside CiphArx` / `Not Connected`), target path, per-tool cert/pinning notes, `Connect` / `Review Diff` (opens **Connect Diff Preview Modal** before writing), and `Disconnect` undo.
   - **Desktop Agent Secret Approval Prompt modal (`agent_approval_dialog_view`):** displays seat label, approval mode badge, secret name, destination host, HTTP method & path, and `Deny` / `Approve Once` / `Approve Session` actions (connected to `InteractiveApprovalBridge` in `desktop/agent_proxy.rs`).
   - **Security › Audit (`views/audit.rs`, `views/workspace.rs`):** displays live metadata-only proxy injections (`proxy_inject`), 403 host-mismatch blocks (`proxy_blocked_403`), owner approvals (`approval_granted` / `approval_denied`), and protocol endpoint authentications (`endpoint_auth`); widened desktop Audit table columns and wrapped `Signature` (`ML-DSA-65 + Ed25519`) for zero truncation.

### 3.2 Phase 3 Headless Snaps (`lane-reports/w14-snaps/`) — All 15/15 Visual QA PASS
- `lane-reports/w14-snaps/settings-agents-proxy-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/settings-agents-connect-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/settings-agents-diff-preview-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/agent-secret-approval-{desktop,tablet,phone}.png`
- `lane-reports/w14-snaps/workspace-audit-proxy-{desktop,tablet,phone}.png`
- **Visual QA defects caught and fixed before push:**
  1. Removed `.standard()` on the active Outbound Proxy `Switch` so the visual ON state matches green `Running (Loopback)`.
  2. Added `Local MCP` / `Proxy & Endpoints` / `Connect Tools` sub-tabs inside `Settings › Agents` so every card sits cleanly above the fold at desktop, tablet, and phone widths.
  3. Wrapped the `agent-secret-approval` modal footer buttons with `ControlSize::Small` + `w_full().flex_wrap().justify_end()` so `× Deny` never overflows the left edge on `390px` phone width.
  4. Widened desktop `AuditTrail` main pane (`268pt` right `Audit Integrity` inspector with stacked wrapping `ML-DSA-65 + Ed25519` signature) and tuned Audit table column widths (`Time 76`, `Actor 152`, `Action 160`, `Target flex 1.0`) so `proxy_blocked_403`, `proxy_inject`, `approval_granted`, `endpoint_auth`, and destination hosts render completely unclipped.

### 3.3 Phase 3 Verification Gate
| Gate | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi -p cipharx-mcp -p cipharx-platform -p cipharx-native-host -p cipharx-proxy -p cipharx-cli --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Rust Workspace Tests | `CIPHARX_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **677 passed, 0 failed, 1 pre-existing ignored** (105 suites; includes 11 new `cipharx-proxy` tests + 3 new `cipharx-cli` tests + 53 headless Rune scenes across 4 theme modes) |
| Extension | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** |
| Web | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** |
| Linux Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **11/11 PASS** |
| **Phase 3 Combined** | Rust + Extension + Web | **713 passed, 0 failed, 1 pre-existing ignored** |

### 3.4 Remaining Open Items (End of Wave 14)
1. **iOS AutoFill Extension Memory (`31.50 MiB` on iOS 26 Simulator vs `30.00 MiB` Jetsam ceiling):** Slimming `cipharx-ffi` cut post-close `phys_footprint` by `1.09 MiB` (`16.58 → 15.49 MiB`), but peak `phys_footprint` during Argon2id `MobileLowMemory` (`19 MiB`) remains `31.50 MiB` on Simulator; requires physical iPhone device profiling or further upstream `privatebase-sync-engine` / SQLite scratch-buffer reduction (Argon2id was NOT weakened).
2. **Upstream Private Base asks (reported, zero Private Base files touched):**
   - Drop unconditional `peer-transport` trait crate in `privatebase-sync-engine/Cargo.toml:626` for slim local-vault builds.
   - Give `DeviceKeys` gate-enrollment failures dedicated error codes instead of catch-all `E3000` and preserve underlying `PasskeyError` details through `PasskeyPrfKeyGate::run_ceremony`.
3. **Owner signed-hardware & store release credentials:**
   - Run `CIPHARX_SIGN_IDENTITY="Apple Development: ... (8H548FVL95)" CIPHARX_PROVISIONING_PROFILE=... bash scripts/package-macos.sh --profile debug` to verify physical Touch ID and YubiKey 5 enrollment on signed hardware.
   - Supply real store signing credentials / provisioning profiles / Play App Signing SHA-256 fingerprint (`web/well-known/assetlinks.json`) / EV Windows signing cert when publishing releases (per `packaging/PUBLISHING.md`).
4. **Stretch / later-wave agent secret items:**
   - GCP service-account token minting in `cipharx-proxy` (stretch goal in spec) and additional non-HTTP protocol adapters (MySQL/MariaDB, MongoDB, SMTP/IMAP — explicitly deferred to a later wave).
   - Cross-device mobile push approval delivery for `AgentSecretApprovalPrompt` via Private Base sync (desktop `InteractiveApprovalBridge` + UI modal + audit sync are wired; mobile companion UI surface is deferred with mobile UI work).

---

## Phase 4 — Product, Codebase & Cryptographic Rename (`CiphArx` → `Arxiph`)

Executed after Phase 3 was committed and pushed (`be05c1d..43a018f`), per the binding owner ruling (`2026-12-31 01:45 / 01:46`).

### 4.1 Scope Completed
- **Product Name & UI Wordmark:** Replaced all user-visible `CiphArx` / `Cipharx` / `CiphArX` references with **`Arxiph`** across window titles, menus, system tray, About, onboarding, Recovery Kit, Settings › Agents, approval/audit modals, web share/request portals, browser extension, docs, READMEs, and store metadata. Updated `crates/arxiph-theme/src/brand.rs` (`wordmark_with_style`) to render plain `"Arxiph"` pending any future wordmark accent ruling.
- **Domains & URLs:** `cipharx.com` → **`arxiph.com`**, `link.cipharx.com` → **`link.arxiph.com`**, `extension@cipharx.com` → **`extension@arxiph.com`**, URL scheme `cipharx://` → **`arxiph://`**, associated domains (`applinks:link.arxiph.com`, `webcredentials:arxiph.com`), and `.well-known` files updated.
- **Bundle / Package IDs (Apple Team `8H548FVL95` unchanged):** `com.cipharx.*` → **`com.arxiph.*`** (`com.arxiph.macos`, `com.arxiph.ios`, `com.arxiph.ios.autofill`, `com.arxiph.macos.safari-extension`, `com.arxiph.android`, `com.arxiph.linux`, `com.arxiph.windows`, `com.arxiph.native_host`), App Group `group.com.cipharx` → **`group.com.arxiph`**, Keychain Access Group `$(AppIdentifierPrefix)com.cipharx.shared` → **`$(AppIdentifierPrefix)com.arxiph.shared`** (`8H548FVL95.com.arxiph.shared`).
- **Crates, Binaries, Directories & Env Vars:** Renamed all 83 directories/files (`crates/cipharx-*` → `crates/arxiph-*`, Apple/Android/Linux/Safari/token/asset filenames), updated 569 text files + regenerated `Cargo.lock`, `fuzz/Cargo.lock`, and npm lockfiles, and renamed all `CIPHARX_*` env vars → **`ARXIPH_*`** (`ARXIPH_KEYSTORE`, `ARXIPH_DATA_DIR`, `ARXIPH_SIGN_IDENTITY`, `ARXIPH_CONNECT_HOME`, etc.). Git worktree directory was NOT renamed.
- **Tests & Fixtures:** Updated `monogram_initials("Arxiph") == "AR"` (`crates/arxiph-app/src/views/components/avatar.rs`) and verified every cryptographic KDF/AEAD/IPC/signature/passkey/packaging test passes against the new `Arxiph` domain-separation strings (zero skipped or weakened tests).

### 4.2 Cryptographic, Domain-Separation, Keychain & Passkey Identifier Inventory (for Wave 15 Crypto Audit)
Every cryptographic domain-separation string, KDF/HPKE/AEAD context, signature context, keychain service/slot name, and passkey/RP identifier changed (`old → new`):

| Category | File | Old Identifier | New Identifier |
|---|---|---|---|
| Item Key KDF Context | `crates/arxiph-crypto/src/item.rs` | `"CiphArx 2026 vault item key v1"` | `"Arxiph 2026 vault item key v1"` |
| Item Payload Key KDF Context | `crates/arxiph-crypto/src/item.rs` | `"CiphArx 2026 item payload key v1"` | `"Arxiph 2026 item payload key v1"` |
| Attachment Key KDF Context | `crates/arxiph-crypto/src/item.rs` | `"CiphArx 2026 attachment key v1"` | `"Arxiph 2026 attachment key v1"` |
| Attachment Payload Key KDF Context | `crates/arxiph-crypto/src/item.rs` | `"CiphArx 2026 attachment payload key v1"` | `"Arxiph 2026 attachment payload key v1"` |
| HPKE X-Wing Recipient Wrap AAD | `crates/arxiph-crypto/src/recipient.rs` | `b"CiphArx 2026 recipient wrap v1"` | `b"Arxiph 2026 recipient wrap v1"` |
| IPC Ephemeral RNG Context | `crates/arxiph-ipc/src/crypto.rs` | `"Cipharx 2026 IPC ephemeral rng v1"` | `"Arxiph 2026 IPC ephemeral rng v1"` |
| IPC Server EK Fingerprint Context | `crates/arxiph-ipc/src/crypto.rs` | `"Cipharx 2026 IPC server ek fingerprint v1"` | `"Arxiph 2026 IPC server ek fingerprint v1"` |
| IPC Client Hello MAC Domain | `crates/arxiph-ipc/src/crypto.rs` | `b"Cipharx 2026 IPC client_hello v1"` | `b"Arxiph 2026 IPC client_hello v1"` |
| IPC Session Transcript Context | `crates/arxiph-ipc/src/session.rs` | `"Cipharx 2026 IPC session transcript v1"` | `"Arxiph 2026 IPC session transcript v1"` |
| IPC C2S Key KDF Context | `crates/arxiph-ipc/src/session.rs` | `"Cipharx 2026 IPC c2s key v1"` | `"Arxiph 2026 IPC c2s key v1"` |
| IPC S2C Key KDF Context | `crates/arxiph-ipc/src/session.rs` | `"Cipharx 2026 IPC s2c key v1"` | `"Arxiph 2026 IPC s2c key v1"` |
| IPC C2S Nonce KDF Context | `crates/arxiph-ipc/src/session.rs` | `"Cipharx 2026 IPC c2s nonce v1"` | `"Arxiph 2026 IPC c2s nonce v1"` |
| IPC S2C Nonce KDF Context | `crates/arxiph-ipc/src/session.rs` | `"Cipharx 2026 IPC s2c nonce v1"` | `"Arxiph 2026 IPC s2c nonce v1"` |
| IPC Server Finish MAC Domain | `crates/arxiph-ipc/src/session.rs` | `b"Cipharx 2026 IPC server_finish v1"` | `b"Arxiph 2026 IPC server_finish v1"` |
| IPC Client Finish MAC Domain | `crates/arxiph-ipc/src/session.rs` | `b"Cipharx 2026 IPC client_finish v1"` | `b"Arxiph 2026 IPC client_finish v1"` |
| IPC Pairing Transcript Context | `crates/arxiph-ipc/src/pairing.rs` | `"Cipharx 2026 IPC pair transcript v1"` | `"Arxiph 2026 IPC pair transcript v1"` |
| IPC Pairing Key KDF Context | `crates/arxiph-ipc/src/pairing.rs` | `"Cipharx 2026 IPC pairing key v1"` | `"Arxiph 2026 IPC pairing key v1"` |
| IPC Pairing SAS KDF Context | `crates/arxiph-ipc/src/pairing.rs` | `"Cipharx 2026 IPC pairing sas v1"` | `"Arxiph 2026 IPC pairing sas v1"` |
| IPC Pairing Server MAC Domain | `crates/arxiph-ipc/src/pairing.rs` | `b"Cipharx 2026 IPC pair server_mac v1"` | `b"Arxiph 2026 IPC pair server_mac v1"` |
| IPC Pairing Client MAC Domain | `crates/arxiph-ipc/src/pairing.rs` | `b"Cipharx 2026 IPC pair client_mac v1"` | `b"Arxiph 2026 IPC pair client_mac v1"` |
| Desktop IPC Store AEAD AAD | `crates/arxiph-platform/src/ipc/server_store.rs` | `b"Cipharx 2026 desktop-ipc-store v1"` | `b"Arxiph 2026 desktop-ipc-store v1"` |
| Desktop IPC Store Keystore Service | `crates/arxiph-platform/src/ipc/server_store.rs` | `"com.basedatum.cipharx.ipc"` | `"com.arxiph.ipc"` |
| Emergency Access Sig Context | `crates/arxiph-store/src/emergency/crypto.rs` | `"Cipharx 2026 emergency-access v1"` | `"Arxiph 2026 emergency-access v1"` |
| Shared Vault Key-Rotation Domain | `crates/arxiph-store/src/shared/mod.rs` | `"Cipharx 2026 shared-vault key-rotation v1"` | `"Arxiph 2026 shared-vault key-rotation v1"` |
| Agent Provider Label Hash Context | `crates/arxiph-agent/src/disclosure.rs` | `"Cipharx 2026 agent provider label v1"` | `"Arxiph 2026 agent provider label v1"` |
| CLI Clipboard Hash Domain | `crates/arxiph-cli/src/clipboard.rs` | `"Cipharx 2026 cli clipboard-clear v1"` | `"Arxiph 2026 cli clipboard-clear v1"` |
| Throwaway Keychain Slot Hash Domain | `crates/arxiph-platform/src/unlock/adapters.rs` | `"cipharx.v1.throwaway-keychain.slot-id"` | `"arxiph.v1.throwaway-keychain.slot-id"` |
| Passkey Self-Test Keystore Slot | `crates/arxiph-platform/src/unlock/controller.rs` | `"cipharx.v1.passkey.self-test"` | `"arxiph.v1.passkey.self-test"` |
| Local Proxy CA Vault Hash Domain | `crates/arxiph-proxy/src/ca.rs` | `"cipharx.v1.local-ca.vault"` | `"arxiph.v1.local-ca.vault"` |
| Local Proxy CA Keystore Slot Prefix | `crates/arxiph-proxy/src/ca.rs` | `"com.cipharx.proxy.ca.v1.{vault_hash}"` | `"com.arxiph.proxy.ca.v1.{vault_hash}"` |
| Local Proxy CA X.509 Subject CN / O | `crates/arxiph-proxy/src/ca.rs` | `"CiphArx Local Proxy CA (...)"` / `"CiphArx Local Only"` | `"Arxiph Local Proxy CA (...)"` / `"Arxiph Local Only"` |
| Protocol Endpoints Vault Hash Domain | `crates/arxiph-proxy/src/endpoints.rs` | `"cipharx.v1.protocol-endpoints.vault"` | `"arxiph.v1.protocol-endpoints.vault"` |
| Local MCP Bearer Keystore Service | `crates/arxiph-app/src/desktop/mcp_server.rs` | `"com.cipharx.mcp.bearer"` | `"com.arxiph.mcp.bearer"` |
| Local MCP Bearer Slot Hash Domain | `crates/arxiph-app/src/desktop/mcp_server.rs` | `"cipharx.v1.mcp-bearer-token.slot"` | `"arxiph.v1.mcp-bearer-token.slot"` |
| Desktop MCP Fixed Grant ID (16 B) | `crates/arxiph-app/src/desktop/mcp_server.rs` | `*b"cipharx-desk-mcp"` | `*b"arxiph-local-mcp"` |
| Vault Primary Keychain Service | `packaging/identity.toml`, `crates/arxiph-app/src/worker.rs` | `"com.cipharx.vault"` | `"com.arxiph.vault"` |
| Apple Platform Recovery Keystore Service | `platforms/apple/ArxiphShared/ArxiphApplePlatformKeyStore.swift` | `"com.cipharx.recovery.platform-key"` | `"com.arxiph.recovery.platform-key"` |
| Apple Biometric Keychain Service | `platforms/apple/ArxiphShared/ArxiphAppleBiometricProvider.swift` | `"com.cipharx.biometric"` | `"com.arxiph.biometric"` |
| Apple Shared Keychain Access Group | `crates/arxiph-platform/src/keychain/mod.rs`, Apple plists/entitlements | `"com.cipharx.shared"` (`8H548FVL95.com.cipharx.shared`) | `"com.arxiph.shared"` (`8H548FVL95.com.arxiph.shared`) |
| FIDO2 Passkey Unlock RP ID & Label | `crates/arxiph-app/src/desktop/ctap_prompt.rs` | `"cipharx.com"` / `"CiphArx"` / `"CiphArx Vault"` | `"arxiph.com"` / `"Arxiph"` / `"Arxiph Vault"` |
| WebAuthn Extension Bridge Channel | `extension/src/content/{index,passkey_hook}.ts` | `"com.basedatum.cipharx.webauthn.bridge.v1"` | `"com.basedatum.arxiph.webauthn.bridge.v1"` |
| Signature Test Contexts | `crates/arxiph-crypto/src/signature.rs`, `crates/arxiph-wasm/tests/wasm_core_integration.rs` | `b"cipharx.v1.audit-log"`, `b"cipharx.audit.v1"` | `b"arxiph.v1.audit-log"`, `b"arxiph.audit.v1"` |

### 4.3 Brand Artwork Flagged for Redraw (Not Redrawn Per Spec)
All filenames containing `cipharx` under `assets/brand/out/` were renamed to `arxiph*` (`arxiph.desktop`, `arxiph.png`, `arxiph.svg`, `arxiph-symbolic.svg`, `arxiph.ico`) and SVG `<title>` metadata was updated. The following **outlined-path SVG and raster PNG artwork files** still visually render the letterforms `"CiphArx"` and are flagged here for brand-asset regeneration (NOT redrawn in Wave 14):
- `assets/brand/src/wordmark-dark.svg`
- `assets/brand/src/wordmark-light.svg`
- `assets/brand/src/wordmark-mono.svg`
- `assets/brand/src/lockup-horizontal-dark.svg`
- `assets/brand/src/lockup-horizontal-light.svg`
- `assets/brand/src/lockup-horizontal-mono.svg`
- `assets/brand/src/lockup-stacked-dark.svg`
- `assets/brand/src/lockup-stacked-light.svg`
- `assets/brand/src/lockup-stacked-mono.svg`
- `assets/brand/out/social/og-image.png`
- `assets/brand/out/contact-sheet.png`

*(Note: `mark-L-*.svg`, `mark-XS-*.svg`, `AppIcon.icns`, `AppIcon.appiconset/*`, `play-store-512.png`, `extension/icon-*.png`, `windows/Square*Logo.png`, and `arxiph.ico` depict only the eclipse P2 diamond-ring mark with zero text and require no redraw.)*

### 4.4 Phase 4 Headless Snaps (`lane-reports/w14-snaps/arxiph-*.png`) — All 6/6 Visual QA PASS
- `lane-reports/w14-snaps/arxiph-lock-desktop.png`
- `lane-reports/w14-snaps/arxiph-lock-phone.png`
- `lane-reports/w14-snaps/arxiph-onboarding-welcome-desktop.png`
- `lane-reports/w14-snaps/arxiph-settings-agents-proxy-desktop.png`
- `lane-reports/w14-snaps/arxiph-settings-agents-connect-desktop.png`
- `lane-reports/w14-snaps/arxiph-agent-secret-approval-desktop.png`

### 4.5 Phase 4 Verification Gate & Proof
| Gate | Command | Result |
|---|---|---|
| Zero-Leftover Proof | `rg -i ciph` across repo (excluding `cipher`/`ciphertext`/`encipher`/`decipher`, `lane-reports/`, `.git/`, `target/`, `node_modules/`, `dist/`) | **0 matches** |
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Workspace Compile | `CARGO_BUILD_JOBS=4 cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Clippy | `cargo clippy -p arxiph-app -p arxiph-core -p arxiph-store -p arxiph-ffi -p arxiph-mcp -p arxiph-platform -p arxiph-native-host -p arxiph-proxy -p arxiph-cli --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Rust Workspace Tests | `ARXIPH_KEYSTORE=memory PRIVATEBASE_NOTIFY=off cargo test --workspace < /dev/null` | **677 passed, 0 failed, 1 pre-existing ignored** (105 suites) |
| Extension | `cd extension && npm run typecheck && npm test && npm run build` | **25 passed, 0 failed** |
| Web | `cd web && npm run typecheck && npm test && npm run build` | **11 passed, 0 failed** |
| Linux Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **11/11 PASS** |
| macOS Bundler | `scripts/package-macos.sh --profile debug --skip-build` | **PASS** (`Arxiph.app`, `com.arxiph.macos`, `group.com.arxiph`, `8H548FVL95.com.arxiph.shared`, `codesign --verify --deep --strict`) |
| **Phase 4 Combined** | Rust + Extension + Web | **713 passed, 0 failed, 1 pre-existing ignored** |
