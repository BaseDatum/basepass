<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 7 Integration & Gate Report (`W7-INTEGRATION`)

- **Base Commit:** `d4bbbd9` (`docs(contracts): add frozen Wave 7 contract`)
- **Contract:** `docs/contracts/wave-7.md` (§11 / §11.1 local gate)
- **Seam Review:** `lane-reports/W7-SEAM-REVIEW.md`
- **Pinned Dependencies:** `BaseDatum/privatebase @ 9ad18789e12e7ff8739926d3b8c96e4a4879fa7e` (unchanged) · `anomalyco/rune @ 9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Integrated Lanes (6):** `W7-ANDROID`, `W7-APPLE-MEM`, `W7-CI-FIX`, `W7-E2E`, `W7-IMPORT-HARDENING`, `W7-WINDOWS`
- **Architecture Invariant:** Zero-server fully local client application; Private Base is the only backend (`basepass-mcp` remains local `stdio` / loopback HTTP only).

---

## 1. Integrator Fixes Applied

### 1.1 Four Seam-Review Blockers (`W7-SEAM-REVIEW.md`)
1. **Blocker 1 — `crates/basepass-cli/src/commands/portability.rs` (`85c810d`):**
   - Added the `ImportError::ResourceLimitExceeded { format, detail }` arm to `map_import_error`.
   - Updated `parse_import_bundle_auto` ZIP probing so `ArchiveLimitExceeded` and `ResourceLimitExceeded` from `import_1pux` or `parse_bitwarden_zip` return immediately instead of falling through to later format probes.
   - Added unit test `zip_auto_detect_surfaces_resource_and_archive_limit_errors_immediately` covering Bitwarden encrypted ZIP KDF caps, 1PUX vault-count caps, oversized declared ZIP entries, and `map_import_error` output.
2. **Blocker 2 — `crates/basepass-app/tests/e2e_desktop_rune.rs` (`6641f08`):**
   - Replaced `s.clock += Duration::from_millis(600);` (`E0368`: `f64 += Duration`) with `rt.frame(0.6);` to advance Rune's virtual clock cleanly.
3. **Blocker 3 — `Cargo.lock` & `fuzz/Cargo.lock` (`e81cf4f`):**
   - Refreshed lockfiles via `cargo check --workspace` and `cargo check --manifest-path fuzz/Cargo.toml --bins`. Verified exact diff: `+4` direct edges under `basepass-import` (`chacha20 0.10.2`, `flate2 1.2.0`, `subtle 2.6.1`, `twofish 0.8.0`) and **0 new packages** added; confirmed `--locked` passes cleanly.
4. **Blocker 4 — `crates/basepass-app/src/{desktop/mod.rs,main.rs}` (`a6dcf41`):**
   - Added `basepass_app::desktop::is_headless_cli_invocation()` checking `rune::is_headless()` as well as CLI flags `--scene`, `--list-scenes`, `--tree`, `--snap`, `--help`, `-h` (and `--flag=...` forms), covering non-`tooling` builds and `--scene`-only/`--list-scenes`/`--help` runs.
   - Wired `main.rs` to skip vault worker, tray, IPC server, SSH agent, and `.keep_running()` during headless invocations, and gated `on_close_request`, `register_global_shortcuts`, and `register_native_menus` inside `configure_app_desktop_shell` (preserving `.chrome(shortcuts::desktop_chrome())`).

### 1.2 Non-Blocker Polish & Additional Gate Fixes
- **macOS `.window_drag()` glue (`a6dcf41`):**
  - `crates/basepass-app/src/views/lock_screen.rs`: Added `.window_drag()` on `"lock/root"` with `.no_window_drag()` on `"lock/card"` in the desktop centered layout, plus a 38 pt top `"lock/titlebar-drag"` drag strip (when `safe[0] <= 0.0`) and `.window_drag()` / `.no_window_drag()` backdrop separation in the `stack_controls` layout so the window is draggable while locked on macOS without stealing clicks inside the card.
  - `crates/basepass-app/src/views/sidebar.rs`: Added `.window_drag()` to non-interactive `"sidebar/brand-row"`.
  - `crates/basepass-app/src/views/responsive.rs`: Added `.window_drag()` to non-interactive `"responsive/phone-title-group"`, `"responsive/detail-header-title"`, and `.self_stretch().window_drag()` to `"responsive/tablet-spacer"`.
- **Generator popover 2.0× text-scale overflow fix (`a6dcf41`):**
  - `all_30_named_scenes_clean_at_2x_text_scale` caught `"generator/body"` overflowing the bottom of the `1180×740` viewport at `2.0×` text scale (`y=308, h=565`). Bounded `"generator/body"` in `crates/basepass-app/src/views/generator.rs` with `.max_h(360.0).min_h(0.0).scroll(ScrollSpec::default())`.
- **Test compile, lint & sync-race fixes discovered during local gate (`1bc99e0`, `6641f08`):**
  - `crates/basepass-import/src/keepass/guard.rs`: Replaced `bytes.chunks_exact(2)` with `bytes.as_chunks::<2>()` to satisfy Rust 1.101 `clippy::chunks_exact_to_as_chunks` under `-D warnings`.
  - `crates/basepass-ffi/tests/e2e_mobile_ffi.rs`: Fixed `MatchMode::BaseDomain` → `MatchMode::Domain`, `&cred_id` borrows, `handle.close().await`, and asserted `lookup_for_uri` returns both the seeded Login and standalone Passkey (`len == 2`).
  - `crates/basepass-mcp/tests/e2e_desktop_mcp.rs`: Fixed `vault.list_activity(50)` arity and matched `McpStructuredError`'s `"name"` field (`"BASEPASS_DISCLOSURE_DENIED"` / `"BASEPASS_SECRET_UNAVAILABLE"`).
  - `crates/basepass-cli/tests/e2e_desktop_cli.rs`: Fixed `CliImportFormat::KeepassKdbx` → `CliImportFormat::Kdbx`.
  - `crates/basepass-ssh/tests/e2e_desktop_ssh.rs`: Aligned `verify_git_sshsig`, `render_allowed_signers`, and `render_git_ssh_signing_config` argument order/signatures with `crates/basepass-ssh/src/git.rs`.
  - `crates/basepass-app/tests/e2e_desktop_rune.rs`: Allowed Rune's own Metal/GPU shader pipeline cache (`.../Library/Caches/rune/pipeline-cache` / `.../.cache/rune/pipeline-cache`) in the headless subprocess sandbox check while still rejecting every BasePass vault, IPC, SSH, config, or Application Support file.
  - `crates/basepass-store/tests/{store_sync_history,travel_mode}.rs`: Updated `wait_until` predicates to wait for `wrapped_item_key` and `payload_secret` secret columns (`get_secret` non-empty) in addition to the initial `vault_items` row insert before decrypting on Device B.
- **Additional Apple AutoFill memory reductions (`688f70f`):**
  - `crates/basepass-ffi/src/vault.rs`: Invoked `release_apple_malloc_pressure()` in `from_vault` and immediately before **and** after `privatebase().unlock_with_password(...)` (prior to `vault.on_unlocked()` schema init), plus `shrink_mobile_sqlite_memory` after `lookup_for_uri`.
  - `crates/basepass-store/src/vault.rs`: Skipped background `install_internal_items_watch` on `VaultProfile::Mobile`.
  - `crates/basepass-store/src/schema.rs`: Tightened mobile SQLite cache from `256 KiB` to `128 KiB` (`PRAGMA cache_size = -128; ... PRAGMA shrink_memory;`).
- **CI & script hygiene (`a170853`, `8b7cfc9`, `56a86e7`):**
  - Prepended missing SPDX header to `lane-reports/W7-E2E.md`.
  - Added `cargo test -p basepass-app --features tooling --test e2e_desktop_rune desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services` to `.github/workflows/ci.yml`.
  - Updated `platforms/android/scripts/build-rust-android.sh` to build an unstripped host `debug` cdylib for `basepass-bindgen` whenever `--profile release-small` is used (preventing `strip = "symbols"` from breaking UniFFI metadata extraction).

### 1.3 Audit of `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` (`crates/basepass-core/src/project.rs`)
**Disposition: Retained (left untouched).** Repository-wide grep (including `crates/`, `platforms/`, `web/`, `extension/`) confirmed that these constants and their `ENV_` vars are actively read and re-exported across the Rust config and UniFFI surface (zero references in `platforms/`, `web/`, or `extension/`):
- `crates/basepass-core/src/{project.rs,lib.rs}` — definitions and re-exports.
- `crates/basepass-store/src/{vault.rs,lib.rs}` — populates `PrivateBaseProjectConfig::{auth_issuer, jwks_url}` defaults and `from_env_with()` overrides (plus unit test).
- `crates/basepass-ffi/src/{config.rs,lib.rs}` — exports `FfiClientConfig::{auth_issuer, jwks_url}` via `#[derive(uniffi::Record)]`, `derive_jwks_url()`, `resolve_client_config()`, and unit tests.
- `crates/basepass-agent/src/lib.rs` — re-exports and tests `PrivateBaseProjectConfig::auth_issuer`.
- `crates/basepass-app/src/{config.rs,lib.rs}` & `crates/basepass-app/tests/app_headless.rs` — re-exports and tests `BASEPASS_PRIVATEBASE_AUTH_ISSUER` / `jwks_url`.
- `crates/basepass-ffi/tests/{e2e_mobile_ffi.rs,ffi_facade.rs}` — asserts `cfg.auth_issuer` and `cfg.jwks_url`.

Removing them would be a breaking public/UniFFI schema change across 5 crates; they can be deprecated/removed in a dedicated Wave 8 cleanup if desired.

---

## 2. Local Gate Results (§11.1 on macOS arm64)

| Gate Check | Command | Result | Counts / Details |
| :--- | :--- | :--- | :--- |
| Rustfmt | `cargo fmt --all -- --check` | **PASS** | 0 formatting diffs |
| Workspace check (locked) | `CARGO_BUILD_JOBS=6 cargo check --workspace --all-targets --locked` | **PASS** | All workspace crates, bins, tests; `Cargo.lock` clean |
| Workspace Clippy | `CARGO_BUILD_JOBS=6 cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 warnings |
| FFI RSS-bench Clippy | `CARGO_BUILD_JOBS=6 cargo clippy -p basepass-ffi --features rss-bench --all-targets -- -D warnings` | **PASS** | 0 warnings |
| Workspace tests | `CARGO_BUILD_JOBS=6 cargo test --workspace --no-fail-fast < /dev/null` | **PASS** | **96 suites: 549 passed, 0 failed, 0 ignored** (2 filtered) |
| Headless binary E2E (`tooling`) | `CARGO_BUILD_JOBS=6 cargo test -p basepass-app --features tooling --test e2e_desktop_rune desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services` | **PASS** | **1 passed, 0 failed** (total Rust tests: **550 passed, 0 failed**) |
| Fuzz harnesses compile | `CARGO_BUILD_JOBS=6 cargo check --manifest-path fuzz/Cargo.toml --bins` | **PASS** | All 4 fuzz binaries compile (`fuzz/Cargo.lock` +4 edges, 0 new pkgs) |
| WASM32 cross-check | `CARGO_BUILD_JOBS=6 cargo check -p basepass-wasm --target wasm32-unknown-unknown` | **PASS** | Clean |
| Supply chain (`cargo-audit`) | `cargo audit` | **PASS** | 0 vulnerabilities; 15 allowed transitive warnings (`.cargo/audit.toml`: `heapless 0.7.17` / `atomic-polyfill 1.0.3` via `postcard 1.2.0`) |
| Supply chain (`cargo-deny`) | `cargo deny check all` | **NOT RUN** | Not installed locally (`cargo-deny: MISSING`; covered in `.github/workflows/security-and-web.yml`) |
| Dependency tree hygiene | `cargo tree -d` | **PASS** | Zero unintended duplicates for `privatebase`, `rune`, `zbus`, `axum`, `flate2`, `cipher`, `keepass` |
| Apple Rune launch (macOS) | `CARGO_BUILD_JOBS=6 bash platforms/apple/Scripts/test-rune-launch.sh --macos` | **PASS** | **5 passed, 0 failed** (`apple_rune_launch`) + `--list-scenes` + `workspace-dark` & `responsive-phone-list` `--tree` |
| Apple Rune launch (iOS Sim) | `CARGO_BUILD_JOBS=6 bash platforms/apple/Scripts/test-rune-launch.sh --ios-sim` | **PASS** | Built `basepass-ios-sim` (`aarch64-apple-ios-sim`), launched on iOS 26.0 Simulator (`pid=21132`), 0 crashes, captured screenshot |
| Apple AutoFill 30 MiB RSS gate | `CARGO_BUILD_JOBS=6 bash platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` | **FAIL (plainly reported; unweakened)** | `autofill` peak `phys_footprint = 31.56 MiB` (`33,098,224 B`) vs `30.00 MiB` (`31,457,280 B`, `+1.56 MiB` over); post-close `15.53 MiB` (down from `23.33 MiB` in Wave 6); informational `resident_size = 57.66 MiB`; `seed` peak `38.61 MiB` (`-3.41 MiB`). Root cause: `~12.56 MiB` iOS 26 Simulator + `20 MiB` `privatebase@9ad18789` binary/SQLite baseline + `19.00 MiB` `KdfProfile::MobileLowMemory` Argon2id (upstream `privatebase/docs/footprint.md` sets its own minimal 1-table simulator ceiling at `32 MiB`). |
| Linux packaging manifests | `bash platforms/linux/tests/validate-manifests.sh` | **PASS** | **11 checks passed** (`desktop-file-validate` & `appstreamcli` skipped on macOS host) |
| Web / Extension Layer 1 Node tests | `node --experimental-strip-types --test extension/tests/*.test.ts web/tests/*.test.ts e2e/web/tests/*.test.ts` | **PASS** | **47 passed, 0 failed** (14 suites) |
| Web E2E TypeScript typecheck | `npm --prefix e2e/web run typecheck && npm --prefix e2e/web run typecheck:playwright` | **PASS** | 0 errors |
| CI Workflow SHA-pin & path audit | Python guard across `.github/workflows/*.yml` + `.github/actions/*/action.yml` + path existence check | **PASS** | **51 action refs** (all external 40-char SHA-pinned; 8 local composite action refs); **27/27** referenced scripts/manifests/test files exist |

---

## 3. What Could Not Run Locally & Why

- **`cargo deny check all`:** `cargo-deny` is not installed on this host (`not run: not installed`); enforced in `.github/workflows/security-and-web.yml` (`cargo-deny@0.22.3`).
- **Android (`android.yml`):** NDK `r27c` cross-build (`arm64-v8a`, `armeabi-v7a`, `x86_64`), Gradle 9.9.1 / AGP 9.0.1 APK assembly, Robolectric 4.14.1 JVM tests, and API 26 / API 34 KVM emulator instrumented tests run on GitHub Actions Linux CI (all workflow script/manifest paths verified).
- **Windows (`windows.yml`):** Native MSVC compilation of `basepass-win-plugin` (`#[cfg(windows)]` COM / `webauthn.dll` unit tests) and `MakeAppx.exe` unsigned dev MSIX packaging run on `windows-2025` GitHub Actions CI (workflow paths verified).
- **Linux-native (`ci.yml`):** `dbus-run-session` / Secret Service / `fido2` tests, `desktop-file-validate`, and `appstreamcli` run on Ubuntu 24.04 GitHub Actions CI.
- **Playwright real-browser matrix (`security-and-web.yml`):** Chromium/Firefox/WebKit Playwright browser tests run in CI (all Node Layer 1 specs and both TypeScript configs verified locally).
- **Apple AutoFill 30 MiB peak ceiling (`measure-autofill-rss.sh`):** Ran locally on iOS 26.0 Simulator and **failed by `1.56 MiB`** (`31.56 MiB` vs `30.00 MiB` ceiling) despite post-close dropping to `15.53 MiB` (`-7.80 MiB` vs Wave 6). Budget was **not** weakened; requires upstream `privatebase` feature-gating (see §7).

---

## 4. Browser-Origin & Private Base `allowed_origins` Assessment

- **Browser Extension (`extension/`):** **Does NOT call Private Base directly from a browser origin.** In its shipped Paired Mode, `extension/src/` performs zero `fetch`/`XMLHttpRequest`/`WebSocket` calls to Private Base (`api.privatebase.io` / `privatebase.io`) and declares zero `host_permissions` in all four MV3 manifests. All vault operations route strictly over OS `nativeMessaging` (`io.basepass.native_host` → `basepass-ipc` X-Wing → BasePass Desktop). *(Note: `crates/basepass-wasm` includes an opt-in `standalone-sync` Cargo feature for future browser Standalone Mode, which is not wired into `extension/src/`.)*
- **Web Portals (`web/`):** **Production Send & Request pages do NOT require custom `allowed_origins` on Private Base v1.** Production Send/Request links are served directly by Private Base's own Branded Link Viewer (`https://privatebase.io/s/b/16b298ce987a15b1100107555f7a8ca2/<key_id>/` or a Private Base-managed custom domain) using BasePass's signed, data-only theme release (`web/branded-viewer/theme.json` + PNGs). The static `web/send/` and `web/request/` harnesses (`HttpSendBundleFetcher` / `HttpRequestTransport`) do issue browser `fetch()` calls to link-hint `store`/`counted_store` URLs, but are strictly local offline WASM verification harnesses (`e2e/web/` loopback) and v1.1 `ViewerReleaseKind::Bundle` readiness — not self-hosted in production.
- **Conclusion:** **No `allowed_origins` change is needed** on the BasePass Private Base project today. (Only needed in the future if extension Standalone Mode or a non-Private-Base-hosted custom web portal origin is deployed.)

---

## 5. Post-Quantum (PQ) Register

### 5.1 Active Post-Quantum Mechanisms (Zero Regressions)
- **Vault sync, envelopes, device keys, recovery kits, sharing, Sends & Requests:** `privatebase @ 9ad18789` (`X-Wing = X25519 + ML-KEM-768`, hybrid `ML-DSA-65 + Ed25519`, `XChaCha20-Poly1305` / `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id`; boxed `ml-dsa 0.1.3` matrix verified on `512 KiB` mobile stack).
- **Local IPC (`basepass-ipc`):** Mutual `X-Wing` + forward-secret `XChaCha20-Poly1305` + `BLAKE3` across Desktop ↔ Browser Extension ↔ Native Host ↔ Windows 11 Passkey Plugin.
- **Website Passkeys (`basepass-core`, `basepass-ffi`, `basepass-win-plugin`, Apple/Android/Web):** Prefers NIST FIPS 204 `ML-DSA-65` (`COSE -49`) and `ML-DSA-44` (`-48`) whenever advertised in `pubKeyCredParams` (verified end-to-end across desktop, mobile pre-hashed `clientDataHash`, Windows CTAP2, and browser extension).
- **Watchtower HIBP TLS (`basepass-watchtower`):** Hybrid PQ TLS (`X25519MLKEM768`).

### 5.2 Remaining Classical-Only Paths (and Justification)

| Surface / Path | Classical Primitives | Why Classical-Only Remains Required |
| :--- | :--- | :--- |
| **External Vault Importers** (`crates/basepass-import/src/{bitwarden,keepass,onepassword,proton,dashlane,cxf}/`) | Bitwarden: PBKDF2-HMAC-SHA256 / Argon2id + AES-256-CBC + HMAC-SHA256. KeePass KDB1/KDBX3/KDBX4: AES-256-CBC / Twofish-CBC / ChaCha20 + AES-KDF / Argon2d / Argon2id + HMAC-SHA256. Proton/CXF passkeys: PKCS#8 ECDSA P-256 / Ed25519. | Dictated by external third-party password-manager export formats. Decrypted transiently in zeroizing RAM and immediately re-sealed into BasePass's PQ vault. |
| **Legacy WebAuthn Relying Party Fallback** (`basepass-core`, `basepass-ffi`, `basepass-win-plugin`, Apple/Android/Web) | `ES256` (`-7`), `EdDSA` (`-8`), `RS256` (`-257`); SHA-256 `clientDataHash` (32 B). | W3C WebAuthn / CTAP2 interoperability when an external RP does not list `-49` or `-48`; SHA-256 `clientDataHash` is mandated by WebAuthn/CTAP2. |
| **OpenSSH Agent & Git `SSHSIG`** (`crates/basepass-ssh/`) | `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256/512` (legacy SHA-1 `ssh-rsa` hard-rejected). | OpenSSH agent / Git `SSHSIG` and `ssh-agent-lib 0.7.0-rc.0` / `ssh-key 0.7.1` do not yet standardize PQ user-key signature algorithms. |
| **OS Platform Brokers & Code/App Signing** (`basepass-win-plugin`, Android `SigningInfo` / `AndroidKeyStore`, Apple `ASAuthorization` / Keychain) | Windows `webauthn.dll` CNG ECDSA P-256 operation signing; Android APK X.509 SHA-256 signing-cert pins (`PRIVILEGED_BROWSER_ALLOWLIST_JSON`); Apple Secure Enclave / Keychain; GitHub Actions 40-char SHA-1 pins. | Mandated by OS platform ABIs and GitHub Actions; the inner BasePass IPC bridge remains PQ `X-Wing`. |
| **TOTP / HOTP** (`crates/basepass-core/src/totp.rs`) | HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512. | Mandated by RFC 6238 / RFC 4226 for external 2FA relying parties. |
| **Test-Only Web Portal Loopback Harness** (`e2e/web/fixtures/portal_server.ts`) | Node `node:crypto` AES-256-GCM + HKDF-SHA256 + scrypt. | Test-only HTTP wire-privacy fixture harness; never shipped in production (production Send/Request crypto lives exclusively in Rust `link-core` / `basepass-wasm`). |

---

## 6. Wave 8 Follow-Ups

1. **Close iOS AutoFill `<= 30.00 MiB` peak `phys_footprint` (`31.56 MiB` → `< 27 MiB`):** Pair with the upstream Private Base mobile-extension feature gate (§7 #1) and verify biometric/Keychain warm-unlock peak (~`16 MiB`) alongside cold password unlock on iOS Simulator & physical iPhone.
2. **Verify live GitHub Actions green-up across all 5 workflows:** Confirm `PRIVATEBASE_GIT_TOKEN` secret is provisioned in GitHub repository settings so `ci.yml`, `android.yml`, `apple.yml`, `windows.yml`, and `security-and-web.yml` go green end-to-end.
3. **Windows 11 24H2+ CNG ECDSA P-256 `pbRequestSignature` verification:** Replace structural `RequireNonEmptySignatureVerifier` in `crates/basepass-win-plugin/src/handler.rs` with full Windows CNG ECDSA P-256 signature verification against `pbOpSigningPubKey`.
4. **Optional cleanup of `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL`:** Deprecate or remove hosted-auth fields from `PrivateBaseProjectConfig` / `FfiClientConfig` once confirmed unused by downstream hosts.
5. **Expand Android `PRIVILEGED_BROWSER_ALLOWLIST_JSON` & bump `ssh-agent-lib`:** Pin additional Android browser release certificates (Edge, Brave, Samsung Internet, Vanadium) and bump `ssh-agent-lib` from `0.7.0-rc.0` to `0.7.0` final once published on crates.io.
6. **Playwright IPv6 loopback hardening (`e2e/web/fixtures/portal_server.ts`):** Ensure `passkey.html` `http://localhost:<port>` works deterministically even on IPv6-first `/etc/hosts` environments.

---

## 7. Upstream Private Base Asks

1. **Mobile/Extension minimal feature gate in `privatebase` / `sync-engine` (High Priority — blocks iOS AutoFill `<= 30 MiB`):** Today `privatebase @ 9ad18789` unconditionally links `iroh`, `relay-server`, `object-store-s3`, `collab-merge` (`automerge` + `yrs`), `link-viewer-assets`, `reqwest`, and `prio` into `basepass-ffi`, producing a `20 MiB` `release-small` AutoFill binary and `~12.56 MiB` baseline `phys_footprint` before Argon2id (`19.00 MiB`) even runs (`31.56 MiB` peak). Providing a Cargo feature flag (e.g., `default-features = false` / `local-vault-only` or optional `sync-net` / `collab-merge` / `insights` features) for offline/local AutoFill extensions will drop binary size and baseline `phys_footprint` comfortably below `30.00 MiB`.
2. **Direct `mmap`/`munmap` (or `MADV_FREE_REUSABLE`) for `device-keys` Argon2id 19 MiB working arena on Apple targets:** Guarantees the 19 MiB buffer is immediately returned to Mach VM on drop rather than lingering in libmalloc's `MALLOC_LARGE (empty)` cache.
3. **Upgrade `postcard` / `heapless` (`0.7.17` → `0.8+`):** Clears all 15 currently-allowed `cargo audit` warnings (`RUSTSEC-2023-0089` `atomic-polyfill`, `RUSTSEC-2026-0574..0582` `heapless 0.7.17`) inherited via `postcard 1.2.0` across `privatebase` crates.
4. *(Non-Private-Base upstream ask)* **`keepass` crate:** Expose bounded streaming GZip decompression and pre-KDF header limits publicly so `basepass-import` does not need a duplicate outer KDF pre-validation pass for compressed KDBX databases.
