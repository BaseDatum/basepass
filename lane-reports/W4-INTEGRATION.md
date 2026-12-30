# Wave 4 Integration & Gate Report (`W4-INTEGRATION`)

- **Date:** 2026-12-30
- **Branch:** `main` (`origin`: `https://github.com/BaseDatum/basepass`)
- **Base Commit (Frozen Wave 4 Contract):** `0b68601`
- **Private Base Pin:** `https://github.com/BaseDatum/privatebase.git` @ `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` (uniform across all 11 workspace crates)
- **Rune Pin:** `https://github.com/anomalyco/rune.git` @ `5de132d2f0e9331083d76d03f676419358c0a817` (unchanged; isolated strictly to `basepass-app` and `basepass-theme`)
- **Host:** Shared Mac `333` (`CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, 225 GiB free disk)
- **Overall Verdict:** **PASS** — 0 failing Rust tests (**459/459** workspace tests + feature-matrix suites), **20/20** extension tests (`node --test` and `bun test`), 0 clippy warnings, **26/26** headless Rune scenes passing with 0 overflows and 0 duplicate sibling keys, `store_sync_history` passing on `f51b6f8f`, and full `rmcp` isolation verified across `basepass-app`, `basepass-ffi`, `basepass-wasm`, `basepass-cli`, and default `basepass-agent`.

---

## 1. Mandatory Gate Results (Contract §11)

| Step | Command / Scope | Verdict | Counts / Notes |
| --- | --- | --- | --- |
| **1. Workspace Check** | `cargo check --workspace --all-targets` | **PASS** | 0 errors, 0 warnings across all 18 workspace crates (including new `basepass-ssh`) |
| **2. Workspace Tests** | `cargo test --workspace --no-fail-fast < /dev/null` | **PASS** | **459 passed, 0 failed, 0 ignored** (all unit, integration, and doc tests; see per-crate breakdown below) |
| **2a. `store_sync_history`** | `cargo test -p basepass-store --test store_sync_history` | **PASS** | **1 passed, 0 failed** on Private Base rev `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` |
| **2b. Agent MCP Matrix** | `cargo test -p basepass-agent --no-default-features` / `--features mcp` | **PASS** | **17/17** without `mcp`; **21/21** (`17` unit + `4` `seat_lifecycle`) with `mcp` |
| **2c. Watchtower Matrix** | `cargo test -p basepass-watchtower --no-default-features` | **PASS** | **16/16** (`11` unit + `5` `offline_audit`, 0 failed) |
| **2d. WASM Matrix** | `cargo test -p basepass-wasm --features standalone-sync` | **PASS** | **9/9** (`wasm_core_integration` incl. `standalone_sync_enforces_m22_passkey_prf_rules`, 0 failed) |
| **3. Clippy** | `cargo clippy --workspace --all-targets -- -D warnings` & `-p basepass-agent --features mcp` | **PASS** | 0 warnings across all targets and both `basepass-agent` feature modes |
| **4. WASM32 Check & Clippy** | `cargo check -p basepass-{crypto,core,ipc,wasm} --target wasm32-unknown-unknown`, `-p basepass-watchtower --no-default-features`, `-p basepass-wasm --features standalone-sync` (`CC_wasm32_unknown_unknown=/opt/homebrew/opt/llvm/bin/clang`), `cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings` | **PASS** | 0 errors, 0 warnings across all 4 `wasm32` checks |
| **5a. iOS FFI Check** | `cargo check -p basepass-ffi --target aarch64-apple-ios` | **PASS** | 0 errors, 0 warnings; zero `rmcp`, `rune`, `interprocess`, `nix`, `basepass-ipc`, `basepass-ssh`, or `ctap-hid-fido2` |
| **5b. Android FFI Check** | `cargo check -p basepass-ffi --target aarch64-linux-android` | **NOT RUN (ENV)** | Rust target installed, but Android NDK toolchain (`aarch64-linux-android-clang`) is not installed on Machine 333 (`blake3` NEON C build script fails with `ToolNotFound`); system toolchains not installed per Machine 333 rules |
| **6. Headless Rune Scenes** | All **26** named scenes (`--tree` + `--snap` via `basepass-app --features tooling`) + visual QA on all 8 new Wave 4 PNGs | **PASS** | **26/26** scenes rc=0, 0 layout overflows, 0 duplicate sibling key warnings, 0 animating frames at rest |
| **7. Browser Extension** | `npx tsc --noEmit -p extension/tsconfig.json`, `node --experimental-strip-types --test extension/tests/*.test.ts`, `bun test extension/tests`, `node extension/scripts/build.mjs` | **PASS** | `tsc` 0 errors; **20/20** `node --test`; **20/20** `bun test`; built `dist/{chrome,firefox,edge,safari}/` (`44.4 KiB` gzipped each vs `1.5 MiB` budget) with rasterized PNG icons (`16/32/48/128`) |
| **8. `cargo deny check`** | `cargo-deny` check + manual license verification | **NOT RUN (ENV) / MANUAL PASS** | `cargo-deny` is not installed on Machine 333; manual `cargo metadata` audit confirmed all new direct crates (`ssh-agent-lib`, `ssh-key`, `rsa`, `ssh-encoding`, `ssh-cipher`, `url`, `passkey-crypto`, `passkey-types`) are `MIT OR Apache-2.0` |
| **9. Formatting & Static Hygiene** | `cargo fmt --all -- --check` + static audit | **PASS** | Clean `rustfmt`; **0** non-test `.unwrap()`/`.expect()`; **0** `todo!()`/`unimplemented!()`; **0** `#[ignore]`; **0** `orchidb`; `#![forbid(unsafe_code)]` on all 14 pure-Rust crates; `extension/dist/` & `extension/wasm/` added to `.gitignore` |

### Per-Crate Workspace Test Breakdown (`cargo test --workspace`)

| Crate | Test Targets | Passed | Failed | Ignored |
| --- | --- | ---: | ---: | ---: |
| `basepass-agent` | `lib` (17), `seat_lifecycle` (4) | 21 | 0 | 0 |
| `basepass-app` | `lib` (7), `app_headless` (8), `desktop_headless` (8), `ipc_hardening` (4), `responsive_headless` (7), `views_headless` (6), `w4_views_headless` (5) | 45 | 0 | 0 |
| `basepass-cli` | `lib` (24), `cli_core` (8), `cli_wave4` (7) | 39 | 0 | 0 |
| `basepass-core` | `lib` (69) | 69 | 0 | 0 |
| `basepass-crypto` | `lib` (17), `proptest_crypto` (6) | 23 | 0 | 0 |
| `basepass-ffi` | `lib` (15), `ffi_facade` (3) | 18 | 0 | 0 |
| `basepass-import` | `lib` (14), `bitwarden_csv_zip_commit` (4), `bitwarden_json` (5), `other_formats_tests` (8) | 31 | 0 | 0 |
| `basepass-ipc` | `lib` (19) | 19 | 0 | 0 |
| `basepass-mcp` | `lib` (15), `mcp_server` (6) | 21 | 0 | 0 |
| `basepass-native-host` | `lib` (25), `native_host_integration` (6) | 31 | 0 | 0 |
| `basepass-platform` | `lib` (19), `ipc_credentials` (8), `ipc_cross_process` (1), `unlock_multi_method` (7) | 35 | 0 | 0 |
| `basepass-ssh` | `lib` (1), `ssh_agent_integration` (5) | 6 | 0 | 0 |
| `basepass-store` | `lib` (12), `emergency_access` (6), `sendreq_requests` (3), `sendreq_sends` (7), `share_rbac` (2), `share_rotation` (1), `share_tenant_evidence` (2), `share_vault_group` (2), `store_crud` (2), `store_lock_park` (2), `store_schema` (2), `store_sync_history` (1), `travel_mode` (5) | 47 | 0 | 0 |
| `basepass-theme` | `headless_smoke` (3), `theme_contrast` (7) | 10 | 0 | 0 |
| `basepass-wasm` | `wasm_core_integration` (8 default; 9 with `standalone-sync`) | 8 | 0 | 0 |
| `basepass-watchtower` | `lib` (17), `hibp_mock` (5), `offline_audit` (5) | 27 | 0 | 0 |
| `basepass-win-plugin` | `lib` (0 — Windows-only COM stub compiles cleanly) | 0 | 0 | 0 |
| `xtask` | `contrast` (7), `tokens_codegen` (2) | 9 | 0 | 0 |
| **Total (`cargo test --workspace`)** | **All workspace crates & doc-tests** | **459** | **0** | **0** |

> Note: Running `cargo test` from a PTY causes `std::io::stdin().is_terminal()` to return `true`, which makes `bp import` without `--yes` prompt via `inquire::Confirm`. Passing `< /dev/null` (matching non-interactive CI/shell execution) runs all 7 `cli_wave4` tests cleanly without hanging.

---

## 2. `store_sync_history` Result on `f51b6f8f`

- **Command:** `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-store --test store_sync_history`
- **Private Base rev:** `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c`
- **Result:** **PASS** (`test two_device_concurrent_edits_merge_and_preserve_losing_password_history ... ok`, 1 passed, 0 failed, 4.54s).

---

## 3. `rmcp`, `axum`, and Mobile FFI Isolation (`cargo tree`)

### `cargo tree -p <crate> -e normal -i rmcp`

| Crate | `rmcp` Result | Verdict |
| --- | --- | --- |
| `basepass-app` | `error: package ID specification 'rmcp' did not match any packages` | **PASS (isolated)** |
| `basepass-ffi` | `error: package ID specification 'rmcp' did not match any packages` | **PASS (isolated)** |
| `basepass-wasm` | `error: package ID specification 'rmcp' did not match any packages` | **PASS (isolated)** |
| `basepass-cli` | `error: package ID specification 'rmcp' did not match any packages` | **PASS (isolated)** |
| `basepass-agent` (default features) | `error: package ID specification 'rmcp' did not match any packages` | **PASS (isolated)** |
| `basepass-mcp` | `rmcp v3.17.0` (via `basepass-mcp`, `basepass-agent/mcp`, `agent-seat/mcp`, `privatebase/mcp`) | **PASS (intended)** |

### `cargo tree -p <crate> -e normal -i axum`

| Crate | `axum` Result | Notes |
| --- | --- | --- |
| `basepass-wasm` | `error: package ID specification 'axum' did not match any packages` | Fully isolated |
| `basepass-app`, `basepass-ffi`, `basepass-cli`, `basepass-agent` | `axum v0.8.9` via `privatebase-sync-engine` → `relay-server` | `agent-seat` without `mcp` no longer pulls `axum`; upstream `privatebase@f51b6f8f:crates/sync-engine/Cargo.toml` unconditionally depends on `axum.workspace = true` and `relay-server = { workspace = true, default-features = false }`. No BasePass crate directly depends on `axum` except `basepass-mcp`. |
| `basepass-mcp` | `axum v0.8.9` (direct + `agent-seat/mcp` + `privatebase-sync-engine`) | Intended for optional loopback HTTP MCP transport |

### `basepass-ffi` Mobile Isolation (`cargo tree -p basepass-ffi -e normal -i <dep>`)

- **0 normal edges** for all forbidden crates: `rmcp`, `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`.
- **Single-version pins (`cargo tree -d`):** 0 duplicate versions of `privatebase`, `agent-seat`, `rune`, `rmcp`, `wasm-bindgen`, or `uniffi`.

---

## 4. Seam Review Item Disposition (`lane-reports/W4-SEAM-REVIEW.md`)

| Item | Description | Status | Resolution / Notes |
| --- | --- | --- | --- |
| **B1a** | Root `Cargo.toml` `[workspace.dependencies]` missing `basepass-import` and `basepass-ssh` | **Applied** | Added both path dependencies to root `[workspace.dependencies]`. |
| **B1b** | `basepass-platform/Cargo.toml` missing optional `ipc` feature deps + `dirs` cfg | **Applied** | Added optional `base64`, `chacha20poly1305`, `encrypted-sqlite`, `serde`, `serde_json` forwarded by `ipc`; widened `dirs` to `any(windows, all(unix, not(target_os = "ios"), not(target_os = "android")))`; kept `fido2` opt-in on `basepass-platform`. |
| **B1c** | `basepass-app/Cargo.toml` missing 8 direct crates + Ruling #4 `fido2` on macOS/Windows | **Applied** | Added `base64`, `basepass-import`, `basepass-ssh`, `passkey-crypto` (`default-features = false, features = ["rust-crypto"]`), `passkey-types`, `serde`, `serde_json`, `url`, and target-gated `basepass-platform/fido2` + `privatebase-native/fido2` for `macos`/`windows`. |
| **B1d** | `crates/basepass-app/src/desktop/ctap_prompt.rs` cfg mismatch on macOS | **Applied** | Changed L271/L310/L335 from `all(feature = "fido2", any(target_os = "macos", target_os = "linux"))` to `any(target_os = "macos", all(feature = "fido2", target_os = "linux"))`. |
| **B2** | `crates/basepass-app/tests/ipc_hardening.rs` `SshKeyItem` missing `comment` + boxed `ItemContent::SshKey` | **Applied** | Added `comment: None` and passed `ItemContent::SshKey(ssh_item)` directly (not `Box::new`). |
| **B3** | Non-exhaustive `ActivityAction` match in `crates/basepass-app/src/state.rs` | **Applied** | Added arms for `TravelModeToggled`, `EmergencyAccessGranted`, `EmergencyAccessRequested`, `EmergencyAccessApproved`, and `EmergencyAccessRevoked`. |
| **B4 (§5)** | Merge 4-lane glue across 10 `basepass-app` files (`desktop_state`, `desktop/mod`, `worker`, `state`, `views/mod`, `views/sidebar`, `views/workspace`, `views/lock_screen`, `lib`, `main`) | **Applied (refined to match lane APIs)** | Merged all 10 files cleanly, including `ssh.stop(&inbox)` in `Shutdown`, `clear_pending_import_bytes()` in `Lock`/`Shutdown`, `PersistentIpcServerStore::load_or_create_default()` in `StartIpcServer`, and `ZeroizingVaultState::w4_views` drop/zeroization. **Refinements vs review pseudocode:** matched actual lane field names & arities (`DesktopEvent::IpcClipboardCopy { label, value, concealed, clear_after_secs }`, `DesktopEvent::SshAgentStatus { listening, endpoint_display, detail }`, 4-arg `import_export::main_view(unlocked, k, ext, layer)`, 2-arg `effective_layout_class(cx.window_width(), state.responsive.forced_class)`, guarded `workspace_shell` before `SplitView` to avoid moving `sidebar_el`/`main_pane`/`detail_el`). |
| **B5** | Duplicate `"sidebar/nav/passkeys"` sibling key under `strict_keys(true)` | **Applied** | Changed `NavSection::ItemType(ItemType::Passkey).slug()` to `"item-passkeys"` and routed the Categories `"Passkeys"` row directly to `NavSection::Passkeys` (keeping single `"sidebar/nav/passkeys"` key). |
| **B6** | Extension MV3 `.svg` icons rejected by Chrome/Edge + `build.mjs` only copying `.svg` | **Applied** | Rasterized `extension/src/assets/icon.svg` via `magick` to `icon-{16,32,48,128}.png`, updated `chrome.manifest.json` & `edge.manifest.json` to `.png`, and updated `extension/scripts/build.mjs` to copy both `.svg` and `.png`. Kept `safari.manifest.json` `"persistent": false` per Contract §6.7.2 and `manifests_and_safari.test.ts`. |
| **B7 (§14)** | Move Private Base pin to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` + opt-in `mcp` feature gating | **Applied** | Re-pinned all 11 Private Base crates to `f51b6f8f`; added off-by-default `mcp = ["agent-seat/mcp", "privatebase/mcp", "dep:rmcp"]` on `basepass-agent` with `#[cfg(feature = "mcp")]` guards and `required-features = ["mcp"]` on `seat_lifecycle`; enabled `mcp` on `basepass-mcp`. |
| **Ruling #1–#3** | SSH signing without SHA-1, zero server component, `.gitignore` for `extension/dist/` & `extension/wasm/` | **Applied** | Verified `basepass-ssh` strictly rejects RSA SHA-1 (`rsa-sha2-256`/`512` only), zero server crates/secret keys added, and added `extension/dist/` and `extension/wasm/` to `.gitignore`. |

### Additional Compile, Test, and Clippy Fixes Discovered During Integration

1. **`crates/basepass-cli/src/commands/run_cmd.rs`:** Fixed `Read`/`Write` trait imports, refactored `SecretMasker::process_pending` to defer committing shorter prefix secrets while a longer secret can still match across 1-byte chunks (fixing `streaming_masker_masks_across_single_byte_chunks_and_ignores_short_secrets`), and resolved 2 clippy lints (`sort_by_key`, `while let`).
2. **`crates/basepass-cli/src/commands/secret_ref.rs`:** Imported `privatebase::QueryRowExt as _`.
3. **`crates/basepass-cli/tests/cli_wave4.rs`:** Removed `.ephemeral(true)` from `offline_pb_options()` (using `InMemoryKeystore`) so `vault.privatebase().recovery().kit()` provides an initial Recovery Kit for the `.privatebase-backup` round-trip test.
4. **`crates/basepass-cli/src/commands/inject.rs`:** Replaced `.err().expect(...)` with `.expect_err(...)` in unit test for clippy.
5. **`crates/basepass-app/src/desktop/ipc_server.rs`:** Wrapped `Ctap2Error` match arms in `passkey_types::ctap2::StatusCode::Known(...)`, disambiguated `.as_slice()`/`.to_vec()` calls, and boxed the `Err` variant (`Box<IpcResponse>`) on 3 private helper functions to satisfy `clippy::result_large_err`.
6. **`crates/basepass-app/src/views/responsive.rs`:** Changed `.key(key)` → `.key(key.into())` at L1831 to satisfy `IntoMemoKey`.
7. **`crates/basepass-platform/src/ipc/server_store.rs`:** Factored `type LoadedServerState` to satisfy `clippy::type_complexity`.
8. **`crates/basepass-store/tests/{emergency_access,travel_mode}.rs`:** Imported `ExposeSecret` (not `as _`) so `ExposeSecret::expose_secret` resolves.
9. **`crates/basepass-app/tests/w4_views_headless.rs`:** Added wrapped-run text joiner `join_painted_texts` (avoiding spurious double spaces after trailing whitespace or spaces after line-wrap hyphens `-` in `Callout` descriptions), added `rt.settle_all()` before `pq_snap` after clicking `passkeys/pq-only-switch` so exiting classical rows finish exiting, and replaced a redundant closure for clippy.
10. **`crates/basepass-app/tests/responsive_headless.rs`:** Added a bounded (`<= 8` frame) virtual-list overscan fill loop before asserting `!rt.animating()` on the 10,000-item phone list (confirming `virtual_filling` completes and settles cleanly to 0% idle CPU).
11. **`extension/src/wasm/loader.ts`:** Lowered common-password entropy cap from `12` to `8` bits (`8 / log2(10) = 2.41 < 3`) so `"password"` accurately scores `"very_weak"` instead of `"weak"`.

---

## 5. Deviations from `docs/contracts/wave-4.md`

1. **Private Base Pin Upgrade (Intentional, Owner-Directed):** Moved all 11 Private Base crates from `7cb9c50d` (named in the frozen contract) to `f51b6f8f13e7f5fa72d1fa11e084b7a44e3af51c` to adopt the opt-in `mcp` feature on `agent-seat`/`privatebase`/`ffi-bindings` and strip `rmcp` from non-MCP crates.
2. **Upstream `axum` in `privatebase-sync-engine`:** While `rmcp` is 100% eliminated from `basepass-app`, `basepass-ffi`, `basepass-wasm`, `basepass-cli`, and default `basepass-agent` (and `axum` is 100% eliminated from `basepass-wasm` and `agent-seat`), upstream `privatebase-sync-engine` at `f51b6f8f` unconditionally depends on `axum` and `relay-server`. Removing `axum` from native clients requires an upstream feature flag in `BaseDatum/privatebase`.
3. **Host-Absent Optional Tooling (Machine 333):** `cargo-deny` and the Android NDK (`aarch64-linux-android-clang`) are not installed on Machine 333 and were not installed per host discipline; manual license auditing and `aarch64-apple-ios` FFI verification passed in full.

---

## 6. Post-Quantum Cryptography Inventory

### Post-Quantum & Hybrid Primitives (Active Everywhere BasePass Controls the Protocol)

- **Vault & Sync Encryption at Rest / In Transit:** 256-bit symmetric AEAD (`XChaCha20-Poly1305` and `AES-256-GCM-SIV`), `BLAKE3`, `Argon2id` KDF (`m=64 MiB, t=3, p=4`), and Private Base `sealed-envelope` (`X-Wing` hybrid ML-KEM-768 + X25519).
- **Desktop ↔ CLI / Browser Native Messaging IPC (`basepass-ipc`, `basepass-platform`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`):** `X-Wing` (`ML-KEM-768 + X25519`, `KEM_ALG_XWING_V1`) authenticated pairing handshake, persistent encrypted server X-Wing seed (`desktop-ipc-store.enc` wrapped in `XChaCha20-Poly1305` via OS keyring), and `XChaCha20-Poly1305` session transport.
- **Emergency Access (`basepass-store::emergency`):** `X-Wing` (`ML-KEM-768 + X25519`) hybrid KEM wrapping of emergency vault recovery bundles + hybrid `ML-DSA-65 + Ed25519` signed grant/approval envelopes; strictly wait-period and grantor-cancelable.
- **Portable Backups & Audit Evidence (`basepass-import`, `basepass-store`, `basepass-app`):** `.privatebase-backup` v1 archives and `.pbevidence` compliance bundles use Private Base's hybrid PQ signing (`ML-DSA-65 + Ed25519`) and `X-Wing` / 256-bit AEAD encryption, verified offline.
- **Sends & Requests (`basepass-store`, `basepass-wasm`):** `X-Wing` sealed submission payloads and hybrid PQ manifest signatures (`ML-DSA-65 + Ed25519`).
- **Agent Seats (`basepass-agent`, `basepass-mcp`):** PQ seat keys (`ML-DSA-65` / `X-Wing`) via Private Base `agent-seat`; every secret access requires explicit owner approval and fails closed.
- **WebAuthn / FIDO2 Passkeys (`basepass-core`, `basepass-app`, `extension`):** Prefers NIST FIPS 204 **`ML-DSA-65` (COSE `-49`)** and **`ML-DSA-44` (COSE `-48`)** whenever advertised in `pubKeyCredParams`, with clear `"PQ · ML-DSA-65"` / `"PQ · ML-DSA-44"` UI badges.
- **Watchtower HIBP Breach Screening (`basepass-watchtower`):** Opt-in only (disabled by default), k-anonymity 5-char SHA-1 prefix + `Add-Padding: true` over post-quantum `rustls` TLS (`X25519MLKEM768`).

### Classical Primitives Retained Only Where External Protocols Mandate Them

- **OpenSSH Agent & Git `SSHSIG` (`basepass-ssh`):** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and RSA **`rsa-sha2-256` / `rsa-sha2-512`** (RFC 8332; SHA-1 `ssh-rsa` is strictly rejected and never signed). Required for wire compatibility with OpenSSH servers and Git (`gpg.format = ssh`). Private key material remains encrypted at rest inside the PQ/256-bit vault.
- **WebAuthn Classical Passkey Fallbacks (`basepass-core`, `basepass-app`):** `ES256` (COSE `-7`) and `EdDSA` (COSE `-8`) are emitted only when a Relying Party does not offer `ML-DSA`, and are explicitly badged `"Classical · ES256"` / `"Classical · EdDSA"` in the Passkeys view.
- **External Import/Export Formats (`basepass-import`):** Bitwarden encrypted JSON (`PBKDF2-SHA256` / `Argon2id` + `AES-256-CBC` + `HMAC-SHA256`), KeePass KDBX 4.1 (`Argon2id` + `ChaCha20`/`AES-256`), and FIDO CXF JSON follow their published external format specifications; imported secrets are immediately re-encrypted into BasePass's PQ vault and raw import buffers are zeroized.
- **HIBP k-Anonymity Prefix Hash (`basepass-watchtower`):** First 5 uppercase hex chars of `SHA-1` as mandated by the Have I Been Pwned range API, sent only when explicitly opted in with `Add-Padding: true` over PQ TLS.

---

## 7. Headless Rune Scenes Verified (Contract §9 — 26/26 PASS)

Built once via `cargo build -p basepass-app --features tooling` and executed via `target/debug/basepass-app --scene <name> --tree <json> --snap <png>` (with `--size` for phone/tablet scenes):

| # | Scene Name | Viewport | Elements | Overflows | Dup Keys | Visual QA |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | `lock-dark` | `1180x740` | 38 | 0 | 0 | Verified (W2/W3 baseline) |
| 2 | `lock-light` | `1180x740` | 38 | 0 | 0 | Verified (W2/W3 baseline) |
| 3 | `workspace-dark` | `1180x740` | 322 | 0 | 0 | Verified (W2/W3 baseline) |
| 4 | `workspace-light` | `1180x740` | 322 | 0 | 0 | Verified (W2/W3 baseline) |
| 5 | `workspace-contrast` | `1180x740` | 322 | 0 | 0 | Verified (W2/W3 baseline) |
| 6 | `workspace-10k` | `1180x740` | 334 | 0 | 0 | Verified (bounded virtual rows) |
| 7 | `workspace-seats` | `1180x740` | 219 | 0 | 0 | Verified (W2/W3 baseline) |
| 8 | `workspace-audit` | `1180x740` | 241 | 0 | 0 | Verified (W2/W3 baseline) |
| 9 | `views-totp` | `1180x740` | 322 | 0 | 0 | Verified (W3 baseline) |
| 10 | `views-generator` | `1180x740` | 391 | 0 | 0 | Verified (W3 baseline) |
| 11 | `views-attachments` | `1180x740` | 384 | 0 | 0 | Verified (W3 baseline) |
| 12 | `views-sends` | `1180x740` | 231 | 0 | 0 | Verified (W3 baseline) |
| 13 | `views-sends-qr` | `1180x740` | 278 | 0 | 0 | Verified (W3 baseline) |
| 14 | `views-requests` | `1180x740` | 257 | 0 | 0 | Verified (W3 baseline) |
| 15 | `desktop-quick-access` | `1180x740` | 387 | 0 | 0 | Verified (W3 baseline) |
| 16 | `desktop-security` | `1180x740` | 439 | 0 | 0 | Verified (W3 baseline) |
| 17 | `desktop-ctap-prompt` | `1180x740` | 78 | 0 | 0 | Verified (W3 baseline) |
| 18 | `desktop-ipc-approval` | `1180x740` | 355 | 0 | 0 | Verified (W3 baseline) |
| 19 | `views-watchtower` | `1180x740` | 379 | 0 | 0 | **PASS** — Score ring, filters, HIBP opt-in card, findings & breakdown clean |
| 20 | `views-shared-vaults` | `1180x740` | 296 | 0 | 0 | **PASS** — Isolation callout, RBAC members, PQ rotation & `.pbevidence` clean |
| 21 | `views-import-export` | `1180x740` | 306 | 0 | 0 | **PASS** — Stepper, Bitwarden dry-run preview & export cards clean (note: demo fixture renders both static v1 attachment callout and sample export warning) |
| 22 | `views-passkeys` | `1180x740` | 311 | 0 | 0 | **PASS** — Filter bar, ML-DSA switch, RP groups, PQ/Classical badges & inspector clean |
| 23 | `responsive-phone-list` | `390x844` | 167 | 0 | 0 | **PASS** — Compact top bar, rows & 4-tab bottom bar aligned cleanly |
| 24 | `responsive-phone-detail` | `390x844` | 81 | 0 | 0 | **PASS** — Back bar, Faience TOTP card, secret wells & tags clean |
| 25 | `responsive-phone-drawer` | `390x844` | 302 | 0 | 0 | **PASS** — Slide-over drawer & backdrop dimming clean (minor polish: desktop `⌘L` hint shown on phone footer) |
| 26 | `responsive-tablet-split` | `820x1180` | 175 | 0 | 0 | **PASS** — Master-detail split, TOTP & attachments clean (minor polish: detail title ellipsizes with inline action buttons) |

---

## 8. What Was Not Run

- **`cargo check -p basepass-ffi --target aarch64-linux-android`:** Blocked by missing Android NDK C compiler (`aarch64-linux-android-clang` not installed on Machine 333).
- **`cargo deny check`:** `cargo-deny` binary is not installed on Machine 333 (mitigated by direct `cargo metadata` license verification confirming all new direct dependencies are `MIT OR Apache-2.0`).
- **Native Windows / Linux host builds & tests:** Verified on macOS `aarch64-apple-darwin` host plus `wasm32-unknown-unknown` and `aarch64-apple-ios` cross-checks; Windows (`basepass-win-plugin`, Windows named pipes) and Linux (`secret-service`, `fido2` HID) runtime paths are cfg-gated and awaiting CI matrix execution on Windows/Linux runners.
- **Xcode Safari Web Extension container build:** `extension/safari/` Xcode skeleton, `Info.plist`, and entitlements were validated via unit tests (`manifests_and_safari.test.ts`); full `xcodebuild` archive signing was not run.
