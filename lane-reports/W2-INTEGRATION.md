<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 2 Integration Report (`W2-INTEGRATION`)

- **Repository:** `/Users/sky/Develop/skymoore/basepass` (`https://github.com/BaseDatum/basepass`)
- **Branch:** `main` (Wave 1 base commit: `990f153`)
- **Pinned `BaseDatum/privatebase` rev:** `3e12d06799c0dc15796041d88f084756082569e8` (single exact rev across all 10 workspace Private Base crates)
- **Pinned `anomalyco/rune` rev:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Host:** Machine `333` (`aarch64-apple-darwin`, shared host, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`)

---

## Gate Summary

| Step | Command / Scope | Status | Counts / Notes |
|---|---|---|---|
| **Gate 1** | `cargo check --workspace --all-targets` | **PASS** | 17/17 workspace packages checked cleanly; **0 errors, 0 warnings** |
| **Gate 2** | `cargo test --workspace --no-fail-fast` | **FAIL (1 upstream-blocked test)** | **310 distinct tests run, 309 passed, 1 failed, 0 ignored** (stdout line sum shows 312/311/1 because `ipc_cross_process` spawns 2 child test subprocesses that each print `1 passed`). Sole failure: `basepass-store --test store_sync_history` (`two_device_concurrent_edits_merge_and_preserve_losing_password_history`), blocked by a verified upstream `privatebase@3e12d067` bug (details below). |
| **Gate 2b** | `cargo test -p basepass-watchtower --no-default-features` | **PASS** | **16 run, 16 passed, 0 failed, 0 ignored** (11 unit + 5 `offline_audit` tests) |
| **Rune Headless** | `basepass-app --features tooling -- --scene <name> --tree <json> --snap <png>` (all 8 scenes) + `cargo test -p basepass-app --test app_headless` | **PASS** | **8/8 scenes** (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`) exited `rc=0` with **0 tree warnings, 0 layout overflows, 0 animating frames at rest**, valid non-empty PNGs, and bounded 299 layout nodes for 10,000 items. `app_headless`: **8/8 passed**. |
| **Gate 3** | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | **0 errors, 0 warnings** across all 17 packages and all targets |
| **Gate 4** | `cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown` and `cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown` | **PASS** | All 5 wasm-capable crates compiled cleanly for `wasm32-unknown-unknown` |
| **Gate 5 (iOS)** | `cargo check -p basepass-ffi --target aarch64-apple-ios` | **PASS** | Compiled cleanly; `cargo tree -p basepass-ffi` verified **0** matches for `rune`, `interprocess`, `nix`, `basepass-ipc`, `basepass-import`, `basepass-watchtower`, `basepass-agent` |
| **Gate 5 (Android)** | `cargo check -p basepass-ffi --target aarch64-linux-android` | **BLOCKED (env)** | `aarch64-linux-android` rustup target is installed, but Android NDK C compiler (`aarch64-linux-android-clang`) is not installed on Machine 333, so `blake3 v1.8.9` build script (`cc-rs`) failed before checking Rust code |
| **Gate 6** | `cargo deny check` | **NOT RUN (env)** | `cargo-deny` binary is not installed on `PATH` or `~/.cargo/bin` |
| **Gate 7** | `cargo fmt --all && cargo fmt --all -- --check` | **PASS** | All workspace Rust files formatted cleanly |
| **Static Audit** | Production `.unwrap()` / `.expect()`, `orchidb`, `BASEPASS_PB_` | **PASS** | **0** `.unwrap()`/`.expect()` outside tests, **0** `orchidb`, **0** `BASEPASS_PB_` across `crates/` |

### Per-Target Gate 2 Test Counts

| Crate / Target | Run | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|
| `basepass-agent` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-agent` (`seat_lifecycle`) | 4 | 4 | 0 | 0 |
| `basepass-app` (`app_headless`) | 8 | 8 | 0 | 0 |
| `basepass-cli` (`--bin basepass`) | 8 | 8 | 0 | 0 |
| `basepass-core` (`--lib`) | 69 | 69 | 0 | 0 |
| `basepass-crypto` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-crypto` (`proptest_crypto`) | 6 | 6 | 0 | 0 |
| `basepass-ffi` (`--lib`) | 14 | 14 | 0 | 0 |
| `basepass-ffi` (`ffi_facade`) | 3 | 3 | 0 | 0 |
| `basepass-import` (`--lib`) | 6 | 6 | 0 | 0 |
| `basepass-import` (`bitwarden_csv_zip_commit`) | 4 | 4 | 0 | 0 |
| `basepass-import` (`bitwarden_json`) | 5 | 5 | 0 | 0 |
| `basepass-import` (`other_formats_tests`) | 8 | 8 | 0 | 0 |
| `basepass-ipc` (`--lib`) | 19 | 19 | 0 | 0 |
| `basepass-native-host` (`--lib`) | 23 | 23 | 0 | 0 |
| `basepass-native-host` (`native_host_integration`) | 6 | 6 | 0 | 0 |
| `basepass-platform` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-platform` (`ipc_cross_process`) | 2 | 2 | 0 | 0 |
| `basepass-platform` (`unlock_multi_method`) | 7 | 7 | 0 | 0 |
| `basepass-store` (`--lib`) | 5 | 5 | 0 | 0 |
| `basepass-store` (`sendreq_requests`) | 3 | 3 | 0 | 0 |
| `basepass-store` (`sendreq_sends`) | 6 | 6 | 0 | 0 |
| `basepass-store` (`store_crud`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_lock_park`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_schema`) | 2 | 2 | 0 | 0 |
| `basepass-store` (`store_sync_history`) | 1 | 0 | **1** | 0 |
| `basepass-theme` (`headless_smoke`) | 3 | 3 | 0 | 0 |
| `basepass-theme` (`theme_contrast`) | 7 | 7 | 0 | 0 |
| `basepass-watchtower` (`--lib`) | 17 | 17 | 0 | 0 |
| `basepass-watchtower` (`hibp_mock`) | 5 | 5 | 0 | 0 |
| `basepass-watchtower` (`offline_audit`) | 5 | 5 | 0 | 0 |
| `xtask` (`contrast`) | 7 | 7 | 0 | 0 |
| `xtask` (`tokens_codegen`) | 2 | 2 | 0 | 0 |
| **Workspace Total** | **310** | **309** | **1** | **0** |

---

## Failing Test Analysis (Not Weakened / Not Ignored)

### `basepass-store --test store_sync_history::two_device_concurrent_edits_merge_and_preserve_losing_password_history`
- **Status:** Failing honestly (retained without weakening or `#[ignore]`).
- **Root cause (verified in read-only `/Users/sky/Develop/BaseDatum/privatebase` at rev `3e12d06799c0dc15796041d88f084756082569e8`):**
  1. Initial test fix applied: stopping sync on both Device A and Device B rotated Device A's ephemeral Iroh `PeerId`, preventing reconnection. Updating the partition to stop/restart sync on Device B only allowed reconnection and exposed the real upstream convergence bug.
  2. When Device A (`3f03980ec7ab..`) and Device B (`07284e65548d..`) concurrently increment the `ColumnMergeRule::Counter` column `vault_items.use_count` (`t_B > t_A`), Device B reconnects and pushes `CounterState { B: 1 }` with HLC `(t_B, B)`.
  3. In `privatebase/crates/sqlite-change-capture/src/apply.rs:1200-1208`, Device A merges the counter state to `{ A: 1, B: 1 }` (`use_count = 2` on A) and sets `effective_hlc = existing.max(ch.clock.hlc) = (t_B, B)`.
  4. When Device A then exports its merged state back to Device B in `privatebase/crates/sync-engine/src/api.rs:2339-2395`, it reads `fold_and_read_counter_wire_state(...)` = `{ A: 1, B: 1 }`, sees `col_hlc.device_id == B != local_device_id (A)`, looks for a stored `RelayedAuthorProof` from B covering `{ A: 1, B: 1 }` (which does not exist because B only signed `{ B: 1 }`), and sends an unproved transaction claiming `origin_device = B`.
  5. Device B rejects Device A's catch-up batch with:
     `forged author: session signer DeviceId(3f03980ec7ab..) cannot author changes as DeviceId(07284e65548d..) without a valid RelayedAuthorProof`.
  6. Consequently Device A reaches `use_count = 2`, while Device B stays stuck at `use_count = 1`.
- **Action needed upstream:** Fix `privatebase` counter merge / export authorship (`apply.rs:1204` or `api.rs:2339-2395`) so merged `Counter` states carry the merging device's own HLC/authorship (or separate per-device counter deltas) before bumping the pinned `privatebase` rev in BasePass.

---

## Seam-Review Items (`W2-SEAM-REVIEW.md`) Disposition

### Blockers B1–B15

| ID | Disposition | Details / Reason |
|---|---|---|
| **B1** | **Applied** (with refinement) | Updated root `Cargo.toml` `[workspace.dependencies]` with all Wave 2 crates and pinned all 10 Private Base crates to rev `3e12d06799c0dc15796041d88f084756082569e8`. Removed unused `basepass-import` from `[workspace.dependencies]` once `basepass-app`'s unused dep on `basepass-import` was removed so Cargo emits 0 manifest warnings (still a workspace member via `"crates/*"`). |
| **B2** | **Applied** | Wired `mod agent;`, `mod browser;`, `#[tokio::main] async fn main()`, CLI dispatch, 7 deps, and `tempfile = "3.27.0"` dev-dep into `crates/basepass-cli`. |
| **B3** | **Rejected / Refined on compile** | Review predicted `#[allow(unsafe_code, unsafe_op_in_unsafe_fn)]` was needed on `uniffi::setup_scaffolding!()` in `crates/basepass-ffi/src/lib.rs`. On Rust 1.94+ / `uniffi 0.31.2`, outer `#[allow(...)]` on a macro invocation triggers `unused_attributes`, and the generated scaffolding compiles cleanly under `unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"` without any attribute on `uniffi::setup_scaffolding!()`. Removed the attribute. |
| **B4** | **Applied** | Boxed `ItemContent::Login(Box::new(login))` in `crates/basepass-agent/tests/seat_lifecycle.rs`. |
| **B5** | **Applied** | Handled `pk.passkey.user_name.as_deref()` in `crates/basepass-app/src/views/detail.rs`. |
| **B6** | **Applied** | Updated all 5 `demo_vault_state("Personal")` calls in `crates/basepass-app/tests/app_headless.rs`. |
| **B7** | **Applied** | Fixed `SeatExecutionPreset::RemoteCloudModel` in `crates/basepass-app/tests/app_headless.rs`. |
| **B8** | **Applied** | Changed `Value::Protected(_)` in `crates/basepass-import/src/keepass/mod.rs` to `secret_string(val.get().clone())`. `keepass 0.18.14` resolved cleanly and passed all KDBX tests. |
| **B9** | **Applied** | Updated demo password assertion to `"Faience-9482!Obsidian#77"` / `"Faience-9482"` in `crates/basepass-app/tests/app_headless.rs`. |
| **B10** | **Applied** | Added `.flex_wrap()` to `seats/preset-row`, `.content_key("seats/grant-modal").height(560.0).body_scrollable(true)` to grant dialog, and `.body_scrollable(true)` to recovery dialog in `crates/basepass-app/src/views/{seats,lock_screen}.rs`. |
| **B11** | **Applied** | Changed `DetailDraft::notes_edit` from `TextEdit::new("").secure()` to `TextEdit::new("")` (still zeroized on drop in `DetailDraft::clear_and_zeroize` & `ZeroizingVaultState::drop`). |
| **B12** | **Applied** | Added `.absolute(0.0, 0.0)` to `workspace/toast-overlay` in `crates/basepass-app/src/views/workspace.rs`. |
| **B13** | **Applied** | Made `BasePassVault::on_unlocked()` `pub` in `crates/basepass-store/src/vault.rs` and called it after password unlock, biometric unlock, and recovery-kit reset in `crates/basepass-app/src/worker.rs`. |
| **B14** | **Applied** | Consolidated all Private Base project defaults into `basepass-store` (`PrivateBaseProjectConfig`, `DEFAULT_PRIVATEBASE_*` including `DEFAULT_PRIVATEBASE_APP_ID_BYTES`, and exclusively `BASEPASS_PRIVATEBASE_*` env vars); `basepass-ffi`, `basepass-agent`, and `basepass-app` re-export or wrap (`FfiClientConfig`). Removed `BASEPASS_PB_*`, bare `PRIVATEBASE_*`, and `BASEPASS_PRIVATEBASE_ENV`. |
| **B15** | **Applied** | Added `default = ["ipc"]`, `ipc = ["dep:basepass-ipc", "dep:interprocess", "dep:nix"]` in `crates/basepass-platform/Cargo.toml`, gated `pub mod ipc` and `tests/ipc_cross_process.rs`, and set `basepass-platform = { workspace = true, default-features = false }` in `crates/basepass-ffi/Cargo.toml`. Verified `cargo tree -p basepass-ffi` contains zero IPC/desktop crates. |

### Seam Mismatches 1–11

| # | Disposition | Details / Reason |
|---|---|---|
| **1** | **Applied** | Updated `docs/contracts/wave-2.md` to `async fn recover_privatebase_backup` matching `privatebase@3e12d067` and `crates/basepass-import/src/backup/mod.rs`. |
| **2** | **Applied** | Updated `crates/basepass-import/src/keepass/mod.rs` (and `other_formats_tests.rs`) to emit full `/`-joined folder paths (`"Work/Engineering"`) so `commit_import` does not duplicate nested folders. |
| **3** | **Applied** | Threaded `client_config: PrivateBaseProjectConfig` into `WorkerCommand::OpenVault`, `WorkerState`, and `BasePassAgentManager::with_project_config` in `crates/basepass-app/src/{main,worker}.rs`. |
| **4** | **Applied** | Replaced custom BLAKE3 domain hash in `crates/basepass-app/src/state.rs` with `basepass_agent::disclosure::{hosted_placement, remote_model_disclosure}`. |
| **5** | **Applied** | Switched `crates/basepass-cli/src/agent.rs` and `crates/basepass-agent/tests/seat_lifecycle.rs` to `VaultOpenOptions::new(...)` so `WholeDatabase` + `ReceiveAndPark` defaults are preserved. |
| **6** | **Deferred (documented)** | `GrantSeatRequest` is frozen in contract §7; `grant_seat_for_key(req, seat_pk)` already exists for external MCP pairing. Adding `--seat-key` to `bp agent grant` is deferred to Wave 3 (`BP-24` / `BP-49`). |
| **7** | **Applied** | Mapped `configure_apple_keychain_group` errors explicitly to `FfiError::Platform { detail: err.to_string() }` in `crates/basepass-ffi/src/keychain.rs`. |
| **8** | **Applied (4 of 5; 1 already fixed)** | In `crates/basepass-store`: propagated `unwrap_stored_item_key` error (`?`) on update and always called `sync_item_tags_by_name` on updates (`items.rs`); fixed `received_at_ms` (`if > 0`) and added `SyncEngineError::DatabaseLocked` downcast (`requests/mod.rs`). Verified `sends/mod.rs` already had both `revoke_vd_stored_link` rollback and `Zeroizing<String>` `payload_json`. |
| **9** | **Applied** | Stopped `.trim()`-ing password fields in `dashlane`, `browser_csv`, `proton`, and `cxf` importers; wrapped `json_bytes` in `Zeroizing<Vec<u8>>` in `proton/mod.rs`. |
| **10** | **Applied** | Updated contract doc typos in `docs/contracts/wave-2.md` (`Arc<dyn CtapUserInteraction>`, `privatebase://agent/v1/`). |
| **11** | **Applied (5 of 6; 1 deferred)** | Updated `totp_now_unix_secs` via snapshot `now_unix_secs`, cached `selected_password_strength` off `view()`, keyed tags `detail/tag/{idx}/{tag}`, coalesced `RefreshVault` with `AtomicBool`, and fixed UTF-8 `.chars().take(12)` slicing in `rebuild_audit_rows`. Live `trigger_passkey_unlock` worker dispatch remains deferred to Wave 3 (FIDO2 CTAP prompt UI). |

### Duplicates, Manifest Fixes & Platform Gaps
- **Applied:** Consolidated Private Base project config (B14), deleted duplicate `VaultPasskeyStorageAdapter` in `basepass-ffi` (added `origin`/`set_origin` to `basepass_store::VaultPasskeyStorage`), unified `MACOS_APP_GROUP_ID`/`APPLE_APP_GROUP_ID` in `basepass-platform::keychain`, replaced raw error code integers in `basepass-ffi/src/error.rs` with `privatebase::error_codes::*`, replaced custom `TempTestDir`/`TestTempDir` in `basepass-cli` with `tempfile::TempDir`, switched relative path deps in `basepass-import` and `basepass-native-host` to `.workspace = true`, and removed unused `basepass-import` dep from `basepass-app/Cargo.toml`.
- **Deferred (non-blocking internal refactors):** Extracting shared `pub(crate) mod zip_guard` / `util.rs` inside `basepass-import`, deduplicating private `basepass-store` timestamp/UUID helpers between `vault.rs` and `sends/mod.rs`, optional unused deps cleanup in `basepass-store/Cargo.toml`, and Windows `uninstall_manifests` HKCU registry cleanup / `icacls.exe` `%USERDOMAIN%` prefix in `basepass-native-host` (tracked for Wave 3 polish).

---

## Additional Integration Fixes Discovered During Compilation & Testing

1. **Compile fixes:** Added missing `use crate::traits::VaultStore as _;` imports in `basepass-store/src/{folders,items}.rs` and `basepass-cli/src/agent.rs`; scoped `MutexGuard` borrows before `.await` in `basepass-ffi/src/passkey.rs` unit test; annotated 2-arg Rune `IntoPressHandler` closures `|s: &mut AppState, tx: &mut Tx|` in `basepass-app/src/views/*`; fixed borrow splits / `Drop`-struct update syntax in `basepass-app/src/state.rs`.
2. **Test fixes (6 of 7 Gate 2 failures fixed without weakening any test):**
   - `basepass-ffi/tests/ffi_facade.rs:362`: fixed arithmetic constant (`1_111_111_109 % 30 == 29`, so `remaining_secs == 1`, not `21`).
   - `basepass-import/src/bitwarden/crypto.rs:375-381`: fixed MAC tamper test to flip a bit inside the decoded 32-byte HMAC rather than overwriting the Base64 `'='` padding char (which previously tested malformed Base64 instead of MAC tamper detection).
   - `basepass-platform/src/ipc/mod.rs:523` & `basepass-native-host/src/bridge.rs:669`: drained incoming `WireFrame::Error` (`IpcErrorCode::UserDenied`) when `send_wire(&confirm)` hits `BrokenPipe`/`ConnectionReset` because the desktop server rejected pairing and closed the socket early.
   - `basepass-platform/tests/unlock_multi_method.rs:354-371`: aligned all-zero PRF assertion with Private Base `3e12d067` (`crates/sync-engine/src/hosted_auth/client_support/prf.rs:78-81` strips all-zero PRF to `None` -> `UnlockError::BiometricUnavailable` / `E7204`), while non-reproducible PRF continues asserting `UnlockError::PasskeyPrfMismatch` / `E2006`.
   - `basepass-store/tests/sendreq_sends.rs:166-182`: updated `MockOfflineVdFetch::store_get` to return `Err(LinkError::Revoked)` for a known revoked manifest locator so revoked uncounted VD links surface `E7801 LINK_REVOKED` (and removed unused `pb_link_id` field warning).
   - `basepass-watchtower/src/offline/mod.rs`: tokenized domain/title/username labels (including hyphenated host labels like `"acme-widgets"`) into `user_inputs` and updated `weak_password_check_uses_contextual_user_inputs` to prove `"acme-widgets"` drops from `score >= 2` (without context) to `score <= 1` (with Watchtower context), since `zxcvbn` always scores 3-token strings like `"alice-acme"` as `>= 2` due to its `10_000^(l-1)` penalty.
3. **Rune layout & CLI tooling fixes:**
   - `crates/basepass-app/src/views/audit.rs:116`: added `.grow(1.0).min_h(0.0)` on the built `Table` element, eliminating the `rune: scroll viewport ... is 0 pt tall` runtime diagnostic.
   - `crates/basepass-app/Cargo.toml`: added opt-in `tooling = ["rune/tooling", "rune/cpu-boot", "rune/png"]` feature so `basepass-app --features tooling -- --scene ... --tree ... --snap ...` runs headless audits cleanly while default release builds omit devtools.
4. **Clippy fixes:** Fixed all `clippy::field_reassign_with_default`, `clippy::collapsible_if`, `clippy::manual_inspect`, `clippy::unnecessary_sort_by`, `clippy::type_complexity`, `clippy::cloned_ref_to_slice_refs`, `clippy::explicit_auto_deref`, `clippy::unnecessary_lazy_evaluations`, `clippy::unnecessary_map_or`, and added `#[allow(clippy::large_enum_variant)]` on `VaultSession` to preserve the frozen public enum signature.

---

## Deviations from Frozen Contract (`docs/contracts/wave-2.md`)

1. **`basepass-app` dependency on `basepass-import`:** Removed `basepass-import.workspace = true` from `crates/basepass-app/Cargo.toml` (and root `[workspace.dependencies]`) because Wave 2 `basepass-app` does not yet render an import wizard UI and Cargo flags unused dependencies. `crates/basepass-import` remains a full workspace member and will be re-attached to `basepass-app` and `basepass-cli` when import UI/CLI wiring lands in Wave 3.
2. **`basepass-app` `tooling` Cargo feature:** Added an opt-in `tooling = ["rune/tooling", "rune/cpu-boot", "rune/png"]` feature on `basepass-app` so headless `--scene`/`--tree`/`--snap` binary audits work without bloating default builds.
3. **Contract doc sync edits:** Updated `docs/contracts/wave-2.md` for verified typos/signature fixes already implemented by lanes: `async fn backup::recover_privatebase_backup`, `Arc<dyn CtapUserInteraction>`, and `privatebase://agent/v1/` invite URI comment.
4. **Resolved dependency patch versions:** Cargo resolved `keepass 0.18.14` (semver-compatible with `"0.18.9"`), `uniffi 0.31.2` (semver-compatible with `"0.31.0"`), and `zip 9.10.1`.
5. **Upstream `privatebase` SQ-321 & `Counter` sync:** As noted in contract §5.3, `PrivateBaseVdShareLinkBackend` concrete VD share-link calls remain pending Private Base SQ-321; additionally, `store_sync_history` is blocked by the upstream `privatebase@3e12d067` `Counter` + `RelayedAuthorProof` bug documented above.

---

## Post-Quantum Inventory

### Post-Quantum & Hybrid Primitives (Active Everywhere BasePass Controls the Protocol)
- **Local IPC / Browser Extension Pairing & Session (`basepass-ipc`, `basepass-platform`, `basepass-native-host`):** **X-Wing** (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1 = 0x01`) hybrid post-quantum KEM + **XChaCha20-Poly1305** (256-bit AEAD) + **BLAKE3** KDF/MACs.
- **Vault Encryption, Sync, Sends, Data Requests, Recovery Kit, Agent Seats (`basepass-crypto`, `basepass-store`, `basepass-platform`, `basepass-agent`, `basepass-ffi`):** **X-Wing** (`0x647a` HPKE) key encapsulation, **ML-DSA-65 + Ed25519** composite signatures (RFC 10073) for sync authorship, manifests, and tamper-evident agent audit logs, **XChaCha20-Poly1305** / **AES-256-GCM-SIV** (256-bit symmetric AEAD), **BLAKE3** (256-bit keyed hashing & KDF), and **Argon2id** (Desktop 64 MiB / Mobile 19 MiB).
- **Watchtower HIBP TLS (`basepass-watchtower`):** `reqwest` + `rustls 0.23.49` with `aws_lc_rs` and `prefer-post-quantum`, explicitly prioritizing **`X25519MLKEM768`** hybrid PQ TLS key exchange (verified by unit test `hibp::tests::rustls_prefers_post_quantum_x25519_mlkem768`; zero OpenSSL).
- **Website Passkeys (`basepass-core`, `basepass-store`, `basepass-ffi`):** Default to FIPS 204 **ML-DSA-65 (`-49`)** / **ML-DSA-44 (`-48`)** via `pq-passkeys` when requested by Relying Parties (verified in `ffi_facade::passkey_make_credential_and_get_assertion_over_vault_handle`).

### Classical Primitives Retained (All Mandated by External Standards / Hardware / Upstream)
1. **SHA-1 (`sha1 0.11.0`, confined strictly to `basepass-watchtower::hibp`):** External Have I Been Pwned v3 Range API requires a 5-character uppercase SHA-1 prefix (`Add-Padding: true`, opt-in only).
2. **Bitwarden Export Crypto (`AES-256-CBC`, `HMAC-SHA256`, `PBKDF2-SHA256`, `HKDF-SHA256` in `basepass-import::bitwarden::crypto`):** Mandated by Bitwarden's external password-protected EncString v2 specification (Argon2id KDF is also supported).
3. **External Import/Export Formats (`keepass 0.18.14` KDB/KDBX v3/v4, Proton Pass OpenPGP detection, 1PUX, Dashlane, CXF):** Mandated by external third-party password manager formats.
4. **Classical WebAuthn Fallback (`ES256`/`EdDSA`/`Ed25519`/`RS256`), OpenSSH Keys, and RFC 6238 TOTP (`HMAC-SHA1`/`SHA256`/`SHA512`):** Mandated by existing external Relying Parties and SSH/TOTP verifiers.
5. **OS Hardware Security Modules & CTAP2 FIDO2 (`P-256` Apple Secure Enclave, Windows Hello TPM, Android KeyStore, FIDO2 `hmac-secret`):** Fixed by OS/hardware vendor APIs; wrapped under PQ/256-bit vault envelopes.
6. **Upstream `privatebase` `link-core` Ed25519 submit-auth key:** Part of pinned `privatebase@3e12d067` `link-core` request-link authentication; submission payload confidentiality remains X-Wing HPKE and manifest signing remains ML-DSA-65 + Ed25519.

---

## What Was Not Run

1. **`cargo check -p basepass-ffi --target aarch64-linux-android` (compile blocked by missing NDK):** Android NDK (`aarch64-linux-android-clang`) is not installed on Machine 333, so `blake3`'s C build script could not compile. iOS (`aarch64-apple-ios`) checked cleanly and `cargo tree -p basepass-ffi` confirmed full mobile isolation.
2. **`cargo deny check`:** `cargo-deny` is not installed on Machine 333 (`PATH` or `~/.cargo/bin`). Direct crate licenses were manually audited in `W2-SEAM-REVIEW.md` against `deny.toml`; transitive license verification should run in CI once `cargo-deny` is available.
3. **`uniffi-bindgen` Swift/Kotlin generation & `<25 MiB` mobile RSS benchmark:** No iOS simulator/Xcode project or Android Gradle build harness exists in the workspace yet (scheduled for mobile host integration).
4. **Live Windows/Linux desktop OS hardware tests:** Verified on `aarch64-apple-darwin` (macOS); Windows Hello/Named Pipe/HKCU and Linux Secret Service/Wayland/X11 hardware paths were verified by `cfg` structure and unit tests only.
5. **Live Virtual Device / HIBP network tests:** All tests ran hermetically offline against loopback/in-memory mocks; live HIBP and Virtual Device endpoints were not contacted.
