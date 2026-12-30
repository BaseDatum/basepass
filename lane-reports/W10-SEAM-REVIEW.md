# CiphArx Wave 10 — Seam Review Report (`W10-SEAM-REVIEW`)

- **Workspace:** `/Users/sky/Develop/skymoore/cipharx-w10` (branch `w10`, base `c490351`, 6 no-compile writer lanes `W10-A`..`W10-F`)
- **Pinned SDKs Verified Against:**
  - `BaseDatum/privatebase` @ `54a8e1760a6bbf5fcc82262ca3133fd2395bd165`
  - `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
  - `Cargo.lock` (`ssh-key 0.7.1` / `rand_core 0.10.1`, `wasm-bindgen 0.2.130`, `wasm-bindgen-futures 0.4.80`)
- **Mode:** Strictly read-only (zero source edits, zero builds, zero mutating git commands).
- **Summary Counts:** **32 BLOCKERS** · **22 SHOULD-FIX** · **18-step Ordered Integrator Checklist**

---

## Executive Cross-Lane Seam Summary

| Seam / Area | Status | Notes |
| :--- | :--- | :--- |
| `W10-A` Core/Store/Watchtower/Import/SSH APIs | Clean in-lane; 4 cross-lane caller mismatches | `ssh-key 0.7.1` + `rand_core 0.10.1` (`TryRng`/`TryCryptoRng`/`UnwrapErr`) verified clean. `W10-E` calls 4 `W10-A` APIs with wrong signatures (`BL-19`..`BL-22`). |
| `W10-D` vs `W10-E` `RecoveryFactor` & `recovery::center` | Clean (once registered) | `cipharx-platform::recovery::center` matches `cipharx-cli/src/commands/recovery.rs` 1:1; needs `pub mod center;` in `recovery/mod.rs`. |
| `W10-B` vs `W10-C` (`NavSection`, `DetailDraft`, `W4ViewsCommand`, `SCENES`) | 1 cross-lane compile error | `sidebar.rs:386` reads `travel_mode.enabled` instead of `travel_mode.state.active` (`BL-03`). All other `W10-B` <-> `W10-C` signatures & `DetailDraft` fields match verbatim. |
| `W10-B` & `W10-C` vs Rune `9f5126a` & Theme | 6 compile errors + 2 security/memory blockers | `Tx::copy_text` (`BL-01`), `FactorKind` import (`BL-02`), clipboard leak (`BL-04`), UI-thread PDF write (`BL-05`), `watchtower.rs` `[...; 4]` (`BL-07`), `responsive.rs` moved `form` (`BL-08`), `shared_vaults.rs` method call (`BL-09`). Zero raw hex, zero `Family::Display`, zero `.no_wrap()`, zero nested buttons, zero `todo!()`. |
| `W10-E` FFI vs Swift/Kotlin & Build Scripts | 10 blockers | Missing `"generator"` feature (`BL-17`), missing `Box::new` (`BL-18`), 4 `W10-A` mismatches (`BL-19`..`BL-22`), private `unlock::adapters` (`BL-23`), `ffi-bindings` + duplicate `JNI_OnLoad` / `--crate cipharx_ffi` (`BL-24`), macOS lipo filename (`BL-25`), missing Windows `.light`/`.dark` PNGs (`BL-26`). Swift/Kotlin callers match `cipharx-ffi` internally. |
| `W10-F` WASM / Web / Extension / Packaging | 6 blockers | Missing `link-web` & `wasm-bindgen-futures` (`BL-27`), Safari helper CLI flags (`BL-28`), Standalone `ItemContent` JSON tag (`BL-29`), wrong `privatebase-wasm` JS names + key loss on lock/unlock (`BL-30`), stale `validate-manifests.sh` (`BL-31`), stale Playwright `#bp-app` selectors (`BL-32`). `web/{send,request}/portal.ts` <-> `viewer.rs` `LinkClient`/`CollectClient` verified clean. |
| Security, Keychain Isolation (§1.1) & Private Base Architecture | 3 blockers (`BL-04`, `BL-06`, `BL-16`) | No CiphArx server, no `db.auth()` hosted auth, no key escrow ("No key escrow ever" ruling honored in `emergency_access.rs:615-625`), `pq-passkeys` enabled by default. Fix `CIPHARX_DATA_DIR` (`BL-06`), `CIPHARX_KEYSTORE=throwaway:` in `session.rs` + test keystores (`BL-16`), and clipboard master-password leak (`BL-04`). |

---

## 1. BLOCKERS (32 — Will Not Compile, Security Bug, Data Loss, or Contract Breach)

### W10-B Blockers

#### BL-01 — `Tx::copy_text` does not exist in `rune@9f5126a` (6 compile errors)
- **Lane:** `W10-B`
- **Files & Lines:**
  - `crates/cipharx-app/src/views/detail.rs:663`
  - `crates/cipharx-app/src/views/lock_screen.rs:1077`
  - `crates/cipharx-app/src/views/settings.rs:1119`
  - `crates/cipharx-app/src/views/settings.rs:1134`
  - `crates/cipharx-app/src/views/settings.rs:1190`
  - `crates/cipharx-app/src/views/sync_diagnostics.rs:570`
- **Problem:** `rune@9f5126a` (`crates/rune-el/src/clipboard/tx.rs:179`) defines `pub fn copy(&mut self, text: impl Into<String>)` (infallible `()`). `Tx::copy_text` does not exist.
- **Exact Fix:**
  - `detail.rs:663`: `let _ = tx.copy_text(&snippet);` -> `tx.copy(snippet);`
  - `lock_screen.rs:1077`: `let _ = tx.copy_text(&uri_copy);` -> `tx.copy(uri_copy.clone());`
  - `settings.rs:1119`: `let _ = tx.copy_text(&cfg);` -> `tx.copy(cfg);`
  - `settings.rs:1134`: `let _ = tx.copy_text(&line);` -> `tx.copy(line);`
  - `settings.rs:1190`: `let _ = tx.copy_text("cipharx-mcp --pair-ipc");` -> `tx.copy("cipharx-mcp --pair-ipc");`
  - `sync_diagnostics.rs:570`: `let _ = tx.copy_text(&payload_copy);` -> `tx.copy(payload_copy.as_str());`

#### BL-02 — `privatebase::FactorKind` does not exist at crate root (2 compile errors)
- **Lane:** `W10-B`
- **Files & Lines:**
  - `crates/cipharx-app/src/views/recovery_center.rs:14`
  - `crates/cipharx-app/src/views/settings.rs:28`
- **Problem:** `privatebase@54a8e17` does not re-export `FactorKind` at crate root; it lives at `privatebase::sync_engine::FactorKind`.
- **Exact Fix:**
  - `recovery_center.rs:14`: replace `use privatebase::{FactorKind, PlatformKeyState, RecoveryLevel};` with:
    ```rust
    use privatebase::sync_engine::FactorKind;
    use privatebase::{PlatformKeyState, RecoveryLevel};
    ```
  - `settings.rs:28`: replace `use privatebase::{FactorKind, KeyGateKind};` with:
    ```rust
    use privatebase::sync_engine::FactorKind;
    use privatebase::KeyGateKind;
    ```

#### BL-03 — Non-existent field `unlocked.w4_views.travel_mode.enabled` (compile error)
- **Lane:** `W10-B` (calling `W10-C` state)
- **File & Line:** `crates/cipharx-app/src/views/sidebar.rs:386`
- **Problem:** `TravelModeViewState` (`crates/cipharx-app/src/w4_views_state.rs:490-497`) has no `enabled` field; the active flag is `state.active`.
- **Exact Fix:** Replace line 386:
  ```rust
  usize::from(unlocked.w4_views.travel_mode.state.active),
  ```

#### BL-04 — Security: `tx.clear_secret_clipboard()` does NOT clear user-copied master passwords
- **Lane:** `W10-B` (and `W10-INT` if adding modal form fields to `state.rs`)
- **Files & Lines:** `crates/cipharx-app/src/views/settings.rs:730-753` (line 749) and `crates/cipharx-app/src/views/settings.rs:771-788` (line 784)
- **Problem:** Both "Change Master Password" and "Enroll Biometric" instruct the user to copy their plaintext master password(s) to the OS clipboard, read via `tx.read_clipboard`, and call `tx.clear_secret_clipboard()`. In `rune@9f5126a` (`crates/rune-el/src/clipboard/tx.rs:375-382`), `clear_secret_clipboard()` only clears a secret previously written by Rune via `tx.copy_secret(...)`; it does **nothing** for user-copied clipboard contents, leaving plaintext current and new master passwords in the OS clipboard indefinitely.
- **Exact Fix:** Replace clipboard-based password collection with `TextInput::secure()` fields inside a confirmation `Dialog` (backed by zeroized fields on `ZeroizingVaultState` in `state.rs`). If a temporary bridge is kept before modal wiring lands, overwrite the clipboard immediately with `tx.copy("")` after reading and document that OS clipboard history may still retain user-copied text.

#### BL-05 — Security & Rune Memory Rule: UI-thread synchronous file I/O + unzeroized Recovery Kit PDF + weak overwrite perms
- **Lane:** `W10-B` (plus `W10-INT` worker command)
- **File & Lines:** `crates/cipharx-app/src/views/lock_screen.rs:753-797, 1210-1226`
- **Problem:**
  1. `write_private_file(&dest, &bytes_to_save)` runs blocking `std::fs` I/O directly inside the Rune UI thread callback (violates Rune `docs/memory.md`).
  2. `pdf_bytes` (containing the 24-word BIP-39 Recovery Kit and QR) is cloned into an unzeroized `Vec<u8>`.
  3. `OpenOptionsExt::mode(0o600)` only sets permissions when creating a new file — overwriting an existing `0o644` file preserves `0o644` and lacks `sync_all()` / atomic rename.
- **Exact Fix:** Wrap `pdf_bytes` in `Zeroizing<Vec<u8>>` and dispatch the write off the UI thread (worker command or dedicated background thread posting via `WorkerInbox`) using atomic temp-file creation in `dest.parent()` with `mode(0o600)`, explicit `set_permissions(0o600)`, `write_all`, `sync_all()`, and `rename`.

#### BL-06 — Contract §1.1 Isolation: `CIPHARX_DATA_DIR` ignored by `default_settings_path()` and `default_personal_vault_path()`
- **Lane:** `W10-B` (`settings_store.rs`), `W10-INT` (`cipharx-platform/src/lib.rs`), impacts `W10-C` (`w4_views_worker.rs:67-69, 1116`)
- **Files & Lines:**
  - `crates/cipharx-app/src/settings_store.rs:134-171`
  - `crates/cipharx-platform/src/lib.rs:37-77`
- **Problem:** Neither `default_settings_path()` nor `default_personal_vault_path()` honors `CIPHARX_DATA_DIR`. Any isolated/test run exporting `CIPHARX_DATA_DIR=$(mktemp -d)` per Contract §1.1 silently reads/writes the user's real `$HOME/Library/Application Support/cipharx/{settings.json,personal.db,travel-mode.json}`.
- **Exact Fix:**
  - At the top of `default_settings_path()` (`crates/cipharx-app/src/settings_store.rs:134`):
    ```rust
    if let Some(dir) = std::env::var_os("CIPHARX_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("settings.json");
    }
    ```
  - At the top of `default_personal_vault_path()` (`crates/cipharx-platform/src/lib.rs:37`):
    ```rust
    if let Some(dir) = std::env::var_os("CIPHARX_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(PERSONAL_DB_FILENAME);
    }
    ```

---

### W10-C Blockers

#### BL-07 — Array length mismatch `[...; 4]` with 5 elements (compile error `E0308`)
- **Lane:** `W10-C`
- **File & Line:** `crates/cipharx-app/src/views/watchtower.rs:339`
- **Problem:** `metrics_rows` is annotated `[(&str, usize, &str, &str, Color); 4]` (line 339) but contains 5 tuples after adding `"passkey-available"` (lines 384–394).
- **Exact Fix:** Change line 339 to:
  ```rust
  let metrics_rows: [(&str, usize, &str, &str, Color); 5] = [
  ```

#### BL-08 — Moved `form` / silently dropped Tags & Secure Notes fields (compile error `E0382`)
- **Lane:** `W10-C`
- **File & Line:** `crates/cipharx-app/src/views/responsive.rs:2303`
- **Problem:** `form.child(...)` moves `form` by value without reassigning `form = ...`, causing `E0382` on lines 2343 and 2345 (and dropping the Tags + Secure Notes fields).
- **Exact Fix:** Change line 2303 from `form.child(` to:
  ```rust
  form = form.child(
  ```

#### BL-09 — Non-existent method `s.dispatch_w4_views_command(...)` (compile error `E0599`)
- **Lane:** `W10-C`
- **File & Lines:** `crates/cipharx-app/src/views/shared_vaults.rs:519-521`
- **Problem:** Calls `s.dispatch_w4_views_command(...)` as a method on `AppState` (missing `tx`), whereas `dispatch_w4_views_command` is a module-level free function `dispatch_w4_views_command(s, cmd, tx)`.
- **Exact Fix:** Replace lines 519–521 with:
  ```rust
  dispatch_w4_views_command(
      s,
      W4ViewsCommand::LoadSharedMembers {
          share_id: select_id.clone(),
      },
      tx,
  );
  ```

---

### W10-D Blockers

#### BL-10 — `TestCli` field & argv mismatch in `cipharx-cli` unit test (compile error `E0609`)
- **Lane:** `W10-D`
- **File & Lines:** `crates/cipharx-cli/src/agent.rs:716-732`
- **Problem:** `TestCli` has field `command: TestTop` (`TestTop::Seats(AgentArgs)`), not `agent`. Line 726 accesses `parsed.agent.command` and line 717 omits `"seats"` from the argv. Also verify whether `AgentCommand::PairMcp` uses `--seat-dir` or `--ipc-credentials` matching its struct fields.
- **Exact Fix:** Update lines 716–732 to parse `["cx", "seats", "pair-mcp", "--seat-dir", "/tmp/seat", "--label", "Claude Desktop"]` (matching the actual `AgentCommand::PairMcp` flags) and assert via:
  ```rust
  let TestTop::Seats(args) = parsed.command;
  assert!(matches!(
      args.command,
      AgentCommand::PairMcp {
          seat_dir: Some(_),
          label: Some(_),
          ..
      }
  ));
  ```

#### BL-11 — Non-existent field `report.auto_clear_scheduled` (compile error `E0609`)
- **Lane:** `W10-D`
- **File & Line:** `crates/cipharx-cli/src/commands/generate.rs:383`
- **Problem:** `ClipboardCopyReport` (`crates/cipharx-cli/src/clipboard.rs:75-79`) defines `pub detached_clear_scheduled: bool`, not `auto_clear_scheduled`.
- **Exact Fix:** Replace line 383 with `Some(if report.detached_clear_scheduled {`.

#### BL-12 — `privatebase_backup_v1_warning()` returns `ImportWarning`, not `String` (compile error `E0277`)
- **Lane:** `W10-D`
- **File & Lines:** `crates/cipharx-cli/src/commands/recovery.rs:201, 211, 220` and `:382, 391, 399`
- **Problem:** `cipharx_import::privatebase_backup_v1_warning()` returns `ImportWarning` (does not implement `Into<String>`), causing `CommandOutput::with_notice(text, warning)` to fail to compile.
- **Exact Fix:** Change lines 201 and 382 to:
  ```rust
  let warning = privatebase_backup_v1_warning().message;
  ```
  (matching `crates/cipharx-cli/src/commands/portability.rs:730`).

#### BL-13 — `AcceptShareDestination::Database` called as tuple variant (compile error `E0532`)
- **Lane:** `W10-D`
- **File & Line:** `crates/cipharx-cli/src/commands/shared.rs:299`
- **Problem:** In `privatebase@54a8e17` (`sync-engine/src/share/types.rs:270-295`), `AcceptShareDestination::Database` is a struct variant `{ database: String, map_existing: bool }` with constructor `AcceptShareDestination::database(...)`.
- **Exact Fix:** Replace line 299 with:
  ```rust
  let dest = AcceptShareDestination::database(trimmed_name);
  ```

#### BL-14 — `ShareId` and `MemberId` do not implement `fmt::Display` (3 compile errors `E0277`)
- **Lane:** `W10-D`
- **File & Lines:** `crates/cipharx-cli/src/commands/shared.rs:235, 311, 418`
- **Problem:** In `privatebase@54a8e17` (`device-keys/src/share_types.rs`), neither `ShareId` nor `MemberId` implements `Display` (both expose `.to_hex()`).
- **Exact Fix:**
  - `:235`: `let _ = writeln!(out, "  {}  ({:?})", s.id.to_hex(), s.state);`
  - `:311`: `trimmed_name, info.id.to_hex()`
  - `:418`: `report.member_id.to_hex()`

#### BL-15 — `PeerId` does not implement `fmt::Display` (2 compile errors `E0277`)
- **Lane:** `W10-D`
- **File & Lines:** `crates/cipharx-cli/src/commands/sync.rs:189, 201`
- **Problem:** In `privatebase@54a8e17` (`peer-transport/src/types.rs`), `PeerId` does not implement `Display` (only `Debug` and `.as_bytes()`).
- **Exact Fix:**
  - `:189`: `"remote_peer_id": hex::encode(result.remote_peer_id.as_bytes()),`
  - `:201`: `hex::encode(result.remote_peer_id.as_bytes())`

#### BL-16 — Security / §1.1 Keychain Isolation + Cross-Process Test Failure in `cipharx-cli`
- **Lane:** `W10-D` & `W10-INT`
- **Files & Lines:**
  - `crates/cipharx-cli/src/session.rs:226-272`
  - `crates/cipharx-cli/tests/cli_core.rs:225`
  - `crates/cipharx-cli/tests/e2e_desktop_cli.rs:130`
  - `crates/cipharx-cli/tests/cli_wave4.rs:1311, 1344, 1396-1499`
- **Problem:**
  1. `session.rs` only handles `CIPHARX_KEYSTORE=memory`/`in-memory`/`in-memory-test`. When `CIPHARX_KEYSTORE=throwaway:<path>` (Contract §1.1) or `in_memory` is set, it falls through to `QuickstartKeystore::OsDefault` and `OsKeystore::new(CX_SESSION_KEYSTORE_SERVICE)`, touching the **owner's real macOS login Keychain**.
  2. `cli_core.rs:225`, `cli_wave4.rs:1311`, and `e2e_desktop_cli.rs:130` call `encode_cx_session_token(...)` directly (hits host OS Keychain unless `CIPHARX_KEYSTORE=memory` is set); `cli_wave4.rs:1344` calls `privatebase::Options::new()` without `.keystore(QuickstartKeystore::InMemoryTest)`.
  3. `cli_wave4.rs:1396-1499` spawns child #1 (`cx unlock --raw`) to mint `CX_SESSION` and passes it to child #5 (`cx export`). Under `CIPHARX_KEYSTORE=memory`, child #1's ephemeral session key dies with its process-local `InMemoryKeystore`, so child #5 fails to unwrap `CX_SESSION` (exit code 4).
- **Exact Fix:**
  1. Re-export `ENV_CIPHARX_KEYSTORE`, `KeystoreSelection`, `keystore_selection_from_env`, `resolve_quickstart_keystore`, and `resolve_override_keystore` from `crates/cipharx-platform/src/unlock/mod.rs` (see `BL-23`), and delegate `session.rs:226-272` to them (keeping the `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test` fallback).
  2. Update `cli_core.rs:225`, `cli_wave4.rs:1311`, `e2e_desktop_cli.rs:130` to call `encode_cx_session_token_with_keystore(..., &InMemoryKeystore::new())`.
  3. Update `cli_wave4.rs:1344` to chain `.keystore(QuickstartKeystore::InMemoryTest)`, and update `:1396-1499` so cross-process subprocesses authenticate via `CIPHARX_MASTER_PASSWORD` under `CIPHARX_KEYSTORE=memory` (or a temp throwaway file keystore on macOS).

---

### W10-E Blockers

#### BL-17 — Missing `"generator"` feature on `cipharx-core` in `cipharx-ffi` (compile error)
- **Lane:** `W10-E` / `W10-INT`
- **Files & Lines:** `crates/cipharx-ffi/Cargo.toml:44` (called by `crates/cipharx-ffi/src/vault.rs:18, 1214, 1228`)
- **Problem:** `cipharx-ffi/Cargo.toml:44` enables only `features = ["pq-passkeys"]` with `default-features = false`, so `cipharx_core::generator` is compiled out (`#[cfg(feature = "generator")]` in `crates/cipharx-core/src/lib.rs:20`).
- **Exact Fix:** Change `crates/cipharx-ffi/Cargo.toml:44` to:
  ```toml
  cipharx-core = { workspace = true, default-features = false, features = ["pq-passkeys", "generator"] }
  ```
  *(Note: `"generator"` pulls `diceware_wordlists`; re-run `cipharx-autofill-rss-bench` to verify iOS AutoFill peak RSS stays `< 25 MiB`, or split password generation from diceware wordlists behind a sub-feature if RSS increases.)*

#### BL-18 — Missing `Box::new(login)` on `ItemContent::Login` (compile error `E0308`)
- **Lane:** `W10-E`
- **File & Line:** `crates/cipharx-ffi/src/vault.rs:1135`
- **Problem:** `ItemContent::Login` wraps `Box<LoginItem>` (`crates/cipharx-core/src/item/mod.rs:364`), not bare `LoginItem`.
- **Exact Fix:** Change line 1135 to:
  ```rust
  let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
  ```

#### BL-19 — `apply_to_privatebase_options` takes `Options` by value, not `&mut Options` (compile error)
- **Lane:** `W10-E` (calling `W10-A`)
- **File & Lines:** `crates/cipharx-ffi/src/sync.rs:35, 46`
- **Problem:** `PrivateBaseProjectConfig::apply_to_privatebase_options(&self, mut opts: privatebase::Options) -> privatebase::Options` (`crates/cipharx-store/src/vault.rs:160`) is `#[must_use]` by value, not `&mut Options`.
- **Exact Fix:** Remove `mut` on line 35 (`let privatebase_options = Options { ... };`) and replace line 46 with:
  ```rust
  let privatebase_options = project_cfg.apply_to_privatebase_options(privatebase_options);
  ```

#### BL-20 — `vault.park_status()` returns `ParkStatusSnapshot`, not `Result` (compile error)
- **Lane:** `W10-E` (calling `W10-A`)
- **File & Lines:** `crates/cipharx-ffi/src/sync.rs:21, 216`
- **Problem:** `CipharxVault::park_status(&self) -> ParkStatusSnapshot` (`crates/cipharx-store/src/sync_control.rs:175`) is infallible. Calling `.map_err(map_store_error)?` fails to compile (and leaves `map_store_error` unused on line 21).
- **Exact Fix:** Remove `map_store_error` from line 21 and replace lines 216–217 with:
  ```rust
  Ok(vault.park_status().parked_count)
  ```

#### BL-21 — `vault.create_device_invite()` returns `Result<SecretString, StoreError>`, not `Result<String, StoreError>` (compile error)
- **Lane:** `W10-E` (calling `W10-A`)
- **File & Line:** `crates/cipharx-ffi/src/vault.rs:1237`
- **Problem:** `CipharxVault::create_device_invite(&self)` returns `Result<SecretString, StoreError>`, while `FfiVaultHandle::create_device_invite` returns `Result<String, FfiError>`.
- **Exact Fix:** Replace line 1237 with:
  ```rust
  vault
      .create_device_invite()
      .map(|invite| invite.expose_secret().to_owned())
      .map_err(map_store_error)
  ```

#### BL-22 — `VaultSyncSummary` passed to `map_sync_status(&privatebase::SyncStatusSnapshot)` (compile error)
- **Lane:** `W10-E` (calling `W10-A`)
- **Files & Lines:** `crates/cipharx-ffi/src/vault.rs:1243-1244` and `crates/cipharx-ffi/src/sync.rs:13, 58-77`
- **Problem:** `vault.sync_summary()` returns `Result<cipharx_store::VaultSyncSummary, StoreError>`, but `map_sync_status` expects `&privatebase::SyncStatusSnapshot`.
- **Exact Fix:** In `crates/cipharx-ffi/src/sync.rs`, remove the unused `PeerSyncState` import on line 13, add `VaultSyncSummary` to the `cipharx_store` import on line 12, and replace `map_sync_status` (lines 58–77) with:
  ```rust
  #[must_use]
  pub(crate) fn map_sync_status(summary: &VaultSyncSummary) -> FfiSyncStatus {
      FfiSyncStatus {
          connected_peers: u32::try_from(summary.connected_peers).unwrap_or(u32::MAX),
          is_stuck: summary.is_stuck,
          fully_synced: summary.fully_synced,
          parked_changes: summary.parked_updates,
          active_conditions: u32::try_from(summary.blocking_conditions.len()).unwrap_or(u32::MAX),
      }
  }
  ```

#### BL-23 — Private `unlock::adapters` module breaks `cipharx-platform/src/ipc/server_store.rs` (compile error `E0603`)
- **Lane:** `W10-E` / `W10-INT`
- **Files & Lines:** `crates/cipharx-platform/src/unlock/mod.rs:7` vs `crates/cipharx-platform/src/ipc/server_store.rs:128, 129, 132, 133, 144`
- **Problem:** `unlock/mod.rs:7` declares private `mod adapters;`, but `ipc/server_store.rs` accesses `crate::unlock::adapters::{KeystoreSelection, keystore_selection_from_env, resolve_override_keystore}`.
- **Exact Fix:** In `crates/cipharx-platform/src/unlock/mod.rs`, change line 7 to `pub(crate) mod adapters;` and re-export the keystore helpers publicly (`ENV_CIPHARX_KEYSTORE`, `KeystoreSelection`, `is_throwaway_keychain_configured`, `keystore_selection_from_env`, `parse_keystore_selection`, `resolve_override_keystore`, `resolve_quickstart_keystore`, `resolve_quickstart_keystore_for`, `desktop_adapters_for_selection`) so `cipharx-cli` and `cipharx-app` can also use them cleanly (`BL-16`).

#### BL-24 — Missing `ffi-bindings` dependency + duplicate `JNI_OnLoad` & multi-crate UniFFI bindgen hazard
- **Lane:** `W10-E` / `W10-INT`
- **Files & Lines:**
  - `Cargo.toml` (root `[workspace.dependencies]`)
  - `crates/cipharx-ffi/Cargo.toml:36, 41+`
  - `platforms/apple/Scripts/build-xcframework.sh:315-321`
  - `platforms/android/scripts/build-rust-android.sh:214-220`
- **Problem:**
  1. `crates/cipharx-ffi/src/adapters.rs:18-34` imports `ffi_bindings::*`, which is not yet in root `Cargo.toml` or `crates/cipharx-ffi/Cargo.toml`.
  2. `ffi-bindings` defines its own `uniffi::setup_scaffolding!()` and its own Android `JNI_OnLoad` symbol (gated by `ffi-bindings`'s `no-jni-onload` feature). Linking `ffi-bindings` into `cipharx-ffi` without suppressing `ffi-bindings`'s `JNI_OnLoad` causes a duplicate `JNI_OnLoad` linker error on Android, and running `cipharx-bindgen generate` without `--crate cipharx_ffi` will emit a second unwanted `privatebase` UniFFI binding module alongside `CipharxFFI`.
- **Exact Fix:**
  1. Add `ffi-bindings = { git = "https://github.com/BaseDatum/privatebase.git", rev = "54a8e1760a6bbf5fcc82262ca3133fd2395bd165" }` to root `Cargo.toml` `[workspace.dependencies]`.
  2. In `crates/cipharx-ffi/Cargo.toml`: add `ffi-bindings = { workspace = true, features = ["no-jni-onload"] }` (so `cipharx-ffi`'s `android_jni.rs` remains the single `JNI_OnLoad` provider, and update `no-jni-onload = ["encrypted-sqlite/no-jni-onload", "ffi-bindings/no-jni-onload"]`).
  3. Pass `--crate cipharx_ffi` to `cipharx-bindgen generate` in both `platforms/apple/Scripts/build-xcframework.sh:315` and `platforms/android/scripts/build-rust-android.sh:214`.
  4. Re-run `cipharx-autofill-rss-bench` after linking `ffi-bindings` to confirm iOS AutoFill RSS stays `< 25 MiB` (since `ffi-bindings` pulls `collab-merge`, `privatebase-auth`, `agent-seat`, `push-wake`).

#### BL-25 — Wrong macOS universal archive filename breaks XCFramework verification
- **Lane:** `W10-E`
- **File & Lines:** `platforms/apple/Scripts/build-xcframework.sh:345, 347, 376, 397`
- **Problem:** Line 345 writes the universal macOS slice to `${TMP_WORK}/libcipharx_ffi_macos_universal.a`, so `xcodebuild -create-xcframework` places `libcipharx_ffi_macos_universal.a` inside `macos-arm64_x86_64/`, and line 397 (`for candidate in "${xcframework_dir}"/macos-*/libcipharx_ffi.a`) fails to find it and aborts the build.
- **Exact Fix:** Replace lines 345–347 with:
  ```bash
  mkdir -p "${TMP_WORK}/macos"
  local macos_lib="${TMP_WORK}/macos/libcipharx_ffi.a"
  log "combining universal macOS staticlib (arm64 + x86_64) via lipo..."
  lipo -create "$macos_arm64_lib" "$macos_x86_64_lib" -output "$macos_lib"
  ```

#### BL-26 — Missing `.light.png` / `.dark.png` logo assets in Windows MSIX staging
- **Lane:** `W10-E` vs `W10-F`
- **Files & Lines:** `crates/cipharx-win-plugin/src/handler.rs:46-47` vs `platforms/windows/scripts/build-dev-msix.ps1:359-361, 391-393`
- **Problem:** `AddAuthenticatorConfig::default()` registers `Assets\Square44x44Logo.light.png` and `Assets\Square44x44Logo.dark.png`, but `build-dev-msix.ps1` only stages `Square44x44Logo.png`, `Square150x150Logo.png`, and `StoreLogo.png`. Windows `WebAuthNPluginAddAuthenticator` will fail to locate the theme logos inside the installed MSIX package.
- **Exact Fix:** In `platforms/windows/scripts/build-dev-msix.ps1`, add staging calls around line 361 for `Square44x44Logo.light.png` and `Square44x44Logo.dark.png` (44×44) and add `"assets/square44x44logo.light.png"` and `"assets/square44x44logo.dark.png"` to `$requiredEntries` (lines 391–394).

---

### W10-F Blockers

#### BL-27 — Missing `link-web` and `wasm-bindgen-futures` dependencies in `cipharx-wasm` (compile errors)
- **Lane:** `W10-F` / `W10-INT`
- **Files & Lines:** `Cargo.toml`, `crates/cipharx-wasm/Cargo.toml:33, 50` (required by `crates/cipharx-wasm/src/viewer.rs:30, 395, 494, 733, 762`)
- **Problem:** `viewer.rs:30` imports `link_web::WebLinkFetch` and exports 4 `#[wasm_bindgen] pub async fn` functions (requiring `wasm-bindgen-futures` on `wasm32`), but neither crate is declared in `crates/cipharx-wasm/Cargo.toml` (and `link-web` is not in root `Cargo.toml`).
- **Exact Fix:**
  1. In root `Cargo.toml` `[workspace.dependencies]`, add:
     ```toml
     link-web = { git = "https://github.com/BaseDatum/privatebase.git", rev = "54a8e1760a6bbf5fcc82262ca3133fd2395bd165" }
     ```
  2. In `crates/cipharx-wasm/Cargo.toml`:
     - Under `[dependencies]`, add `link-web.workspace = true`.
     - Under `[target.'cfg(target_arch = "wasm32")'.dependencies]`, add `wasm-bindgen-futures = "0.4.80"` (matches `Cargo.lock` & `wasm-bindgen = "0.2.130"`).

#### BL-28 — `SafariWebExtensionHandler.swift` passes unsupported CLI flags to `cipharx-native-host`
- **Lane:** `W10-F`
- **File & Lines:** `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift:353-356`
- **Problem:** Launches `cipharx-native-host` with `proc.arguments = ["--socket", socketURL.path, "--credentials", pairingURL.path]`. `crates/cipharx-native-host/src/main.rs:24-40` does **not** parse `--socket` or `--credentials`; it reads `CIPHARX_IPC_ENDPOINT` and `CIPHARX_NATIVE_HOST_CREDENTIALS` from the environment and treats `argv[1]` as the browser label (`"--socket"`).
- **Exact Fix:** Replace lines 353–356 with:
  ```swift
  proc.arguments = ["safari"]
  var env = ProcessInfo.processInfo.environment
  env["CIPHARX_IPC_ENDPOINT"] = socketURL.path
  env["CIPHARX_NATIVE_HOST_CREDENTIALS"] = pairingURL.path
  proc.environment = env
  ```

#### BL-29 — Wrong `ItemContent` JSON tag schema breaks Standalone Mode seal & open
- **Lane:** `W10-F`
- **File & Lines:** `extension/src/background/standalone.ts:328-341, 410-413`
- **Problem:** `cipharx-core` serializes `ItemContent` with `#[serde(tag = "type", content = "data", rename_all = "snake_case")]`, so `ItemContent::Login` is `{"type": "login", "data": { ... }}`. `standalone.ts:330-338` constructs flat `{"type": "login", "username": ...}` (fails deserialization in `standalone_seal_item_json`), and line 411 reads `content.login ?? content` instead of `content.data`.
- **Exact Fix:**
  - Lines 330–338:
    ```ts
    content: {
      type: "login",
      data: {
        username: draft.username.trim() || null,
        password: draft.password.length > 0 ? draft.password : null,
        uris: cleanUri.length > 0 ? [{ uri: cleanUri }] : [],
        totp: null,
        passkeys: [],
        password_history: [],
      },
    },
    ```
  - Lines 410–411: read `const login = content.data ?? content.login ?? content;` (and update `StandaloneOpenedItem` TS interface accordingly).

#### BL-30 — Critical Data Loss & Wrong `privatebase-wasm` JS Export Names in Standalone Mode
- **Lane:** `W10-F`
- **Files & Lines:**
  - `extension/src/wasm/loader.ts:58-77, 94-101, 121-139`
  - `extension/src/background/standalone.ts:185-218, 228-244, 351-372, 449-458`
- **Problem:**
  1. **Wrong JS export names & signatures:** `privatebase-wasm@54a8e17` exports camelCase `js_name` symbols: `initOpfsPool`, `Database` (with `Database.open(creds, config)` taking a `BrowserSqlValue[]` param array for `execute`), `Blobs`, `LiveConnection`, `syncBrowserWithRelayPeer` — NOT `init_opfs_pool`, `BrowserDatabase.open({ name, encryption })`, `BrowserBlobs`, `BrowserLiveConnection`, `sync_browser_with_relay_peer`. Every OPFS/relay call silently no-ops or throws at runtime.
  2. **Permanent key loss on lock/unlock (`standalone.ts:228-244`):** `lock()` sets `this.vaultItemKeyHex = null`, and `unlock()` executes `this.vaultItemKeyHex = randomHex(32)` — generating a **brand-new random key** on every unlock so all previously sealed items can never be decrypted again.
- **Exact Fix:**
  1. Align `StandaloneWasmExports`, `RawCipharxWasmExports`, and `standalone.ts` with `privatebase-wasm`'s actual `js_name` bindings (`initOpfsPool`, `Database.open(creds, config)`, `Blobs`, `LiveConnection`, `syncBrowserWithRelayPeer`) and encode SQL params as `BrowserSqlValue` objects.
  2. Persist the wrapped `VaultItemKey` in the `vault_meta` secret column (sealed under the Private Base `BrowserKeyProvider` — `PasskeyPrfKeyProvider` or `WebCryptoIndexedDbKeyProvider`) and unwrap it on `unlock()` instead of generating `randomHex(32)`.

#### BL-31 — `validate-manifests.sh` still asserts the removed fake `bapebape...` Chrome extension ID
- **Lane:** `W10-F` / `W10-INT`
- **File & Lines:** `platforms/linux/tests/validate-manifests.sh:227-263`
- **Problem:** `W10-D` removed `bapebapebapebapebapebapebapebape` as the default Chrome extension ID in `cipharx-native-host` (so default installs omit Chrome manifests unless `--chrome-extension-id` / `--dev-chrome-extension-id` is passed). `validate-manifests.sh:227-263` still asserts that `cx browser install` writes a Chromium manifest containing `bapebapebapebapebapebapebapebape`, causing the Linux manifest validation gate to fail.
- **Exact Fix:** Update `validate-manifests.sh:227-263` to verify (a) default `cx browser install` installs Firefox and omits Chromium when no ID is supplied, and (b) passing `--chrome-extension-id <32-char-id>` (or `--dev-chrome-extension-id`) writes the expected Chromium/Brave/Edge manifests with that exact ID.

#### BL-32 — Playwright extension E2E test still queries stale `#bp-app` / `.bp-title` selectors
- **Lane:** `W10-F` / `W10-INT`
- **File & Lines:** `e2e/web/playwright/extension_chromium.spec.ts:144-145`
- **Problem:** `W10-F` renamed extension popup DOM IDs/classes from `bp-*` to `cx-*` (`G28`), but `extension_chromium.spec.ts:144-145` still asserts `page.locator("#bp-app")` and `page.locator(".bp-title")`.
- **Exact Fix:** Change lines 144–145 to:
  ```ts
  await expect(page.locator("#cx-app")).toBeVisible();
  await expect(page.locator(".cx-title")).toHaveText("CiphArx");
  ```

---

## 2. SHOULD-FIX (22 — Non-Blocking Bugs, UX/Rune Polish, Hardening & Hygiene)

1. **SF-01 (`W10-A` / `W10-D`) — `crates/cipharx-store/src/items.rs:1231-1249`:** `sync_item_passkeys` upserts current passkeys on `put_item` but never deletes removed passkeys from `item_passkeys`. After `cx passkey delete`, deleted passkeys remain orphaned in `item_passkeys` and `has_passkey` stays `true`. **Fix:** Delete rows in `item_passkeys WHERE item_id = ?1` whose `credential_id` is absent from `login.passkeys` (or delete all rows for `item_id` when empty).
2. **SF-02 (`W10-A`) — `crates/cipharx-store/src/attachments.rs:274-281`:** `start_blob_event_bridge` calls `pb.subscribe_blobs()` twice and spawns a fresh `cipharx-blob-bridge` OS thread on every invocation without lifecycle tying or deduplication. **Fix:** Guard with an `AtomicBool` per unlock cycle or shut down the thread when the returned handle drops.
3. **SF-03 (`W10-B`) — `crates/cipharx-app/src/views/totp_well.rs:324-388`:** `inline_row` sets `.key("detail/totp/value")` on `value_row` (line 345), while `FieldRow::new("detail/totp", ...)` (`field_card.rs:180,188`) also wraps `self.value` in `el().key("detail/totp/value")` (duplicate parent/child key). Also renaming child keys from `totp/*` to `detail/totp/*` breaks `crates/cipharx-app/tests/views_headless.rs:146-150, 203`. **Fix:** Keep `totp/{ring,code,countdown,qr-btn,copy-btn}` inside `inline_row` and rename `value_row` to `"detail/totp/value-row"`.
4. **SF-04 (`W10-B`) — `crates/cipharx-app/src/views/components/titlebar.rs:118-125` & `views/settings.rs:646-655`:** Truncated titlebar text inside `row()` lacks `.min_w(0.0).shrink()`; `settings/gate-info/{idx}` lacks `.grow(1.0).min_w(0.0)` and `gate.display_name` lacks `.truncate()`/`.wrap()` (can overflow at 320 pt phone width).
5. **SF-05 (`W10-B`) — `crates/cipharx-app/src/views/lock_screen.rs:26, 61-75, 563`:** `ACTIVE_RESET_SUBTAB` uses a `thread_local! Cell<LockRecoverySubTab>` outside `AppState`, violating Rune's pure `fn(&State, &mut Cx) -> El` rule and risking state bleed across headless tests on the same thread. Move into `LockedState` / `RecoveryModalState`. Also delete unused `ZeroizingVaultState` import (line 26) and dummy `let _unused` binding (line 563).
6. **SF-06 (`W10-B`) — `crates/cipharx-app/src/views/settings.rs:1306-1322`:** `"Erase Cloud Account"` dispatches `WorkerCommand::EraseCloudAccount { dry_run: false }` immediately on single click with no confirmation modal. **Fix:** Gate behind a two-step confirmation `Dialog`.
7. **SF-07 (`W10-B`) — `crates/cipharx-app/src/views/recovery_center.rs:648-736`:** `ApproveQrRecoveryRequest` emits `WorkerEvent::QrApprovalChallenge { request_code, sas_words }`, but there is no UI rendering the 4-word SAS challenge and `"Confirm SAS & Approve"` / `"Reject"` stay enabled even when no request is pending. **Fix:** Store `pending_qr_approval: Option<(String, [String; 4])>` on `ZeroizingVaultState`, display the SAS words, and disable action buttons when `None`.
8. **SF-08 (`W10-B`) — `crates/cipharx-app/src/views/settings.rs:1072-1079` & `views/detail.rs:1971`:** `first_ssh_pub` iterates `unlocked.item_cache.values()` (`HashMap`, non-deterministic order) and hides Git SSHSIG / `allowed_signers` buttons until an SSH key item is cached; sort deterministically. In `detail.rs:1971`, `generate_ssh_keypair` runs synchronously inside `on_press` — consider offloading to the worker per `docs/memory.md`.
9. **SF-09 (`W10-B`) — `crates/cipharx-app/src/views/attachments.rs:249-265`:** `"Keep Offline"` always sends `SetAttachmentPinned { pinned: true }` with no unpin toggle or pinned/blob-status badge (§5.B #4).
10. **SF-10 (`W10-B`) — `crates/cipharx-app/src/desktop/ctap_prompt.rs:65` & `desktop/ipc_server.rs:207-221`:** `ctap_prompt.rs:65` Linux message says `"Unlock using biometrics or your master password"` (contradicts §1.3 #3 & `settings.rs:859`; change to `"Unlock using your master password."`). `ServerClientStore::list_clients()` returns `Vec::new()` for `Self::InMemory(_)`, breaking paired-client listing in in-memory tests.
11. **SF-11 (`W10-B`) — `crates/cipharx-app/src/views/settings.rs:529` vs `desktop/security.rs:324` & `views/sync_diagnostics.rs:436, 535`:** Duplicate non-sibling key `"desktop/capture-support-badge"` (rename Settings' to `"settings/capture-support-badge"`); `sync_diagnostics.rs` calls `totp_well::qr_canvas` twice (hardcoded `"qr-frame"` / `"qr-canvas"` keys) — pass a key prefix.
12. **SF-12 (`W10-C`) — Duplicate `38 pt` `drag_strip` inside 10 desktop secondary views:** Because `workspace.rs:332-339` now mounts a unified `38 pt` `workspace/titlebar` above `SplitView`, the following secondary views produce a double `38 pt` top dead band and place `.window_drag()` outside the top titlebar: `travel_mode.rs:48,187`, `emergency_access.rs:61,309`, `shared_vaults.rs:231`, `sends.rs:191`, `requests.rs:208`, `seats.rs:228`, `watchtower.rs:159`, `passkeys.rs:329`, `import_export.rs:185` (when `with_titlebar_drag == true`), and `audit.rs:138`. Remove these inner `drag_strip` calls (keep `lock/titlebar-drag` and compact phone `responsive/phone-titlebar-drag`).
13. **SF-13 (`W10-C`) — `crates/cipharx-app/src/views/requests.rs:883` & `views/emergency_access.rs:734`:** `requests.rs:883` passes `sub.pb_submission_id` to `DeleteRequestSubmission` (fails if empty on local/demo rows — pass `sub.id.to_string()` instead). `emergency_access.rs:734` inserts an unkeyed `el().h(0.0).a11y_hidden()` inside keyed `col("emergency-access/invite-form")` — remove it.
14. **SF-14 (`W10-C`) — Missing `.w_full()` on `.truncate()` text inside flex `col`s:** Add `.w_full()` at `travel_mode.rs:228,444,454,503,517`, `emergency_access.rs:348,593,600`, `shared_vaults.rs:1411,1422`, and `responsive.rs:1551,1558`.
15. **SF-15 (`W10-C`) — Minor §5.C feature/parity gaps:** `seats.rs:1122-1173` scope picker has no search filter input; `responsive.rs:51-59` `PHONE_KIND_CHIPS` omits `Favorites` (reachable via Drawer); `shared_vaults.rs:573-702` compact member rows omit Change Role / Evict actions; `passkeys.rs:391-437` compact header omits `"Export Metadata"`.
16. **SF-16 (`W10-D`) — `crates/cipharx-cli/src/commands/ssh.rs:166` & `commands/sends.rs:188-219`:** `ssh.rs:166` wraps `--socket` in `SshAgentEndpoint::UnixPath` even on Windows (gate with `#[cfg(windows)]` -> `NamedPipe`). `sends.rs:188-219` allows `--text-stdin` and `--password-stdin` together, reading stdin twice (add `conflicts_with = "text_stdin"`).
17. **SF-17 (`W10-E`) — `crates/cipharx-ffi/src/vault.rs:1081-1160`:** `put_item_draft`'s `_ =>` arm silently converts any edited non-`SecureNote` item (`Card`, `Identity`, `SshKey`, `ApiCredential`, `Passkey`) into `ItemType::Login`, destroying type-specific fields. **Fix:** Reject unsupported item types with `FfiError::Unsupported` (or preserve existing payload) instead of coercing to `Login`.
18. **SF-18 (`W10-E`) — `crates/cipharx-win-plugin/src/com_server.rs:348, 387`:** Invokes `perform_windows_hello_uv_if_hwnd` before `verify_signature(&req)`. **Fix:** Verify the Windows operation request signature before prompting the user for Windows Hello UV.
19. **SF-19 (`W10-E`) — `platforms/apple/CipharxApp/CipharxAppMain.swift:25-35, 129-133`, `platforms/android/.../CredentialProviderActivity.kt:74`, & §4.7 doc drift:** `appDelegate.session` is wired in SwiftUI `.task`, which can be `nil` on cold APNs/BGTask wakes before SwiftUI mounts — wire it synchronously in `init()`. Update stale KDoc at `CredentialProviderActivity.kt:74`. Note that `FfiVaultHandle` / `FfiItemDraft` signatures drifted slightly from §4.7 prose (internally consistent with Swift/Kotlin callers; update §4.7 doc if desired).
20. **SF-20 (`W10-F`) — `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift:360, 380, 395`:** `ptr.load(as: UInt32.self)` traps on unaligned `Data` slices (use `loadUnaligned(as: UInt32.self)`), `FileHandle.write(_:)` is deprecated/throws uncaught NSException on broken pipe (use `write(contentsOf:)`), and `stderrPipe` is never drained (can deadlock if helper writes >64 KiB to stderr).
21. **SF-21 (`W10-E` / `W10-F`) — `W10-LABELS` protocol strings & Share Kit icons:** Confirm domain-separation / protocol labels in `cipharx-platform/src/unlock/adapters.rs:331`, `unlock/controller.rs:24`, `ipc/server_store.rs:48`, `cipharx-wasm/src/standalone.rs:47` (all use `cipharx`/`CiphArx`, clean of `basepass`). `share-kit/images/logo.png` and `logo-dark.png` are byte-identical (verify dark-variant artwork) and `share-kit/README.md` byte counts (`~204 KiB` vs actual `207 KiB`) are slightly stale.
22. **SF-22 (`W10-INT` / `W10-B` / `W10-D`) — Leftover `BasePass` / `bp` naming:**
    - `Cargo.toml:17`: `repository = "https://github.com/BaseDatum/basepass"` -> `.../cipharx`
    - `crates/cipharx-app/src/desktop_state.rs:690`: `"bp CLI (macOS)"` -> `"cx CLI (macOS)"`
    - Test strings/argv in `crates/cipharx-app/tests/desktop_headless.rs:654, 985`, `crates/cipharx-app/tests/e2e_desktop_rune.rs:1185`, `crates/cipharx-cli/tests/cli_core.rs:89,99,110,156-157,...`, and `crates/cipharx-cli/tests/cli_wave4.rs:112-221,...`.

---

## 3. Ordered Integrator (`W10-INT`) Checklist

Execute in strict dependency order (bottom of the workspace graph upward, then bindings/web/packaging, then verification):

1. **Workspace & Crate `Cargo.toml` Updates**
   - Root `Cargo.toml`:
     - Add `ffi-bindings = { git = "https://github.com/BaseDatum/privatebase.git", rev = "54a8e1760a6bbf5fcc82262ca3133fd2395bd165" }` (`BL-24`).
     - Add `link-web = { git = "https://github.com/BaseDatum/privatebase.git", rev = "54a8e1760a6bbf5fcc82262ca3133fd2395bd165" }` (`BL-27`).
     - Update `repository` URL (`SF-22`).
   - `crates/cipharx-cli/Cargo.toml`: add `cipharx-ssh.workspace = true` under `[dependencies]`.
   - `crates/cipharx-ffi/Cargo.toml`:
     - Add `"generator"` to `cipharx-core` features (`BL-17`).
     - Add `ffi-bindings = { workspace = true, features = ["no-jni-onload"] }` and update `no-jni-onload = ["encrypted-sqlite/no-jni-onload", "ffi-bindings/no-jni-onload"]` (`BL-24`).
   - `crates/cipharx-wasm/Cargo.toml`:
     - Add `link-web.workspace = true` under `[dependencies]` (`BL-27`).
     - Add `wasm-bindgen-futures = "0.4.80"` under `[target.'cfg(target_arch = "wasm32")'.dependencies]` (`BL-27`).
   - *(Note on `default-features = false`: verified `cipharx-core`, `cipharx-store`, `cipharx-platform`, `cipharx-watchtower`, and `encrypted-sqlite` feature gates — `privatebase` has no `full` feature; `cipharx-store`'s `full` feature cleanly gates `link-core`/`evidence-verify` for mobile `cipharx-ffi`.)*

2. **`crates/cipharx-core` Registrations & `ItemMetadata` Fields**
   - `crates/cipharx-core/src/lib.rs:32-39`: remove the 4 deleted hosted-auth re-exports (`DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_JWKS_URL`, `ENV_PRIVATEBASE_AUTH_ISSUER`, `ENV_PRIVATEBASE_JWKS_URL`); re-export `ENV_PRIVATEBASE_RELAY_URL`, `ENV_PRIVATEBASE_VD_ADDR`.
   - `crates/cipharx-core/src/item/common.rs:316-386`: add `#[serde(default)] pub has_totp: bool` and `#[serde(default)] pub has_passkey: bool` to `ItemMetadata`, defaulting to `false` in `ItemMetadata::new`.
   - `crates/cipharx-core/src/item/mod.rs:262-301`: populate `self.metadata.has_totp` and `self.metadata.has_passkey` in `VaultItem::sync_metadata_from_payload()`.
   - `crates/cipharx-core/src/generator/mod.rs`: register `pub mod username;` and re-export `MAX_USERNAME_WORDS`, `UsernameConfig`, `UsernameStrategy`, `generate_username`.

3. **`crates/cipharx-store`, `crates/cipharx-watchtower`, `crates/cipharx-import`, `crates/cipharx-ssh`, `crates/cipharx-agent`**
   - `crates/cipharx-store/src/lib.rs`:
     - Register `pub mod sync_control;` and re-export `SyncBadgeState`, `VaultSyncSummary`.
     - Remove the 4 deleted hosted-auth re-exports (`lines 72-76`); re-export `ENV_PRIVATEBASE_RELAY_URL`, `ENV_PRIVATEBASE_VD_ADDR`.
     - Optionally re-export `create_shared_vault_with_id`, `leave_shared_vault`, `list_pending_share_offers`, `list_rejected_writes`, `rotate_shares_after_device_removal` from `shared`.
   - `crates/cipharx-store/src/requests/mod.rs`: register `pub mod responder;` and re-export `OpenedRequestPrompt`, `delete_request_submission_record`, `inspect_external_request_link`, `submit_external_request_link`.
   - `crates/cipharx-store/src/items.rs:1231-1249`: apply `SF-01` (delete removed passkeys from `item_passkeys`).
   - `crates/cipharx-watchtower/src/offline/mod.rs`:
     - Register `pub mod passkeys;` and re-export `check_passkey_adoption`, `collect_passkey_domains`.
     - Add `WatchtowerIssueKind::PasskeyAvailable { domain: String, docs_url: Option<String> }` and `#[serde(default)] pub passkey_available_count: usize` on `WatchtowerSummary`.
     - Wire `collect_passkey_domains` & `check_passkey_adoption` into `audit_offline`, `compute_summary`, and `sort_findings`.
   - `crates/cipharx-import/src/export/mod.rs`: create file with `pub mod bitwarden; pub mod csv;`.
   - `crates/cipharx-import/src/lib.rs`: register `pub mod export;`.
   - `crates/cipharx-import/src/model.rs:89-93`: add `BitwardenJson`, `BitwardenCsv`, `GenericCsv` to `ExportFormat`.
   - `crates/cipharx-ssh/src/lib.rs`: optionally re-export `SshError`, `SshKeygenAlgorithm`, `generate_ssh_keypair` from `keys`.
   - `crates/cipharx-agent/src/lib.rs:44-48, 138`: remove the 4 deleted hosted-auth re-exports and the `cfg.auth_issuer` assertion in the unit test.

4. **`crates/cipharx-platform`**
   - `crates/cipharx-platform/src/lib.rs:37`: honor `CIPHARX_DATA_DIR` in `default_personal_vault_path()` (`BL-06`).
   - `crates/cipharx-platform/src/unlock/mod.rs:7`: change `mod adapters;` -> `pub(crate) mod adapters;` and `pub use` the `CIPHARX_KEYSTORE` helpers (`BL-23`).
   - `crates/cipharx-platform/src/recovery/mod.rs`: register `pub mod center;` and re-export `RecoveryFactor`, `export_recovery_backup`, `list_recovery_devices`, `list_recovery_factors`, `recovery_status`, `replace_recovery_kit`.

5. **`crates/cipharx-ffi` Fixes & Registrations**
   - `crates/cipharx-ffi/src/lib.rs`:
     - Add `pub mod sync;`.
     - Remove `DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_JWKS_URL` (line 43).
     - Re-export `FfiItemSummary`, `FfiItemDetail`, `FfiItemDraft`, `FfiSyncStatus`, `FfiSyncWindowReport`, `FfiWakeConfig`.
   - Apply `BL-18`, `BL-19`, `BL-20`, `BL-21`, `BL-22` (and `SF-17`) in `crates/cipharx-ffi/src/{vault.rs,sync.rs}`.
   - Update `crates/cipharx-ffi/tests/{e2e_mobile_ffi.rs,ffi_facade.rs}` to remove `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` / `auth_issuer` / `jwks_url` assertions.

6. **`crates/cipharx-cli` Fixes & Command Registrations**
   - Apply `BL-10`..`BL-16` across `agent.rs`, `commands/{generate,recovery,shared,sync}.rs`, `session.rs`, and CLI integration tests (`cli_core.rs`, `cli_wave4.rs`, `e2e_desktop_cli.rs`).
   - `crates/cipharx-cli/src/commands/mod.rs`: register `pub mod emergency; pub mod generate; pub mod org; pub mod passkey; pub mod recovery; pub mod shared; pub mod ssh; pub mod sync; pub mod travel;`.
   - `crates/cipharx-cli/src/lib.rs`: add all 14 new `Command` variants (`Delete`, `Trash`, `Generate`, `Sync`, `Recovery`, `Shared`, `Travel`, `Emergency`, `Ssh`, `Folders`, `Tags`, `Attachments`, `History`, `Passkey`) and wire into `dispatch_cli`.
   - Update `crates/cipharx-cli/tests/{cli_core.rs,e2e_desktop_cli.rs}` struct literals (`AddArgs`/`EditArgs` `gen: Default::default()`, `SendsCommand::Create` / `RequestsCommand::Create` `password_stdin: false`, `run_browser_install_with_options(...)`) and `crates/cipharx-native-host/tests/native_host_integration.rs:460` (`.with_dev_chrome_extension_id()`).

7. **`crates/cipharx-app` Blocker Fixes (`W10-B` & `W10-C`)**
   - Apply `BL-01`..`BL-09` (`Tx::copy`, `FactorKind` path, `travel_mode.state.active`, clipboard master-password fix, off-UI zeroizing PDF write, `CIPHARX_DATA_DIR` in `settings_store.rs`, `watchtower.rs:339` `[...; 5]`, `responsive.rs:2303` `form = form.child`, `shared_vaults.rs:519` free function call).

8. **`crates/cipharx-app` Module Registrations, `state.rs`, `desktop/mod.rs`, `lib.rs`, `main.rs`**
   - `crates/cipharx-app/src/lib.rs`:
     - Add `pub mod settings_store;`.
     - Remove the 4 deleted hosted-auth re-exports (lines 32–35); re-export `ENV_PRIVATEBASE_RELAY_URL`, `ENV_PRIVATEBASE_VD_ADDR`.
     - In `on_key_capture` (lines 117–143): dismiss `unlocked.create_item_picker_open` on `Escape`.
   - `crates/cipharx-app/src/views/mod.rs`: register `pub mod emergency_access; pub mod recovery_center; pub mod sync_diagnostics; pub mod travel_mode;`.
   - `crates/cipharx-app/src/state.rs`:
     - Implement all §4.5 additions on `NavSection` (`TravelMode`, `EmergencyAccess`), `SettingsSection` (`Sync`, `Recovery`), `LockedState` (`worker_startup_error`, QR join/recover fields), `DetailDraft` (all 7 item types + `load_from_item`, `save_detail_draft`, `clear_and_zeroize`), and `ZeroizingVaultState` (`create_item_picker_open`, sync/recovery/security state, plus `pending_qr_approval` for `SF-07` and secure password modal fields for `BL-04`).
     - Add `passkey_available_count: 0` to `WatchtowerSummary` literal at `state.rs:2707`.
     - Register `("views-travel-mode", crate::w4_views_state::scene_views_travel_mode)` and `("views-emergency-access", crate::w4_views_state::scene_views_emergency_access)` in `state::SCENES`.
     - In `AppState::select_nav` (`state.rs:1518`): dispatch `W4ViewsCommand::RefreshTravelMode` / `RefreshEmergencyAccess`.
     - In **both** `AppState::copy_secret_value` (`state.rs:1589`) **and** `AppState::open_and_fill_selected` (`state.rs:1649-1660`): use `crate::desktop::security::configured_clipboard_clear_secs()`.
     - Call `crate::desktop::tray::sync_active_tray_menu(...)` in `AppState::lock` and unlock handling.
     - Remove demo-mode fallback on real worker startup failure (`G03`) and wire `CIPHARX_KEYSTORE` / `CIPHARX_DATA_DIR` startup selection (§1.1).
   - `crates/cipharx-app/src/desktop/mod.rs:34-44`: read persisted `state.desktop.shortcuts.{quick_access_accelerator, lock_accelerator}` instead of hardcoded defaults when registering global shortcuts on launch.

9. **`crates/cipharx-app/src/worker.rs`**
   - Implement all 37 §4.5 `WorkerCommand` and 16 `WorkerEvent` variants consumed by `W10-B` (including `RevokeIpcClient`, `DownloadAttachment` via `vault.read_attachment` off UI thread, `SetAttachmentPinned`, `ApplyLockConfig`, `LoadPasswordHistory`/`RestorePasswordHistory`, `EmptyTrash`, Folders/Tags CRUD, Sync/Invite/LAN pairing, Unlock Enrollment/Key Gates/M22 Self-Test, Recovery Center/Backup/QR Approval, Server Metadata Report, Cloud Erasure, and off-UI Recovery Kit PDF write for `BL-05`).

10. **`crates/cipharx-wasm`, `extension/`, & `web/` Fixes**
    - `crates/cipharx-wasm/src/lib.rs:40-51`: re-export `default_link_base_url`, `open_send_link_json`, `download_send_entry_bytes`, `open_request_link_json`, `submit_request_link_json` from `viewer` and `standalone_schema_ddl_json`, `standalone_seal_item_json`, `standalone_open_item_json` from `standalone` for native Rust/test consumers.
    - Apply `BL-28` (`SafariWebExtensionHandler.swift`), `BL-29` & `BL-30` (`extension/src/wasm/loader.ts` & `extension/src/background/standalone.ts`), `BL-32` (`e2e/web/playwright/extension_chromium.spec.ts`).

11. **Build Script & Packaging Fixes**
    - `platforms/apple/Scripts/build-xcframework.sh`: pass `--crate cipharx_ffi` (`BL-24`) and fix macOS lipo path to `${TMP_WORK}/macos/libcipharx_ffi.a` (`BL-25`).
    - `platforms/android/scripts/build-rust-android.sh`: pass `--crate cipharx_ffi` (`BL-24`).
    - `platforms/windows/scripts/build-dev-msix.ps1`: stage and validate `Square44x44Logo.light.png` & `Square44x44Logo.dark.png` (`BL-26`).
    - `platforms/linux/tests/validate-manifests.sh`: update Chrome manifest assertions (`BL-31`).

12. **Regenerate Design Tokens (`xtask`)**
    - Run `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- tokens` to regenerate CSS/Swift/Kotlin token artifacts with the 9 new avatar tokens, then verify `xtask tokens --check`.

13. **Update `cipharx-app` Integration Tests**
    - `crates/cipharx-app/tests/app_headless.rs:20, 558-593`: remove `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` / `auth_issuer` / `jwks_url`.
    - `crates/cipharx-app/tests/w4_views_headless.rs:95-102`: add `"views-travel-mode"` and `"views-emergency-access"` to `expected_names`.
    - `crates/cipharx-app/tests/wave8_visual_gate.rs:130-132, 335, 367`: update drag-strip assertions to unified `workspace/titlebar` (preserving `lock/titlebar-drag`).
    - `crates/cipharx-app/tests/views_headless.rs:146-150, 203`: reconcile TOTP keys per `SF-03`.

14. **Workspace Compile, Format & Lint Gate (One Cargo Build at a Time)**
    - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace`
    - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p cipharx-app --bin cipharx-ios-sim --features ios-sim`
    - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p cipharx-ffi --no-default-features`
    - `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check`

15. **Rust Test Suite Under Strict Keychain Isolation (§1.1)**
    - Run with `CIPHARX_KEYSTORE=memory PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test CIPHARX_DATA_DIR=$(mktemp -d) RUNE_STRICT_KEYS=1` across workspace crates + `cargo test -p cipharx-app --bin cipharx-ios-sim --features ios-sim`.

16. **WASM, Web & Extension Builds + Tests**
    - Build `cipharx-wasm` (`wasm-pack` default + `--features standalone-sync`), verify gzipped WASM size `< 1.5 MiB` for default Paired Mode.
    - Run `web/` and `extension/` TypeScript checks, unit tests, and Playwright E2E (`extension_chromium.spec.ts`).

17. **Mobile Bindings, RSS Gate & Platform Builds**
    - Regenerate Swift (`build-xcframework.sh`) and Kotlin (`build-rust-android.sh`) UniFFI bindings (`--crate cipharx_ffi`).
    - Run `cipharx-autofill-rss-bench` (`--features rss-bench`) to verify iOS AutoFill peak RSS stays `< 25 MiB` after adding `cipharx-core/generator` (`BL-17`) and `ffi-bindings` (`BL-24`).

18. **Linux & Share Kit Verification**
    - Run `platforms/linux/tests/validate-manifests.sh` (updated per `BL-31`).
    - Verify `share-kit/` bundle (`theme.json`, `kit.json`, images, `README.md`) against `link.cipharx.com` Share Page Kit schema (`SF-21`).

---

## 4. Uncertainties & Open Questions

1. **iOS AutoFill `< 25 MiB` Peak RSS Impact (`BL-17` & `BL-24`):**
   - Adding `"generator"` on `cipharx-core` pulls `diceware_wordlists` (static EFF wordlist arrays), and adding `ffi-bindings` to `cipharx-ffi` pulls `collab-merge`, `privatebase-auth`, `agent-seat`, and `push-wake`. Because this review is read-only (no `cargo` builds run), we cannot measure exact dirty RSS impact. If `cipharx-autofill-rss-bench` exceeds the `< 25 MiB` ceiling, split random-character password generation out of `diceware_wordlists` behind a `password-gen` feature on `cipharx-core`, and check whether `ffi-bindings` can expose host adapters under a leaner Cargo feature.
2. **W10-F `privatebase-wasm` Exact `Database.open` & `syncBrowserWithRelayPeer` JS Contract (`BL-30`):**
   - We verified the `js_name` export mismatches (`initOpfsPool`, `Database`, `Blobs`, `LiveConnection`, `syncBrowserWithRelayPeer`), but the integrator should inspect `pb@54a8e17/crates/privatebase-wasm/src/db.rs` and `sync_api.rs` for the exact JS credential/config object shape of `Database.open(creds, config)` and `syncBrowserWithRelayPeer(...)` before finalizing `extension/src/background/standalone.ts` and running a real `wasm-pack --features standalone-sync` compile + browser test.
3. **W10-B Change Master Password / Biometric Enrollment UX (`BL-04`):**
   - `W10-B` chose clipboard-based password entry because `state.rs` (owned by `W10-INT`) didn't have dedicated `TextInput::secure()` fields for those dialogs. Confirm with the owner whether `W10-INT` should add proper modal `TextInput::secure()` fields on `ZeroizingVaultState` right now (strongly recommended for security) rather than keeping any clipboard-based password-entry path.
4. **Windows MSIX `.light.png` / `.dark.png` Artwork Source (`BL-26`) & Share Kit `logo-dark.png` (`SF-21`):**
   - Both `platforms/windows/scripts/build-dev-msix.ps1` and `share-kit/images/logo-dark.png` need confirmation on whether dedicated light/dark mark assets already exist in `assets/` (untouched per `AGENTS.md`) or whether `Square44x44Logo.{light,dark}.png` should be rendered from existing SVG marks via `xtask`.
5. **Untouched Legacy Tests Using `privatebase::Options::new()` / `Options::default()`:**
   - Our scan flagged `Options::new()` / `Options::default()` in pre-Wave-10 integration tests across `cipharx-agent`, `cipharx-app`, `cipharx-ffi`, `cipharx-import`, `cipharx-mcp`, `cipharx-platform`, `cipharx-ssh`, and `cipharx-store`. Most already chain `.keystore(QuickstartKeystore::InMemoryTest)` on the next line, and exporting `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test CIPHARX_KEYSTORE=memory` in the test runner protects all of them, but `W10-INT` should confirm no individual test constructs `OsKeystore::new(...)` directly without an override.
