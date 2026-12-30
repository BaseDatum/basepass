# CiphArx Wave 12 Integration Report (`W12`)

- **Date:** 2026-12-30
- **Branch:** `w12` → `origin/main` (fast-forward from base `b96b463`)
- **Private Base Pin:** `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe` (`BaseDatum/privatebase` `origin/main`, bumped from `ad0dd5e8f1d036aeeab43ba4be478961dd227474`; includes `723a1818` WAL cache-spill fix, local-vault feature set, and Argon2 mmap wipe)
- **Rune Pin:** `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Keychain Discipline:** 100% isolated (`CIPHARX_KEYSTORE=memory`, ephemeral temp `CIPHARX_DATA_DIR`, zero touches to owner login or iCloud Keychain).

---

## 1. Summary by Job Item (`A`, `B`, `F1`–`F8`)

### A. Private Base Pin (`ffdfe13e`)
- Re-pinned every `BaseDatum/privatebase` git dependency in `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, and `fuzz/Cargo.lock` to the single exact `origin/main` revision `ffdfe13e91c6997ec4aaae5cc4c0161bc7dffbbe` (`privatebase`, `privatebase-native`, `agent-seat`, `sealed-envelope`, `device-keys`, `link-core`, `link-web`, `evidence-verify`, `privatebase-crdt-merge`, `privatebase-argon2-wipe`, `encrypted-sqlite`).
- Removed the unused `ffi-bindings` workspace dependency (now replaced by direct pure-Rust foreign trait bridges in `crates/cipharx-ffi/src/adapters.rs`).
- Verified zero mixed revisions across `Cargo.lock` and `fuzz/Cargo.lock`.

### B. Carry-overs: WAL Cache-Spill Proof, Local-Vault Mobile/AutoFill FFI, & AutoFill Footprint Measurement
1. **Removed deferred-`cache_size` workaround (`crates/cipharx-store/src/schema.rs`):**
   - Restored immediate `PRAGMA cache_size = -64` at step 0 of `initialize_schema` (prior to 14-table DDL + CRDT trigger setup) for `VaultProfile::Mobile`, removing the Wave 11 post-DDL deferral workaround (`1536b38`).
   - Added end-to-end WAL cache-spill proof tests (verifying immediate `cache_size == -64`, tightening to `-16`, writing 40–48 large rows across forced WAL cache spills, locking, reopening, and decrypting):
     - `crates/cipharx-ffi/tests/e2e_mobile_ffi.rs::mobile_small_cache_size_wal_spill_roundtrips_without_corruption` (**PASS**)
     - `crates/cipharx-cli/tests/cli_session_and_subcommands.rs::small_cache_size_wal_spill_roundtrips_cleanly_in_cli_vault` (**PASS**)
2. **Switched mobile/AutoFill FFI to local encrypted vault only (`default-features = false, features = ["bundled"]`):**
   - `crates/cipharx-store/Cargo.toml`, `src/sync_control.rs`, `src/vault.rs`, `src/viewer_branding.rs`: Switched `privatebase` dependency to `default-features = false, features = ["bundled"]`; gated sync methods on `#[cfg(feature = "sync")]` (`full` enables `sync` + `privatebase/full` for desktop app and CLI) and `viewer_branding` `LinkConfig`/`BrandedViewerPin` helpers on `#[cfg(feature = "full")]`.
   - `crates/cipharx-platform/Cargo.toml`, `src/unlock/adapters.rs`: Switched `privatebase` to local-vault features; gated `privatebase-native` behind the `native-adapters` feature (`default = ["ipc", "native-adapters"]`) so the lean AutoFill FFI skips `privatebase-native`.
   - `crates/cipharx-ffi/Cargo.toml`, `src/adapters.rs`, `src/sync.rs`, `src/vault.rs`, `src/bin/cipharx-autofill-rss-bench.rs`: Default `cipharx-ffi` links ONLY Private Base's local encrypted vault (`default-features = false, features = ["bundled"]`), dropping `ffi-bindings`, `agent-seat`, `reqwest`, `hyper`, `iroh`, `relay-server`, `collab-merge`, `object-store-s3`, `privatebase-native`, `rmcp`, and `axum` from the default dependency graph (verified via `cargo tree -p cipharx-ffi --edges normal`). Opt-in `--features sync` preserves full host-app sync (`platforms/apple/Scripts/build-xcframework.sh` and `platforms/android/scripts/build-rust-android.sh` updated to pass `--features sync`).
   - Restored `panic = "abort"` in `[profile.release-small]` (`Cargo.toml`) for minimal binary size and unwind-table footprint.
3. **AutoFill Peak Footprint Measurement (`platforms/apple/Scripts/measure-autofill-rss.sh`):**
   - Measured on iOS 26 Simulator (`com.apple.CoreSimulator.SimRuntime.iOS-26-0`, `aarch64-apple-ios-sim`, `release-small`, 250-item vault, `target/apple/autofill-rss-report.json`):
     - **AutoFill peak `phys_footprint` (`lifetime_max_phys_footprint_bytes`):** **`32,246,232 B` (`30.75 MiB`)** — down **`0.78 MiB`** from Wave 11's `31.53 MiB`, still **`0.75 MiB` (`788,952 B`) over** the `30.00 MiB` (`31,457,280 B`) Jetsam ceiling.
     - **Post-close `phys_footprint`:** `17,386,136 B` (`16.58 MiB`) — within budget (`<= 30.00 MiB`).
     - **Peak resident size (`resident_size_bytes`):** `55,066,624 B` (`52.52 MiB`).
     - **Seed peak `phys_footprint`:** `39,324,384 B` (`37.50 MiB`).
   - **Root-cause note (for Private Base desk, logged in Open Items):** In `privatebase@ffdfe13e`, `privatebase-sync-engine` still compiles `peer-transport`, `push-wake`, `privatebase-auth`, `insight-dp`, `insight-query`, `set-reconcile`, `webhook-inbox`, `blind-token`, `link-core`, and `audit-export` even under `default-features = false, features = ["bundled"]`, leaving a `~11.75 MiB` baseline on iOS 26 Simulator before Argon2id `MobileLowMemory` (`19.00 MiB`) runs (`11.75 + 19.00 = 30.75 MiB`). Argon2id KDF parameters were **not** weakened.

### C. Owner Feedback (`F1`–`F8`)
- **F1 [P0] — First-launch master password setup (`crates/cipharx-app/src/{worker,main,state}.rs`):**
  - Added `vault_requires_first_run_setup(db_path)` checking `!db_path.exists() || !envelope_path_for(db_path).exists()` and pre-populated `locked.is_first_run` in `main.rs` before window startup to eliminate any Frame-1 race.
  - Updated `handle_open_vault` in `worker.rs` so `is_first_run = !existed_before_open || !has_unlock_gate`, `is_locked = vault.is_locked() || is_first_run`, and first-run vaults never auto-unlock. Updated `handle_unlock_password` to configure the master password cleanly when `!has_master_password && configure_if_unset`, and cleared `confirm_password_edit` on submit.
  - Added `VaultWorkerHandle::spawn_with_keystore` for hermetic memory-keystore testing and regression test `owner_feedback_regression::first_launch_always_shows_choose_and_confirm_master_password`.
- **F2 [P0] — Desktop-only Rune `native-file-dialog` (`crates/cipharx-app/Cargo.toml`):**
  - Enabled `rune = { workspace = true, features = ["native-file-dialog"] }` strictly under `[target.'cfg(not(any(target_os = "ios", target_os = "android")))'.dependencies]` so Attachments → Add File opens the native desktop file picker while keeping iOS/Android builds clean (verified with `cargo check -p cipharx-app --bin cipharx-ios-sim --features ios-sim`).
- **F3 [P1] — Non-overlapping Hide/Copy buttons on multi-line secret fields (`crates/cipharx-app/src/views/{detail,responsive,components/field_card}.rs`):**
  - Added `.shrink()` on `FieldRow`'s value container and `is_multiline_secret_field(field_name, plaintext)` detection (matching `private-key`, `note-body`, embedded `\n`, or length `> 64`).
  - Revealed multi-line secrets now place Hide/Copy buttons in a dedicated header row above a full-width recessed mono block with `.wrap_anywhere().shrink().min_w(0.0)` across desktop, tablet, and phone — zero text/button overlap.
- **F4 [P2] — Plain mono text for keys/certificates; digit/symbol colouring only for passwords (`crates/cipharx-app/src/views/{detail,responsive}.rs`):**
  - Introduced `SecretDisplayMode::{Password, PlainMono}` so only `Login.password`, `SshKey.passphrase`, and password generator previews render via `build_password_spans`. SSH private keys, SecureNote bodies, card numbers/CVV/PINs, identity documents, API secrets, and hidden custom fields render in plain uniform monospace (`ext.secret_mono`, `k.c.text_base`).
  - Verified in `owner_feedback_regression::multiline_secret_fields_avoid_overlap_and_use_plain_mono_for_keys` and desktop/tablet/phone `--snap` PNGs.
- **F5 [P2] — Meaningful default SSH key name and focus on create (`crates/cipharx-app/src/views/{detail,workspace,responsive}.rs`, `state.rs`):**
  - Added `default_ssh_key_title` generating `"<comment>"` when set or `"SSH key · ed25519 · YYYY-MM-DD"` / `"SSH key · ecdsa-p256 · YYYY-MM-DD"` (updating the placeholder title on keygen), and focused `detail/edit-title` both on `begin_new_item_draft` (`tx.focus_when_shown("detail/edit-title", true)`) and after `populate_generated_ssh_key` (`tx.focus("detail/edit-title", true)`).
  - Verified in `owner_feedback_regression::ssh_key_default_name_focus_and_cancel_discards_unsaved_draft` and `workspace-ssh-new-draft-desktop.png`.
- **F6 [P3] — Eliminate offscreen paint-layer warnings inside scrollers (`crates/cipharx-app/src/views/components/field_card.rs` & scrollable views):**
  - Added `scroll_safe_disabled(btn, disabled, variant, k)` setting `s.disabled_opacity = 1.0` with muted leaf colors (`k.c.layer_02`/`layer_03`, `k.c.text_faint`, `k.c.icon_faint`) so disabled buttons inside scrollports emit `layer_opacity == 1.0` (no offscreen render-target allocation), and switched disabled `Switch` controls in `settings.rs` to `.standard()`.
  - Applied across `recovery_center.rs` (`recovery-center/qr-confirm-btn`, `qr-reject-btn`, `qr-inspect-btn`), `settings.rs` (`settings/security-card`, `settings/idle-preset/*`, unlock/privacy/IPC buttons), `watchtower.rs` (`watchtower/hibp-scan-btn`, `inspector-docs-open-btn`), `responsive.rs`, `sync_diagnostics.rs`, `import_export.rs`, `attachments.rs`, `travel_mode.rs`, and `emergency_access.rs`.
  - Verified in `owner_feedback_regression::scrollable_disabled_controls_emit_no_offscreen_opacity_layers` and zero `rune: scrollport` warnings across all 15 headless `--snap` runs.
- **F7 [P3] — Debug-only default OFF for screen-capture protection (`crates/cipharx-app/src/{desktop_state,settings_store,lib,bin/cipharx-ios-sim}.rs`):**
  - Added `default_exclude_from_capture(support)` returning `!cfg!(debug_assertions) && matches!(support, CaptureProtectionSupport::Supported)`, wired into `DesktopSecurityState::default()`, `PersistedAppSettings::default()`, `build_app`, and `cipharx-ios-sim`. Release builds keep capture protection ON by default; Settings → Security toggle continues to work identically.
  - Verified in `owner_feedback_regression::screen_capture_protection_defaults_off_in_debug_builds_and_toggles_cleanly`.
- **F8 [P1] — Discard unsaved new-item drafts on Cancel (`crates/cipharx-app/src/{state,lib,views/workspace,views/responsive,views/detail,bin/cipharx-ios-sim}.rs`):**
  - Added `DetailDraft::{is_new_unsaved, previous_selected_id}`, `AppState::begin_new_item_draft`, and `AppState::cancel_detail_edit`; updated `AppState::save_detail_draft` so newly created items stay purely in memory until Save (zero `WorkerCommand::SaveItem`, SQLite write, sync mutation, trash row, or audit entry before Save). Cancel on an existing item drops unsaved edits only; Escape routes through `cancel_detail_edit`.
  - Verified in `owner_feedback_regression::ssh_key_default_name_focus_and_cancel_discards_unsaved_draft` and live SQLite worker test `owner_feedback_regression::cancel_new_item_writes_nothing_to_sqlite_trash_or_audit`.

---

## 2. Verification Gate Matrix

| Gate | Command / Scope | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **PASS** |
| Workspace Compile | `cargo check --workspace --all-targets` | **PASS** (0 errors) |
| Clippy | `cargo clippy -p cipharx-app -p cipharx-core -p cipharx-store -p cipharx-ffi --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Rust Workspace Tests | `cargo test --workspace < /dev/null` (memory keystore + temp data dir) | **630 passed, 0 failed, 1 ignored** |
| WASM Target | `cargo check -p cipharx-wasm --target wasm32-unknown-unknown` | **PASS** |
| iOS Sim Compile | `cargo check -p cipharx-app --bin cipharx-ios-sim --features ios-sim` | **PASS** |
| FFI Local-Vault Compile | `cargo check -p cipharx-ffi --no-default-features` | **PASS** |
| FFI Sync Compile | `cargo check -p cipharx-ffi --features sync` | **PASS** |
| Browser Extension | `cd extension && npm run typecheck && npm test && npm run build` | **PASS** (**25 passed, 0 failed**; 54.8 KiB gz) |
| Web Portals | `cd web && npm run typecheck && npm test && npm run build` | **PASS** (**11 passed, 0 failed**; 57.9 / 60.0 KiB) |
| Web E2E | `cd e2e/web && npm test` | **PASS** (**11 passed, 0 failed**) |
| Linux Manifests | `bash platforms/linux/tests/validate-manifests.sh` | **PASS** (**11/11 checks**) |

*(The single ignored Rust test is the pre-existing opt-in `#[ignore]` throwaway-keychain smoke test in `cipharx-platform`; zero tests were deleted, ignored, or skipped. Net Rust test delta vs Wave 11: +8 tests.)*

---

## 3. Headless `--snap` Visual Audit (`lane-reports/w12-snaps/`)

All 15 screenshots were rendered headlessly via `cipharx-app --features tooling --snap` (`CIPHARX_KEYSTORE=memory`, temp `CIPHARX_DATA_DIR`, zero `rune: scrollport` warnings) and audited against `lane-reports/UI-REVIEW.md`, `lane-reports/UI-REVIEW-RULINGS.md`, and `lane-reports/W12-OWNER-FEEDBACK.md`:

- `lane-reports/w12-snaps/lock-dark.png` (`1180x740`, dark) — **PASS** *(centered Faience mark, subtle muted PQ badge under vault line per ruling §4)*
- `lane-reports/w12-snaps/workspace-dark.png` (`1180x740`, dark) — **PASS** *(sidebar sections VAULTS/KINDS/SECURITY + Requests under Sends + footer Settings gear per rulings §1–§2)*
- `lane-reports/w12-snaps/workspace-light.png` (`1180x740`, light) — **PASS**
- `lane-reports/w12-snaps/workspace-ssh-revealed-desktop.png` (`1180x740`, dark) — **PASS** *(F3: Hide/Copy cleanly in header row above PEM box with zero overlap; F4: plain uniform mono PEM key + syntax-colored cyan/orchid Passphrase below)*
- `lane-reports/w12-snaps/workspace-ssh-new-draft-desktop.png` (`1180x740`, dark) — **PASS** *(F5: default title `SSH key · ed25519 · 2026-12-30` with visible Faience focus ring + caret; F8: vault list stays at `Personal 6` while unsaved draft is open)*
- `lane-reports/w12-snaps/workspace-settings-desktop.png` (`1180x740`, dark) — **PASS** *(Settings → Appearance tab with `System | Dark | Light` switch per ruling §5)*
- `lane-reports/w12-snaps/workspace-settings-security-desktop.png` (`1180x740`, dark) — **PASS** *(Settings → Security tab; F6: disabled controls render cleanly with zero scrollport paint-layer warnings; F7 toggle verified via `owner_feedback_regression` below scroll fold)*
- `lane-reports/w12-snaps/views-watchtower-desktop.png` (`1180x740`, dark) — **PASS** *(F6: `watchtower/hibp-scan-btn` disabled state clean with zero scrollport warnings)*
- `lane-reports/w12-snaps/responsive-tablet-split.png` (`820x1180`, dark) — **PASS**
- `lane-reports/w12-snaps/responsive-tablet-ssh-revealed.png` (`820x1180`, dark) — **PASS** *(F3 & F4 verified on tablet: plain mono PEM with header-row Hide/Copy, colored Passphrase below)*
- `lane-reports/w12-snaps/responsive-phone-list.png` (`390x844`, dark) — **PASS** *(5-tab bottom bar + filter chips, zero overflow)*
- `lane-reports/w12-snaps/responsive-phone-ssh-revealed.png` (`390x844`, dark) — **PASS** *(F3 & F4 verified on 390pt phone: plain mono PEM wraps cleanly with header-row Hide/Copy and zero overlap; colored Passphrase below)*
- `lane-reports/w12-snaps/responsive-phone-settings.png` (`390x844`, dark) — **PASS**
- `lane-reports/w12-snaps/responsive-phone-settings-security.png` (`390x844`, dark) — **PASS** *(F6: zero overflow, zero scrollport warnings)*
- `lane-reports/w12-snaps/responsive-phone-watchtower.png` (`390x844`, dark) — **PASS** *(F6: zero overflow, zero scrollport warnings)*

---

## 4. Open Items

1. **iOS AutoFill Extension Jetsam Ceiling (`30.75 MiB` vs `30.00 MiB` — `0.75 MiB` remaining):** Switching `cipharx-ffi` to `privatebase = { default-features = false, features = ["bundled"] }` plus `panic = "abort"` lowered AutoFill peak `phys_footprint` from `31.53 MiB` to **`30.75 MiB` (`32,246,232 B`)** on iOS 26 Simulator, leaving `788,952 B` (`0.75 MiB`) above the `30.00 MiB` (`31,457,280 B`) ceiling. Upstream in `BaseDatum/privatebase@ffdfe13e`, `privatebase` with `default-features = false, features = ["bundled"]` still links `privatebase-sync-engine` (and transitively `peer-transport`, `push-wake`, `privatebase-auth`, `insight-dp`, `insight-query`, `set-reconcile`, `webhook-inbox`, `blind-token`, `link-core`, and `audit-export`) into the binary. Trimming `privatebase-sync-engine` out of the `local-vault` feature set upstream (or measuring on a physical iPhone device where Simulator's extra runtime overhead is absent) is needed to drop the remaining `0.75 MiB` without weakening Argon2id `MobileLowMemory` (`19 MiB`).
2. **Real-Browser Share-Kit Verification & Production Viewer Deploy:** Remains pending Private Base platform rollout of `share-page-kit` on `link.cipharx.com`.
