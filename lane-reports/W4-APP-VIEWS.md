<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 4 Lane Report — `W4-APP-VIEWS` (T22)

## 1. Summary & Owned Files Written

Implemented all Wave 4 feature views for `basepass-app` (T22, Seam W4-S5) strictly within `W4-APP-VIEWS` owned paths (zero modifications to any non-owned file):

- **Created:**
  - `crates/basepass-app/src/w4_views_state.rs` — Frozen `WatchtowerFilter`, `WatchtowerViewState`, `SharedVaultsViewState`, `ImportWizardStep`, `ImportExportViewState`, `PasskeyInventoryEntry`, `PasskeysViewState`, `W4ViewsState`, `W4ViewsCommand`, `W4ViewsEvent`, `dismiss_open_overlay`, `apply_w4_views_event`, `dispatch_w4_views_command`, in-memory `parse_import_bundle`, `collect_passkey_inventory`, and the 4 mandatory deterministic headless scenes (`W4_VIEWS_SCENES`).
  - `crates/basepass-app/src/w4_views_worker.rs` — Off-UI-thread Tokio worker handler (`handle_w4_views_command`) bridging `basepass-watchtower` (`WatchtowerEngine`, `HibpClient`), `basepass-store::SharedVaultManager` (`list_members`, `summarize_shared_vault`, `invite_member`, `export_and_verify_evidence`), `basepass-import` (`commit_import`, `export_kdbx`, `export_cxf_json`, `export_privatebase_backup_with_warnings`, and all Bitwarden/KeePass/1PUX/Proton/Dashlane/Browser/Generic/CXF parsers) with atomic `0o600` export writes on Unix, plus passkey inventory loading.
  - `crates/basepass-app/src/views/watchtower.rs` — Watchtower security dashboard main pane + finding inspector (`ProgressCircle` health score gauge, WCAG 1.4.1 icon+text severity counts, category filter pills, opt-in HIBP privacy callout + switch + trigger, finding rows and inspector jump button directly to the affected vault item).
  - `crates/basepass-app/src/views/shared_vaults.rs` — Shared Vaults & Collections main pane + inspector (shared vaults list, member RBAC table for `Owner`/`Admin`/`Editor`/`Viewer`/`Custom`, Invite Member `Dialog` with `.content_key`, `.body_padded(true)`, `.body_scrollable(true)`, `.fit()`, concealed `Tx::copy_secret` single-use invite copy, PQ X-Wing + ML-DSA-65 key rotation status, `.pbevidence` export card, and mandatory `"Personal vault is never tenant-escrowed"` isolation callout).
  - `crates/basepass-app/src/views/import_export.rs` — Preview-Before-Write Import & Export wizard (Bitwarden featured first-class across JSON, Encrypted JSON PBKDF2/Argon2id, CSV, ZIP + attachments, and explicit `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE` guidance; background-thread `Tx::pick_file` reading capped at 64 MiB with zero UI-thread file I/O; preview counts/types/skipped/warnings before commit; KDBX4 / CXF / `.privatebase-backup` export panel via `Tx::save_file` with mandatory v1 attachment-exclusion warning callout).
  - `crates/basepass-app/src/views/passkeys.rs` — RP-grouped Passkeys inventory main pane + inspector (RP/account search, PQ-only filter toggle, `PQ · ML-DSA-65` / `ML-DSA-44` vs `Classical · ES256` / `EdDSA` icon+text badges, monotone `sign_count`, WebAuthn Level 3 `BE`/`BS` backup flags, PRF enabled indicator, and linked vault item jump button; zero private key or PRF seed exposure).
  - `crates/basepass-app/tests/w4_views_headless.rs` — Headless Rune verification suite covering all 4 `W4_VIEWS_SCENES` in Dark, Light, and Increased Contrast modes, zero overflow / duplicate-key / idle-CPU checks, HIBP opt-in guardrails, Shared Vault isolation & modal Escape dismissal, real Bitwarden preview/commit & account-restricted detection, lock zeroization, and PQ vs classical passkey badges.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen Seam W4-S5 types, fields, enum variants, methods, view entrypoints, and headless scene names match `docs/contracts/wave-4.md` Sections 6.5 and 9.1 verbatim with **zero seam divergences**:

- **`crates/basepass-app/src/w4_views_state.rs`:**
  - `pub enum WatchtowerFilter` (`All`, `Weak`, `Reused`, `Aged`, `InsecureUri`, `ExpiringCard`, `Missing2fa`, `Breached`)
  - `pub struct WatchtowerViewState` (all 6 frozen fields verbatim)
  - `pub struct SharedVaultsViewState` (all 10 frozen fields verbatim; `last_invite_uri` redacted in `Debug` & zeroized on `Drop`)
  - `pub enum ImportWizardStep` (`ChooseFormat`, `Configure`, `Preview`, `Complete`)
  - `pub struct ImportExportViewState` (all 13 frozen fields verbatim; `source_bytes` and password `TextEdit`s redacted in `Debug` & zeroized on `Drop`)
  - `pub struct PasskeyInventoryEntry` (`item_id`, `item_title`, `passkey`)
  - `pub struct PasskeysViewState` (all 4 frozen fields verbatim; zeroized on `Drop`)
  - `pub struct W4ViewsState` (`watchtower`, `shared_vaults`, `import_export`, `passkeys`) + `pub fn clear_and_zeroize(&mut self)`
  - `pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool`
  - `pub enum W4ViewsCommand` (all 9 frozen variants verbatim; redacted `Debug`)
  - `pub enum W4ViewsEvent` (all 10 frozen variants verbatim; redacted `Debug`)
  - `pub fn apply_w4_views_event(state: &mut AppState, event: W4ViewsEvent, now: f64, tx: &mut Tx)`
  - `pub fn dispatch_w4_views_command(state: &mut AppState, cmd: W4ViewsCommand, tx: &mut Tx)`
  - `pub const W4_VIEWS_SCENES: &[SceneEntry]` registering `"views-watchtower"`, `"views-shared-vaults"`, `"views-import-export"`, `"views-passkeys"`
- **`crates/basepass-app/src/w4_views_worker.rs`:**
  - `pub async fn handle_w4_views_command(vault: Option<&Arc<BasePassVault>>, cmd: W4ViewsCommand, inbox: &WorkerInbox) -> bool`
- **View entrypoints:**
  - `views::watchtower::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::watchtower::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::shared_vaults::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `views::shared_vaults::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::import_export::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `views::import_export::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::passkeys::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::passkeys::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`

---

## 3. Dependency Asks (for Integrator)

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   ```toml
   basepass-import = { path = "crates/basepass-import" }
   ```
2. **`crates/basepass-app/Cargo.toml` (`[dependencies]`):**
   ```toml
   basepass-import.workspace = true
   ```
   *(Note: `W4-APP-VIEWS` does **not** require `hex` in `basepass-app/Cargo.toml`; lowercase hex encoding is implemented via a self-contained helper `w4_views_state::encode_hex_lower` to keep the dependency surface minimal.)*

---

## 4. Glue / Cross-File Requests (for Integrator)

Wire the frozen Seam W4-S5 glue into the integrator-owned `crates/basepass-app/src/` files:

1. **`crates/basepass-app/src/lib.rs`:**
   - Declare modules:
     ```rust
     pub mod w4_views_state;
     pub mod w4_views_worker;
     ```
   - In `on_key_capture` (`Key::Escape` branch, alongside `crate::views_state::dismiss_open_overlay(unlocked)`):
     ```rust
     if crate::w4_views_state::dismiss_open_overlay(unlocked) {
         return true;
     }
     ```
2. **`crates/basepass-app/src/state.rs`:**
   - Add four variants to `pub enum NavSection`:
     ```rust
     Watchtower,
     SharedVaults,
     ImportExport,
     Passkeys,
     ```
     with:
     - `Self::Watchtower => "watchtower"` / `"Watchtower"`
     - `Self::SharedVaults => "shared-vaults"` / `"Shared Vaults"`
     - `Self::ImportExport => "import-export"` / `"Import & Export"`
     - `Self::Passkeys => "passkeys"` / `"Passkeys"`
     - *(Important duplicate-key note — see Section 8 #1: `NavSection::ItemType(ItemType::Passkey)` already maps `slug() => "passkeys"`, so `sidebar.rs` must avoid mounting two sibling rows with `"sidebar/nav/passkeys"`!)*
   - In `ZeroizingVaultState::recompute_filtered()`, return `false` for `NavSection::Watchtower | NavSection::SharedVaults | NavSection::ImportExport | NavSection::Passkeys`.
   - Add field to `ZeroizingVaultState`:
     ```rust
     pub w4_views: crate::w4_views_state::W4ViewsState,
     ```
     initialized with `w4_views: crate::w4_views_state::W4ViewsState::default()` in `ZeroizingVaultState::new`.
   - In `ZeroizingVaultState::drop`:
     ```rust
     self.w4_views.clear_and_zeroize();
     ```
   - In `AppState::select_nav`: trigger initial background refreshes when `self.worker` is attached:
     ```rust
     NavSection::Watchtower => {
         let _ = worker.send(WorkerCommand::W4Views(
             crate::w4_views_state::W4ViewsCommand::RunOfflineWatchtower,
         ));
     }
     NavSection::SharedVaults => {
         let _ = worker.send(WorkerCommand::W4Views(
             crate::w4_views_state::W4ViewsCommand::RefreshSharedVaults,
         ));
     }
     NavSection::Passkeys => {
         let _ = worker.send(WorkerCommand::W4Views(
             crate::w4_views_state::W4ViewsCommand::RefreshPasskeys,
         ));
     }
     ```
   - In `AppState::apply_worker_event`:
     ```rust
     WorkerEvent::W4Views(ev) => crate::w4_views_state::apply_w4_views_event(self, ev, now, tx),
     ```
   - In `SCENES`: append the 4 scenes from `crate::w4_views_state::W4_VIEWS_SCENES`:
     ```rust
     ("views-watchtower", crate::w4_views_state::scene_views_watchtower),
     ("views-shared-vaults", crate::w4_views_state::scene_views_shared_vaults),
     ("views-import-export", crate::w4_views_state::scene_views_import_export),
     ("views-passkeys", crate::w4_views_state::scene_views_passkeys),
     ```
3. **`crates/basepass-app/src/worker.rs`:**
   - Add `WorkerCommand::W4Views(crate::w4_views_state::W4ViewsCommand)` (plus `fmt::Debug` arm).
   - Add `WorkerEvent::W4Views(crate::w4_views_state::W4ViewsEvent)` (plus `fmt::Debug` arm).
   - In `run_worker_loop`:
     ```rust
     WorkerCommand::W4Views(w4_cmd) => {
         if crate::w4_views_worker::handle_w4_views_command(
             state.vault.as_ref(),
             w4_cmd,
             &inbox,
         )
         .await
         {
             schedule_refresh(&cmd_tx, &state.refresh_pending);
         }
     }
     ```
4. **`crates/basepass-app/src/views/mod.rs`:**
   - Add:
     ```rust
     pub mod import_export;
     pub mod passkeys;
     pub mod shared_vaults;
     pub mod watchtower;
     ```
5. **`crates/basepass-app/src/views/sidebar.rs`:**
   - Add navigation rows for `NavSection::Watchtower` (`&icons::raw::SHIELD_ALERT`), `NavSection::SharedVaults` (`&icons::raw::USERS`), `NavSection::ImportExport` (`&icons::raw::UPLOAD`), and `NavSection::Passkeys` (`&icons::raw::FINGERPRINT_PATTERN`). See Section 8 #1 regarding avoiding a duplicate `"sidebar/nav/passkeys"` key with `NavSection::ItemType(ItemType::Passkey)`.
6. **`crates/basepass-app/src/views/workspace.rs`:**
   - In `main_pane` match:
     ```rust
     NavSection::Watchtower => watchtower::main_view(unlocked, k, ext),
     NavSection::SharedVaults => shared_vaults::main_view(unlocked, k, ext, layer),
     NavSection::ImportExport => import_export::main_view(unlocked, k, ext, layer),
     NavSection::Passkeys => passkeys::main_view(unlocked, k, ext),
     ```
   - In `detail_el` match:
     ```rust
     NavSection::Watchtower => watchtower::inspector_view(unlocked, k, ext),
     NavSection::SharedVaults => shared_vaults::inspector_view(unlocked, k, ext),
     NavSection::ImportExport => import_export::inspector_view(unlocked, k, ext),
     NavSection::Passkeys => passkeys::inspector_view(unlocked, k, ext),
     ```

---

## 5. Crate APIs Verified vs Assumed

All APIs below were **verified directly from source** in the pinned checkouts before writing code:

- **Rune (`anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`):**
  - `rune_kit_core::{Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field, IconButton, IconButtonVariant, ProgressCircle, Switch, TextInput}` (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/docs/kit-api-index.md`)
  - `rune::{Color, El, FileDialogOptions, FileDialogResult, FileHandle, Icon, LiveRegion, ScrollSpec, TextEdit, Tx}` (`docs/api-index.md`, `crates/rune-el/src/file_dialog.rs`, `crates/rune-el/src/file_dialog/choice.rs`)
- **BasePass workspace crates:**
  - `basepass_watchtower::{HibpClient, HibpConfig, IssueSeverity, WatchtowerConfig, WatchtowerEngine, WatchtowerFinding, WatchtowerIssueKind, WatchtowerReport, WatchtowerSummary}` (`crates/basepass-watchtower/src/{lib.rs,offline/mod.rs,hibp/mod.rs}`) and `two_factor_directory.json` (`cloudflare.com` entry verified)
  - `basepass_store::{BasePassVault, EvictionRotationReport, EvidenceExportReport, ItemFilter, MAX_SHARED_VAULT_MEMBERS, SharedMemberInfo, SharedVaultManager, SharedVaultSummary, StoreError, VaultRole, VaultStore}` (`crates/basepass-store/src/{lib.rs,traits.rs,vault.rs,shared/}`)
  - `basepass_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, BrowserFlavor, ExportFormat, ImportCommitOptions, ImportError, ImportFormat, ImportPreview, ImportReport, ImportWarning, ImportedAttachment, ImportedVaultBundle, SkippedItem, commit_import}`, `backup::{PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING, export_privatebase_backup_with_warnings, privatebase_backup_v1_warning}`, `bitwarden::{parse_bitwarden_json, parse_bitwarden_encrypted_json, parse_bitwarden_csv, parse_bitwarden_zip}`, `keepass::{import_kdbx, export_kdbx}`, `onepassword::import_1pux`, `proton::import_proton_zip`, `dashlane::{import_dashlane_json, import_dashlane_csv}`, `browser_csv::import_browser_csv`, `csv_generic::parse_generic_csv`, `cxf::{import_cxf_json, export_cxf_json}` (`crates/basepass-import/src/`)
  - `basepass_core::passkey::{BackupFlags, PasskeyAlgorithm, PrfSeeds, StoredPasskey}` (`crates/basepass-core/src/passkey/{mod.rs,stored.rs}`)
  - `basepass_theme::{BasePassExt, Kit, icons}` (`crates/basepass-theme/src/{lib.rs,icons.rs}`)
- **Private Base (`BaseDatum/privatebase` @ `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`):**
  - `privatebase::evidence::Period::last_days` (`crates/sync-engine/src/evidence/period.rs`)
  - `privatebase::shares::{ShareInfo, ShareKind}`, `PrivateBase::shares()`, `ShareId::to_hex()` (`crates/privatebase/src/shares.rs`, `crates/sync-engine/src/share/types.rs`, `crates/device-keys/src/share_types.rs`)
- **Assumed:** None (per Wave 4 NO-COMPILE writer lane rules, `cargo check`, `cargo clippy`, `cargo test`, and `--scene --tree --snap` visual verification are handed off to the Integrator Gate in Section 11).

---

## 6. Tests Written

In `crates/basepass-app/tests/w4_views_headless.rs` (`#![forbid(unsafe_code)]`):

1. `all_w4_views_scenes_render_cleanly_at_rest_in_dark_light_and_contrast` — Asserts exact 4 `W4_VIEWS_SCENES` names, 0 duplicate sibling keys (`strict_keys(true)`), 0 layout overflows, `!rt.animating()`, `poll() == false` at rest, plus Light, Dark Increased Contrast, and Light Increased Contrast parity across all 4 scenes.
2. `watchtower_view_filters_hibp_opt_in_and_jumps_to_affected_item` — Asserts health score ring, HIBP `Add-Padding: true` privacy notice, fail-closed refusal before opt-in, opt-in switch toggle, category filter pill selection (`weak`), and inspector jump button navigating to `NavSection::All` with the affected `item_id` selected.
3. `shared_vaults_view_isolation_notice_invite_modal_and_evidence_export` — Asserts `"Personal vault is never tenant-escrowed"` isolation notice, RBAC roles (`Owner`/`Admin`/`Editor`/`Viewer`), Invite Member modal open + `Escape` dismissal, invite URI creation + `[REDACTED]` `Debug` output, and `.pbevidence` export with `verified_offline == true`.
4. `import_export_bitwarden_preview_account_restricted_and_zeroization` — Asserts preview counts & v1 `.privatebase-backup` attachment warning, real Bitwarden account-restricted JSON detection surfacing `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE`, real Bitwarden unencrypted JSON preview-to-commit adding items and immediately wiping `source_bytes`, `[REDACTED]` `Debug` redaction on commands/events, and `Cmd+L` immediate lock zeroization.
5. `passkeys_view_displays_pq_and_classical_badges_filters_and_jumps_to_item` — Asserts `"PQ · ML-DSA-65"`, `"Classical · ES256"`, `BE=1`, `BS=1`, `"PRF Enabled"` badges, PQ-only switch hiding classical credentials while keeping ML-DSA visible, and linked vault item jump button.

---

## 7. Post-Quantum

### Post-Quantum / Quantum-Safe Primitives Used
- **Watchtower HIBP TLS (`views/watchtower.rs`, `w4_views_worker.rs`):** Reuses `basepass-watchtower::HibpClient` configured over `rustls` (`aws_lc_rs` + `prefer-post-quantum`) prioritizing hybrid **`X25519MLKEM768`** key exchange, with `Add-Padding: true` and strict 5-character prefix k-anonymity. Local password-reuse grouping uses an ephemeral per-audit 256-bit keyed **`BLAKE3`** digest.
- **Shared Vaults & Collections (`views/shared_vaults.rs`, `w4_views_worker.rs`):** Wraps `basepass-store::SharedVaultManager` which uses **HPKE X-Wing (`X25519 + ML-KEM-768`)** for rotated `VaultItemKey` recipient envelopes, **RFC 10073 `ML-DSA-65 + Ed25519`** composite signatures for key-rotation attestations and `.pbevidence` compliance pack seals, and **`BLAKE3`** record hash chains verified offline via `evidence_verify`.
- **Portable Private Base Backup Export (`views/import_export.rs`, `w4_views_worker.rs`):** Delegates to `basepass_import::backup::export_privatebase_backup_with_warnings` (`PrivateBase::recovery().export_backup`), producing a post-quantum signed and encrypted `.privatebase-backup` archive.
- **Passkeys Management (`views/passkeys.rs`, `w4_views_state.rs`):** Preserves and highlights NIST FIPS 204 **`ML-DSA-65` (`COSE -49`)**, **`ML-DSA-44` (`COSE -48`)**, and **`ML-DSA-87` (`COSE -50`)** stored passkeys with explicit post-quantum badges and PQ-only filtering while keeping all private COSE keys and PRF seeds sealed inside `SecretBytes` (never exposed to the UI).

### Still Classical

| Primitive / Surface | Where Used | External Standard / Hardware Reason |
|---|---|---|
| HIBP v3 Range API `SHA-1` 5-char prefix | `w4_views_worker.rs` via `basepass-watchtower::hibp::HibpClient` | Mandated by the external Have I Been Pwned Pwned Passwords v3 Range API (`sha1` remains strictly confined inside `basepass-watchtower::hibp`; never used for vault crypto). |
| External import/export ciphers (Bitwarden EncString v2 `AES-256-CBC`+`HMAC-SHA256`, PBKDF2-SHA256, KeePass KDBX4, FIDO CXF JSON) | `w4_views_state.rs` & `w4_views_worker.rs` via `basepass-import` | External third-party vault portability specifications (contract Section 3 classical exception). Decryption happens strictly in RAM and imported items are re-sealed under BasePass's 256-bit `XChaCha20-Poly1305` + Private Base encryption hierarchy. |
| Classical WebAuthn passkeys (`ES256 -7`, `EdDSA -8`, `Ed25519 -19`, `ES384 -35`, `ES512 -36`, `RS256 -257`) | `views/passkeys.rs` displaying `basepass_core::passkey::StoredPasskey` | External Relying Parties that do not yet advertise post-quantum ML-DSA require classical WebAuthn signature algorithms; BasePass prefers ML-DSA when offered and labels classical credentials honestly in the UI. |

---

## 8. Open Questions / Risks

1. **Integrator catch — `NavSection::Passkeys` vs `NavSection::ItemType(ItemType::Passkey)` sidebar key collision:** In `crates/basepass-app/src/state.rs:112`, `NavSection::ItemType(ItemType::Passkey)` already returns `slug() == "passkeys"`, and `sidebar.rs:75-84` iterates `ItemType::ALL` generating `"sidebar/nav/passkeys"`. When wiring `NavSection::Passkeys` (which also has `slug() == "passkeys"` per Section 6.5) into `sidebar.rs`, route the Categories `"Passkeys"` row directly to `NavSection::Passkeys` (or filter `ItemType::Passkey` out of `ItemType::ALL` in `sidebar.rs` when rendering the dedicated `NavSection::Passkeys` row) so `App::strict_keys(true)` sees zero duplicate `"sidebar/nav/passkeys"` sibling keys!
2. **File-picker import staging across UI and worker threads:** Because `docs/memory.md` forbids UI-thread file I/O and the frozen `W4ViewsEvent` enum does not return raw file bytes back to `ImportExportViewState`, `views/import_export.rs` reads user-picked files strictly on a background thread and dispatches `PreviewImport` to `w4_views_worker`, which stashes the zeroizing `SecretBytes` in a private `PENDING_IMPORT_BYTES` mutex until `CommitPendingImport` or vault lock wipes it. Callers setting `ie.source_bytes` directly (including tests) bypass the stash cleanly.
3. **No-compile verification:** Per Wave 4 NO-COMPILE writer lane rules, `cargo check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, and `--scene --tree --snap` visual verification were not executed in this lane and are handed off to the Integrator Gate (Section 11).
