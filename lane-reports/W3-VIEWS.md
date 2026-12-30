<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 3 Lane Report — `W3-VIEWS` (BP-27)

## 1. Summary & Owned Files Written

Implemented all Wave 3 feature views for `basepass-app` (Seam W3-S3, BP-27) strictly within `W3-VIEWS` owned paths:

- **Created:**
  - `crates/basepass-app/src/views_state.rs` — Frozen `TotpLiveState`, `GeneratorPopoverState`, `AttachmentsViewState`, `SendsViewState`, `RequestsViewState`, `ViewsState`, `ViewsCommand`, `ViewsEvent`, state/event reducers, `dismiss_open_overlay`, and the 6 mandatory deterministic headless scenes (`VIEWS_SCENES`).
  - `crates/basepass-app/src/views_worker.rs` — Off-UI-thread Tokio worker handler (`handle_views_command`) bridging `VaultStore::{put_attachment, read_attachment, delete_attachment}`, `SendService::{list, create, revoke}` (mapping `StoreError::SendPlanRequired` `E6012`), and `RequestService::{list, create, poll_submissions, list_submissions, import_submission_as_item, revoke}`.
  - `crates/basepass-app/src/views/totp_well.rs` — Hero TOTP well (`"detail/totp"`) using `rune_kit_core::ProgressCircle` + `Live<f32>` zero-rebuild ticks, `<= 5s` urgency icon + text + danger tint (WCAG 1.4.1), `Tx::copy_secret`, shared vector GPU `qr_canvas` helper (`fast_qr` -> `rune::Shape::rect`, zero raw hex literals), and optional `otpauth://` QR export modal.
  - `crates/basepass-app/src/views/generator.rs` — Anchored frosted `Popover` (`rune_kit_core::Popover` with `backdrop_blur(12.0)`), Password / Passphrase / PIN `SegmentedControl` switcher, syntax-colored preview (`detail::build_password_spans`), offline `zxcvbn` strength meter (icon + text badge + `Progress` bar + entropy bits), interactive `Slider` & `Switch` controls, `Tx::copy_secret` Copy, and `"Use in Field"`.
  - `crates/basepass-app/src/views/attachments.rs` — Sealed `BlobRef` attachments panel (`"attachments/section"`), `Tx::pick_file` (`add_to_recent(false)`) with background-thread bounded file reads (`64 MiB` cap, zero UI-thread I/O), MIME/size badges, Delete button, and zero-disk volatile RAM preview modal (`2 MiB` cap, zeroized on close/lock).
  - `crates/basepass-app/src/views/sends.rs` — Sends main list + inspector, Create Send modal (`Dialog`), pure vector `fast_qr` QR modal (`"sends/qr-modal"`), concealed bearer URL & passphrase copy (`Tx::copy_secret`), revoke + payload shred, and `E6012` offline-plan callout (`"sends/plan-callout"`).
  - `crates/basepass-app/src/views/requests.rs` — Requests main list + inspector, Create Request modal (`Dialog` noting X-Wing PQ encryption and 32,764-byte inline attachment cap), sealed submission inbox with concealed-by-default answers, Reveal/Copy (`Tx::copy_secret`), file answer badges, Poll, Revoke, and `"Save to Vault"` import.
  - `crates/basepass-app/tests/views_headless.rs` — Headless Rune verification suite covering all 6 `VIEWS_SCENES`, dark/light/contrast parity, zero-idle-CPU TOTP ticks & urgency state, generator modes & apply-to-field, attachment 2 MiB cap & lock zeroization, Sends create/QR/revoke/`E6012`, Requests inbox conceal/import, and `Debug` secret redaction.
- **Modified:**
  - `crates/basepass-app/src/views/detail.rs` — Updated `detail::view` to accept `layer: &mut Vec<El>`, wired `generator::popover_trigger_and_overlay` in `detail_header`, replaced inline TOTP rendering with `totp_well::view`, mounted `attachments::section_view`, and paired strength badge with icon + text.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen Seam W3-S3 types, fields, enums, methods, view entrypoints, and headless scene names match `docs/contracts/wave-3.md` Sections 6.3 and 9.1 verbatim:

- **`crates/basepass-app/src/views_state.rs`:**
  - `pub struct TotpLiveState { pub progress: Live<f32>, pub remaining_secs: u32, pub period_secs: u32, pub show_qr_modal: bool }`
  - `pub struct GeneratorPopoverState { pub open: bool, pub config: GeneratorConfig, pub preview: Option<GeneratedSecret>, pub preview_strength: Option<StrengthScore> }`
  - `pub struct AttachmentsViewState { pub loading: bool, pub preview_attachment_id: Option<AttachmentId>, pub preview_mime: Option<String>, pub preview_bytes: Option<SecretBytes>, pub error_message: Option<String> }`
  - `pub struct SendsViewState` (all 11 frozen fields verbatim)
  - `pub struct RequestsViewState` (all 10 frozen fields verbatim)
  - `pub struct ViewsState` with `pub fn clear_and_zeroize(&mut self)` and `pub fn poll_live_totp(&mut self, has_totp_selected: bool, now_unix_secs: u64, period_secs: u32, tx: &mut Tx) -> bool`
  - `pub enum ViewsCommand` (all 11 variants verbatim, redacted `Debug`)
  - `pub enum ViewsEvent` (all 13 variants verbatim, redacted `Debug`)
  - `pub const VIEWS_SCENES: &[SceneEntry]` registering `"views-totp"`, `"views-generator"`, `"views-attachments"`, `"views-sends"`, `"views-sends-qr"`, `"views-requests"`
- **View entrypoints:**
  - `views::totp_well::view(unlocked: &ZeroizingVaultState, totp: &TotpSecret, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `views::generator::popover_trigger_and_overlay(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `views::attachments::section_view(unlocked: &ZeroizingVaultState, attachments: &[AttachmentMeta], k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`
  - `views::sends::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `views::sends::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::requests::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `views::requests::inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El`
  - `views::detail::view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El`

---

## 3. Dependency Asks (for Integrator)

**None.** Every crate and feature used by `W3-VIEWS` (`basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-theme`, `privatebase`, `rune`, `rune-kit-core`, `uuid`, `zeroize`) is already present in `crates/basepass-app/Cargo.toml`.

---

## 4. Glue / Cross-File Requests (for Integrator)

Wire the frozen Seam W3-S3 glue into the integrator-owned `basepass-app` files:

1. **`crates/basepass-app/src/lib.rs`:**
   - Declare `pub mod views_state;` and `pub mod views_worker;`
   - In `on_key_capture` (`Key::Escape` branch, before `unlocked.detail_draft.editing`):
     ```rust
     if crate::views_state::dismiss_open_overlay(unlocked) {
         return true;
     }
     ```
2. **`crates/basepass-app/src/state.rs`:**
   - Add `NavSection::Sends` (`slug() = "sends"`, `label() = "Sends"`) and `NavSection::Requests` (`slug() = "requests"`, `label() = "Requests"`), returning `false` in `recompute_filtered()`.
   - Add `pub views: crate::views_state::ViewsState` to `ZeroizingVaultState`, initialized via `views: crate::views_state::ViewsState::default()` in `ZeroizingVaultState::new`.
   - Call `self.views.clear_and_zeroize();` in `ZeroizingVaultState::drop`.
   - In `AppState::select_item`: clear `unlocked.views.attachments.clear_preview(); unlocked.views.totp.show_qr_modal = false;` when switching items so decrypted attachment previews are immediately zeroized.
   - In `AppState::poll(now, tx)`:
     ```rust
     if let Some(unlocked) = self.unlocked_mut() {
         let totp_period = unlocked
             .selected_item
             .as_ref()
             .and_then(|it| match &it.payload.content {
                 ItemContent::Login(login) => login.totp.as_ref().map(|t| t.period()),
                 _ => None,
             });
         if let Some(period) = totp_period {
             if unlocked
                 .views
                 .poll_live_totp(true, unlocked.totp_now_unix_secs, period, tx)
             {
                 changed = true;
             }
         } else {
             let _ = unlocked.views.poll_live_totp(false, 0, 0, tx);
         }
     }
     ```
   - In `AppState::apply_worker_event`:
     ```rust
     WorkerEvent::Views(ev) => crate::views_state::apply_views_event(self, ev, now, tx),
     ```
   - In `SCENES`: include all 6 scenes from `crate::views_state::VIEWS_SCENES` (`scene_views_totp`, `scene_views_generator`, `scene_views_attachments`, `scene_views_sends`, `scene_views_sends_qr`, `scene_views_requests`).
3. **`crates/basepass-app/src/worker.rs`:**
   - Add `WorkerCommand::Views(crate::views_state::ViewsCommand)` (plus `fmt::Debug` arm).
   - Add `WorkerEvent::Views(crate::views_state::ViewsEvent)` (plus `fmt::Debug` arm).
   - In `run_worker_loop`:
     ```rust
     WorkerCommand::Views(views_cmd) => {
         if crate::views_worker::handle_views_command(state.vault.as_ref(), views_cmd, &inbox).await {
             schedule_refresh(&cmd_tx, &state.refresh_pending);
         }
     }
     ```
4. **`crates/basepass-app/src/views/mod.rs`:**
   - Add `pub mod attachments; pub mod generator; pub mod requests; pub mod sends; pub mod totp_well;`
5. **`crates/basepass-app/src/views/sidebar.rs`:**
   - Add `NavSection::Sends` (`&icons::raw::SEND`, count `unlocked.views.sends.sends.len()`) and `NavSection::Requests` (`&icons::raw::INBOX`, count `unlocked.views.requests.requests.len()`) rows (e.g. in a `"Sharing"` or `"Security & Agents"` section).
6. **`crates/basepass-app/src/views/workspace.rs`:**
   - Route `NavSection::Sends => sends::main_view(unlocked, k, ext, layer)` and `NavSection::Requests => requests::main_view(unlocked, k, ext, layer)` in `main_pane`.
   - Route `NavSection::Sends => sends::inspector_view(unlocked, k, ext)` and `NavSection::Requests => requests::inspector_view(unlocked, k, ext)` in `detail_el`.
   - Pass `layer` to `detail::view(unlocked, k, ext, layer)`.

---

## 5. Crate APIs Verified vs Assumed

All APIs below were **verified directly from source** in the pinned checkouts before writing code:

- **Rune (`anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`):**
  - `rune_kit_core::ProgressCircle` (`feedback.rs:339-410`), `Progress` (`feedback.rs:202-327`), `Popover` (`overlays/popover_widget.rs:50-704`), `Slider` (`controls/slider.rs:221-356`), `SegmentedControl` (`controls/segmented.rs:99-767`), `Callout` (`containers/callout.rs:59-180`), `BadgeVariant` (`containers/badge.rs:8-19`), `Dialog` (`overlays/dialog.rs`, `builder.rs`), `ButtonVariant` / `IconButtonVariant`.
  - `rune::Live<f32>` (`rune-core/src/live.rs:251-349`), `Shape::with_capacity` / `Shape::rect` (`rune-shape/src/lib.rs:165-350`), `rune::canvas` (`rune-el/src/el.rs:549`), `El::live_range_value`, `El::live_w_frac`, `El::origin`, `Tx::live_only`, `Tx::copy_secret`, `Tx::cancel_wake`, `WakeKey::new`, `Tx::pick_file` / `FileDialogOptions` / `FileHandle::{name, mime, reader}` (`rune-el/src/file_dialog/` & `rune-transfer/src/file_handle.rs`).
- **BasePass workspace crates:**
  - `basepass_core::totp::{TotpSecret, DEFAULT_PERIOD_SECS}` (`crates/basepass-core/src/totp/mod.rs`)
  - `basepass_core::qr::{QrMatrix, ErrorCorrection}` (`crates/basepass-core/src/qr/mod.rs`)
  - `basepass_core::generator::{GeneratorConfig, PasswordConfig, PassphraseConfig, PinConfig, Wordlist, WordCasing, GeneratedSecret, generate}` (`crates/basepass-core/src/generator/`)
  - `basepass_core::strength::{StrengthScore, estimate_password_strength}` (`crates/basepass-core/src/strength/mod.rs`)
  - `basepass_core::item::AttachmentMeta` (`crates/basepass-core/src/item/mod.rs`)
  - `basepass_store::{VaultStore::{put_attachment, read_attachment, delete_attachment}, StoreError::SendPlanRequired}` (`crates/basepass-store/src/{traits.rs,attachments.rs,error.rs}`)
  - `basepass_store::sends::{SendService, CreateSendRequest, CreatedSend, SendRecord, SendKind, SendStatus, DEFAULT_SEND_LINK_BASE}` (`crates/basepass-store/src/sends/mod.rs`)
  - `basepass_store::requests::{RequestService, CreateDataRequest, CreatedDataRequest, DataRequestRecord, RequestSubmissionRecord, RequestFieldSpec, RequestFieldKindDto, RequestStatus, SubmittedAnswer, SubmittedAnswerValue, MAX_REQUEST_SUBMISSION_BYTES}` (`crates/basepass-store/src/requests/mod.rs`)
  - `basepass_theme::{Kit, BasePassExt, icons}` (`crates/basepass-theme/src/{lib.rs,icons.rs}`)
- **Private Base (`BaseDatum/privatebase` @ `e8e67b90`):**
  - `privatebase::{Expiry, LinkPassword, LinkAvailability}` (`crates/sync-engine/src/links/types.rs:159-354`).
- **Assumed:** None (not compiled locally per no-compile writer lane rules; integrator runs full `cargo check` / `cargo test` / `cargo clippy` / `--scene` gate).

---

## 6. Tests Written

In `crates/basepass-app/tests/views_headless.rs` (`#![forbid(unsafe_code)]`):

1. `all_views_scenes_render_cleanly_at_rest_in_dark_light_and_contrast` — Asserts exact 6 `VIEWS_SCENES` names, 0 duplicate sibling keys (`strict_keys(true)`), 0 layout overflows, `poll() == false` and `!animating()` at rest, plus Light and Increased Contrast parity on `views-sends-qr`.
2. `totp_well_live_progress_zero_idle_cpu_urgency_and_qr_modal` — Asserts `poll_live_totp` returns `false` with no TOTP selected and at rest, transitions cleanly into `<= 5s` urgency with `"Expiring"` text + danger badge + icon, and mounts `"totp/qr-modal"` with vector `"qr-canvas"`.
3. `generator_popover_switches_modes_strength_and_applies_to_field` — Asserts frosted popover mounts, switches Password -> Passphrase -> PIN regenerating previews and `zxcvbn` strength, and `"Use in Field"` populates `detail_draft.password_edit` and closes the popover.
4. `attachments_preview_modal_enforces_2mib_cap_and_zeroizes_on_lock` — Asserts inline RAM preview renders, rejects `> 2 MiB` payloads cleanly without retaining bytes, and immediately wipes preview memory & painted text on `Cmd+L` lock.
5. `sends_view_create_qr_revoke_and_e6012_plan_callout` — Asserts Send list/inspector, Create Send modal submit, vector QR modal, Revoke status update + bearer clearing, and `E6012` `SendPlanRequired` callout rendering.
6. `requests_view_conceals_submissions_imports_to_vault_and_redacts_debug` — Asserts Request list/inbox, concealed-by-default submission secrets, `"Save to Vault"` import updating `items` & `imported_item_id`, and `[REDACTED]` `Debug` output on `ViewsState`, `ViewsCommand`, and `ViewsEvent`.

---

## 7. Post-Quantum

### Post-Quantum / Quantum-Safe Primitives Used
- **Sensitive-Data Requests (`views/requests.rs`, `views_worker.rs`):** End-to-end collection links over `basepass-store::requests::RequestService` use ephemeral **X-Wing (`X25519 + ML-KEM-768`)** public wrapping keys (`pk_req`) in signed `CollectManifestV1` envelopes (`sk_req` never leaves the vault).
- **Encrypted Attachments (`views/attachments.rs`, `views_worker.rs`):** Per-attachment **256-bit `XChaCha20-Poly1305`** AEAD sealing via `VaultStore::{put_attachment, read_attachment}` layered over Private Base sealed `BlobRef` storage (`256-bit AES-GCM-SIV`).
- **BasePass Sends (`views/sends.rs`, `views_worker.rs`):** Ephemeral `#1` fragment symmetric encryption + **ML-DSA-65 + Ed25519** signed link manifests via `SendService` / Private Base Share Links.
- **Secret Generation (`views/generator.rs`):** Unbiased OS CSPRNG (`getrandom`) password, EFF Diceware passphrase, and PIN generation (`basepass_core::generator`) with zeroizing `SecretString` containers.

### Still Classical

| Primitive / Surface | Where Used | External Standard / Hardware Reason |
|---|---|---|
| RFC 6238 / RFC 4226 / Steam Guard TOTP (`HMAC-SHA1` default, `SHA-256`, `SHA-512`) | `views/totp_well.rs` via `basepass_core::totp::TotpSecret` | Interoperability with external websites and authenticator apps implementing RFC 6238 / `otpauth://` URIs (contract Section 3 classical exception). |
| QR Code matrix encoding (ISO/IEC 18004 via `fast_qr`) | `views/totp_well.rs`, `views/sends.rs` via `basepass_core::qr::QrMatrix` | Non-cryptographic 2D optical transport encoding; carries either `otpauth://` URI or PQ/256-bit-protected Send bearer URL. |

---

## 8. Open Questions / Risks

1. **Contract gap — `detail::view` `layer` parameter:** In Wave 2, `views::detail::view` did not accept `layer: &mut Vec<El>`. Wave 3 `detail::view` hosts `totp_well::view`, `generator::popover_trigger_and_overlay`, and `attachments::section_view`, all of which mount modals/popovers into `layer`. Updated `views::detail::view` to take `layer: &mut Vec<El>` and documented the 1-line `workspace.rs` call-site update under Section 4 (Glue Requests) for the integrator.
2. **Contract gap — live wall-clock advancing for `totp_now_unix_secs`:** In live desktop sessions (when `self.worker.is_some()`), the integrator should decide whether `AppState::poll` advances `unlocked.totp_now_unix_secs` using `SystemTime::now()` once per second (armed via `tx.wake_after_key(TOTP_WAKE_KEY, Duration::from_secs(1))` ONLY when a TOTP item is selected and `self.worker.is_some()`) so headless scenes (`self.worker.is_none()`) remain 100% deterministic and idle at `SCENE_UNIX_SECS`.
3. **No-compile verification:** Per Wave 3 no-compile writer lane rules, `cargo check`, `cargo clippy`, `cargo test`, and `--scene --tree --snap` visual verification were not executed here and are handed off to the Integrator Gate (Section 11).
