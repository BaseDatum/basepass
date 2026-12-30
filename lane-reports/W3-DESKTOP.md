<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 3 Lane Report — `W3-DESKTOP` (BP-28)

## 1. Summary & Owned Files Written

Implemented the complete Wave 3 desktop shell, security controls, native system tray, global shortcuts & native menus, floating Quick Access overlay, authenticated local post-quantum X-Wing IPC server, and live FIDO2 CTAP2 hardware security key prompt flow for `basepass-app` (Seam W3-S4, BP-28) strictly within `W3-DESKTOP` owned paths:

- **Created:**
  - `crates/basepass-app/src/desktop_state.rs` — Frozen Seam W3-S4 constants (`DEFAULT_AUTO_LOCK_IDLE_SECS`, `DEFAULT_QUICK_ACCESS_SHORTCUT`, `QUICK_ACCESS_SHORTCUT_ID`, `DEFAULT_LOCK_SHORTCUT`, `LOCK_SHORTCUT_ID`), state types (`CaptureProtectionSupport`, `DesktopSecurityState`, `ClipboardCountdownState`, `ShortcutConfigState`, `QuickAccessState`, `IpcApprovalPrompt`, `CtapPromptKind`, `CtapPromptState`, `DesktopState`, `DesktopCommand`, `DesktopEvent`, `TrayActionKind`), `Drop` secret wiping & `[REDACTED]` `Debug`, and the 4 mandatory Contract §9.2 deterministic headless scenes (`DESKTOP_SCENES`: `desktop-quick-access`, `desktop-security`, `desktop-ctap-prompt`, `desktop-ipc-approval`).
  - `crates/basepass-app/src/desktop/mod.rs` — Desktop module tree and orchestration entrypoints (`configure_app_desktop_shell`, `mount_workspace_overlays`, `apply_desktop_event`, `handle_capture_key`).
  - `crates/basepass-app/src/desktop/security.rs` — System-idle auto-lock (`rune::system_idle_time` polled at most once every 5s via keyed `IDLE_POLL_WAKE_KEY`, never 120 Hz, skipped in headless scenes), concealed clipboard auto-clear countdown toast (`Tx::copy_secret` + `CLIPBOARD_COUNTDOWN_WAKE_KEY` 1 Hz updates + Clear action + `"desktop/clipboard-toast"`), deterministic testable core (`poll_auto_lock_and_clipboard_with_idle`), and the `"desktop/security-dialog"` settings modal with honest OS capture-protection reporting (including Linux `UnsupportedLinux` warning callout & disabled toggle) and `rune_kit_core::ShortcutRecorder` widgets.
  - `crates/basepass-app/src/desktop/tray.rs` — Native `rune::Tray` integration (`DesktopTrayHandle`), pure-Rust monochrome template RGBA shield icon (`22x22` + `44x44`, zero runtime file/PNG I/O), lock-aware tray context menu (`Show BasePass`, `Quick Access`, `Lock Vault`, separator, `Quit BasePass`), pure `map_tray_event` mapper, and `handle_close_request` with Linux StatusNotifierItem host-presence safeguard (`tray_host_shown != Some(true)` quits instead of stranding the user).
  - `crates/basepass-app/src/desktop/shortcuts.rs` — Accelerator normalization (`to_rune_accelerator` mapping `"CmdOrCtrl"` -> `"mod"`), `parse_accelerator`, `validate_shortcut_change` (enforcing modifiers and rejecting sibling collisions with `ShortcutError::Conflict`), `register_global_shortcuts` (`App::global_shortcut_named`), platform-aware `desktop_chrome` (macOS full-size content + traffic lights + `.window_drag()`, Linux/Windows native SSD), and native `Vault` menu items (`build_native_menu_items`, `register_native_menus`).
  - `crates/basepass-app/src/desktop/quick_access.rs` — Floating frosted Quick Access overlay (`"quick-access/overlay"` with `.backdrop_blur(12.0)`, `.modal_tx`, `.on_escape`, `.focus_return("workspace/search")`, `Keybind` hints), ranked non-secret filtering (title-prefix > favorite > substring), keyboard navigation (`Up`/`Down`/`Return`/`Escape`), and one-click concealed primary-secret copy (`copy_primary_secret_for_item`).
  - `crates/basepass-app/src/desktop/ipc_server.rs` — Background Tokio local IPC server (`IpcServerHandle`) over `basepass_platform::ipc::IpcListener` (`0600` socket / user-SID Windows named pipe + OS peer credential verification before byte 0) and `basepass-ipc` (post-quantum X-Wing `PairStart` pairing with 6-digit SAS modal approval + per-connection forward-secret X-Wing `ClientHello` sessions with XChaCha20-Poly1305 encrypted RPCs), `IpcApprovalBridge`, fail-closed owner approval for `ItemGet { include_secrets: true }` and `TotpCode`, and the `"desktop/ipc-approval-dialog"` modal with Resend-style SAS code well.
  - `crates/basepass-app/src/desktop/ctap_prompt.rs` — Thread-safe synchronous `CtapPromptBridge` (`mpsc::sync_channel(1)` + 120s timeout, lock-hygienic mutex drops before send/recv), `#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))] impl privatebase_native::ctap::CtapUserInteraction`, `run_passkey_prf_unlock`, UI handlers (`submit_pin`, `submit_selected_account`, `cancel_prompt`), and the lock-screen `"lock/ctap-dialog"` supporting `TouchKey`, `EnterPin`, and `ChooseAccount`.
  - `crates/basepass-app/tests/desktop_headless.rs` — `#![forbid(unsafe_code)]` headless Rune + live async local IPC verification suite.
- **Modified:**
  - `crates/basepass-app/src/views/lock_screen.rs` — Mounted `crate::desktop::ctap_prompt::dialog_view(state, k, ext, layer)` when `state.desktop.ctap_prompt.is_some()` without disturbing any existing lock-screen contract keys or layout.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen Seam W3-S4 constants, types, fields, enums, and Section 9.2 headless scenes match `docs/contracts/wave-3.md` Section 6.4 and Section 9.2 (with the two documented contract gaps in Section 8 below):

- **`crates/basepass-app/src/desktop_state.rs`:**
  - `pub const DEFAULT_AUTO_LOCK_IDLE_SECS: u64 = 300;`
  - `pub const DEFAULT_QUICK_ACCESS_SHORTCUT: &str = "CmdOrCtrl+Shift+Space";`
  - `pub const QUICK_ACCESS_SHORTCUT_ID: &str = "io.basepass.quick-access";`
  - `pub const DEFAULT_LOCK_SHORTCUT: &str = "CmdOrCtrl+Shift+L";`
  - `pub const LOCK_SHORTCUT_ID: &str = "io.basepass.lock-vault";`
  - `pub enum CaptureProtectionSupport { Supported, UnsupportedLinux }`
  - `pub struct DesktopSecurityState` (all 8 frozen fields verbatim; derives `PartialEq` — see Contract Gap #1)
  - `pub struct ClipboardCountdownState` (all 4 frozen fields verbatim)
  - `pub struct ShortcutConfigState` (all 4 frozen fields verbatim, backed by `rune_kit_core::ShortcutRecorderState` which re-exports `rune_headless::ShortcutRecorderState`)
  - `pub struct QuickAccessState` (all 4 frozen fields verbatim, `Drop` wipes query)
  - `pub struct IpcApprovalPrompt` (all 4 frozen fields verbatim)
  - `pub enum CtapPromptKind { TouchKey { .. }, EnterPin { .. }, ChooseAccount { .. } }`
  - `pub struct CtapPromptState` (all 4 frozen fields verbatim, `Drop` wipes `pin_edit`, redacted `Debug`)
  - `pub struct DesktopState` (all 8 frozen fields verbatim + `on_vault_locked` & `should_keep_running_in_tray`)
  - `pub enum DesktopCommand` (all 6 frozen variants verbatim, redacted `Debug`)
  - `pub enum TrayActionKind { ShowWindow, OpenQuickAccess, LockVault, Quit }`
  - `pub enum DesktopEvent` (all 6 frozen variants verbatim)
  - `pub const DESKTOP_SCENES: &[SceneEntry]` registering `"desktop-quick-access"`, `"desktop-security"`, `"desktop-ctap-prompt"`, `"desktop-ipc-approval"`.
- **Desktop shell entrypoints (`crates/basepass-app/src/desktop/`):**
  - `desktop::{configure_app_desktop_shell, mount_workspace_overlays, apply_desktop_event, handle_capture_key}`
  - `desktop::security::{poll_auto_lock_and_clipboard, poll_auto_lock_and_clipboard_with_idle, copy_secret_with_countdown, clear_clipboard_now, open_settings_modal, close_settings_modal, settings_modal_view, clipboard_countdown_toast}`
  - `desktop::tray::{DesktopTrayHandle, build_tray_icon, build_tray_menu, map_tray_event, handle_close_request}`
  - `desktop::shortcuts::{to_rune_accelerator, parse_accelerator, validate_shortcut_change, register_global_shortcuts, desktop_chrome, build_native_menu_items, register_native_menus}`
  - `desktop::quick_access::{open, close, toggle, recompute_matches, move_selection, activate_selected, copy_primary_secret_for_item, overlay_view}`
  - `desktop::ipc_server::{IpcApprovalBridge, IpcServerHandle, respond_approval, approval_dialog_view}`
  - `desktop::ctap_prompt::{CtapPromptBridge, BASEPASS_UNLOCK_RP_ID, CTAP_PROMPT_TIMEOUT, run_passkey_prf_unlock, submit_pin, submit_selected_account, cancel_prompt, dialog_view}`

---

## 3. Dependency Asks (for Integrator)

1. **`crates/basepass-app/Cargo.toml` — opt-in `fido2` feature (Owner Ruling #4: stays opt-in, default off):**
   `basepass-platform` does not re-export `privatebase_native`, and `desktop::ctap_prompt` implements `privatebase_native::ctap::CtapUserInteraction` directly under `#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]`. Please add to `crates/basepass-app/Cargo.toml`:
   ```toml
   [features]
   default = []
   tooling = ["rune/tooling", "rune/cpu-boot", "rune/png"]
   fido2 = ["basepass-platform/fido2", "dep:privatebase-native", "privatebase-native/fido2"]

   [dependencies]
   privatebase-native = { workspace = true, optional = true }
   ```
   (Note: `privatebase-native` is already pinned in root `[workspace.dependencies]`.)
2. **No other crate dependencies needed:** `ShortcutRecorderState` is re-exported by `rune_kit_core` (with `extra-widgets`, already enabled in `basepass-app/Cargo.toml`), and `basepass-ipc`, `basepass-platform`, `tokio`, `uuid`, `zeroize`, `tempfile` are all already declared.

---

## 4. Glue / Cross-File Requests (for Integrator)

Wire Seam W3-S4 into the integrator-owned `basepass-app` files:

1. **`crates/basepass-app/src/lib.rs`:**
   - Declare `pub mod desktop;` and `pub mod desktop_state;`
   - In `on_key_capture(state, ev, tx)`: call `if crate::desktop::handle_capture_key(state, ev, tx) { return true; }` before the existing `Escape` fallback so Quick Access (`Cmd/Ctrl+Shift+Space`, `Up`/`Down`/`Enter`/`Escape`), Settings (`Cmd/Ctrl+,`), CTAP prompt (`Escape`), and IPC approval (`Escape`) take priority.
   - In `build_app(initial)`: chain `crate::desktop::configure_app_desktop_shell(app)` (installs platform `Chrome`, `on_close_request`, named global shortcuts, and native `Vault` menu items) and `.keep_running()` when appropriate for tray residency (note: `tray::handle_close_request` explicitly calls `tx.quit()` whenever `tray_host_shown != Some(true)` so Linux without a tray host never strands the user).
   - Export desktop scenes alongside `state::SCENES` (or include `desktop_state::DESKTOP_SCENES` entries directly in `state::SCENES` so `AppSpec::scenes` contains all 18 Wave 2 + Wave 3 scenes).
2. **`crates/basepass-app/src/state.rs`:**
   - Add `pub desktop: crate::desktop_state::DesktopState` to `AppState`, initialized with `DesktopState::default()` in `new_locked` and `new_unlocked` (and include in `fmt::Debug`).
   - In `AppState::lock(tx)`: call `self.desktop.on_vault_locked(tx);`.
   - In `AppState::handle_power_event(event, tx)`: respect user policy via `if self.desktop.security.should_lock_on_power(event) && self.session.is_unlocked() { self.lock(tx); }`.
   - In `AppState::trigger_passkey_unlock(tx)`: when `self.worker.is_some()`, set `locked.error_message = None; locked.unlocking = true;` and send `WorkerCommand::UnlockPasskeyPrf { rp_id: crate::desktop::ctap_prompt::BASEPASS_UNLOCK_RP_ID.to_owned() }` (removing the Wave 2 rejection shake placeholder for live passkey unlock).
   - In `AppState::copy_secret_value(label, value, tx)`: delegate to `crate::desktop::security::copy_secret_with_countdown(self, label, value, SECRET_CLIPBOARD_CLEAR_SECS, tx);` so all secret copies show the concealed countdown toast.
   - In `AppState::poll(now, tx)`: capture `let prev_clock = self.clock; self.clock = now;` and invoke:
     ```rust
     if crate::desktop::security::poll_auto_lock_and_clipboard(self, prev_clock, now, tx) {
         changed = true;
     }
     ```
   - In `AppState::apply_worker_event(event, now, tx)`:
     ```rust
     WorkerEvent::Desktop(ev) => crate::desktop::apply_desktop_event(self, ev, now, tx),
     ```
   - Append the 4 `desktop_state::DESKTOP_SCENES` entries (`desktop-quick-access`, `desktop-security`, `desktop-ctap-prompt`, `desktop-ipc-approval`) to `SCENES`.
3. **`crates/basepass-app/src/worker.rs`:**
   - Add `WorkerCommand::UnlockPasskeyPrf { rp_id: String }` and `WorkerCommand::Desktop(crate::desktop_state::DesktopCommand)` (plus `fmt::Debug` arms).
   - Add `WorkerEvent::Desktop(crate::desktop_state::DesktopEvent)` (plus `fmt::Debug` arm).
   - In `WorkerState`: hold:
     - `shared_vault: Arc<std::sync::RwLock<Option<Arc<BasePassVault>>>>` (updated whenever `state.vault` opens or closes)
     - `ipc_approvals: Arc<crate::desktop::ipc_server::IpcApprovalBridge>`
     - `ipc_server: Option<crate::desktop::ipc_server::IpcServerHandle>`
     - `ctap_bridge: Arc<crate::desktop::ctap_prompt::CtapPromptBridge>`
   - Handle `WorkerCommand::UnlockPasskeyPrf { rp_id }` by spawning a task running `crate::desktop::ctap_prompt::run_passkey_prf_unlock(vault, Arc::clone(&state.ctap_bridge), rp_id)` and pushing `WorkerEvent::Unlocked` (after `load_snapshot`) or `WorkerEvent::UnlockRejected` so the main worker command loop stays responsive to `DesktopCommand::{SubmitCtapPin, SelectCtapAccount, CancelCtapPrompt}`!
   - Handle `WorkerCommand::Desktop(cmd)`:
     - `StartIpcServer` -> `IpcServerHandle::start(None, Arc::clone(&state.shared_vault), inbox.clone(), Arc::clone(&state.ipc_approvals))`
     - `StopIpcServer` -> `if let Some(mut srv) = state.ipc_server.take() { srv.stop(&inbox); }`
     - `RespondIpcApproval { request_id, approved }` -> `state.ipc_approvals.resolve(request_id, approved);`
     - `SubmitCtapPin { prompt_id, pin }` -> `state.ctap_bridge.submit_pin(prompt_id, pin);`
     - `SelectCtapAccount { prompt_id, index }` -> `state.ctap_bridge.select_account(prompt_id, index);`
     - `CancelCtapPrompt { prompt_id }` -> `state.ctap_bridge.cancel(prompt_id);`
   - On `WorkerCommand::Lock` and `WorkerCommand::Shutdown`: call `state.ipc_approvals.cancel_all(); state.ctap_bridge.cancel_all();` and stop `ipc_server` on shutdown.
4. **`crates/basepass-app/src/views/workspace.rs`:**
   - Call `crate::desktop::mount_workspace_overlays(state, unlocked, k, ext, layer);` inside `workspace::view`.
   - Optionally add a toolbar settings `IconButton(&icons::raw::SETTINGS)` calling `crate::desktop::security::open_settings_modal(s)` (in addition to `Cmd/Ctrl+,` and the native `Vault` menu).
5. **`crates/basepass-app/src/main.rs`:**
   - On live non-headless launches (`!rune::is_headless()`): spawn `DesktopTrayHandle::spawn(state.inbox.clone(), false, DEFAULT_QUICK_ACCESS_SHORTCUT, DEFAULT_LOCK_SHORTCUT)` on the main thread (required by macOS `NSStatusBar`), keep the handle alive for the lifetime of `build_app(state).run()`, initialize `state.desktop.tray_host_shown = tray.host_shown()`, and enqueue `WorkerCommand::Desktop(DesktopCommand::StartIpcServer)`.

---

## 5. Crate APIs Verified vs Assumed

All APIs below were **verified directly from source** in the pinned checkouts before writing code:

- **Rune (`anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`):**
  - `rune::system_idle_time`, `rune::PowerEvent::{WillSleep, ScreenLocked, SessionInactive}` (`crates/rune-shell/src/power.rs`)
  - `rune::Tray`, `TraySpec`, `TrayIcon::{rgba, with_rgba, point_size, template}`, `TrayItem::{action, enabled, key_equivalent, Separator}`, `TrayEvent::{Activate, Menu, HostChanged}`, `TrayError`, `Tray::host_shown`, `Tray::set_menu` (`crates/rune-shell/src/tray.rs`, `tray/handle.rs`, `tray/item.rs`, `tray/icon.rs`)
  - `rune::App::{global_shortcut_named, menu_item, chrome, on_close_request}` (`crates/rune-host/src/app/{shortcuts.rs,menu/items.rs,hooks.rs}`)
  - `rune::Chrome`, `rune::CloseResponse::{Close, Defer}`, `rune::MenuItem::{new, separator, id, menu, key_equivalent}` (`crates/rune-el/src/chrome.rs`, `runtime_pods.rs`, `crates/rune-host/src/app/menu/items.rs`)
  - `rune::Shortcut`, `ShortcutError::Conflict`, `Shortcut::require_modifier`, `Shortcut::from_str` (`crates/rune-el/src/shortcuts/{mod.rs,keys.rs,parse.rs}`, `input/key_table.rs`)
  - `rune::WakeKey::new`, `Tx::{wake_after_key, cancel_wake, copy_secret, clear_secret_clipboard, focus_window, focus_when_shown, return_focus, quit, announce}` (`crates/rune-el/src/el/tx/`, `clipboard/tx.rs`)
  - `El::{backdrop_blur, modal_tx, on_escape, focus_return, flex_wrap, default_button, press_on_return, a11y_selected}` (`crates/rune-el/src/el/`)
  - `rune_kit_core::{ShortcutRecorder, ShortcutRecorderState, Keybind, Switch, Dialog::{new, content_key, description, open, width, height, fit, body_padded, body_scrollable, child, footer, on_close, on_close_tx, build}, Callout, Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider, Field, IconButton, IconButtonVariant, Progress, TextInput}` (`crates/rune-kit-core/src/`)
- **BasePass workspace crates:**
  - `basepass_ipc::{DEFAULT_PAIRING_TTL_SECS, InMemoryPairedClientStore, IpcError, IpcErrorCode, IpcRequest, IpcResponse, ItemField, ItemPayload, ItemQueryFilter, ItemSummary, PROTOCOL_VERSION, PairedClientRecord, PairingCode, ServerHandshake, ServerPairing, UnlockMethod, WireFrame, WirePayload, XWingKeypair, generate_client_id}` (`crates/basepass-ipc/src/`)
  - `basepass_platform::ipc::{IpcConnection, IpcEndpoint, IpcListener, IpcTransportError, AuthenticatedClientChannel, pair_client_over_connection, default_ipc_endpoint}` (`crates/basepass-platform/src/ipc/mod.rs`)
  - `basepass_platform::unlock::{fido2_prf_authenticator, UnlockController}` (`crates/basepass-platform/src/unlock/{adapters.rs,controller.rs}`)
  - `basepass_store::{BasePassVault::{open, lock, unlock_with_password, unlock_with_key_gate, on_unlocked, privatebase}, ItemFilter, VaultOpenOptions, VaultStore}` (`crates/basepass-store/src/{vault.rs,traits.rs}`)
  - `basepass_core::totp::{TotpAlgorithm, TotpSecret::{code_at, period}}` (`crates/basepass-core/src/totp/mod.rs`)
  - `basepass_theme::{Kit, BasePassExt, icons}` (`crates/basepass-theme/src/icons.rs`)
- **Private Base (`BaseDatum/privatebase` @ `e8e67b90`):**
  - `privatebase_native::ctap::{CtapUserInteraction, CtapAccount, CtapPasskeyAuthenticator}` (`crates/privatebase-native/src/ctap/{mod.rs,interaction.rs}`)
  - `privatebase::PasskeyPrfKeyGate::new` (`crates/sync-engine/src/app_lock/passkey_gate.rs`)
- **Assumed:** None (not compiled locally per no-compile writer lane rules; integrator runs full `cargo check`, `cargo clippy`, `cargo test`, and `--scene` gate).

---

## 6. Tests Written

In `crates/basepass-app/tests/desktop_headless.rs` (`#![forbid(unsafe_code)]`):

1. `all_desktop_scenes_render_cleanly_in_light_dark_and_increased_contrast` — Asserts all 4 frozen Contract §9.2 scene names in `DESKTOP_SCENES`, 0 duplicate keys (`strict_keys(true)`), 0 window-edge overflows, and `!animating()` at rest across dark, light, dark-contrast, and light-contrast modes.
2. `quick_access_filtering_keyboard_navigation_activation_and_secret_copy` — Verifies lock refusal, `"prod"` ranking (title-prefix > favorite > tag/substring), wrap-around `move_selection`, `activate_selected` item selection + query wipe, concealed `copy_primary_secret_for_item` mounting `"desktop/clipboard-toast"` without leaking plaintext password, and `Escape` dismissal + wipe.
3. `desktop_security_idle_auto_lock_power_policy_capture_support_and_clipboard_toast` — Verifies `DesktopSecurityState` defaults (`300s`), `should_lock_on_power` toggles, Linux `UnsupportedLinux` callout rendering cleanly, 1 Hz clipboard countdown ticking & expiry, sub-threshold idle returning `false`, and threshold idle immediately locking & dropping `ZeroizingVaultState` (verified via `drop_probe()`).
4. `shortcuts_normalization_validation_chrome_and_native_menus` — Verifies `"CmdOrCtrl"` -> `"mod"` normalization, default shortcut parsing, unmodified-key rejection, sibling `ShortcutError::Conflict` rejection, custom modified chord acceptance, 5 native `Vault` menu items, and platform `Chrome`.
5. `tray_icon_menu_event_mapping_and_linux_close_request_guard` — Verifies RGBA template tray icon construction, locked vs unlocked tray menu items, `map_tray_event` across all `TrayEvent` variants, `should_keep_running_in_tray()` truth table, and `handle_close_request` locking+quitting when `tray_host_shown == Some(false)` vs remaining resident when `Some(true)`.
6. `ipc_server_xwing_pairing_approval_and_fail_closed_secret_access` (`#[tokio::test]`) — End-to-end live local socket/named-pipe test spinning up `IpcServerHandle` backed by a real temp `BasePassVault`: verifies unpaired `NotPaired` rejection, denied pairing `UserDenied`, approved X-Wing pairing with matching 6-digit SAS, authenticated `Ping`/`Status`/`ItemQuery`/`ItemGet { include_secrets: false }`, fail-closed denied `ItemGet { include_secrets: true }` (`UserDenied`), approved `ItemGet { include_secrets: true }` decrypting password over XChaCha20-Poly1305, approved `TotpCode`, and clean `stop()`.
7. `ipc_approval_modal_displays_sas_and_clears_on_deny` — Verifies `"desktop/ipc-approval-dialog"` renders client label, 6-digit SAS code `"482-917"`, Approve/Deny buttons, 0 overflows, and clears on Deny.
8. `ctap_prompt_bridge_and_lock_screen_modal_flow` — Verifies `CtapPromptBridge` cross-thread `TouchKey`, `EnterPin` (`Zeroizing<String>` delivery), `ChooseAccount` index selection, short-timeout non-deadlock `None`, `CtapPromptState` `Debug` redaction & PIN wipe, and headless rendering of all 3 CTAP prompt variants inside `"lock/ctap-dialog"` on the lock screen.

---

## 7. Post-Quantum

### Post-Quantum / Quantum-Safe Primitives Used
- **Local IPC Pairing & Session Establishment (`desktop/ipc_server.rs`):** Uses **X-Wing (`X25519 + ML-KEM-768`, `KEM_ALG_XWING_V1`)** via `basepass-ipc` for both pairing (`ServerPairing` with 6-digit BLAKE3 SAS verification) and per-connection forward-secret authenticated handshakes (`ServerHandshake`).
- **Local IPC Frame Confidentiality & Authentication (`desktop/ipc_server.rs`):** **XChaCha20-Poly1305** (256-bit directional keys, strict monotonic 64-bit counter nonces) and **BLAKE3** transcript KDF/MACs via `basepass-ipc::Session`.
- **Vault Persistence & Unlock Envelope (`desktop/ipc_server.rs`, `desktop/ctap_prompt.rs`):** Delegates all vault locking/unlocking and item decryption to `BasePassVault` (256-bit `XChaCha20-Poly1305` item envelopes + Private Base X-Wing / ML-DSA-65 / Argon2id local unlock).
- **Secrets in RAM (`desktop_state.rs`, `desktop/ctap_prompt.rs`, `desktop/quick_access.rs`):** FIDO2 PINs travel in `SecretString` / `Zeroizing<String>`, `CtapPromptState` and `QuickAccessState` wipe `TextEdit` buffers on `Drop`, and all secret clipboard copies use Rune's concealed, auto-clearing `Tx::copy_secret`.

### Still Classical

| Primitive / Surface | Where Used | External Standard / Hardware Reason |
|---|---|---|
| FIDO2 CTAP2 HID (`hmac-secret` PRF + P-256 / Ed25519 assertions + PIN/UV Auth Protocol) | `desktop/ctap_prompt.rs` via `privatebase-native::ctap` (`fido2` opt-in feature) | Hardware security key firmware (YubiKey / SoloKey / Nitrokey) implements FIDO Alliance CTAP 2.1 specification; no PQ CTAP2 hardware standard exists yet (Contract §3 classical exception). |
| OS Biometric Unlock (macOS Touch ID Secure Enclave P-256 / Windows Hello TPM) | `views/lock_screen.rs` -> `UnlockController` | Platform hardware security modules only expose classical ECDSA/RSA key credentials for local biometric gating (Contract §3 classical exception). |
| RFC 6238 TOTP (`HMAC-SHA1` default, `SHA-256`, `SHA-512`) | `desktop/ipc_server.rs` (`IpcRequest::TotpCode` via `basepass_core::totp::TotpSecret`) | Interoperability with external websites and authenticator standards implementing RFC 6238 (Contract §3 classical exception). |

---

## 8. Open Questions / Risks & Contract Gaps

1. **Contract Gap #1 (`DesktopSecurityState` `Eq` derive):** Contract §6.4 specifies `#[derive(Debug, Clone, PartialEq, Eq)]` on `DesktopSecurityState`, which contains `pub last_idle_poll_at: f64`. In Rust, `f64` does not implement `Eq`, so deriving `Eq` fails to compile. `desktop_state.rs` derives `#[derive(Debug, Clone, PartialEq)]` (matching `ClipboardCountdownState` in the same section).
2. **Contract Gap #2 (`"CmdOrCtrl"` vs Rune `Shortcut::from_str`):** Contract §6.4 freezes `DEFAULT_QUICK_ACCESS_SHORTCUT = "CmdOrCtrl+Shift+Space"` and `DEFAULT_LOCK_SHORTCUT = "CmdOrCtrl+Shift+L"`. Verified in Rune `9f5126a` (`crates/rune-el/src/input/key_table.rs:136`), Rune's `Shortcut::from_str` accepts `"mod"` / `"primary"` for `ChordMod::Primary`, not `"CmdOrCtrl"`. `desktop_state.rs` keeps the frozen constants verbatim, and `desktop::shortcuts::to_rune_accelerator` normalizes `"CmdOrCtrl"` -> `"mod"` before passing to `Shortcut::from_str` / `App::global_shortcut_named`.
3. **Contract Gap #3 (`ShortcutRecorderState` import path):** `crates/basepass-app/Cargo.toml` currently lists `rune-headless` only under `[dev-dependencies]`, while `rune_kit_core` (with `extra-widgets`, already in `[dependencies]`) re-exports the exact identical `rune_headless::ShortcutRecorderState`. `desktop_state.rs` imports `rune_kit_core::ShortcutRecorderState` so no extra runtime dependency is required.
4. **Live `fido2` compilation check:** Under Owner Ruling #4, `fido2` remains opt-in (default off). Once the integrator adds the optional `privatebase-native` dependency and `fido2` feature to `crates/basepass-app/Cargo.toml`, please run both default `cargo check -p basepass-app` and `cargo check -p basepass-app --features fido2` on Linux/macOS to verify the gated `CtapUserInteraction` impl.
5. **No-compile verification:** Per Wave 3 no-compile writer lane rules, `cargo check`, `cargo clippy`, `cargo test`, and `--scene --tree --snap` visual verification were not executed in this lane and are handed off to the Integrator Gate (Section 11).
