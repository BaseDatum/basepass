# BasePass Research Report 03: Rune GUI, CLI & Cross-Platform Architecture

> **Scope:** GUI (`anomalyco/rune`), theming (`basepass-theme`), cross-platform architecture covering all five required OSes (**macOS, Windows, Linux, iOS, Android**) plus **Web/WASM**, OS-level password manager integrations outside Rune, external crate recommendations, Cargo workspace layout, and CLI command surface (`bp` / `basepass`).
> **Sources Verified:** Upstream `anomalyco/rune` (`dev` branch at `/Users/sky/Develop/misc/rune`), `BaseDatum/privatebase` (`main` at `/Users/sky/Develop/BaseDatum/privatebase`), Private Base live docs (`https://docs.privatebase.io`), and current 2025/2026 platform & crates.io specifications.

---

## 1. Executive Summary & Architectural Decisions

BasePass is a showcase, end-to-end-encrypted, local-first password manager built in Rust on **Private Base** and **Rune** (`anomalyco/rune`), targeting **all five platforms (macOS, Windows, Linux, iOS, Android)** plus a browser extension and CLI.

### Core Architectural Choices

1. **Single Rust Domain Core (`basepass-core` + `basepass-crypto` + `basepass-store`)**: All vault schemas, URI/eTLD+1 matching, TOTP generation, password/passphrase generation, WebAuthn/CTAP2 passkey signing (`passkey-authenticator`), Private Base encrypted SQLite + CRDT sync, Sends, and collaborative secret-request flows live in portable Rust crates shared by the Rune app, CLI, FFI/mobile extensions, native messaging host, and browser extension WASM core.
2. **One Rune GUI Codebase (`basepass-app`) for All 5 OSes (plus Web Viewer/Fallback)**: Rune provides native GPU rendering (Metal on macOS/iOS, DX12 on Windows, Vulkan on Linux/Android, WebGPU + CPU fallback on Web), native accessibility trees (`NSAccessibility`, UIA, AT-SPI2, `UIAccessibility`, TalkBack), hardened `El::secure()` text fields, OS-aware secret clipboard (`Tx::copy_secret`), capture exclusion (`App::exclude_from_capture`), power/screen-lock hooks (`App::on_power`), desktop tray, global shortcuts, and always-on-top Quick Access overlays. Using `rune-kit-core` with `default-features = false` avoids pulling heavy studio widgets (media viewer, code editor, Mermaid, LaTeX/wasmi, node graph).
3. **Custom Brand Theme Crate (`basepass-theme`)**: Modelled directly on `rune-theme-opencode`, mapping Private Base's approved brand tokens (Ink `#1a1612`, Bone `#e8dcc8`, Dark Ink `#12100e`, Carnelian Deep `#8f2f1f`, Carnelian Bright `#e06f5c`, Space Grotesk / Inter / IBM Plex Mono) onto `rune_kit_core::Kit`, with automatic Dark, Light, and High-Contrast modes.
4. **Do NOT Use `rune::credentials` or `Tx::request_user_presence` for Vault Unlock**: Direct source inspection of Rune revealed two critical blockers:
   - `rune::credentials::Credentials::system()` lacks `kSecAttrAccessGroup` (required to share keys with macOS/iOS AutoFill extensions) and lacks `SecAccessControl` biometric gating; its own module docs also note macOS/iOS/Android/Linux backends are only unit-tested behind internal seams.
   - `Tx::request_user_presence` is implemented **only on Android** in v1 (returns `Unavailable` on macOS, iOS, Windows, Linux, and Web) and is a boolean UI prompt without cryptographic `CryptoObject` key binding.
   - **Solution:** Implement Private Base's existing `device_keys::biometric::BiometricProvider` trait (`seal_biometric_secret` / `unseal_biometric_secret`) with hardware-backed OS adapters (reusing Private Base's existing Swift `AppleBiometricProvider` / `ApplePasskeyAuthenticator`, Kotlin Android `BiometricPrompt` + `AndroidKeyStore` CryptoObject, Rust `windows` WinRT `KeyCredentialManager` / `UserConsentVerifier`, and honest Linux Polkit/Secret Service session-unlock fallback).
5. **Thin Native Shims for OS Credential & Passkey Extensions**: OS autofill and passkey providers **cannot** be written as pure-Rune processes due to OS extension-point sandboxing and memory limits (iOS extensions have a ~30–60 MiB RAM ceiling). Use thin native shells (**Swift** `ASCredentialProviderViewController` on macOS/iOS; **Kotlin** `AutofillService` + API 34+ `CredentialProviderService` on Android; **Rust/WinRT** MSIX `WebAuthNPluginAddAuthenticator` COM plugin on Windows 11) all calling a single **UniFFI (`0.31.0`)** Rust crate (`basepass-ffi`), matching Private Base's exact `ffi-bindings` pattern.
6. **Hybrid Browser Extension (Rust/WASM Core + Thin TypeScript MV3 Shell + Rust Native Messaging Host)**: Following 1Password and Bitwarden's battle-tested MV3 architecture, compile `basepass-core` + `basepass-crypto` + `passkey-authenticator` + `privatebase-wasm` to WebAssembly for the extension background service worker, keep DOM form detection/injection and popup UI in lean TypeScript, and bridge to the desktop app for biometric/vault sync via a pure-Rust `basepass-native-host` over `stdin`/`stdout` length-prefixed JSON + local IPC (`interprocess`).
7. **Ergonomic `bp` / `basepass` CLI (`clap 4.6`)**: Modelled on the best patterns of `op` (1Password) and `bw` (Bitwarden): desktop-app IPC unlock when running, session-token / keychain unlock when headless, `--format json|plain|table`, `bp://vault/item/field` secret references, `bp run -- <cmd>` env injection, `bp send` / `bp request` for Private Base share links, and optional SSH agent daemon.

---

## 2. Rune GUI Architecture & `rune-kit` Component Mapping

### 2.1 Why Rune Fits BasePass (and Architectural Constraints)

Rune (`anomalyco/rune`, MIT license, Rust edition 2024) is a state-driven, retained-layout, GPU-rendered Rust UI framework built for 120 Hz zero-work-at-rest apps:

- **Single owned state `S`, pure view `fn(&S, &mut Cx<S>) -> El`**: Ideal for a security-sensitive app—vault lock state can be a Rust `enum VaultSession { Locked(..), Unlocked(ZeroizingVaultState) }`. When transitioning to `Locked`, the decrypted view state is dropped and zeroized deterministically; there are no hidden DOM nodes, stale component hook states, or GC-delayed secret copies.
- **Zero-work-at-rest idle discipline**: A password manager sits open in the background or tray for hours. Rune executes zero view rebuilds on hover/press (`.hover_fill()`, `.press_fill()`) and pauses `CADisplayLink`/`Choreographer`/present loops at rest (0% CPU). Its three-tier memory trim cadence (`TrimUnused` 30 s → `GiveBackUnused` 10 s idle / 1 s low-mem → `GiveBackAll` when window hidden) drops GPU targets and atlases when minimized to tray while preserving IDs and state.
- **No UI-thread I/O**: All Argon2id KDF derivation, SQLite/Private Base sync queries, attachment encryption/decryption, and OS biometric prompts MUST run off the UI thread via `rune::task::spawn` / `rune::Latest<T>` / `tokio` worker runtime bridged through `AppHandle::update` or `Waker` + `AppSpec::poll`.
- **Lean feature selection (critical for binary size & compile time)**: `rune-kit` enables `studio` and `syntax` by default, which pulls `code-editor`, `node-graph`, `timeline`, `media-viewer`, `chart`, `mermaid`, `math` (`wasmi`), and 190 syntax lexers. **BasePass must depend on `rune-kit-core` (or `rune-kit` with `default-features = false`)** and opt in ONLY to the features it actually needs:
  - Required: `shell-layout`, `menu`, `table`, `extra-widgets`, `swipe-row` (mobile), `number-pad` (mobile PIN entry), `markdown` (secure notes preview without `syntax`/`mermaid`/`math`).
  - Excluded: `studio`, `code-editor`, `node-graph`, `timeline`, `media-viewer`, `chart`, `mermaid`, `math`, `syntax`, `ansi-log`, `zoom-pan`, `wheel-picker`.
  - Similarly on `rune`: disable `media`, `macos-media`, `windows-media`, `web-video`, `hunspell`, `spellcheck` (or keep `spellcheck` only for non-secret note editors), `pdf-preview`, `terminal-grid` where not needed, keeping `accessibility`, `a11y-tree`, `css-grid`, `dbus`, `desktop-shell`, `icons`, `metal-backend`, `partial-damage`, `retained-paint`, `text-edit`, `text-full`, `text-selection`, `uber-shaders`, `virtual-list`, `wayland-csd-frame`, `wayland-csd-title`, `x11`.

### 2.2 `rune-kit` Component Inventory for BasePass

All components below were verified directly in `/Users/sky/Develop/misc/rune/crates/rune-kit-core/src/lib.rs`:

| BasePass Screen / Need | `rune-kit-core` Component(s) | Notes & BasePass Customizations |
| :--- | :--- | :--- |
| **3-Pane Desktop Vault Shell** | `SplitView`, `SplitPane`, `Sidebar`, `SidebarSection`, `SidebarRow`, `Toolbar`, `WindowTitlebar` (`shell-layout`) | Left: Vaults / Categories / Tags / Sends / Requests / Trash (`Sidebar`). Middle: Virtualized item list. Right: Item detail / editor. Attach `.window_drag()` **only** to empty spacers in `WindowTitlebar`, never the whole row. |
| **Mobile & Narrow Responsive Shell** | `MasterDetail`, `NavigationStack`, `Drawer`, `Sheet` (`extra-widgets`), `SwipeRow` (`swipe-row`) | `MasterDetail` preserves slot keys across breakpoints. For phones (`< 600 pt`), use `NavigationStack` (iOS/Android push/pop with swipe-back) + bottom `Sheet` for Quick Actions / TOTP / Send creation + `SwipeRow` for quick copy/favorite/delete. |
| **Virtualized Vault Item List** | `El::virtual_rows` + `List`, `ListRow`, `Badge`, `ScrollBar` | Supports 10,000+ vault items at 120 Hz. Use scoped unique `.key("item/{uuid}")` and enable `App::strict_keys(true)` in debug/CI. |
| **Password & Secret Inputs** | `TextInput::secure()`, `Field`, `TextArea` | Built-in `.secure()` disables a11y leak, IME, autocorrect, Writing Tools, pooling, and zeroizes on drop/truncate. Add trailing reveal eye button (`TextEdit::set_revealed`) + copy button + generator popover trigger via `.trailing(...)`. |
| **Secure Notes Editor & Viewer** | `TextArea` (`.return_inserts_newline(true)`), `Markdown` (`markdown` feature) | Remember Rune trap: `TextArea` defaults to submit-on-Return; explicitly set `.return_inserts_newline(true)` for multi-line notes. |
| **TOTP Authenticator Display** | `ProgressCircle` + `RollingText` + `CopyButton` (`extra-widgets`) | `ProgressCircle` renders the 30-second countdown ring; `CopyButton` pairs with `Tx::copy_secret` for auto-clearing clipboard copy; `RollingText` uses `.pixel_snap_offset(false)` cleanly. |
| **Password / Passphrase Generator** | `Popover` / `Dialog`, `SegmentedControl` (Password / Passphrase / PIN), `Slider`, `Switch`, `Checkbox`, `NumberField`, `Progress` (zxcvbn strength meter) | Display colored syntax-differentiated password characters (letters / digits / symbols) using `rune::rich()` spans. |
| **Vault Audit / Health / Attachments Table** | `Table`, `TableColumn`, `TableState` (`table` feature), `Badge`, `Callout` | Sortable, resizable columns for Password Health (weak/reused/compromised/2FA-missing), Passkey inventory, Sends, and File Attachments. |
| **Modals, Confirmations & Quick Unlock** | `Dialog`, `Sheet`, `NumberPad` (`number-pad` for mobile PIN), `Spinner` / `Loader` | Use `.modal_tx(..)`, `.on_escape(..)`, `.focus_return(trigger)`, `.autofocus()`. Always wrap overlays in `rune_kit::root(body, layer)` with `PopupBackdrop::frosted(...)` so popovers don't look see-through over vault text. |
| **Context Menus & Native App Menus** | `Menu`, `Menubar`, `context_menu`, `native_menu_bar` (`menu` feature) | Native macOS menu bar & Dock menu + cross-platform right-click item context menus (Copy Username, Copy Password, Copy TOTP, Share via Send, Move to Vault, Delete). |
| **Search & Quick Switcher (`Cmd/Ctrl+K`)** | `FindBar`, `PopupList`, `Combobox`, `Keybind`, `ShortcutRecorder` (`extra-widgets`) | `ShortcutRecorder` lets users customize the global Quick Access hotkey with live conflict detection (`handle.shortcut_owner`). |
| **Feedback & Status** | `Toast`, `ToastStack`, `Tooltip`, `Callout`, `Skeleton`, `DescriptionList`, `Accordion`, `Collapsible` | `ToastStack` announces `"Password copied — clears in 30s"` and displays live countdown or `"Clipboard cleared"` driven by `SecretCopy::state()`. |
| **Sends & Secret Request Links** | `Card`, `DatePicker`, `DateTimeField`, `Select`, `Switch`, `CopyButton`, `Callout`, QR code via `rune::canvas` / `rune-svg` | Expiration date/time, max-views `NumberField`, optional access password (`TextInput::secure`), and one-click share link copy + QR rendering. |

### 2.3 Responsive Desktop vs. Mobile Layouts (5-Platform UI Strategy)

Rune runs the exact same view architecture across desktop and mobile, exposing `Cx::window_width()`, `Cx::safe_area()`, `Cx::keyboard_inset()`, `Cx::touch_controls()`, `Cx::system_text_scale()`, and `Cx::display_features()` (for Android foldables):

- **Wide Desktop (`>= 960 pt` — macOS, Windows, Linux, landscape iPad/tablets)**: 3-pane `SplitView` (220 pt `Sidebar` | 300 pt virtualized item list | flexible detail/editor pane). Native menu bar + Tray icon + optional floating Quick Access `Overlay` (`Cmd/Ctrl+Shift+Space`).
- **Compact Desktop / Tablet Portrait (`600..959 pt`)**: 2-pane `MasterDetail` (collapsible `Drawer` for vault/folder sidebar + item list beside detail pane).
- **Phone (`< 600 pt` — iOS, Android)**: Single-column `NavigationStack` with bottom tab bar (Vaults | Generator | Sends & Requests | Settings), `SwipeRow` quick-copy actions, bottom `Sheet` for quick-create/generator, `Cx::safe_area()` padding on all edges, `bottom.max(cx.keyboard_inset())` above soft keyboards, minimum **44 pt (iOS) / 48 dp (Android)** touch targets, and explicit touch paths for every keyboard shortcut.
- **Android Back Gesture & Hardware D-Pad**: System Back sends `Key::Escape` synchronously; modals, drawers, and `NavigationStack` pages consume it to pop/dismiss before allowing Android to background the task.

---

## 3. Custom Theming (`basepass-theme`)

### 3.1 How `rune-theme-opencode` Works

Inspecting `/Users/sky/Develop/misc/rune/themes/opencode/src/lib.rs` reveals Rune's clean separation between component code (`rune-kit-core`) and visual identity:

1. **Data-Driven Token JSON**: `assets/theme.json` holds named color scales (steps 1–12 for dark and light), semantic tokens, and CSS box-shadow definitions. It is embedded via `include_str!("../assets/theme.json")` and parsed once into `OnceLock<rune::Theme>` (`Theme::from_json(THEME, dark)`) plus a zero-copy `rune_json::Document` tape for shadows.
2. **Blend-Mode-Aware Resolution**: `kit(dark: bool) -> &'static Kit` caches a `[[OnceLock<Kit>; 2]; 2]` matrix indexed by `(dark, rune::theme::blends_srgb())` so translucent overlays and shadows resolve accurately under both sRGB and linear-light window blending.
3. **Full `rune_kit_core::Kit` Construction**: Maps JSON tokens into `Palette` (page, bg_base, bg_deep, layer_01..04, text/icon/border ramps, state colors `success`/`warning`/`danger`/`info`), `Elevation` (layered ring + drop shadows via `css::box_shadows`), `Type` (typography scale), `Radius`, `Motion` (critically damped `rune::Spring` timings), `Glyphs` (static vector `Icon`s), `Metrics`, and `TextRoles`.
4. **Embedded Fonts & Vector Icons**: Exposes `pub const FONTS: &[&[u8]]` and `pub const FAMILIES: (&str, &str)` for `AppSpec::fonts` / `AppSpec::families` (critical on Web/WASM and Linux where system font discovery varies), plus flat single-color `currentColor` SVG icon structs.

### 3.2 BasePass Token System, Modes, Fonts & Icons

`basepass-theme` will mirror `rune-theme-opencode`'s architecture (`#![forbid(unsafe_code)]`, zero dependency on `rune-theme-opencode`) while harmonizing with Private Base's approved brand identity (`/Users/sky/Develop/BaseDatum/privatebase/assets/brand/README.md`):

- **Brand Palette Anchors**:
  - **Light Mode**: Warm Bone canvas (`#e8dcc8` / subtle off-bone layered surfaces `#f5efe4`, `#fbf8f2`), Deep Ink typography (`#1a1612`), Carnelian Deep brand/accent (`#8f2f1f`) for primary actions, active vault indicators, and focus rings.
  - **Dark Mode**: Dark Ink canvas (`#12100e` / elevated warm charcoal layers `#1a1714`, `#221e1a`, `#2b2621`), Bone typography (`#e8dcc8`), Carnelian Bright brand/accent (`#e06f5c`).
  - **High-Contrast Mode** (bonus accessibility mode): Pure `#000000` / `#ffffff` surfaces with WCAG AAA `>= 7:1` contrast checked in unit tests via `rune_kit_core::legible` / `TextShortfall`!
- **Semantic Security Tokens** (via `KitExtensions` or typed `BasePassTokens` struct):
  - Password character-class syntax colors (letters = `text_base`, digits = cool slate/cobalt, symbols = carnelian/amber) — essential for unambiguous password reading!
  - Password strength ramp (`weak` = danger, `fair` = warning, `strong` = info/mint, `excellent` = success).
  - TOTP urgency state (`normal` > 7 s remaining, `expiring` <= 7 s pulsing carnelian/amber).
  - Locked/Zeroized state scrim & Send/Request badge accents.
- **Typography**:
  - UI Sans: **Inter Variable** (bundled, SIL OFL) for crisp UI legibility at 11–14 pt.
  - Display / Brand Lockup: **Space Grotesk Bold** (matching Private Base's brand wordmark, SIL OFL) for unlock screen headings & lockup.
  - Monospace (Passwords, TOTP, Recovery Keys, SSH Keys): **IBM Plex Mono** or **JetBrains Mono** (bundled, SIL OFL) with slashed zero (`0` vs `O`) and clear `1`/`l`/`I` distinction — a mandatory usability feature for any password manager.
- **Vector Icon Set**: Pure flat `currentColor` SVG icons (`rune::Icon`) for vault item types (Login, Passkey, Card, Identity, Secure Note, SSH Key, API Credential, Send, Request, Attachment, TOTP, Lock/Unlock, Biometrics) — **never** Unicode emoji/symbol glyphs (`⌘`, `🔑`, `👁`) for UI chrome, per Rune's cross-platform/web rendering rule.

---

## 4. Rune Platform Targets, Capabilities & Honest Maturity Audit

### 4.1 6-Platform Support Matrix (Verified from Upstream `anomalyco/rune` Source)

| Capability | macOS | Windows | Linux (Wayland / X11) | iOS | Android | Web / WASM |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **GPU Backend** | Native Metal (`metal-backend`, default) + wgpu | wgpu DX12 + WARP CPU fallback | wgpu Vulkan + CPU boot | wgpu Metal (or native Metal opt-in) | wgpu Vulkan + GLES + `PresentWorker` | WebGPU + `CpuPainter` fallback (WebGL2 retired) |
| **120 Hz / Idle Pacing** | ProMotion + `PoseOnly` lease, 0% idle | VSync / `ThreadedPresenter`, 0% idle | Wayland/X11 frame callbacks, 0% idle | `CADisplayLink` 120 Hz ProMotion, 0% idle | `Choreographer` + `setFrameRate` + ADPF, 0% idle | `requestAnimationFrame` on demand |
| **Accessibility** | `NSAccessibility` | UI Automation (UIA) | AT-SPI2 (D-Bus) | `UIAccessibilityElement` (VoiceOver) | TalkBack `AccessibilityNodeProvider` (JNI) | DOM `[data-rune-a11y]` mirror |
| **Secure Text (`El::secure`)** | Full: zeroize, no pool, no a11y leak, no IME, no Writing Tools | Full: zeroize, no pool, no a11y leak, no IME | Full: zeroize, no pool, no a11y leak, IME strictly disabled | Full: `isSecureTextEntry=YES`, no Writing Tools, no Genmoji, no a11y leak | Full: `TYPE_TEXT_VARIATION_PASSWORD`, no a11y leak | Hidden `<input type="password">`, redacted from HTML snapshots |
| **Secret Clipboard (`Tx::copy_secret`)** | `ConcealedType` + `TransientType` + `AutoGeneratedType` + timed clear | `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory=0` + `CanUploadClipboardContentToCloud=0` + timed clear | `x-kde-passwordManagerHint` (Wayland & X11) + timed clear | `UIPasteboardOptionLocalOnly` + `UIPasteboardOptionExpirationDate` | `ClipDescription.EXTRA_IS_SENSITIVE` + timed clear | Browser Clipboard API (no native concealed flag; timed clear best-effort while tab focused) |
| **Capture Exclusion (`exclude_from_capture`)** | **Supported** (`NSWindowSharingNone`) | **Supported** (`WDA_EXCLUDEFROMCAPTURE`) | **Unsupported** (no universal X11/Wayland API) | **Unsupported in Rune** (needs native Swift privacy curtain on background) | **Supported** (`FLAG_SECURE` + `SurfaceView.setSecure(true)` before frame 1) | **Unsupported** (browser cannot block OS screen capture) |
| **Power & Screen-Lock Events (`App::on_power`)** | **Supported** (`WillSleep`, `DidWake`, `ScreenLocked`, `ScreenUnlocked`) + `system_idle_time()` | **Supported** + `GetLastInputInfo` `system_idle_time()` | **Supported** (D-Bus logind/screensaver) + Mutter/ScreenSaver `system_idle_time()` | **Partial**: use `App::on_visibility` / `UIApplication` background notifications (`system_idle_time` = `None`) | **Partial**: use `App::on_visibility` / `onPause` (`system_idle_time` = `None`) | `visibilitychange` / `pagehide` (`system_idle_time` = `None`) |
| **System Tray / Menu Bar** | `NSStatusItem` + `NSMenu` | `Shell_NotifyIcon` + `TaskbarCreated` recovery | `StatusNotifierItem` + `com.canonical.dbusmenu` (GNOME needs AppIndicator ext) | N/A (mobile) | N/A (mobile) | N/A |
| **Global Shortcuts** | Carbon `RegisterEventHotKey` (no Accessibility perm needed) | `RegisterHotKey` | X11 passive grabs; Wayland `xdg-desktop-portal` GlobalShortcuts (consent dialog) | N/A | N/A | N/A |
| **Quick Access Overlay (`Overlay`)** | Non-activating `NSPanel` | `WS_EX_NOACTIVATE` topmost tool window | Wayland `wlr-layer-shell` (XWayland fallback); X11 override-redirect | N/A | N/A | N/A |
| **Login Item (Start at Boot)** | Supported (`rune_shell::login_item`) | Supported | Supported (XDG autostart) | N/A | N/A | N/A |
| **Rune `Credentials::system()`** | Apple Keychain *(unverified live; NO App Groups, NO biometric ACL)* | Win32 Credential Manager *(verified live; 2,560 B limit)* | Secret Service D-Bus *(unverified live)* | Apple Keychain *(unverified live; NO App Groups, NO biometric ACL)* | `AndroidKeyStore` AES-GCM + `SharedPreferences` *(unverified live; NO biometric auth)* | `Unsupported` |
| **Rune `Tx::request_user_presence`** | **`Unavailable` (v1)** | **`Unavailable` (v1)** | **`Unavailable` (v1)** | **`Unavailable` (v1)** | Supported (API 26+ `BiometricPrompt`, **no `CryptoObject` binding**) | **`Unavailable` (v1)** |
| **File Picker (Attachments)** | Native `NSOpenPanel` / `NSSavePanel` | Native IFileDialog | XDG Desktop Portal / native | `UIDocumentPickerViewController` (security-scoped URLs) | SAF `ACTION_OPEN_DOCUMENT` via `FileHandle` (path dialogs refused) | `<input type="file">` / File System Access |

### 4.2 Deep Dive: Secure Text Input, Clipboard Hygiene, Capture Exclusion, IME & Accessibility

- **Secure Text Input (`El::secure` / `TextInput::secure`)**: Rune's implementation (`crates/rune-el/src/el/input.rs`, `crates/rune-el/src/edit_stub/text_edit.rs`) is remarkably thorough for a password manager:
  - Calling `.secure()` evicts the `TextEdit` model from internal pools (`InputSpec::evict_model_from_pool`), evicts edit hints, sets `TextSubstitutions::NONE`, disables Apple Writing Tools (`WritingTools::None`) and adaptive glyphs/Genmoji, and zeroes inline buffers plus spare `String` capacity on truncation/drop.
  - **Accessibility safety**: Unit tests (`a11y/tests.rs`) prove secure fields emit **no text runs, selection ranges, or character lengths** to OS accessibility trees—even when the user toggles `.revealed(true)`—preventing screen-reader or malicious accessibility-API snooping.
  - **IME isolation**: Focusing a secure field strictly disables IME composition across macOS, Windows, Linux (`ime_linux_tests.rs`), iOS, and Android, preventing third-party keyboard/IME engines from logging or caching master passwords or secrets in predictive dictionaries.
  - **Inspection safety**: Secure nodes and descendants are automatically redacted from `--tree`, `--inspect-socket`, and static HTML snapshots.
  - **BasePass gap to close**: `TextEdit` holds its backing text inside Rust `String` while mounted. BasePass must still explicitly call `edit.clear()` / overwrite & drop `TextEdit` instances on vault lock, dialog close, and after KDF submission, and avoid copying secrets into long-lived `String` fields without `zeroize::Zeroizing<String>`.
- **Secret Clipboard (`Tx::copy_secret`)**: Implemented in `crates/rune-transfer/src/clipboard/secret.rs` as a formal state machine (`Secret` + `Hold`). It stores only a **keyed hash fingerprint** (`print: u64`) and OS clipboard revision count—not the plaintext secret—while counting down the auto-clear timer (e.g., 30 s default, configurable). When the timer fires (or `Tx::clear_secret_clipboard()` / vault lock runs), it checks whether the clipboard still holds our copy before wiping, so it never destroys something else the user copied in the meantime. Platform secret hints (`ConcealedType` on macOS, `UIPasteboardOptionLocalOnly` + `expirationDate` on iOS, `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory` on Windows, `x-kde-passwordManagerHint` on Linux, `EXTRA_IS_SENSITIVE` on Android) prevent OS clipboard histories and Universal Clipboard / cloud sync from capturing passwords.
- **Capture Exclusion (`App::exclude_from_capture`)**: Works out of the box on macOS (`NSWindowSharingNone`), Windows (`WDA_EXCLUDEFROMCAPTURE`), and Android (`FLAG_SECURE` + `SurfaceView.setSecure(true)` applied before Frame 1). **Gaps**:
  - **iOS**: No Rune API; BasePass's Swift host (`RuneHostView` wrapper) must install a privacy blur/snapshot overlay on `UIApplication.willResignActiveNotification` so the iOS App Switcher never caches an unlocked vault screenshot.
  - **Linux**: Neither X11 nor Wayland provides a portable window-level capture exclusion flag; document this honestly in BasePass Settings ("Prevent screenshots" toggle shown as supported on macOS/Windows/Android, N/A on Linux, app-switcher blur on iOS).

### 4.3 Desktop Shell Features: System Tray, Global Shortcuts, Native Menus, Overlays

Rune's `rune-shell` eliminates the need for external `tray-icon`, `global-hotkey`, `muda`, or `auto-launch` crates on desktop:
- **System Tray / Menu Bar (`rune::tray`)**: Supports macOS `NSStatusItem`, Windows `Shell_NotifyIcon` (with Explorer crash `TaskbarCreated` recovery and `ThemeChanged` detection), and Linux `StatusNotifierItem` + `dbusmenu` (with `TrayEvent::HostChanged` so BasePass can detect when a GNOME desktop lacks an AppIndicator extension and keep a main window visible instead of hiding into a nonexistent tray!).
- **Global Shortcuts (`rune::shortcuts`)**: Supports `App::global_shortcut_named("quick-access", "cmd+shift+space", ...)` for invoking BasePass's Quick Access launcher. Works without macOS Accessibility permission (Carbon `RegisterEventHotKey`), via `RegisterHotKey` on Windows, X11 passive grabs, and Wayland `xdg-desktop-portal` GlobalShortcuts (note: Wayland prompts for consent and requires registering all startup shortcuts together in one `BindShortcuts` batch). Includes `rune_kit::ShortcutRecorder` for user-configurable bindings.
- **Quick Access Floating Launcher (`rune::overlay`)**: Non-activating `NSPanel` (macOS), `WS_EX_NOACTIVATE` topmost tool window (Windows), `wlr-layer-shell` (Wayland), and override-redirect (X11) allow a Spotlight/1Password-Quick-Access-style floating search bar that opens over any app without stealing desktop spaces, lets the user search & copy a password or TOTP, and dismisses cleanly on Escape.
- **Auto-Lock Integration (`App::on_power` + `system_idle_time`)**: Subscribe to `PowerEvent::WillSleep` and `PowerEvent::ScreenLocked` to lock the vault immediately on lid close / sleep / OS lock across macOS, Windows, and Linux; poll `system_idle_time()` on a coarse timer (e.g., every 10 s via `Tx::wake_after`) for idle auto-lock without burning CPU.

### 4.4 Rune Risks, Maturity Gaps & Mitigations

An honest engineering assessment of adopting `anomalyco/rune` (`dev` branch) today:

| Risk / Gap | Severity | Evidence in Upstream Rune | Mitigation for BasePass |
| :--- | :--- | :--- | :--- |
| **Pre-1.0 Moving Target & Pin Coupling** | **High** | `0.0.1` workspace on `dev` branch; all Rune crates must be pinned to the exact same `rev`; APIs evolve rapidly. | Pin a single exact `rev` in BasePass root `Cargo.toml`; isolate all Rune imports inside `basepass-app` and `basepass-theme` so `basepass-core`/`store`/`cli`/`ffi` have **zero** Rune dependency. Run `cargo tree -d` in CI to assert a single `rune` graph. |
| **Compile Time & Dev RAM Footprint** | **High** | Root `Cargo.toml` documents 18–23 GB RAM with full debug info on `rune` test builds; requires `debug = "line-tables-only"`, `[profile.dev.package."*"] debug = false`, `split-debuginfo = "unpacked"`. | Copy Rune's dev/release profile splits into BasePass's root `Cargo.toml` from day 1, disable unused `rune-kit` `studio`/`syntax` features, and keep `basepass-core`/`cli` buildable & testable without compiling `rune`. |
| **`Tx::request_user_presence` & `Credentials::system()` Incomplete** | **High** | `user_presence.rs` returns `Unavailable` on macOS/iOS/Windows/Linux/Web; `credentials.rs` has no App Group or biometric ACL and 4/5 backends are unverified live. | **Do not use either for vault security.** Implement `basepass-platform` directly over Private Base's `BiometricProvider` trait + OS-native biometric keystores (Section 5). |
| **iOS & Android Packaging Friction (No Gradle / Custom Scripts)** | **Medium** | Android uses custom `rune android build` (`kotlinc` + `aapt2` + `d8` without AndroidX/Gradle). However, Android **Credential Manager** (`androidx.credentials`) and **Autofill** services require Jetpack/AndroidX libraries! | **Critical architectural consequence:** For Android, embed `RuneView` (`dev.rune.RuneView`) inside a standard **Gradle/Kotlin Android project** (`platforms/android/`) rather than using Rune's AndroidX-free `rune android build` script. `ANDROID.md` explicitly documents embedded `RuneView` host support (`onDocumentPick`, `onUserPresence`, `handleViewIntent`)—this lets BasePass use Jetpack `androidx.credentials`, `androidx.biometric`, and `AutofillService` alongside Rune's 120 Hz GPU UI! Similarly on iOS, embed `ios/RuneView` (`RuneHostView`) inside a standard **Xcode project** (`platforms/apple/`) so Xcode can bundle and sign the `ASCredentialProviderViewController` App Extension, App Groups, and Keychain Access Groups alongside the main Rune app. |
| **iOS Missing Selection Loupe & Capture Exclusion** | **Low–Med** | `IOS.md` §Follow-up slices notes missing selection magnifying loupe and `UITextInteraction`; no `exclude_from_capture` on iOS. | Add a ~20-line SwiftUI/UIKit `willResignActive` privacy shield over `RuneHostView`; track upstream Rune for selection loupe polish. |
| **Web/WASM Bundle Size & Retired WebGL2** | **Low–Med** | WebGL2 GPU renderer was retired; browsers without WebGPU fall back to `CpuPainter`. | BasePass's primary web presence is the **browser extension** (TypeScript UI + lean `basepass-wasm` crypto/vault core, **not** Rune WASM!) and optional web vault/Send viewer (`link-viewer` in Private Base). Do **not** ship Rune inside the browser extension popup (keeps popup load `< 50 ms` and size `< 1 MB`). |
| **Linux Tray & Global Shortcuts Fragmentation** | **Medium** | GNOME hides SNI tray icons unless AppIndicator extension is installed; Wayland GlobalShortcuts requires portal support (missing on some wlroots compositors). | Check `Tray::host_shown()` on Linux before allowing "minimize to tray on close"; degrade gracefully when GlobalShortcuts returns `Unsupported` or `PermissionDenied`. |

## 5. Platform Integrations Outside Rune (All 5 OSes + Browsers)

Rune covers GPU UI, windowing, accessibility, clipboard, tray, global shortcuts, overlays, and power events. Everything below sits **outside Rune's scope** and is essential for a production password manager on all five OSes.

Crucially, **Private Base already ships core platform traits and reference adapters** in `BaseDatum/privatebase` (`a829525f`):
- `crates/device-keys/src/biometric.rs` (`BiometricProvider` trait, `BiometricAvailability`, `BiometricPlatformKind`)
- `crates/device-keys/src/passkey_factor.rs` (M22 WebAuthn PRF double-ceremony enrolment, sole-factor refusal, periodic recovery self-test)
- `crates/device-keys/src/platform_factor.rs` (iCloud Keychain / Android Block Store restore-only factor)
- `sdks/swift/Sources/PrivateBase/{AppleBiometricProvider.swift, PasskeyAuthenticatorApple.swift}`
- `sdks/kotlin/android/src/main/{kotlin/io/privatebase/AndroidBiometricProvider.kt, java/io/privatebase/PasskeyAuthenticatorAndroid.kt}`
- `sdks/dotnet/src/PrivateBase/WindowsHelloBiometricProvider.cs`
- `sdks/browser/src/{passkey.ts, auth-passkey.ts}`

BasePass should **reuse these Private Base primitives and port only what is needed into Rust for the desktop Rune binaries** (macOS/Windows/Linux) while reusing the Swift and Kotlin providers inside the iOS and Android host shells.

### 5.1 Biometrics (Hardware-Gated Unlock Across All 5 OSes)

> **Security Principle:** Biometric unlock must **cryptographically gate** a 32-byte key-wrapping secret inside the OS hardware keystore (Secure Enclave / StrongBox / TPM)—never merely check a boolean "did Face ID pass?" and read an unprotected file.

| OS | Mechanism | Implementation Path in BasePass | Hardware Binding & Gaps |
| :--- | :--- | :--- | :--- |
| **macOS** | `LocalAuthentication` (`LAContext`) + Keychain (`SecAccessControlCreateWithFlags` with `.biometryCurrentSet` or `.userPresence`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `kSecAttrAccessGroup`) | In desktop Rust (`basepass-platform`): call `Security.framework` + `objc2-local-authentication` (`LAContext` passed via `kSecUseAuthenticationContext`) directly from Rust—or share `AppleBiometricProvider.swift` via a tiny Swift/C shim in the `.app` bundle. **Mandatory:** App must be signed with a Developer ID / Mac App Store certificate and `keychain-access-groups` entitlement for `SecAccessControl` + extension sharing to work. | Secure Enclave backed on Apple Silicon & T2 Macs. **Gap:** Unsigned dev builds cannot use Data Protection Keychain / `kSecAttrAccessGroup`; dev builds need an explicit fallback or ad-hoc dev signing profile. |
| **iOS** | Face ID / Touch ID via `LAContext` + Keychain (`SecAccessControlCreateWithFlags`) | Reuse Private Base's `AppleBiometricProvider.swift` directly inside `platforms/apple/` (extended with `kSecAttrAccessGroup` so the AutoFill extension can also perform Face ID unsealing!). | Secure Enclave backed on all iOS devices. Requires `NSFaceIDUsageDescription` in `Info.plist`. |
| **Windows** | Windows Hello (`KeyCredentialManager` / `UserConsentVerifier`) + DPAPI / TPM (`NCrypt` / `CryptProtectData`) | Pure Rust via `windows` crate (`0.101.x`): check `UserConsentVerifier::CheckAvailabilityAsync()`, verify presence with `UserConsentVerifier::RequestVerificationAsync()`, and seal/unseal the 32-byte wrapping key using Windows Hello `KeyCredentialManager` (TPM-backed RSA/EC key) or `CryptProtectData` + CNG TPM KSP (`MS_PLATFORM_CRYPTO_PROVIDER`) gated by Windows Hello. Reference Private Base's `WindowsHelloBiometricProvider.cs`. | TPM 2.0 backed on Windows 11. **Gap:** `KeyCredentialManager` requires an app identity (MSIX package or sparse MSIX manifest) on some Windows 11 builds; unpackaged `.exe` falls back cleanly to `UserConsentVerifier` + DPAPI-protected key (warn in UI that MSIX enables full TPM-gated Windows Hello & Passkey plugin). |
| **Android** | `BiometricPrompt` (`BIOMETRIC_STRONG`) + `AndroidKeyStore` AES-256-GCM key (`setUserAuthenticationRequired(true)` + `CryptoObject`) | Reuse Private Base's `AndroidBiometricProvider.kt` inside `platforms/android/` (Gradle/Kotlin host wrapping `RuneView`), exposed to Rust via UniFFI callback (`BiometricProvider`). | TEE / StrongBox hardware backed. **Must** bind `BiometricPrompt.CryptoObject(cipher)` rather than Rune's `Tx::request_user_presence` (which has no `CryptoObject`). |
| **Linux** | **No standard hardware-backed biometric keystore** (`fprintd` / Polkit only return boolean auth; `pam_fprintd` cannot unlock GNOME Keyring / KWallet cold!) | **Explicit honest behavior (matching Private Base `BiometricPlatformKind::UnsupportedLinux`):** (1) Master password required for cold unlock (or FIDO2 hardware key via `hmac-secret`/PRF). (2) Optional **session quick-unlock** via Polkit (`org.freedesktop.PolicyKit1` over `zbus`) which triggers `fprintd` / fingerprint on GNOME/KDE **only while the vault key is held locked in RAM or in an already-unlocked Secret Service (`oo7`)**, matching 1Password/Bitwarden Linux UX. | **Hard OS Gap (flagged):** Linux lacks a cross-distro TPM-backed biometric key-release API; fingerprint cold-unlock is cryptographically impossible without weakening key storage. Never fake hardware biometric protection on Linux. |

### 5.2 Keychain / Keystore & Shared Storage (5 OSes)

- **macOS & iOS**: Data Protection Keychain (`kSecUseDataProtectionKeychain = true` on macOS, default on iOS) with a shared **App Group** (`group.io.basepass.vault` for the Private Base encrypted SQLite DB file) and shared **Keychain Access Group** (`<TEAMID>.io.basepass.shared` for the biometric-gated wrapping key and device key). This allows both the main Rune app and the `ASCredentialProviderViewController` extension to open the same local vault without duplicating sync state.
- **Windows**: Windows Credential Manager / CNG TPM KSP + DPAPI (`CRYPTPROTECT_LOCAL_MACHINE` off, user-scoped) in `%LOCALAPPDATA%\BasePass\`. When packaged as MSIX (required for Windows 11 Passkey Plugin), both the main app and the COM passkey plugin share the same MSIX package identity and local app data folder.
- **Android**: `AndroidKeyStore` (StrongBox when available, TEE fallback) + app-private `filesDir` (explicitly excluded from Android Auto Backup via `android:allowBackup="false"` / `data_extraction_rules.xml`, because Keystore keys do not transfer across devices). Since `AutofillService` and `CredentialProviderService` run inside the same Android APK (`applicationId`), they share `filesDir` and `AndroidKeyStore` automatically—just guard concurrent SQLite access with WAL mode + single-process lock.
- **Linux**: `oo7` (pure-Rust Freedesktop Secret Service + Flatpak Portal `org.freedesktop.portal.Secret` file backend) for optional session/device-key storage, with explicit `XDG_DATA_HOME/basepass` (`0700` dir, `0600` files) for the Private Base encrypted SQLite vault. Note: `Private Base` already includes `keyring = "3.6.3"` in its workspace, while `oo7` (`0.6.0`, MIT) additionally handles Flatpak sandboxed portal keyrings cleanly.

### 5.3 WebAuthn PRF Unlock vs. Storing & Serving Passkeys

BasePass has **two distinct passkey roles** that must not be conflated:

1. **Unlocking the BasePass Vault with a Passkey (WebAuthn PRF — RP Client role)**:
   - Private Base's `device-keys::passkey_factor` already implements the cryptographic protocol (M22): double independent PRF ceremony at enrolment, mandatory non-passkey backup factor (master password / recovery phrase), authenticator metadata, and periodic recovery self-test.
   - **Per-OS PRF Support Reality Check**:
     - **macOS 15+ & iOS 18+**: Supported natively via `ASAuthorizationPlatformPublicKeyCredentialProvider` (`PasskeyAuthenticatorApple.swift`). Earlier macOS 14 / iOS 17 report `prf: .notSupported` → degrade cleanly to Face ID/Touch ID + Master Password.
     - **Android 14+ (Credential Manager + Play Services / compatible authenticators)**: Supported via `PasskeyAuthenticatorAndroid.kt` (`androidx.credentials` with `prf` JSON extension), dependent on the underlying authenticator (Google Password Manager, YubiKey NFC/USB).
     - **Windows 10/11**: Native Win32 `webauthn.dll` (`WebAuthNAuthenticatorGetAssertion` with `WEBAUTHN_EXTENSION_IDENTIFIER_HMAC_SECRET` / PRF on Windows 11 24H2+ / external FIDO2 keys). Note: Windows Hello platform authenticator historically lagged on PRF; external FIDO2 `hmac-secret` keys work reliably via `webauthn.dll` (`windows` crate).
     - **Linux**: No system-wide OS WebAuthn UI dialog. Use `authenticator-rs` / `ctap-hid-fido2` (direct USB HID / FIDO2 `hmac-secret` for hardware keys like YubiKey/SoloKey) or delegate web-vault PRF to the browser. **Flagged gap:** Software/platform passkey PRF unlock is unavailable natively on Linux desktop without a FIDO2 hardware token.
     - **Browser / Web**: Supported in Chromium 116+, Safari 18+, Firefox 132+ (authenticator-dependent) via `sdks/browser/src/passkey.ts`.

2. **Storing & Serving End-User Passkeys from the BasePass Vault (CTAP2 / Passkey Authenticator role)**:
   - Use **1Password's open-source `passkey-rs` crates (`passkey-authenticator` `0.6.0`, `passkey-types`, `coset`/`ciborium`)** inside `basepass-core` / `basepass-crypto`! Do NOT hand-roll CBOR/COSE/WebAuthn `authenticatorData` / `clientDataHash` signing.
   - Store passkey private keys (ES256 P-256, Ed25519, RS256), `credential_id`, `rp_id`, `user_handle`, `user_name`, `sign_count`, and backup eligibility flags (`BE=1, BS=1` for synced passkeys) as encrypted vault items in Private Base.
   - Expose passkey registration (`make_credential`) and assertion (`get_assertion`) through `basepass-core` to:
     1. Apple `ASCredentialProviderViewController` (macOS 14+ / iOS 17+)
     2. Android `CredentialProviderService` (API 34+)
     3. Windows 11 Passkey Plugin (`WebAuthNPluginAddAuthenticator`)
     4. Browser Extension (intercepting `navigator.credentials.create/get` via MV3 page-world bridge script, just like 1Password/Bitwarden on Linux & older Windows/macOS browsers)

### 5.4 OS AutoFill & Passkey Credential Providers (All 5 OSes)

#### macOS & iOS: `ASCredentialProviderViewController` (Swift Shell + `basepass-ffi` UniFFI)
- **Why Swift over pure `objc2` for the Extension UI**: While `objc2-authentication-services` can call Apple selectors from Rust, Apple App Extensions require an `.appex` bundle with a `NSExtensionPrincipalClass` subclassing `ASCredentialProviderViewController` (UIKit on iOS, AppKit on macOS), strict lifecycle callbacks, and a **~30–60 MiB iOS memory ceiling** (launching a GPU/Metal Rune runtime inside an iOS AutoFill extension risks instant OOM Jetsam termination!).
- **Recommended Architecture**:
  - Keep a thin (~400–600 LOC) **Swift/SwiftUI** `CredentialProviderExtension` target in `platforms/apple/` shared across iOS and macOS (Xcode multiplatform target).
  - Link `basepass-ffi` (`BasePassFFI.xcframework` generated via **UniFFI 0.31.0**, matching Private Base's `ffi-bindings`!).
  - On vault changes in the main app (or background sync), update `ASCredentialIdentityStore.shared` with `ASPasswordCredentialIdentity`, `ASPasskeyCredentialIdentity` (iOS 17+ / macOS 14+), and `ASOneTimeCodeCredentialIdentity` (iOS 18+ / macOS 15+) so OS QuickType / Safari AutoFill lists BasePass suggestions natively with zero extension launch cost.
  - On user selection: `provideCredentialWithoutUserInteraction` (if unlocked / permitted) or `prepareInterfaceToProvideCredential` (prompts Face ID/Touch ID via `AppleBiometricProvider` → calls `basepass-ffi` to decrypt password/TOTP or generate WebAuthn passkey assertion via `passkey-authenticator` → calls `extensionContext.completeRequest` / `completeAssertionRequest`).
  - Also supports `prepareInterfaceForExtensionConfiguration` and passkey creation (`prepareInterface(forPasskeyRegistration:)` on iOS 17+ / macOS 14+).

#### Android: Dual-Service Architecture (`AutofillService` + API 34+ `CredentialProviderService`)
- **Why Both Services Are Mandatory**:
  - **`AutofillService`** (Android 8.0+ / API 26+): Required for legacy password fields, credit cards, addresses, inline keyboard suggestions (IME integration), and Android < 14 devices. Parses `AssistStructure`, matches package name / web domain (`webDomain` + verified browser package allowlist + Digital Asset Links `.well-known/assetlinks.json`), and returns `FillResponse` datasets.
  - **`CredentialProviderService`** (Android 14+ / API 34+, Jetpack `androidx.credentials`): Required for **passkeys** and modern unified Android Credential Manager bottom sheets (`onBeginGetCredential`, `onBeginCreateCredential`, `onClearCredentialState`).
- **Implementation**: Thin Kotlin services in `platforms/android/` (same Gradle project that embeds `dev.rune.RuneView`) calling `basepass-ffi` via **UniFFI 0.31.0** Kotlin bindings (`libbasepass_ffi.so`). Authentication pending intents launch a minimal translucent Kotlin Activity showing `BiometricPrompt` with `CryptoObject` (no GPU `RuneView` cold start needed during autofill!), then return the decrypted password or `passkey-authenticator`-signed FIDO2 assertion JSON.

#### Windows: Windows 11 Passkey Plugin Manager + Browser Extension
- **Passkeys on Windows 11 (24H2 / 25H2+)**: Microsoft introduced the third-party **Windows WebAuthn Plugin API** (`WebAuthNPluginAddAuthenticator`, COM/WinRT credential manager plugin registered via MSIX `windows.webAuthnPlugin` extension, visible under *Settings → Accounts → Passkeys → Advanced options*).
  - **Implementation**: Implement the COM plugin server in Rust (`basepass-win-plugin` using `windows` crate `0.101.x`) bundled inside the BasePass **MSIX** package. When Windows CredUI invokes the plugin for `MakeCredential` or `GetAssertion`, it verifies Windows Hello user presence, delegates signing to `basepass-core` (`passkey-authenticator`), and returns the CTAP2 response natively across Edge, Chrome, Firefox, and native Win32 apps!
  - **Gap / Fallback (Windows 10 & non-MSIX installs)**: Windows has **no** OS-wide password `AutofillService` equivalent for native Win32 apps (unlike Apple/Android). Password autofill in browsers is handled by the **Browser Extension**; native desktop app filling uses BasePass's **Quick Access Overlay** (`Ctrl+Shift+Space` via Rune `Overlay`) + secret clipboard copy (and optional opt-in synthetic typing).

#### Linux: Honest OS Constraints & Pragmatic Integration
- **Hard OS Gaps (Flagged)**:
  1. Linux has **no OS-level AutoFill Credential Provider** and **no OS-level Passkey Provider API** (unlike macOS/iOS `AuthenticationServices`, Android `CredentialProviderService`, and Windows 11 WebAuthn Plugin).
  2. On Wayland, apps **cannot read active window titles** of other apps, and global synthetic Auto-Type requires `xdg-desktop-portal` `RemoteDesktop` + `GlobalShortcuts` (supported on GNOME & KDE Plasma 6+, patchy on Sway/Hyprland/wlroots).
- **Recommended Linux Strategy**:
  - **Browsers**: Full password, TOTP, and **passkey** autofill via the **BasePass Browser Extension** + `basepass-native-host` (works identically on Wayland and X11!).
  - **Native Apps & Terminals**: Rune **Quick Access Overlay** (`Super/Ctrl+Shift+Space`) + `Tx::copy_secret` (`x-kde-passwordManagerHint`) + CLI (`bp`) + optional Freedesktop **Secret Service** provider mode (optional future work package so apps like `git`, `ssh`, and Electron apps can query BasePass via D-Bus `org.freedesktop.secrets`, similar to KeePassXC).
  - **Packaging**: Ship native `.deb` / `.rpm` / AppImage **first** (so Native Messaging manifests in `~/.config/google-chrome/NativeMessagingHosts/`, `~/.mozilla/native-messaging-hosts/`, etc. work seamlessly without Flatpak/Snap sandbox walls), and document Flatpak/Snap native-messaging portal setup explicitly.

### 5.5 Browser Extension & Native Messaging Host

#### WebExtension Architecture: Rust/WASM Core + Thin TypeScript UI/DOM Shell (Recommended)

| Option | Verdict | Rationale |
| :--- | :--- | :--- |
| **Pure Rune (`wasm32` WebGPU) inside Extension Popup** | **Reject** | Extension popups open/close hundreds of times/day and need `< 50 ms` cold start and `< 1 MiB` load; Rune's GPU/text/layout engine + WebGPU adapter negotiation is overkill for a 360×520 popup and cannot drive injected webpage DOM autofill overlays. |
| **Pure TypeScript Extension (reimplementing crypto/vault)** | **Reject** | Violates "do not reinvent the wheel" and risks crypto/sync/URI-matching divergence from Private Base and `basepass-core`. |
| **Hybrid: Rust/WASM Core (`basepass-wasm`) + Thin TypeScript MV3 Shell** | **Recommended** | Matches 1Password and Bitwarden's proven MV3 architecture. Compiles `basepass-core` + `basepass-crypto` + `passkey-authenticator` + `privatebase-wasm` into a single lean `.wasm` module loaded by the MV3 background Service Worker (and offscreen document where needed). TypeScript (bundled with Vite / WXT, targeting Chrome, Firefox, Edge, Brave, Safari Web Extension) handles only: (a) content-script DOM form detection, Shadow DOM inline autofill dropdown, and `navigator.credentials` passkey interception; (b) crisp lightweight popup HTML/CSS matching `basepass-theme` tokens; (c) `browser.runtime.connectNative` bridge. |

#### Native Messaging Host (`basepass-native-host`) & Desktop App IPC
- **Protocol**: Standard Chrome/Firefox/Edge/Safari WebExtension Native Messaging (`stdin`/`stdout` with 4-byte native-endian `u32` length prefix + JSON payload, max 1 MiB per message).
- **Process Model**: The browser spawns `basepass-native-host` (a tiny, fast-starting Rust binary with zero GUI deps). `basepass-native-host` connects over a secure local IPC channel (`interprocess` crate: Unix domain socket with `0600` perms in `$XDG_RUNTIME_DIR`/`~/Library/Group Containers/...` on Unix/macOS; Named Pipe with user-SID DACL on Windows) to the running `basepass-app` desktop daemon/GUI.
- **Security Hardening**:
  - Verify peer credentials on IPC (`SO_PEERCRED` / `LOCAL_PEERCRED` on Unix/macOS; `GetNamedPipeClientProcessId` + code-signature check on Windows/macOS) and require an authenticated X25519 + ChaCha20-Poly1305 session handshake (paired with a one-time verification code displayed in the desktop app, like Bitwarden/1Password) so a rogue local process cannot impersonate the browser extension!
  - Works in **two modes**: (1) **Paired Mode** (delegates biometric unlock and live vault sync to the desktop app); (2) **Standalone Mode** (when desktop app isn't installed, e.g. Chromebook or locked-down workstation, `basepass-wasm` syncs directly with Private Base using `privatebase-wasm` + IndexedDB/OPFS and unlocks via Master Password or WebAuthn PRF).
- **Safari on macOS & iOS**: Safari Web Extensions wrap the exact same MV3 JS/WASM bundle inside a tiny Xcode `SafariWebExtensionHandler` app extension (sharing the App Group directly—no separate Native Messaging binary required on macOS/iOS Safari!).

---

## 6. Recommended Rust Crates & External Dependencies

All versions and licenses below were verified against crates.io and `/Users/sky/Develop/BaseDatum/privatebase/Cargo.toml` (reuse Private Base's pinned versions wherever overlapping to prevent duplicate crates in `Cargo.lock`).

| Area | Crate | Version | License | Maintenance | Why & Platform Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Sync / Vault DB / Crypto** | `privatebase`, `device-keys`, `sealed-envelope`, `link-core`, `privatebase-wasm` | `0.1.0` (workspace/git) | MIT OR Apache-2.0 | Active (First-party) | Core E2EE SQLite + CRDT sync, Sends/collab share links, `BiometricProvider`, M22 passkey PRF, zeroize, hybrid PQ crypto. |
| **GUI Framework** | `rune`, `rune-kit-core` (`default-features = false`) | `0.0.1` (pinned git `rev`) | MIT | Active (`anomalyco/rune`) | Native 120 Hz GPU UI across macOS/Windows/Linux/iOS/Android/Web with `El::secure`, `Tx::copy_secret`, tray, shortcuts, overlays, a11y. |
| **Passkey Authenticator (CTAP2)** | `passkey-authenticator` + `passkey-types` (`1Password/passkey-rs`) | `0.6.0` | MIT OR Apache-2.0 | Active (1Password) | Production-grade CTAP2/WebAuthn authenticator (`make_credential`, `get_assertion`, CBOR/COSE) used by 1Password; works on all 5 OSes + `wasm32`. ([crates.io](https://crates.io/crates/passkey-authenticator)) |
| **TOTP / HOTP** | `totp-rs` | `6.0.0` | MIT | Active | RFC 6238/4226 TOTP/HOTP + `otpauth://` URI parsing & QR code data; `no_std` + `wasm32` compatible. ([crates.io](https://crates.io/crates/totp-rs)) |
| **URI & Domain Matching** | `url` + `publicsuffix` | `2.5.9` (PB pin) + `2.3.0` | MIT OR Apache-2.0 | Active | Standard URL parsing + Mozilla Public Suffix List for base-domain (eTLD+1) matching across logins & passkey RP IDs; works on all 5 OSes + `wasm32`. ([crates.io](https://crates.io/crates/publicsuffix)) |
| **Password Strength** | `zxcvbn` | `3.1.2` | MIT | Active | Battle-tested Dropbox zxcvbn entropy estimator & crack-time/feedback generator; pure Rust, all targets + `wasm32`. ([crates.io](https://crates.io/crates/zxcvbn)) |
| **Passphrase Wordlist** | `eff-wordlist` (or embedded EFF large diceware list) + `rand` (`0.10.5` PB pin) | `0.10.5` (`rand`) | MIT OR Apache-2.0 | Active | Cryptographically uniform CSPRNG (`getrandom 0.4.4` from PB) for password/passphrase/PIN generation. |
| **CLI Argument Parsing** | `clap` + `clap_complete` | `4.6.10` (PB pin) + `4.6.12` | MIT OR Apache-2.0 | Active | Industry-standard derive CLI parser + bash/zsh/fish/PowerShell completions; matches `privatebase-cli`. ([crates.io](https://crates.io/crates/clap)) |
| **CLI Secure Prompts** | `rpassword` (or `inquire` for rich interactive wizards) | `8.0.0` | Apache-2.0 | Active | Zero-echo terminal password input on macOS, Windows, and Linux TTYs (never reads echo or shell history). ([crates.io](https://crates.io/crates/rpassword)) |
| **CLI Clipboard** | `arboard` | `3.5.0` | MIT OR Apache-2.0 | Active (1Password) | Maintained by 1Password for CLI clipboard copy (`bp get --copy`) without pulling Rune; supports Wayland/X11/macOS/Windows. Pair with OS concealed hints where supported (`clear-after` helper daemon). ([crates.io](https://crates.io/crates/arboard)) |
| **Local IPC (CLI / Native Host ↔ Desktop App)** | `interprocess` | `2.4.11` | MIT OR Apache-2.0 | Active | Cross-platform async Tokio local sockets (Unix domain sockets on macOS/Linux, Named Pipes on Windows). ([crates.io](https://crates.io/crates/interprocess)) |
| **FFI (Mobile & Apple Extensions)** | `uniffi` | `=0.31.0` (PB pin) | MPL-2.0 | Active (Mozilla) | Generates Swift & Kotlin bindings from `basepass-ffi`; exact version match with Private Base `ffi-bindings`. |
| **WASM (Browser Extension)** | `wasm-bindgen`, `wasm-bindgen-futures`, `serde-wasm-bindgen` | `=0.2.130` (PB pin) | MIT OR Apache-2.0 | Active | Exact version match with Private Base `privatebase-wasm`. |
| **Apple Native (macOS Desktop Biometrics & Keychain)** | `objc2-local-authentication` + `security-framework` (or `objc2-security`) | `0.3.2` + `3.7.0` | Zlib/MIT/Apache-2.0 | Active | Typed `LAContext` + `SecAccessControl` + `kSecAttrAccessGroup` on macOS without raw `msg_send!`. ([crates.io](https://crates.io/crates/security-framework)) |
| **Windows Native (Hello, DPAPI, Passkey Plugin)** | `windows` | `0.101.0` | MIT OR Apache-2.0 | Active (Microsoft) | Official Microsoft Win32/WinRT/COM bindings (`UserConsentVerifier`, `KeyCredentialManager`, `CryptProtectData`, `webauthn.dll` plugin APIs). ([crates.io](https://crates.io/crates/windows)) |
| **Linux Native (Keyring, Portal, Polkit)** | `oo7` + `zbus` + `ashpd` | `0.6.0` + `6.x` + `0.14.3` | MIT | Active (GNOME/Bilal) | Pure-Rust Secret Service + Flatpak Portal keyring (`oo7`), D-Bus Polkit/fprintd session auth (`zbus`), XDG desktop portals (`ashpd`). ([crates.io](https://crates.io/crates/oo7)) |
| **OS Directories** | `directories` (or `dirs 7.0.0` PB pin) | `6.0.0` / `7.0.0` | MIT OR Apache-2.0 | Active | Standard XDG / macOS Application Support / Windows AppData paths (`dirs 7.0.0` is already in Private Base). ([crates.io](https://crates.io/crates/directories)) |
| **SSH Agent (Optional Phase 2)** | `ssh-agent-lib` + `ssh-key` | `0.5.x` + `0.6.7` | MIT OR Apache-2.0 | Active (RustCrypto) | Pure-Rust OpenSSH agent protocol + Ed25519/RSA/ECDSA key formats for `bp ssh-agent` & desktop SSH signing prompts. |
| **Memory Hygiene** | `zeroize` + `secrecy` | `1.9.2` (PB pin) + `0.10.3` | MIT OR Apache-2.0 | Active (RustCrypto) | Enforces compile-time secret redaction in `Debug`/`Display` and guaranteed memory wiping on drop. |

## 7. Proposed Cargo Workspace Layout

### 7.1 Crate Graph & Responsibilities

A strict dependency boundary keeps `rune` isolated to the GUI & theme crates so the CLI, FFI extensions, Native Messaging host, and browser WASM core remain tiny, fast to compile, and well within iOS App Extension memory limits (~30–60 MiB).

```text
/Users/sky/Develop/skymoore/basepass/
├── Cargo.toml                     # Workspace root (edition = "2024", resolver = "3", rust-version = "1.94")
├── crates/
│   ├── basepass-core/             # Pure domain model, URI/eTLD+1 matching, TOTP, password/passphrase gen,
│   │                              # zxcvbn, CTAP2 passkey authenticator (passkey-authenticator), import/export
│   │                              # parsers (1Password/Bitwarden/KeePass/CSV). Zero I/O, zero Rune, wasm32-clean.
│   ├── basepass-crypto/           # Vault key hierarchy & item-level encryption helpers layered over
│   │                              # Private Base's `device-keys` & `sealed-envelope`; zeroizing secret wrappers.
│   ├── basepass-store/            # Local-first vault repository over `privatebase` (encrypted SQLite, CRDT sync,
│   │                              # blob attachments, Sends via `share_links`, collaborative Secret Requests,
│   │                              # `secrets_lock` lifecycle, audit log, search index).
│   ├── basepass-platform/         # OS adapters outside Rune: `BiometricProvider` impls (macOS/Windows/Linux),
│   │                              # App-Group/Keychain/DPAPI/oo7 keystores, WebAuthn PRF desktop client,
│   │                              # local IPC server/client (`interprocess`) with X25519 authenticated channel.
│   ├── basepass-ipc/              # Shared typed IPC protocol (serde JSON / length-prefixed framing) between
│   │                              # `basepass-app`, `basepass-cli`, `basepass-native-host`, and `basepass-win-plugin`.
│   ├── basepass-theme/            # Custom `rune-kit-core::Kit` theme crate (modeled on `rune-theme-opencode`):
│   │                              # Private Base Bone/Ink/Carnelian palette, Dark/Light/High-Contrast,
│   │                              # embedded Inter + Space Grotesk + IBM Plex Mono fonts, vector SVG icons.
│   ├── basepass-app/              # Rune GUI app (`bin` on desktop, `staticlib` on iOS, `cdylib` on Android):
│   │                              # 3-pane desktop + responsive MasterDetail/NavigationStack mobile UI,
│   │                              # Quick Access overlay, tray, global shortcuts, power/idle auto-lock, IPC server.
│   ├── basepass-cli/              # `bp` (and `basepass` alias) CLI binary (`clap 4.6`): zero Rune deps.
│   ├── basepass-ffi/              # UniFFI (`0.31.0`) `staticlib`/`cdylib` facade for Swift (iOS/macOS AutoFill
│   │                              # & Safari extensions) and Kotlin (Android AutofillService & CredentialProviderService).
│   ├── basepass-native-host/      # Lightweight WebExtension Native Messaging binary (`stdin`/`stdout` u32-LE JSON)
│   │                              # bridging browser extensions ↔ `basepass-app` over `basepass-ipc`.
│   ├── basepass-wasm/             # `wasm-bindgen` (`=0.2.130`) core for browser extension Service Worker
│   │                              # (links `basepass-core`, `basepass-crypto`, `privatebase-wasm`; zero Rune).
│   └── basepass-win-plugin/       # Windows-only (`cfg(windows)`) MSIX COM server implementing Windows 11
│                                  # `WebAuthNPluginAddAuthenticator` passkey provider over `basepass-ipc`/`store`.
├── platforms/
│   ├── apple/                     # Multiplatform Xcode project (macOS + iOS):
│   │                              # - Main app embedding `RuneHostView` (`ios/RuneView`) on iOS & macOS bundle
│   │                              # - `BasePassCredentialProvider.appex` (`ASCredentialProviderViewController`, Swift)
│   │                              # - `BasePassSafariExtension.appex` (`SafariWebExtensionHandler`)
│   │                              # - Shared App Group + Keychain Access Group entitlements + PrivacyInfo.xcprivacy
│   ├── android/                   # Standard Gradle/Kotlin Android project:
│   │                              # - Main `Activity` embedding `dev.rune.RuneView` (reusing `AndroidBiometricProvider`)
│   │                              # - `BasePassAutofillService` (API 26+)
│   │                              # - `BasePassCredentialProviderService` (API 34+, Jetpack `androidx.credentials`)
│   │                              # - `data_extraction_rules.xml` excluding Keystore/vault from Auto Backup
│   ├── windows/                   # MSIX manifest (`AppxManifest.xml` declaring `windows.webAuthnPlugin` &
│   │                              # Native Messaging host registry keys), installer scripts, code-signing config.
│   └── linux/                     # `.deb` / `.rpm` / AppImage packaging, `.desktop`, Polkit policy XML,
│                                  # Chrome/Firefox/Brave NativeMessagingHosts JSON manifests.
└── extension/                     # Cross-browser MV3 WebExtension (TypeScript + Vite/WXT + `basepass-wasm`):
                                   # Chrome, Edge, Brave, Firefox, Safari Web Extension.
```

#### Workspace Dependency Hygiene Rules
- `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-theme`: `#![forbid(unsafe_code)]`.
- `basepass-store`, `basepass-cli`, `basepass-ffi`, `basepass-native-host`, `basepass-wasm`: **never depend on `rune` or `rune-kit`**.
- `basepass-app`: depends on `rune` (`default-features = false` + explicit lean feature list), `rune-kit-core` (`default-features = false`, `features = ["shell-layout", "menu", "table", "extra-widgets", "swipe-row", "number-pad", "markdown"]`), `basepass-theme`, `basepass-store`, `basepass-platform`, `basepass-ipc`.

### 7.2 Private Base & Rune Pinning / Build Profile Hygiene

1. **Single-Rev Pinning**: Pin every `anomalyco/rune` crate to one exact git `rev` (currently `3b6a2ec52` on `dev`), and every `BaseDatum/privatebase` crate to one exact git `rev` (currently `a829525f` on `main`). Verify in CI with `cargo tree -d` that only one version of `rune`, `uniffi` (`0.31.0`), `wasm-bindgen` (`=0.2.130`), and `rusqlite` (`0.38..0.44`) exists in `Cargo.lock`.
2. **Essential `[profile.dev]` Optimizations (Combining Rune + Private Base)**:
   - From **Rune**: `debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, `codegen-units = 32`, and `[profile.dev.package."*"] debug = false` (prevents 18–23 GB RAM spikes and 800 MiB Android `.so` dev builds).
   - From **Private Base**: `[profile.dev.package]` `opt-level = 2` on crypto crates (`argon2`, `blake3`, `chacha20poly1305`, `ml-kem`, `ml-dsa`, `x-wing`, `curve25519-dalek`, `keccak`, `sha2`, `sha3`, `aes-gcm`, `hpke`, `hkdf`, `hmac`) so Argon2id unlock and Private Base sync handshakes stay fast during local development.
3. **Mobile & Extension Footprint Profile (`[profile.release-small]`)**: Inherit Private Base's `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, preserving `panic = "unwind"` for `basepass-ffi` FFI panic safety (and `panic = "abort"` only for `basepass-wasm`).

### 7.3 Mobile & Extension Packaging (`UniFFI` / Swift / Kotlin)

- **Apple (`platforms/apple/`)**: Build two XCFrameworks: (1) `BasePassApp.xcframework` (from `basepass-app` `staticlib` via Rune's `scripts/ios-lib`, linked **only** by the main app target), and (2) `BasePassFFI.xcframework` (from `basepass-ffi` `staticlib` + `uniffi-bindgen generate --language swift`, linked by the AutoFill & Safari extensions—zero Rune code inside `.appex`!).
- **Android (`platforms/android/`)**: Gradle invokes `cargo-ndk` to produce `libbasepass_app.so` (for `RuneView` main `Activity`) and `libbasepass_ffi.so` (or a single combined `cdylib` exposing both `rune::android_main!` and UniFFI symbols to avoid duplicating `privatebase`/`ring`/`sqlite` bytes in the APK—**recommended optimization: one `libbasepass_android.so` exporting both `RuneView` JNI and `basepass-ffi` UniFFI**, keeping APK size lean while `AutofillService` / `CredentialProviderService` only call UniFFI without instantiating `RuneView`!).

---

## 8. CLI Design (`basepass` / `bp`)

### 8.1 Design Philosophy (Modelled on `op` & `bw`, Built with `clap 4.6`)

The CLI (`bp` primary short binary name, `basepass` symlink/alias) combines the best ergonomics of **1Password CLI (`op`)** and **Bitwarden CLI (`bw`)** while exposing Private Base's unique capabilities (local-first sync, E2EE Sends, and collaborative Secret Requests):

- **Zero-friction desktop integration (`op` style)**: When the BasePass desktop app is running, `bp` connects over `basepass-ipc` and delegates unlock to the desktop app (triggering Touch ID / Windows Hello / Polkit biometric prompt in the app—no typing master passwords repeatedly in terminals!).
- **Standalone / Headless / CI mode (`bw` style)**: When no desktop app is running (SSH server, Docker container, CI runner), `bp` opens the local Private Base encrypted SQLite vault directly using `bp unlock` (issuing a short-lived `BP_SESSION` token stored in memory/env or an agent socket) or a Private Base **Agent Seat / Service Token** (`BP_SERVICE_TOKEN`, scoped read-only to a specific vault).
- **Scriptable & Human-Friendly**: Every command supports `--format table|json|plain` (auto-detecting TTY: human tables on terminal, raw values or JSON when piped). Secrets are **never** printed to `stdout` in listings unless explicitly requested (`--reveal` or `bp item get --field password`), and never accepted via insecure CLI flags in docs (prefer stdin `--password-stdin`, env var, or TTY `rpassword` prompt so secrets never enter `ps` or shell history).
- **Predictable Exit Codes**: `0` success, `1` general error, `2` usage/argument error, `3` vault locked / auth required, `4` item not found, `5` conflict / sync error, `6` biometric/user cancelled.

### 8.2 Session, Unlock & Non-Interactive / CI Workflows

```text
Desktop Mode (default if basepass-app IPC socket exists):
  bp item get "GitHub" --field password   --> IPC to desktop app --> OS Biometric Prompt (if locked) --> value

Headless Local Mode (SSH / terminal without GUI):
  eval "$(bp unlock --raw)"               --> prompts master password via rpassword --> exports BP_SESSION
  bp status                               --> shows unlocked, sync state, device ID, lock timeout
  bp lock                                 --> immediately zeroizes agent session & wipes clipboard

CI / Automation Mode (Private Base Agent Seat / Scoped Service Token):
  BP_SERVICE_TOKEN="bp_svc_..." bp run --env-file .env.bp -- ./deploy.sh
```

### 8.3 Complete Command Surface

Built with `clap` (`derive` + `clap_complete` for bash/zsh/fish/PowerShell):

```text
bp [GLOBAL FLAGS: --vault <name|id>, --format <table|json|plain>, --account <id>, --no-ipc, --quiet]

AUTHENTICATION & SESSION
  bp login [email]                        Sign in via Private Base hosted auth / BYO auth / device invite
  bp logout                               Sign out and optionally purge local vault DB
  bp unlock [--raw | --biometric | --password-stdin]
                                          Unlock vault (delegates to desktop biometrics or prompts master password)
  bp lock                                 Lock vault immediately (local agent + optional desktop lock)
  bp status                               Show auth state, lock state, sync health, active vaults, desktop IPC

VAULTS & FOLDERS
  bp vault list                           List accessible vaults (personal, shared, org)
  bp vault create <name>                  Create a new vault
  bp vault info <vault>                   Show vault metadata, members, sync status

ITEMS (LOGINS, PASSKEYS, NOTES, CARDS, IDENTITIES, SSH KEYS, API KEYS)
  bp item list [--category <login|passkey|note|card|identity|ssh|api>] [--tag <t>] [--favorite] [--url <uri>]
  bp item search <query>                  Fuzzy search items (also matches eTLD+1 domain)
  bp item get <id|title> [--field <name>] [--reveal] [--copy [--clear-after <30s>]] [--totp]
  bp item create --category <cat> --title <t> [--username <u>] [--password-stdin | --generate] [--url <uri>] [--totp-uri <uri>] [--field k=v]...
  bp item edit <id|title> [--title <t>] [--password-stdin | --generate] [--add-url <uri>] [--field k=v]...
  bp item delete <id|title> [--permanent] Move to trash (or purge permanently)
  bp item restore <id|title>              Restore item from trash
  bp item history <id|title>              Show password/field change history

TOTP & PASSKEYS
  bp totp <id|title> [--copy] [--watch]   Print current TOTP code (and seconds remaining; --watch ticks live)
  bp passkey list [--rp <domain>]         List stored passkeys in vault
  bp passkey info <id>                    Show passkey RP ID, user handle, creation date, sign count

PASSWORD & PASSPHRASE GENERATOR
  bp generate [password|passphrase|pin]   Generate cryptographically secure credentials
    --length <n> --no-symbols --no-numbers --ambiguous (password)
    --words <n> --separator <-> --capitalize --include-number (passphrase)
    --copy --check-strength               Optionally copy with auto-clear & show zxcvbn score

ATTACHMENTS (PRIVATE BASE BLOB CHUNKS)
  bp attachment list <item>               List encrypted file attachments on an item
  bp attachment add <item> <file>         Encrypt & attach file via Private Base blob chunks
  bp attachment get <item> <file> [-o <path>]
  bp attachment delete <item> <file>

SENDS & SECRET REQUESTS (PRIVATE BASE SHARE LINKS & COLLAB LINKS)
  bp send create [--text <t> | --file <f> | --item <id>] [--expires <24h>] [--max-views <1>] [--password-stdin]
                                          Create an E2EE one-way Send link via Private Base `share_links`
  bp send list                            List active & expired Sends with view counts
  bp send revoke <send-id>                Revoke a Send link immediately
  bp request create --title <t> --fields <name:secret,name:text,...> [--expires <48h>] [--max-submissions <1>]
                                          Create a collaborative Secret Request link (recipient fills secrets;
                                          sealed so ONLY the requester can decrypt!)
  bp request list                         List pending & fulfilled Secret Requests
  bp request collect <req-id> [--into-vault <v>]
                                          Decrypt submitted secrets and save directly as a vault item
  bp request revoke <req-id>              Revoke a Secret Request link

SECRET REFERENCES & DEVELOPER WORKFLOWS (`op`-style)
  bp read "bp://<vault>/<item>/<field>"   Resolve a single secret reference URI
  bp inject [-i <template>] [-o <out>]    Render templates replacing `{{ bp://... }}` placeholders
  bp run [--env-file <.env>] [--no-masking] -- <command> [args...]
                                          Inject `bp://` env vars into child process; masks secrets in stdout/stderr
  bp ssh-agent [start|status|list]        Run local OpenSSH agent backed by vault SSH keys (with approval prompt)

SYNC, DEVICES, AUDIT & MIGRATION
  bp sync [--wait]                        Trigger immediate Private Base P2P / relay sync
  bp device list                          List enrolled Private Base devices & pairing status
  bp device pair                          Print QR code / invite token for LAN or remote device pairing
  bp health [--compromised]               Vault health report (weak via zxcvbn, reused, missing 2FA, k-anonymity HIBP)
  bp import --from <1password|bitwarden|keepass|chrome|csv> <file>
  bp export --format <basepass-json|encrypted-json|csv> [-o <file>]
  bp completions <bash|zsh|fish|powershell>
```

### 8.4 Security Rules for the CLI
- **Never write secrets to disk in plaintext** during `bp run` (pass strictly via child process environment variables, zeroing buffers after `Command::spawn`).
- **Clipboard clearing from CLI**: Because a CLI process exits immediately after `arboard::Clipboard::set_text()`, `bp ... --copy` should either delegate the copy to the running desktop app over `basepass-ipc` (which uses Rune's `Tx::copy_secret` with OS concealed flags + auto-clear timer) OR spawn a detached lightweight `--clipboard-clear-daemon <secs> <hash>` child process (matching Bitwarden/1Password/pass behavior on headless systems).

---

## 9. Open Questions for the Owner

1. **Apple & Windows Code Signing / Store Distribution from Day 1**: macOS/iOS `ASCredentialProviderViewController` + Data Protection Keychain (`kSecAttrAccessGroup`) require an Apple Developer Team ID and provisioning profiles; Windows 11's native Passkey Plugin (`WebAuthNPluginAddAuthenticator`) requires an **MSIX** signed package. Should we provision Apple Developer Team ID, Windows EV/Azure Trusted Signing, and Google Play signing early so platform extensions can be tested on real devices during Phase 1?
2. **Android Gradle Host vs. Rune's AndroidX-free CLI**: Confirm we adopt the embedded `dev.rune.RuneView` inside a standard **Gradle/Kotlin** project (`platforms/android/`) rather than `rune android build`, since Android 14+ `CredentialProviderService` (`androidx.credentials`) and `BiometricPrompt` CryptoObject depend on Jetpack/AndroidX.
3. **Browser Extension Target Browsers & Standalone Mode**: Should v1 of the browser extension ship in **both** Paired Mode (desktop IPC + biometric unlock) and Standalone Mode (`privatebase-wasm` direct sync for Chromebooks/locked-down workstations), or Paired Mode first?
4. **Linux Biometric & Secret Service Scope**: Given Linux has no hardware-backed biometric cold-unlock, should v1 include (a) Polkit/`fprintd` **session quick-unlock** after initial master-password unlock, and (b) optional **Freedesktop Secret Service provider** mode (`org.freedesktop.secrets`) so `git`/Electron apps can use BasePass as their system keyring?
5. **CLI Binary Name & SSH Agent Priority**: Confirm preferred binary name (`bp` with `basepass` alias vs. `basepass` only) and whether `bp ssh-agent` is a v1 launch feature or Phase 2.
6. **iOS / macOS Extension Hosting Scope for WebAuthn Passkeys**: Confirm minimum OS baselines—specifically **iOS 17+ / macOS 14+** for storing/serving passkeys (`ASPasskeyCredentialIdentity`) and **iOS 18+ / macOS 15+** for WebAuthn PRF vault unlock (gracefully falling back to Face ID/Touch ID + Master Password on older OSes).

---

## 10. Proposed Implementation Work Packages (GUI, CLI & Platforms)

| ID | Work Package | Scope (One-Line) | Dependencies |
| :--- | :--- | :--- | :--- |
| **WP-01** | **Cargo Workspace & Build Hygiene** | Scaffold root workspace (`edition = 2024`, pinned `rune` + `privatebase` revs, dev/release-small profiles, `basepass-ipc` crate, CI `cargo tree -d` guard). | Vault schema & Private Base integration decisions (Reports 01–02) |
| **WP-02** | **`basepass-theme` Crate** | Build custom `rune-kit-core::Kit` theme using Private Base Ink/Bone/Carnelian tokens, Dark/Light/High-Contrast modes, bundled fonts (Inter, Space Grotesk, IBM Plex Mono), and flat SVG icons. | WP-01 |
| **WP-03** | **Desktop Rune Shell & Vault UI (`basepass-app`)** | Implement locked/unlocked state machine, 3-pane `SplitView` (`Sidebar` + `virtual_rows` list + detail/editor), `TextInput::secure`, TOTP `ProgressCircle`, password generator, attachments, Sends & Secret Requests views. | WP-01, WP-02, Core/Store crates |
| **WP-04** | **Desktop Security & Shell Integration** | Wire `Tx::copy_secret` + toast countdown, `App::exclude_from_capture`, `App::on_power` + `system_idle_time` auto-lock, `Tray` (with Linux `host_shown` guard), `GlobalShortcuts`, Quick Access `Overlay`, and `basepass-ipc` server. | WP-03 |
| **WP-05** | **Cross-Platform Biometrics & Keystores (`basepass-platform`)** | Implement Private Base `BiometricProvider` + OS keystores across all 5 OSes: macOS (`LAContext` + Keychain Access Group), Windows (`windows` Hello + DPAPI/TPM), Linux (`oo7` + Polkit/fprintd session quick-unlock), and FFI hooks for iOS/Android. | WP-01, Private Base `device-keys` |
| **WP-06** | **CLI (`basepass-cli` / `bp`)** | Build full `clap 4.6` CLI (`login/unlock/lock`, `item`, `totp`, `passkey`, `generate`, `attachment`, `send`, `request`, `read/inject/run`, `sync/health/import/export`, completions) with desktop IPC unlock + standalone mode. | WP-01, WP-05, Core/Store crates |
| **WP-07** | **Responsive Mobile UI (`basepass-app` Mobile Mode)** | Add `< 600 pt` `NavigationStack`, `MasterDetail`, `SwipeRow`, bottom `Sheet`, `NumberPad` PIN entry, `Cx::safe_area()` / `keyboard_inset()` handling, and headless Rune scene snapshot tests for phone/tablet viewports. | WP-03 |
| **WP-08** | **UniFFI Bridge (`basepass-ffi`)** | Expose lean, Rune-free UniFFI (`0.31.0`) facade for vault query/URI matching, credential decryption, TOTP generation, and CTAP2 passkey signing (`passkey-authenticator`) with Swift & Kotlin bindings. | WP-01, Core/Store crates |
| **WP-09** | **Apple Host & Extensions (`platforms/apple/`)** | Create multiplatform macOS + iOS Xcode project embedding `RuneHostView` (+ iOS `willResignActive` privacy shield), reusing `AppleBiometricProvider`/`ApplePasskeyAuthenticator`, plus Swift `ASCredentialProviderViewController` (passwords, TOTP, passkeys) with App Groups. | WP-07, WP-08 |
| **WP-10** | **Android Host & Services (`platforms/android/`)** | Create Gradle/Kotlin Android project embedding `dev.rune.RuneView`, reusing `AndroidBiometricProvider`/`PasskeyAuthenticatorAndroid`, plus `AutofillService` (API 26+) and Jetpack `CredentialProviderService` (API 34+ passkeys & passwords). | WP-07, WP-08 |
| **WP-11** | **Windows 11 Passkey Plugin & MSIX (`basepass-win-plugin`)** | Implement Rust COM `WebAuthNPluginAddAuthenticator` passkey provider + MSIX packaging (`AppxManifest.xml`) bridging Windows CredUI + Windows Hello to `basepass-core`. | WP-04, WP-05, Core/Store crates |
| **WP-12** | **Browser Extension & Native Messaging Host** | Build `basepass-wasm` (Core + `privatebase-wasm`), `basepass-native-host` (authenticated IPC bridge), and MV3 TypeScript extension (Chrome/Firefox/Edge/Brave/Safari) with DOM autofill + `navigator.credentials` passkey interception. | WP-04, WP-08 (Safari), Core/Store crates |
| **WP-13** | **Optional Phase 2: SSH Agent & Linux Secret Service** | Add `bp ssh-agent` (`ssh-agent-lib`) with desktop biometric approval prompts and opt-in Linux `org.freedesktop.secrets` D-Bus provider mode. | WP-04, WP-06 |

---

## 11. References & Primary Sources

- **Private Base Engine & Docs**: [github.com/BaseDatum/privatebase](https://github.com/BaseDatum/privatebase) (`a829525f`), [privatebase.io](https://privatebase.io), [docs.privatebase.io](https://docs.privatebase.io)
- **Rune UI Framework**: [github.com/anomalyco/rune](https://github.com/anomalyco/rune) (`dev` @ `3b6a2ec52` — `ARCHITECTURE.md`, `IOS.md`, `ANDROID.md`, `WEB.md`, `crates/rune-kit-core`, `crates/rune-shell`, `crates/rune-transfer`, `themes/opencode`)
- **Apple AutoFill & Passkey Provider**: [Apple Developer — `ASCredentialProviderViewController`](https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller) & [`ASPasskeyCredentialIdentity`](https://developer.apple.com/documentation/authenticationservices/aspasskeycredentialidentity)
- **Android Credential Manager & Autofill**: [Android Developers — Integrate Credential Manager as a Credential Provider (`CredentialProviderService`, API 34+)](https://developer.android.com/identity/sign-in/credential-provider) & [`AutofillService`](https://developer.android.com/identity/autofill/autofill-services)
- **Windows 11 Passkey Plugin API**: [Microsoft Learn — Third-party Passkey Manager Plugin Integration (`WebAuthNPluginAddAuthenticator`)](https://learn.microsoft.com/en-us/windows/uwp/security/web-authentication-broker) & [Windows Passkey Manager Plugin Overview](https://blogs.windows.com/windows-insider/)
- **Key Rust Crates**: [`passkey-authenticator`](https://crates.io/crates/passkey-authenticator), [`totp-rs`](https://crates.io/crates/totp-rs), [`publicsuffix`](https://crates.io/crates/publicsuffix), [`zxcvbn`](https://crates.io/crates/zxcvbn), [`clap`](https://crates.io/crates/clap), [`interprocess`](https://crates.io/crates/interprocess), [`arboard`](https://crates.io/crates/arboard), [`rpassword`](https://crates.io/crates/rpassword), [`oo7`](https://crates.io/crates/oo7), [`ashpd`](https://crates.io/crates/ashpd), [`zbus`](https://crates.io/crates/zbus), [`windows`](https://crates.io/crates/windows), [`security-framework`](https://crates.io/crates/security-framework), [`objc2-local-authentication`](https://crates.io/crates/objc2-local-authentication)

