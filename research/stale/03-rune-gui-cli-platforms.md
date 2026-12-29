# BasePass Research: GUI (Rune), CLI, and Platform Architecture

> **Status:** Draft in progress (building section by section)  
> **Scope:** Rune GUI framework & component mapping, custom theming, security-critical UI primitives, platform integrations outside Rune (Apple/Android/Windows/Browser/Biometrics), Cargo workspace layout, CLI command surface, Rune risks/gaps, open questions, and implementation work packages.

---

## 1. Executive Summary & Architectural Stance

*(To be filled after completing technical sections.)*

---

## 2. Rune Framework Evaluation & `rune-kit` Component Mapping

BasePass's GUI targets `anomalyco/rune` (`dev` branch), a first-party Rust GPU UI framework (`rune-gpu`, `rune-window`, `rune-layout`, `rune-text`, `rune-a11y`, `rune-transfer`, `rune-shell`, `rune-kit`) with zero vendored forks, 120 Hz zero-work-at-rest idle discipline, analytic springs, first-party GPU backends (Metal, DX12, Vulkan, WebGPU, CPU fallback), and native accessibility bridges.

A direct source audit of Rune reveals an unusually strong fit for a password manager: **many security-sensitive primitives that ordinarily require years of custom platform glue already exist first-class in Rune**—specifically `SecretInput` / `El::secure()` / `El::revealed()`, macOS `EnableSecureEventInput`, `Tx::copy_secret` with OS clipboard-history exclusion markers and automatic wipe, `App::exclude_from_capture`, `PowerEvent` sleep/lock/idle hooks, native trays, global shortcuts, and masked accessibility roles. At the same time, Rune is pre-1.0 (`0.0.1` workspace version, git-pinned `dev` branch) and leaves key password-manager OS integrations (biometrics on non-Android, OS AutoFill/Passkey providers, browser extensions) outside its scope.

### 2.1 `rune-kit` Component Mapping for BasePass

BasePass's desktop UI is a classic 3-pane vault workspace (Vault/Category Sidebar → Virtualized Item List → Item Detail/Edit Inspector) that collapses responsively into a navigation stack on narrow/mobile viewports, paired with a global quick-access launcher overlay and modal flows for Send/Request links, password generation, and unlock. Almost every surface maps directly onto `rune-kit` (`crates/rune-kit-core`):

| BasePass UI Surface | Rune / `rune-kit` Component(s) | Feature Flag | Notes & BasePass-Specific Wiring |
| :--- | :--- | :--- | :--- |
| **3-Pane Desktop Shell** | `SplitView` (`.sidebar(...)`, `.inspector(...)`, `.toolbar(...)`, `.sidebar_toggle(...)`), `SplitPane`, `WindowTitlebar` | `shell-layout` | Directly supports resizable sidebar + main list + detail inspector; honors `Cx::chrome_insets()` (macOS traffic lights / Windows caption buttons). Attach `.window_drag()` only to empty spacer elements—never the whole header row. |
| **Mobile / Narrow Navigation** | `MasterDetail`, `NavigationStack`, `Page`, `Drawer`, `Sheet` | `shell-layout`, `extra-widgets` | `MasterDetail` + `NavigationStack` give swipe-back mobile transitions; `Sheet` provides bottom detents on iOS/Android and modal/popover presentation on desktop. Pad roots with `Cx::safe_area()` and `bottom.max(cx.keyboard_inset())`. |
| **Vault / Category / Tag Sidebar** | `Sidebar`, `SidebarHeader`, `SidebarSection`, `SidebarRow`, `Tree` | `shell-layout` (Tree in core) | Supports collapsible vault/folder trees, badge counts (`Badge`), and keyboard roving focus. |
| **Vault Item List (1k–50k items)** | `El::virtual_rows` + `List` / `ListRow` / `SwipeRow` (mobile) | core + `swipe-row` | Use `El::virtual_rows` so large vaults stay O(viewport) in layout/paint. Always supply unique scoped `.key("vault-item/{id}")` and `.min_h(0.0)` on every ancestor flex column above `.scroll(..)`. |
| **Standard Inputs & Forms** | `TextInput`, `TextArea`, `Field`, `Select`, `Combobox`, `Checkbox`, `Switch`, `RadioGroup`, `Slider`, `NumberField`, `DateField`, `DateTimeField` | core | `Field` wraps labels, validation errors, and help copy. Use `Slider` + `Switch` + `SegmentedControl` for the password/passphrase generator. Use `Combobox` for tag assignment and vault/collection filtering. |
| **Password / Secret Inputs** | `rune::secret_input(&SecretInput, style).on_secret_edit(...)` wrapped in BasePass `Kit`-styled shell (or `TextInput::new(&TextEdit).secure().revealed(bool)`) | core | **Important gap found in audit:** `rune_kit::TextInput` currently binds `&TextEdit` (not `&SecretInput`). BasePass should build a thin `SecretField` component styled with `Kit` tokens over `rune::secret_input` + `SecretInput` (non-`Clone`, capacity-zeroizing, redacted `Debug`, explicit `SecretVisibility` eye toggle using `Kit.glyph.eye` / `eye_off`). |
| **Read-Only Secret Display** | `text(..).secure().revealed(bool).wrap_anywhere()` + `CopyButton` | core + `extra-widgets` | Multi-line secure labels (SSH keys, recovery keys, PEM certs) use `MULTILINE_SECURE_MASK` (fixed width/1 line) when hidden so length and line count never leak, and snap height/scroll immediately on re-conceal. |
| **Dialogs & Destructive Confirmations** | `Dialog`, `scrim` / `scrim_tx` | core | Modal focus trap, Escape dismissal, and `.focus_return(trigger)`. Used for vault unlock, Send link creation, Request link creation, item deletion, and emergency kit export. |
| **Notifications & Clipboard Countdowns** | `Toast`, `ToastRegion`, `ToastStack` | core | Drive clipboard-clear countdowns off `SecretCopy::state()` (`Holding` → `Cleared` / `Replaced` / `Failed`) without polling every frame; wake only on transitions or 1 Hz countdown ticks via `Tx::wake_after_key`. |
| **Menus, Context Menus & Native Menu Bar** | `Menu`, `context_menu`, `Menubar`, `native_menu_bar`, `Popover`, `Tooltip`, `HoverCard` | `menu` (and core) | `native_menu_bar` drives AppKit `NSMenu` on macOS, Win32 `HMENU` on Windows, and D-Bus menu / in-window fallback on Linux/Web. All overlays mount into `&mut layer` via `rune_kit::root(body, layer)` with `PopupBackdrop::frosted(...)` so menus never look see-through over dense credential text. |
| **Vault Audit / Watchtower / Breach Table** | `Table` (`TableColumn`, `TableState`, `SortDir`), `EditableGrid` | `table` | Virtualized sortable/resizable columns for Security Dashboard (weak/reused/breached passwords, expiring passkeys/cards, active Sends & Requests, audit log). |
| **Command Palette / Quick Access** | `PopupList` / `Combobox` + `FindBar` + `Keybind` | core + `extra-widgets` | Powers both in-app `Cmd/Ctrl+K` jump-to-item and the global Quick Access floating window triggered by global shortcut. |
| **TOTP Countdown & Strength Meter** | `Progress`, `ProgressCircle`, `RollingText` | core | `ProgressCircle` renders the 30-second TOTP ring; `RollingText` (with `El::pixel_snap_offset(false)` handled internally) animates code rotation; `Progress` + `Badge` render zxcvbn entropy strength. |
| **Secure Notes** | `Markdown` (with `default-features = false` on `rune-kit` + `features = ["markdown"]`), `TextArea` (`.return_inserts_newline(true)`) | `markdown` | Native GPU-rendered Markdown preview for Secure Notes without pulling in `mermaid`, `math` (`wasmi`), or 190 syntax grammars unless explicitly desired. |
| **Settings & Shortcut Config** | `ShortcutRecorder`, `TabStrip`, `Accordion`, `Callout`, `Card`, `DescriptionList`, `Divider` | core + `extra-widgets` | `ShortcutRecorder` lets users customize the global Quick Access and Auto-Type/Lock hotkeys with built-in conflict/rejection reporting. |
| **QR Codes (TOTP Import / Link Sharing)** | `rune::canvas(Shape)` or `ImageCache::rgba` fed from `qrcode` crate | core | Render crisp vector QR codes directly via `Shape` rects (zero bitmap blur at any HiDPI scale) for Send links, Request links, and TOTP provisioning URIs. |

### 2.2 Feature Flags & Lean Binary Strategy

Both `rune` and `rune-kit` enable heavy authoring/media/devtools defaults (`default = ["syntax", "studio"]` in `rune-kit`; `media`, `pdf-preview`, `devtools`, `hunspell`, `mermaid`, `code-editor`, etc. in `rune`). For a security-critical password manager where attack surface, binary size, and cold-start latency matter:

- **`rune-kit`**: Set `default-features = false` and opt in **strictly** to `["shell-layout", "menu", "table", "extra-widgets", "markdown"]` (add `"swipe-row"` on mobile). Omit `studio`, `syntax` (190 lexers), `code-editor`, `node-graph`, `timeline`, `media-viewer`, `ansi-log`, `mermaid`, `math` (avoids embedding `wasmi`), and `chart`.
- **`rune`**: Set `default-features = false` and opt in to the exact runtime slice needed: `full-runtime`, `a11y-tree`, `accessibility`, `text-full`, `text-edit`, `text-selection`, `virtual-list`, `css-grid`, `icons`, `svg`, `svg-raster`, `png`, `ico`, `jpeg`, `webp` (for site favicons and attachment previews), `retained-paint`, `partial-damage`, `cpu-boot`, `desktop-shell` (desktop only), `native-file-dialog` (desktop only), `dbus`, `x11`, `wayland-csd-frame`, `wayland-csd-title` (Linux), `macos-standard-menus` (macOS), `metal-backend` (Apple), `wgsl-compiler` / `metal-wgsl-compiler`, `uber-shaders`, and `json` (for theme JSON).
  - **Explicitly disable in release builds:** `devtools`, `tooling`, `hot`, `media`, `pdf-preview`, `hunspell`/`spellcheck` (avoid sending typed vault data to OS spellcheckers), `apple-private-apis`, `macos-background-cursor`, and `macos-backdrop` (keeps macOS/iOS builds 100% App Store clean).
  - **Dev/CI only:** Enable `devtools` / `tooling` via a Cargo feature (`basepass-app/dev-tools`) so headless `--scene` / `--tree` / `--snap` visual regression tests and `rune dev` hot-patching work in development without shipping any inspection socket or CLI parser in release binaries (saves ~3.5 MB and removes attack surface).

### 2.3 Custom Theme Crate (`basepass-theme`)

Modelled directly on `themes/opencode` (`rune-theme-opencode`, `#![forbid(unsafe_code)]`), BasePass should ship its own standalone workspace crate **`basepass-theme`** that depends only on `rune` (with `json`, `text-full`), `rune-json`, and `rune-kit-core`—zero app logic and zero Private Base engine deps.

**Structure of `crates/basepass-theme/`:**
- `assets/theme.json`: Authoritative design tokens for Light and Dark modes (plus optional High-Contrast variant), anchored in the Private Base brand palette (Ink `#1a1612`, Bone `#e8dcc8`, Dark Ink `#12100e`, Carnelian Deep `#8f2f1f`, Carnelian Bright `#e06f5c`) extended with BasePass's 12-step neutral and semantic status ramps (`success`, `warning`, `danger`, `info` for password strength, TOTP urgency, breach alerts, and link states) and elevation shadow strings.
- `assets/fonts/`: Bundled `Space Grotesk` (display/wordmark), `Inter` variable font (UI copy), and `IBM Plex Mono` (or `JetBrains Mono` with slashed zero + distinct `1`/`l`/`I`/`0`/`O` glyphs—**critical** for reading generated passwords, recovery keys, and TOTP codes without character ambiguity). Exported via `pub const FONTS: &[&[u8]]` and `pub const FAMILIES: (&str, &str)` for `AppSpec::fonts` / `AppSpec::families`.
- `src/icons.rs`: Static vector `rune::Icon` catalog (flat SVG `<path>` bodies, no `<g>` or `transform`—matching `rune-theme-opencode`'s invariant so icons tint cleanly and render on Web without system symbol fonts) covering vault categories (Login, Passkey, Card, Identity, Secure Note, SSH Key, API Key, Attachment, Send, Request) and actions (Lock, Unlock, Eye, EyeOff, Copy, Dice/Generate, Shield, QR, Key, Biometric).
- `src/lib.rs`:
  - `pub fn theme(dark: bool) -> &'static Theme` backed by `OnceLock<Theme>` calling `Theme::from_json(THEME, dark)`.
  - `pub fn kit(dark: bool) -> &'static Kit` cached in a `[[OnceLock<Kit>; 2]; 2]` matrix indexed by `(dark, rune::theme::blends_srgb())`, mapping BasePass tokens into `rune_kit_core::{Palette, Elevation, Glyphs, Type, Radius, Motion, Metrics, TextRoles, KitExtensions}`.
  - Set `Kit.glyph` with BasePass's custom `lock`, `eye`, `eye_off`, `copy`, `search`, `clear`, `close` icons.
  - Set `Kit.invalid_text = true`, `Kit.metrics` tuned for dense credential rows and ≥44 pt touch targets on mobile (`Cx::touch_controls()`), and `KitExtensions` for BasePass-specific semantic colors (e.g., `totp_urgent`, `password_char_digit`, `password_char_symbol`, `send_badge`, `request_badge` for syntax-colored password display).
  - Unit tests mirroring `rune-theme-opencode`: verify both dark/light appearances resolve, WCAG contrast via `rune_kit_core::legible` / `TextShortfall`, sRGB vs linear blend equivalence, and flat-SVG icon invariants.

### 2.4 Platform Targets Matrix (macOS, Windows, Linux, iOS, Android, Web/WASM)

| Platform | Rune Window / Render Stack | Rune Packaging / Host | Native Capabilities Included in Rune | Capabilities BasePass Must Add Outside Rune |
| :--- | :--- | :--- | :--- | :--- |
| **macOS** (Apple Silicon + Intel) | `rune-window` (AppKit) + Metal (`PoseOnly` / `ThreadedPresenter`) | `rune bundle` (`.app` / `.dmg`) | Native `NSMenu` bar, `NSStatusItem` tray, Carbon `RegisterEventHotKey` (no Accessibility permission needed!), `EnableSecureEventInput`, `NSWindowSharingNone`, `NSPasteboard` concealed markers, `NSAccessibility`, `PowerEvent` sleep/lock, `Credentials::system()` (Keychain), `NSOpenPanel`/`NSSavePanel` | Touch ID / `LAContext` + Secure Enclave key unwrapping (`SecAccessControl`), AutoFill & Passkey Credential Provider app extension (`ASCredentialProviderViewController` + App Groups), Safari Web Extension host, Native Messaging Host for Chrome/Firefox/Brave/Arc |
| **Windows** (10/11 x64 + ARM64) | `rune-window` (Win32) + DX12 / Vulkan + CPU-boot | `rune bundle` (MSIX / installer) | Win32 `HMENU`, `Shell_NotifyIcon` tray (auto-re-registers on `TaskbarCreated`, dark/light taskbar tracking), `RegisterHotKey` (+ `WH_KEYBOARD_LL` only for hold-release), `WDA_EXCLUDEFROMCAPTURE`, clipboard `ExcludeClipboardContentFromMonitorProcessing` + `CanIncludeInClipboardHistory`, UI Automation a11y, `Credentials::system()`, `IFileDialog` | Windows Hello (`UserConsentVerifier` / `KeyCredentialManager`), Windows 11 24H2+ Passkey Plugin Authenticator (`IPluginAuthenticator` COM server + `WebAuthNPluginAddAuthenticator`), Native Messaging Host + Registry registration |
| **Linux** (Wayland + X11, x64 + ARM64) | `rune-window` (Wayland/X11) + Vulkan + CPU-boot | `rune bundle` (AppImage / `.deb` / Flatpak) | `StatusNotifierItem` + `com.canonical.dbusmenu` tray, `org.freedesktop.portal.GlobalShortcuts` (Wayland) / `XGrabKey` (X11), `x-kde-passwordManagerHint` Wayland clipboard marker, AT-SPI2 a11y (with `AtspiRole::PasswordText` masking), XDG file portal, `Credentials::system()` (Secret Service D-Bus), `system_idle_time()` via Mutter/ScreenSaver D-Bus, `ext_session_lock_v1` | Capture exclusion (Wayland/X11 have no universal `WDA_EXCLUDEFROMCAPTURE` equivalent—Rune ignores `exclude_from_capture` on Linux), Polkit / `fprintd` biometric unlock, Native Messaging Host manifests (including Flatpak portal/spawn caveats), optional Secret Service provider mode |
| **iOS / iPadOS** (15.0+) | `RuneView` (`UIView` + `CAMetalLayer` + `CADisplayLink` 120 Hz ProMotion) | `scripts/ios-app` or Swift package `ios/RuneView` (`RuneView.xcframework`) | Full touch/trackpad/hardware keyboard, `UITextInput` (auto-disables Writing Tools & Genmoji on `.secure()`), `UIPasteboard` (`LocalOnly` + expiry), `UIAccessibilityElement` (VoiceOver), `UIDocumentPickerViewController`, `UIFeedbackGenerator` haptics, URL schemes / Universal Links | Face ID / Touch ID (`LAContext` / `SecAccessControl` — Rune `request_user_presence` returns `Unavailable` on iOS in v1), `ASCredentialProviderViewController` app extension (AutoFill + Passkeys), `UITextField` / secure-snapshot app-switcher blur overlay (Rune ignores `exclude_from_capture` on iOS; BasePass must blank/blur on `App::on_visibility(false)` or `sceneWillResignActive`) |
| **Android** (API 26+, arm64-v8a / armeabi-v7a / x86_64) | `RuneActivity` + `RuneView` (`SurfaceView` + `Choreographer` + Vulkan/GLES `ANativeWindow`) | `rune android build` (APK/AAB; AndroidX-free or Gradle host) | `BiometricPrompt` / `KeyguardManager` (`Tx::request_user_presence` works out of the box!), `FLAG_SECURE` + `SurfaceView.setSecure(true)`, `ClipDescription.EXTRA_IS_SENSITIVE`, TalkBack `AccessibilityNodeProvider` (`setPassword`), `AndroidKeyStore` AES-256-GCM credentials, SAF document pickers, `ACTION_VIEW`/`ACTION_SEND` intents | `BiometricPrompt.CryptoObject` (Rune's `request_user_presence` only confirms presence, it does not unwrap a hardware-backed Keystore key—BasePass needs `CryptoObject` via Kotlin/JNI for cryptographic biometric unlock), `AutofillService` (API 26+), `CredentialProviderService` (API 34+ passkeys & passwords — note this requires `androidx.credentials` + Gradle build rather than Rune's AndroidX-free `kotlinc` script) |
| **Web / WASM** (`wasm32-unknown-unknown`) | WebGPU canvas (`data-rune-canvas`) + `CpuPainter` fallback | `scripts/web-build.sh` (`--split` lazy chunks) | Full DOM ARIA mirror (`[data-rune-a11y]`, `translate="no"`), `El::secure` redaction in static HTML snapshots, code splitting (`#[rune::split]`), `App::on_quit` (`pagehide`) | WebAuthn PRF unlock (`navigator.credentials.get` with `prf` extension via `web-sys`), browser Clipboard API limitations (no OS history exclusion flags; user-gesture requirement; tab-close cannot reliably wipe clipboard), OPFS/IndexedDB storage via Private Base WASM VFS. Best scoped to **Web Vault + Send/Request Receiver/Responder pages** rather than full OS autofill. |

### 2.5 Security-Critical UI Primitives in Rune

Audit of Rune's source code confirms strong password-manager-grade defaults in seven critical areas, with specific edge cases BasePass must account for:

1. **Secure Text Fields (`SecretInput`, `El::secure()`, `El::revealed()`):**
   - `SecretInput` (`crates/rune-edit/src/secret.rs`) is non-`Clone`, non-`Copy`, omits `Display`/`Deref`/`AsRef`/`Hash`, redacts `Debug` to `"Secret(***)"`, and overwrites its full heap `capacity()` with volatile zeros + `SeqCst` fence on drop, clear, replace, truncate, and growth reallocation.
   - `El::secure()` disables undo history, copy, cut, selection, context-menu copy, spellcheck, Writing Tools (iOS 18.2+), Genmoji, and IME composition; bypasses `TextSystem` shape/layout caches and `El::cache` ancestor raster caches; conceals revealed text to bullets on frame 1 of any exit transition (no plaintext flying glyphs); and masks multi-line secrets to a fixed 12-bullet single line (`MULTILINE_SECURE_MASK`) so neither length nor line count leaks.
   - **Caveat:** Building `rune::secret_input` still creates one frame-scoped `TextEdit` clone inside `InputSpec` (which `TextEdit::drop` volatile-zeroizes at frame teardown), and `rune_kit::TextInput` currently only accepts `&TextEdit` rather than `&SecretInput`. BasePass must use `SecretInput` for master password, item password, private keys, and Send/Request secrets, and wrap `rune::secret_input` in a `Kit`-styled `BasePassSecretInput` widget (or upstream `TextInput::secret` to `rune-kit`).
2. **Clipboard Secrets & Auto-Wipe (`Tx::copy_secret` → `SecretCopy`):**
   - Rune's `rune-transfer` clipboard worker implements a verified state machine (`SecretState::{Pending, Holding, Cleared, Replaced, Failed}`) that stores only a **keyed hash** (`print: u64`) plus OS change-count revision—never retaining plaintext in RAM while waiting for the expiry timer—and wipes only if the clipboard still holds BasePass's write.
   - **OS history-exclusion markers verified in source:**
     - **macOS:** Attaches `org.nspasteboard.ConcealedType`, `org.nspasteboard.TransientType`, and `org.nspasteboard.AutoGeneratedType` atomically in one `clearContents` transaction (fails closed if rejected).
     - **Windows:** Attaches `ExcludeClipboardContentFromMonitorProcessing` and `CanIncludeInClipboardHistory` (note: check whether `CanUploadClipboardDataToCloud` should also be verified/added upstream so Windows Cloud Clipboard sync is explicitly blocked too).
     - **Linux Wayland:** Advertises `x-kde-passwordManagerHint` (`MIME_PASSWORD_HINT`) on the Wayland data offer. (X11 has no standard concealment MIME; relies on timed clear.)
     - **iOS:** Uses `UIPasteboardOptionLocalOnly = @YES` (blocks Universal Clipboard Handoff) plus pasteboard expiration date.
     - **Android:** Sets `ClipDescription.EXTRA_IS_SENSITIVE = true` (API 33+ hides preview in clipboard overlay).
     - **Web:** Browser `navigator.clipboard.writeText` has no concealment/history-exclusion API; timed clear only works while the tab stays focused/alive.
3. **Accessibility (`rune-a11y`):**
   - `El::secure()` maps to `Role::PasswordInput` across every backend: `AXTextField` / `AXSecureTextField` on macOS, `UIA_EditControlTypeId` with `IsPassword = true` on Windows UI Automation, `AtspiRole::PasswordText` on Linux AT-SPI2 (with dedicated regression tests redacting text ranges), `setPassword(true)` on Android TalkBack, masked `UIAccessibilityElement` on iOS, and redacted DOM mirror on Web.
   - Even when `El::revealed(true)` is toggled on screen, `ElementInfo::text` and accessibility text remain `None`—preventing screen-reader logs or malicious accessibility tree scrapers from silently harvesting revealed secrets.
4. **Capture Exclusion (`App::exclude_from_capture(true)`):**
   - Supported on Windows (`WDA_EXCLUDEFROMCAPTURE`, including tooltips), macOS (`NSWindowSharingNone`), and Android (`FLAG_SECURE` + `SurfaceView.setSecure(true)`).
   - **Gaps:** Ignored on **Linux** (Wayland/X11 lack a universal window-capture exclusion API) and **iOS** (iOS does not offer an Android-style `FLAG_SECURE` window flag; BasePass must render a locked/blurred cover view synchronously on `App::on_visibility(false)` and in the iOS `SceneDelegate` `sceneWillResignActive:` before iOS snapshots the app switcher). BasePass should make capture exclusion user-configurable (default ON on desktop/Android, with an explicit toggle for screen-sharing troubleshooting).
5. **System Tray / Menu Bar (`rune_shell::tray`):**
   - First-class across macOS (`NSStatusBar`/`NSStatusItem`), Windows (`Shell_NotifyIcon` with `TaskbarCreated` recovery and dark/light taskbar detection), and Linux (`StatusNotifierItem` + `com.canonical.dbusmenu`). Runs while all windows are hidden (ideal for BasePass's background tray/menu-bar mode with Quick Lock, Quick Access, Recent/Favorites, and Vault Status).
   - **Gap:** On GNOME desktop (Linux), StatusNotifierItem requires the user to have an AppIndicator extension installed (`Tray::host_shown()` reports `Some(false)` when absent—BasePass must gracefully keep a normal window/dock exit path rather than hiding to an invisible tray).
6. **Global Shortcuts (`App::shortcuts` / `rune_shell::shortcuts`):**
   - macOS uses Carbon `RegisterEventHotKey` (**zero Accessibility or Input Monitoring permission required!**); Windows uses `RegisterHotKey` (no low-level hook unless hold-to-talk release is requested); Linux uses `org.freedesktop.portal.GlobalShortcuts` on Wayland (with compositor consent dialog) and `XGrabKey` on X11.
   - Ideal for BasePass's global Quick Access palette (`Cmd/Ctrl+Shift+Space` or customizable via `ShortcutRecorder`) and global Quick Lock (`Cmd/Ctrl+Shift+L`).
7. **IME & Keylogger Hardening (`EnableSecureEventInput` & Auto-Lock):**
   - On macOS, `rune-host/src/input/secure_input.rs` automatically balances Carbon `EnableSecureEventInput()` / `DisableSecureEventInput()` whenever a visible window focuses a secure field, immediately releasing on window blur or drop—blocking unprivileged keyloggers and third-party text expanders during master password entry.
   - On all platforms, IME preedit/composition is hard-disabled on secure fields (`rt.ime_area.is_none()`), preventing OS IME engines from learning or caching typed passwords in user dictionaries.
   - `rune-shell/src/power.rs` provides `App::on_power` (`PowerEvent::WillSleep`, `DidWake`, `ScreenLocked`, `ScreenUnlocked`) and `system_idle_time()`, enabling reliable automatic vault locking on idle, sleep, or OS screen lock.

### 2.6 Honest Assessment of Rune Risks & Maturity Gaps

Adopting Rune for a flagship showcase product is a deliberate architectural bet. The owner should go in with eyes open on six concrete risks:

| Risk / Maturity Gap | Severity | Evidence from Audit | Mitigation for BasePass |
| :--- | :--- | :--- | :--- |
| **1. Pre-1.0 churn & git-rev pinning** | **High** | Workspace crates are `0.0.1` on `dev`; `Cargo.toml` requires every Rune crate to share the exact same git `rev` (duplicate `rune` copies break `TypeId`s and state). | Isolate all Rune code inside `basepass-app` and `basepass-theme`. Zero Rune imports in `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-cli`, `basepass-ffi`, or `basepass-native-host`. Pin a single workspace `[patch]` / `rev` and verify `cargo tree -d` in CI. |
| **2. `wasm-bindgen` version skew with Private Base** | **Medium** | Private Base pins `wasm-bindgen = "=0.2.130"`, while Rune's `WEB.md` / `Cargo.lock` tracks `0.2.129`. | Keep `basepass-wasm` (browser extension + link viewer crypto) completely free of Rune; if shipping a Rune Web Vault, align `wasm-bindgen` exact version across both workspaces in CI. |
| **3. `Tx::request_user_presence` is Android-only (and presence-only, not key-unwrapping)** | **High** | `crates/rune-el/src/user_presence.rs` returns `UserPresenceError::Unavailable` on macOS, iOS, Windows, Linux, and Web in v1; even on Android it lacks `BiometricPrompt.CryptoObject`. | Do **not** rely on Rune for biometric vault unlock. Build `basepass-platform` with native biometric + hardware-key-unwrapping (`LAContext` + `SecAccessControl`, Windows Hello `KeyCredentialManager`, Android `BiometricPrompt` + `CryptoObject`). |
| **4. Android Gradle vs AndroidX-free `rune android build`** | **High** | Rune's `rune android build` script compiles Kotlin directly with `kotlinc`/`d8` without Gradle or AndroidX, whereas Android 14+ `CredentialProviderService` (passkeys) and modern `BiometricPrompt` integrations expect `androidx.credentials` + Gradle. | Use Rune's embedded `RuneView` (`SurfaceView`) inside a standard Gradle Android app module for BasePass Mobile so `CredentialProviderService`, `AutofillService`, and `androidx.biometric` compile cleanly alongside the Rust `.so`. |
| **5. `rune-kit` `TextInput` vs `SecretInput` gap & missing `CanUploadClipboardDataToCloud`** | **Low–Medium** | `rune_kit::TextInput` wraps `TextEdit` (not non-`Clone` `SecretInput`); Windows secret clipboard sets 2 exclusion formats (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`)—worth verifying cloud sync exclusion (`CanUploadClipboardDataToCloud` = `0`). | Build `BasePassSecretInput` over `rune::secret_input` using `Kit` tokens (and optionally contribute upstream to Rune); verify/PR Windows cloud-clipboard exclusion format upstream. |
| **6. Mobile ecosystem & build-time footprint** | **Medium** | `IOS.md` notes follow-up items (`UITextInteraction`, selection magnifying loupe); `Cargo.toml` notes Rune debug builds needed `debug = "line-tables-only"` and `split-debuginfo = "unpacked"` because full debug info took 18–23 GB RAM; `rustc 1.99.1` aarch64 `opt-level = 1` miscompile workaround exists in Rune's `[profile.test]`. | Mirror Rune's `[profile.dev]` (`debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, `package."*".debug = false`) in BasePass's root `Cargo.toml`, and keep core/CLI development fast by never putting `basepass-app` in default headless test runs. |

---

## 3. Platform Integrations Outside Rune

Rune covers rendering, layout, input, accessibility, clipboard, tray, shortcuts, and file dialogs—but a modern password manager lives or dies on **OS-level autofill, passkey provider registration, hardware-backed biometric key unwrapping, and browser integration**. None of these belong inside a UI toolkit, and every platform imposes strict process-boundary, packaging, and signing rules.

The overarching architecture rule for BasePass is: **keep 100% of vault cryptography, Private Base storage/sync, URI matching, TOTP, and FIDO2/CTAP2 passkey logic in pure Rust crates (`basepass-core`, `basepass-crypto`, `basepass-store`), expose a tiny typed FFI facade (`basepass-ffi` via `uniffi`), and write only the mandatory OS extension entrypoints as razor-thin native shims.**

### 3.1 Biometric Unlock & User Presence (Face ID, Touch ID, Windows Hello, Android, Linux, WebAuthn PRF)

A critical distinction for password managers: **biometric UI confirmation alone is not cryptographic security.** Checking "did Face ID return `true`?" while keeping an unwrapped vault key in plaintext on disk is weak. BasePass must bind biometric verification directly to **hardware-backed key wrapping/unwrapping** wherever the OS supports it, storing a wrapped Vault Key Encryption Key (KEK) in platform hardware so the OS kernel/enclave refuses to release the key without fresh biometric/device-credential verification.

| Platform | Mechanism & Hardware Backing | Rust Implementation Path | Notes & Edge Cases |
| :--- | :--- | :--- | :--- |
| **macOS & iOS** (Touch ID / Face ID / Apple Watch) | `LocalAuthentication` (`LAContext`) + `Security.framework` Secure Enclave / Keychain (`SecAccessControlCreateWithFlags` with `kSecAccessControlBiometryCurrentSet` or `kSecAccessControlUserPresence`) | Inside Rust (`basepass-platform`): `objc2-local-authentication` (`0.3.2`) + `objc2-security` (`0.3.2`) or `security-framework` (`3.7.0`). Pass an authenticated `LAContext` via `kSecUseAuthenticationContext` to `SecItemCopyMatching` to unwrap the vault KEK. | Requires `NSFaceIDUsageDescription` in iOS `Info.plist` and a signed app bundle with Keychain Access Group entitlement so the main app and AutoFill extension share the biometric-gated KEK. Use `kSecAccessControlBiometryCurrentSet` so enrolling a new fingerprint invalidates the biometric slot and forces master-password re-entry. |
| **Windows 10/11** (Windows Hello) | TPM-backed `Windows.Security.Credentials.KeyCredentialManager` (or `UserConsentVerifier::RequestVerificationAsync` + DPAPI `CryptProtectData` / CNG Key Storage Provider with `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`) | Pure Rust via Microsoft's official `windows` crate (`0.101.0`, `MIT OR Apache-2.0`)—zero C++/C# needed. | Prefer CNG TPM KSP / `KeyCredentialManager` over presence-only `UserConsentVerifier` so unlocking requires real TPM key release. Pass the Rune window's `HWND` (`raw-window-handle`) via `IUserConsentVerifierInterop::RequestVerificationForWindowAsync` so the Windows Hello modal parents properly above BasePass. |
| **Android** (API 28+) | `AndroidKeyStore` (`AES/GCM/NoPadding` key with `setUserAuthenticationRequired(true)` and `AUTH_BIOMETRIC_STRONG`) unlocked via `BiometricPrompt.authenticate(promptInfo, CryptoObject(cipher))` | Thin Kotlin bridge in the Gradle host calling `BiometricPrompt` with a `CryptoObject`, passing the unwrapped KEK bytes across UniFFI/JNI to Rust (immediately wrapped in `Zeroizing<Vec<u8>>`). | **Why not Rune's `Tx::request_user_presence`?** Rune's built-in Android `RuneUserPresence` only confirms boolean presence—it does not pass a `BiometricPrompt.CryptoObject` to unlock an `AndroidKeyStore` cipher. Use `BiometricPrompt` + `CryptoObject` in the Kotlin host for real cryptographic binding. |
| **Linux** (Desktop) | Polkit (`org.freedesktop.PolicyKit1`) + `fprintd` / PAM + Secret Service (`org.freedesktop.secrets`, unlocked with login session) | Pure Rust via `zbus` (`6.8.0`, `MIT`) over system/session D-Bus, with `keyring` (`3.6.3`, already in Private Base's workspace) or `rune_shell::credentials` for Secret Service storage. | Linux lacks a universal hardware-enforced biometric key-unwrap API across distros (fprintd/Polkit is presence-only; TPM2 sealing via `tss-esapi` is optional/advanced). Document honestly to users that Linux biometric unlock unlocks a Secret-Service-held key gated by Polkit/PAM, and default to master password or hardware FIDO2 WebAuthn PRF key (YubiKey/Nitrokey) for highest assurance. |
| **Passkey (WebAuthn PRF)** (Cross-platform) | WebAuthn `prf` extension (`hmac-secret` in CTAP2) derives a deterministic 32-byte high-entropy secret per credential + salt to wrap/unwrap the vault KEK. | **Web/Browser:** `navigator.credentials.get({ extensions: { prf: { eval: { first: salt } } } })` via `web-sys`. **Desktop/Mobile:** Platform WebAuthn APIs (`ASAuthorizationPlatformPublicKeyCredentialProvider` on Apple, `WebAuthNAuthenticatorGetAssertion` on Windows, `authenticator-ctap2-rust` / `libfido2` / USB HID CTAP2 `hmac-secret` on Linux/macOS/Windows for hardware keys). | Provides a universal, OS-independent phishing-resistant unlock path across macOS, Windows, Linux, iOS, Android, and Web—matching BasePass requirement (3). See [W3C WebAuthn Level 3 PRF](https://www.w3.org/TR/webauthn-3/#prf-extension). |

### 3.2 Apple AutoFill & Passkey Provider (macOS & iOS `ASCredentialProviderViewController`)

On both **iOS (12+ for passwords, 17+ for passkeys)** and **macOS (11+ for passwords, 14+ Sonoma for passkeys)**, third-party password managers integrate with system-wide AutoFill and native passkey sheets via an **AutoFill Credential Provider App Extension** (`com.apple.authentication-services-credential-provider-ui`) subclassing `ASCredentialProviderViewController` from Apple's `AuthenticationServices` framework ([Apple Docs: AutoFill Credential Provider](https://developer.apple.com/documentation/authenticationservices/autofill_credential_provider)).

**Recommended Strategy: Thin Swift Extension + `basepass-ffi` (UniFFI), NOT pure `objc2` for the extension UI.**
- **Why Swift + UniFFI for the extension?**
  1. Apple requires the extension binary to expose an `NSExtensionPrincipalClass` (`ASCredentialProviderViewController` subclass) in a signed `.appex` bundle embedded inside `BasePass.app/Contents/PlugIns/` (macOS) or `BasePass.app/PlugIns/` (iOS), with `ASCredentialProviderExtensionCapabilities` (`ProvidesPasswords`, `ProvidesPasskeys`, `ProvidesOneTimeCodes`, `ProvidesTextToInsert`, `ShowsConfigurationUI`) in `Info.plist`.
  2. iOS enforces a **strict ~30–120 MB memory ceiling** on Credential Provider extensions (frequently JetSam-killed above ~50–60 MB). Loading Rune's full GPU Metal renderer + font/text stack inside an `.appex` risks JetSam OOM kills and slow cold-starts. A lightweight SwiftUI/UIKit/AppKit `ASCredentialProviderViewController` (~150–400 LOC of Swift) linking a lean `basepass-ffi` XCFramework (no Rune dependency!) stays under ~15–20 MB RAM and opens instantaneously.
  3. Private Base **already uses `uniffi`** (`crates/ffi-bindings`, `crate-type = ["lib", "cdylib", "staticlib"]`), so generating Swift bindings + an XCFramework for `basepass-ffi` reuses the exact same build pipeline and conventions.
  4. Reserve `objc2` (`objc2-local-authentication`, `objc2-security`, `objc2-authentication-services`) for direct calls inside the main Rust desktop/iOS app (e.g., triggering Touch ID/Face ID and updating `ASCredentialIdentityStore.shared` from Rust when vault items change!).
- **Data Sharing & Lifecycle Architecture:**
  - **Shared App Group (`group.io.basepass.vault`):** Both the main Rune app and the `.appex` extension read/write the same Private Base encrypted SQLite vault inside the App Group container (`containerURL(forSecurityApplicationGroupIdentifier:)`). SQLite WAL mode handles concurrent read/write cleanly, and Private Base's change-capture picks up newly created passkeys/logins written by the extension when the main app syncs.
  - **Shared Keychain Access Group:** Stores the biometric-protected (`SecAccessControl`) vault KEK so Face ID / Touch ID inside the extension unwraps the vault without opening the main app.
  - **`ASCredentialIdentityStore` Indexing:** Whenever vault logins or passkeys change in the main app (or after sync), push non-sensitive `ASPasswordCredentialIdentity` and `ASPasskeyCredentialIdentity` metadata (RP ID, username, opaque record ID—never secrets) into `ASCredentialIdentityStore.shared` so QuickType bar suggestions appear with zero extension wakeups.
  - **Passkey Operations:** In `prepareInterface(forPasskeyRegistration:)` and `prepareInterfaceToProvideCredential(for:)` / `provideCredentialWithoutUserInteraction(for:)`, Swift extracts `relyingPartyIdentifier`, `clientDataHash`, `userHandle`, `credentialID`, and calls `basepass-ffi` (backed by `passkey-authenticator` / `coset` / `ciborium` / `p256`) to generate/sign the WebAuthn attestation or assertion, then hands `ASPasskeyRegistrationCredential` / `ASPasskeyAssertionCredential` back to `extensionContext`.

### 3.3 Android Autofill & Credential Manager

Android requires **two** complementary system services inside the BasePass Android APK/AAB:

1. **Android Autofill Framework (`AutofillService`, API 26+):** Handles classic username/password/TOTP/credit-card autofill in Android apps and WebViews ([Android AutofillService docs](https://developer.android.com/identity/autofill/autofill-services)).
   - Inspects `AssistStructure` view hierarchies, extracts package name + signing-certificate digest (verified against Digital Asset Links / `webDomain` for browsers), queries `basepass-ffi` for matching logins, and returns `FillResponse` datasets (inline keyboard suggestions via `InlinePresentation` on API 30+) whose `PendingIntent` triggers biometric unlock if the vault is locked.
2. **Android Credential Manager (`CredentialProviderService`, API 34+ / Android 14+):** Handles **passkeys** (`PublicKeyCredential`) and modern password sign-in/save through the unified OS bottom sheet ([Android Credential Provider Guide](https://developer.android.com/identity/sign-in/credential-provider)).
   - Requires Jetpack `androidx.credentials:credentials` (`1.5+` / `1.7.0-alpha*`) and declares `<service android:permission="android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE">`.
   - Implements `onBeginGetCredential` (returns `PublicKeyCredentialEntry` / `PasswordCredentialEntry` backed by `PendingIntent`s to an unlock/confirmation `Activity`) and `onBeginCreateCredential` (returns `CreateEntry` for saving new passkeys/passwords into BasePass).
   - **Critical build-system consequence for Rune:** Because `CredentialProviderService` depends on `androidx.credentials` (Jetpack AARs) and `BiometricPrompt` benefits from `androidx.biometric`, BasePass's Android packaging should use a **standard Gradle Android app project** that embeds Rune's `RuneView` (`SurfaceView` + `libbasepass_app.so`) for the main app UI and links `basepass-ffi` (UniFFI Kotlin bindings) into the Kotlin `AutofillService` and `CredentialProviderService`—rather than Rune's AndroidX-free `kotlinc`/`d8` CLI bundler.

### 3.4 Windows Passkey Plugin & Desktop Autofill

1. **Windows 11 Passkey Plugin Authenticator (Windows 11 24H2+ / SDK `10.0.26100.7175+`):**
   - Microsoft's native Win32 WebAuthn Plugin API (`webauthnplugin.h`, `pluginauthenticator.h`, `WebAuthnPlugin.dll`) allows third-party passkey managers to register natively under **Settings → Accounts → Passkeys → Advanced options** and participate directly in Windows Hello passkey prompts across Edge, Chrome, Firefox, and native apps ([Microsoft WebAuthn Plugin docs](https://learn.microsoft.com/en-us/windows/win32/api/webauthnplugin/)).
   - **Rust Implementation:** Can be written **100% in Rust** inside a dedicated Windows crate/module using Microsoft's `windows` (`0.101.0`) / `windows-core` crate (`#[implement(IPluginAuthenticator)]` COM server implementing `MakeCredential`, `GetAssertion`, `CancelOperation`, `GetLockStatus`, calling `WebAuthNPluginAddAuthenticator`, `WebAuthNPluginPerformUserVerification`, and CTAP CBOR decode helpers; if `webauthnplugin.h` symbols lag slightly in the `windows` crate metadata, generate thin bindings via `windows-bindgen` or `extern "system"` against `WebAuthnPlugin.dll` using dynamic `LoadLibraryW` so Windows 10 / pre-24H2 builds still run cleanly!).
   - **Hard Packaging Requirement:** Windows **refuses** `WebAuthNPluginAddAuthenticator` for unpackaged `.exe` installs. BasePass on Windows **must ship as a signed MSIX package** (or signed sparse package) with a declarative `<com:ComServer>` / `<com:ExeServer>` entry in `AppxManifest.xml` (which aligns nicely with `rune bundle`'s MSIX support—see `crates/rune-cli/src/bundle/msix_tests.rs`).
2. **Windows Desktop Password Autofill Reality:**
   - Unlike macOS/iOS/Android, Windows does **not** have a system-wide third-party password autofill API for arbitrary native Win32/Electron apps.
   - BasePass covers Windows autofill via **(a)** the Browser Extension (for 95%+ of logins in Edge/Chrome/Firefox/Brave), **(b)** the Rune **Quick Access** global-shortcut overlay (`Ctrl+Shift+Space` → search → copy or drag-out / optional opt-in Auto-Type via `SendInput` with explicit target-window verification), and **(c)** Windows 11 Passkey Plugin for native passkeys.

### 3.5 Browser Extension & Native Messaging Host

Browser autofill (detecting login forms, TOTP inputs, credit-card fields, passkey `navigator.credentials` interception, save/update prompts, and inline field icons) is the primary daily touchpoint of any desktop password manager.

#### WebExtension Architecture: TypeScript Thin Shell + Rust/WASM Core (Recommended)

| Dimension | Pure Rust/WASM Extension | **TypeScript MV3 Shell + Rust/WASM Core (Recommended)** |
| :--- | :--- | :--- |
| **DOM / Content Script Footprint** | Poor: injecting a multi-hundred-KB WASM blob into every page/iframe causes huge memory/startup overhead and breaks page CSPs. | **Optimal:** Lightweight TypeScript content script (~20–40 KB) handles DOM form detection, Shadow DOM traversal, inline autofill popover injection, and passkey `navigator.credentials` proxy (`MAIN` world script). |
| **Crypto, URI Matching & Vault Logic** | Shared with Rust core. | **Shared with Rust core:** A single `basepass-wasm` module compiled from `basepass-core` + `basepass-crypto` runs inside the MV3 Service Worker / Offscreen Document (or popup) for URI/PSL matching, password generation, TOTP, and encrypted Native Messaging channel framing. |
| **Popup UI** | Rune `wasm32` canvas works for full web vaults, but inside a 360×560 browser extension popup, WebGPU init + WASM download adds cold-open latency every time the user clicks the toolbar icon. | **Snappy:** Minimal Preact/Solid/vanilla-TS popup (using the exact same `basepass-theme` `theme.json` tokens exported to CSS variables!) opens in `<30 ms`. Reserve Rune `wasm32` for the standalone **BasePass Web Vault** and **Send / Request** web pages if desired. |
| **Cross-Browser Parity** | Hard to debug across Chrome/Firefox/Safari MV3 quirks. | Standard MV3 build targeting **Chrome / Edge / Brave / Arc**, **Firefox**, and **Safari** (`safari-web-extension-converter` + Xcode wrapper) using `webextension-polyfill`. |

#### Rust Native Messaging Host (`basepass-native-host`) & IPC Security

Browsers cannot talk directly to a local Unix socket or OS Keychain; instead they spawn a registered **Native Messaging Host** executable and communicate over `stdin`/`stdout` using 4-byte native-endian length-prefixed UTF-8 JSON frames (max 1 MiB per host→browser message; [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging), [MDN Native Messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging)).

- **Process topology (avoiding duplicate SQLite locks & enabling biometric unlock):**
  - `basepass-native-host` is a tiny, fast-starting Rust binary (`<2 MB`, zero Rune dependency) that does **not** hold vault state itself; it acts as an authenticated bridge forwarding framed RPC requests over local IPC (`interprocess` `2.2.2`: Unix domain socket in `$XDG_RUNTIME_DIR` / App Group container with `0600` permissions on macOS/Linux; Windows Named Pipe with a restrictive DACL bound to the current user SID) to the running **BasePass Desktop App / Background Agent**.
  - **CRITICAL Safari Difference:** Safari Web Extensions on macOS/iOS do **not** spawn a `stdin`/`stdout` native messaging host binary! Instead, `browser.runtime.sendNativeMessage` invokes a short-lived Swift `SafariWebExtensionHandler` (`NSExtensionRequestHandling`) inside the macOS/iOS `.appex` bundle, which calls `basepass-ffi` or forwards over the App Group Unix socket / XPC to BasePass Desktop ([Apple Docs: Messaging a Web Extension's Native App](https://developer.apple.com/documentation/safariservices/safari_web_extensions/messaging_a_web_extension_s_native_app)).
- **Security Hardening for `basepass-native-host`:**
  1. **Zero stdout pollution:** Route all `tracing` logs exclusively to `stderr` or a rolling log file—any stray byte on `stdout` corrupts the 4-byte length framing.
  2. **Peer & Browser Binary Verification:** Before exchanging session keys with the browser extension, `basepass-native-host` inspects its parent process (`ppid`) executable path and code signature (macOS `SecCodeCopyGuestWithAttributes` / `SecCodeCheckValidity`, Windows `WinVerifyTrust` / `GetNamedPipeClientProcessId`, Linux `/proc/<ppid>/exe` + `SO_PEERCRED`), and pins exact allowed extension IDs (`allowed_origins` / `allowed_extensions`) in the native messaging manifest.
  3. **End-to-End Encrypted Browser Channel (Pairing):** Establish an ephemeral X25519 + ChaCha20-Poly1305 session between the extension (`basepass-wasm`) and BasePass Desktop (with a 6-word / 6-digit visual pairing confirmation on first connect, matching 1Password/Bitwarden desktop integration) so even another local process inspecting stdio or pipes cannot spoof or eavesdrop on credentials.
  4. **Flatpak / Snap Linux Caveat:** Sandboxed Linux browsers (Flatpak Firefox/Chrome) require the XDG `org.freedesktop.portal.NativeMessaging` portal (or a wrapper shim)—detect and document this during `basepass-app` browser-integration setup.

---

## 4. Cargo Workspace Layout & Library Recommendations

### 4.1 Proposed Cargo Workspace Structure

To keep compile times fast, enforce strict security boundaries, isolate Rune's pre-1.0 churn, and support desktop, mobile, CLI, browser extension, and OS autofill extensions from a single source of truth, BasePass should use a **layered Cargo workspace** (`edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"` matching Private Base):

```text
basepass/
├── Cargo.toml                     # Workspace root (shared deps, profiles, lints, single Rune rev pin)
├── crates/
│   ├── basepass-crypto/           # Pure Rust, #![forbid(unsafe_code)], wasm32-compatible
│   │                              # Vault key hierarchy (Master PW / Passkey PRF / Biometric KEK slots),
│   │                              # Password/passphrase generator + zxcvbn, TOTP/HOTP, FIDO2/CTAP2 passkey
│   │                              # signing (passkey-authenticator / p256 / coset), Send & Request crypto envelopes
│   ├── basepass-core/             # Pure Rust, #![forbid(unsafe_code)], wasm32-compatible
│   │                              # Domain models (Vault, Item, Login, Passkey, Card, Identity, SecureNote,
│   │                              # Attachment, Send, Request), URI/PSL matching, search/fuzzy ranking,
│   │                              # Watchtower health checks, import/export codecs (1PUX, Bitwarden JSON, CSV, FIDO CXF)
│   ├── basepass-store/            # Pure Rust, #![forbid(unsafe_code)]
│   │                              # Private Base adapter: encrypted SQLite schema, CRDT sync orchestration,
│   │                              # blob-chunks attachments, link-core Sends & collaborative Request links,
│   │                              # lock/unlock state machine, zeroizing in-memory vault cache
│   ├── basepass-ipc/              # Pure Rust, #![forbid(unsafe_code)]
│   │                              # Local RPC protocol (serde/postcard or JSON-RPC) + Noise/X25519 pairing
│   │                              # shared between basepass-app/agent, basepass-cli, and basepass-native-host
│   ├── basepass-platform/         # OS-specific leaf crate (targeted unsafe_code = "allow" for OS FFI only)
│   │                              # Biometric hardware key wrap/unwrap (Apple LocalAuthentication/SecAccessControl,
│   │                              # Windows Hello / CNG, Linux Polkit/Secret Service), Windows 11 WebAuthn Plugin
│   │                              # COM server, Apple ASCredentialIdentityStore sync, peer code-signature verification
│   ├── basepass-theme/            # Rune-only, #![forbid(unsafe_code)]
│   │                              # BasePass design tokens (assets/theme.json), fonts, flat SVG icons, Kit mapping
│   ├── basepass-app/              # Rune GUI binary + cdylib/staticlib (macOS, Windows, Linux, iOS, Android, optional Web)
│   │                              # 3-pane vault UI, Quick Access overlay, system tray, global shortcuts,
│   │                              # background IPC server for CLI & browser extension, auto-lock on PowerEvent/idle
│   ├── basepass-cli/              # Standalone CLI binary (`basepass`, alias/symlink `bp`) — ZERO Rune dependency
│   │                              # clap-derived commands, `run`/`inject` secret templating, TOTP, Sends/Requests,
│   │                              # optional standalone daemon/agent mode for headless servers/SSH
│   ├── basepass-native-host/      # Tiny binary (<2 MB) — ZERO Rune dependency
│   │                              # Chrome/Firefox/Edge/Brave stdio Native Messaging bridge → basepass-ipc
│   ├── basepass-ffi/              # UniFFI facade (`lib`, `cdylib`, `staticlib`) — ZERO Rune dependency
│   │                              # Generates Swift & Kotlin bindings for Apple AutoFill/Passkey .appex,
│   │                              # SafariWebExtensionHandler, Android AutofillService & CredentialProviderService
│   └── basepass-wasm/             # wasm-bindgen cdylib — ZERO Rune dependency
│                                  # Crypto, URI matching, password gen, TOTP, and Send/Request link crypto
│                                  # for the MV3 Browser Extension and lightweight Send/Request web viewer
├── apps/
│   ├── apple/                     # Xcode project / SwiftPM: iOS/macOS AutoFill & Passkey .appex + Safari WebExt wrapper
│   ├── android/                   # Gradle Android project embedding RuneView + AutofillService + CredentialProviderService
│   └── browser-ext/               # MV3 TypeScript WebExtension (Chrome, Firefox, Safari) consuming basepass-wasm
└── research/                      # Architecture & planning docs
```

**Dependency Direction (strict DAG, zero cycles):**
```text
basepass-crypto  ◀──  basepass-core  ◀──  basepass-store (Private Base)
                           ▲                     ▲
                           │                     │
              ┌────────────┼─────────────────────┼──────────────┐
              │            │                     │              │
        basepass-wasm  basepass-ipc ◀── basepass-native-host  basepass-platform
                           ▲                     ▲              ▲
                           │                     │              │
                           ├──── basepass-cli ───┴──────────────┤
                           ├──── basepass-ffi ──────────────────┤
                           └──── basepass-app (+ basepass-theme + rune/rune-kit)
```

### 4.2 Crate Boundaries, Safety Invariants & Pinning Discipline

1. **Workspace-Wide `#![forbid(unsafe_code)]`:** Mirror Private Base's `[workspace.lints.rust] unsafe_code = "forbid"`. Override with `unsafe_code = "allow"` (and `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`) **exclusively** in `basepass-platform` (OS FFI calls) and `basepass-ffi` (UniFFI macro glue).
2. **Rune Isolation & Single-Rev Pinning:** Only `basepass-theme` and `basepass-app` depend on Rune crates. Pin every Rune crate (`rune`, `rune-kit`, `rune-kit-core`, `rune-json`) to the **exact same git `rev`** in `[workspace.dependencies]`, and exclude `basepass-app` from fast core test profiles so `cargo test --workspace --exclude basepass-app` runs in seconds on headless CI.
3. **`wasm-bindgen` & `uniffi` Version Alignment with Private Base:**
   - Private Base currently pins `uniffi = "0.31.0"` and `wasm-bindgen = "=0.2.130"`, while Rune's `WEB.md` references `wasm-bindgen 0.2.129`. Keep `basepass-wasm` completely decoupled from Rune so it inherits Private Base's exact `wasm-bindgen` pin cleanly; if building a Rune Web Vault in `basepass-app`, unify `wasm-bindgen` via `[patch.crates-io]` or aligned minor pins.
   - Pin `basepass-ffi` to Private Base's `uniffi = "0.31.0"` (or upgrade both workspaces together to `0.33.0`) so Swift/Kotlin generated bindings share one UniFFI contract version.
4. **Build Profile Hygiene (Critical for Rune + Crypto):** Combine Private Base's crypto dev-speed overrides (`argon2`, `chacha20poly1305`, `curve25519-dalek`, `blake3`, `ml-kem`, `ml-dsa`, `x-wing` at `opt-level = 2` so Argon2id vault unlock doesn't stall 10× in debug builds) with Rune's RAM-saving dev profile (`debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, `[profile.dev.package."*"] debug = false`) so debug linking never explodes to 20 GB RAM.

### 4.3 Recommended Crates Inventory

Where Private Base already pins a dependency in its workspace `Cargo.toml`, BasePass reuses that exact crate and version to avoid duplicate compilation and version conflicts.

| Area | Crate | Version | License | Maintenance Status | Why Recommended |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **GUI Framework** | `rune`, `rune-kit`, `rune-kit-core` (`anomalyco/rune`) | `0.0.1` (pinned `dev` rev) | `MIT` | Active (high velocity, pre-1.0) | Owner-selected Rust GPU UI stack; first-class `SecretInput`, `Tx::copy_secret`, `EnableSecureEventInput`, `exclude_from_capture`, native tray/shortcuts/a11y. |
| **Storage, E2EE & Links** | `privatebase`, `encrypted-sqlite`, `sealed-envelope`, `blob-chunks`, `link-core`, `privatebase-auth`, `device-keys` | `0.1.0` (workspace) | `MIT OR Apache-2.0` | Active (first-party) | Owner's local-first E2EE platform; supplies encrypted SQLite, CRDT sync, chunked attachments, Send links, and collaborative Request links natively. |
| **Secret Memory Hygiene** | `zeroize` (+ `secrecy`) | `zeroize 1.9.2` (PB pinned); `secrecy 0.10.x` | `MIT OR Apache-2.0` | Active (RustCrypto / iqlusion) | Volatile memory wiping for keys, passwords, and CLI inputs; `secrecy` adds `SecretBox<T>` / `SecretString` redacted wrappers outside Rune UI types. ([docs.rs/zeroize](https://docs.rs/zeroize)) |
| **TOTP / HOTP** | `totp-rs` | `6.0.0` (or `5.7` if avoiding breaking alpha; verify on lock) | `MIT` | Active | RFC 6238/4226 TOTP/HOTP, `otpauth://` URI parsing/generation, Steam guard support, zero-reinvention. ([docs.rs/totp-rs](https://docs.rs/totp-rs)) |
| **Passkey Authenticator** | `passkey-authenticator` (+ `passkey-types`, `coset 0.4.2`, `ciborium 0.2.2`) | `passkey-authenticator 0.6.0` | `MIT OR Apache-2.0` | Active (maintained by 1Password) | Production-hardened Rust CTAP2/WebAuthn software authenticator (`make_credential`, `get_assertion`, COSE/CBOR) used in real password managers. ([crates.io/crates/passkey-authenticator](https://crates.io/crates/passkey-authenticator)) |
| **URI / Domain Matching** | `publicsuffix` + `url` | `publicsuffix 2.3.0`; `url 2.5.9` (PB pinned) | `MIT OR Apache-2.0` | Active | Accurate eTLD+1 base-domain extraction (e.g. `foo.co.uk` vs `bar.co.uk`) for browser & OS autofill URI matching rules (base domain, host, starts-with, exact, regex). ([crates.io/crates/publicsuffix](https://crates.io/crates/publicsuffix)) |
| **Password Strength** | `zxcvbn` | `2.2.2` (check `3.x` on crates.io) | `MIT` | Active | Industry-standard realistic password crack-time/entropy estimation for generator feedback and Watchtower weak-password audits. ([docs.rs/zxcvbn](https://docs.rs/zxcvbn)) |
| **QR Codes** | `qrcode` | `0.14` (PB pinned, `default-features = false`) | `MIT OR Apache-2.0` | Mature / stable | Already in Private Base; pure-Rust QR matrix generation for TOTP setup, Send/Request sharing, and terminal ANSI QR output in CLI. |
| **CLI Argument Parsing** | `clap` + `clap_complete` | `clap 4.6.10` (PB pinned); `clap_complete 4.6.12` | `MIT OR Apache-2.0` | Active (standard) | Derive-based subcommand trees, env var fallback (`BP_SESSION`), shell completions (zsh, bash, fish, PowerShell). ([crates.io/crates/clap](https://crates.io/crates/clap)) |
| **CLI Secure Prompts & Output** | `rpassword`, `comfy-table` (or `tabled`), `is-terminal` / `std::io::IsTerminal` | `rpassword 8.0.0`; `comfy-table 8.0.1` | `Apache-2.0` / `MIT` | Active | `rpassword` reads master passwords from `/dev/tty` / Windows Console with echo disabled (never argv); `comfy-table` formats clean TTY tables while `--format json` / `--raw` emit script-clean output. ([crates.io/crates/rpassword](https://crates.io/crates/rpassword)) |
| **CLI Clipboard** | `arboard` | `3.6.1` | `MIT OR Apache-2.0` | Active (1Password-maintained) | Lightweight CLI-only clipboard copy (`basepass get password -c`) with Linux Wayland/X11, macOS, and Windows support (note: wrap with OS secret/concealed flags or delegate to desktop daemon when running so clipboard history exclusion stays consistent). ([crates.io/crates/arboard](https://crates.io/crates/arboard)) |
| **Local IPC (Desktop ↔ CLI / Native Host)** | `interprocess` | `2.2.2` | `MIT OR Apache-2.0` | Active | Cross-platform async (Tokio) Unix domain sockets + Windows Named Pipes for single-instance desktop agent IPC. ([crates.io/crates/interprocess](https://crates.io/crates/interprocess)) |
| **Apple Platform FFI** | `objc2`, `objc2-foundation`, `objc2-local-authentication`, `objc2-authentication-services`, `objc2-security` (or `security-framework`) | `objc2-* 0.3.2`; `security-framework 3.7.0` | `MIT` / `MIT OR Apache-2.0` | Active (modern Apple Rust standard) | Memory-safe typed ObjC bindings for Touch ID/Face ID (`LAContext`), Secure Enclave Keychain (`SecAccessControl`), and `ASCredentialIdentityStore` updates. ([docs.rs/objc2-local-authentication](https://docs.rs/objc2-local-authentication)) |
| **Windows Platform FFI** | `windows`, `windows-core` | `0.101.0` | `MIT OR Apache-2.0` | Active (Microsoft official) | Native Windows Hello (`UserConsentVerifier` / `KeyCredentialManager` / CNG), DPAPI, Named Pipe client PID/SID checks, and `IPluginAuthenticator` COM server for Windows 11 passkeys. ([docs.rs/windows](https://docs.rs/windows)) |
| **Linux D-Bus / Polkit** | `zbus` | `6.8.0` | `MIT` | Active (standard) | Pure-Rust async D-Bus client for Polkit authorization, `fprintd`, Secret Service, and XDG portal introspection. ([crates.io/crates/zbus](https://crates.io/crates/zbus)) |
| **Mobile & Extension FFI** | `uniffi` | `0.31.0` (match Private Base; latest `0.33.0`) | `MPL-2.0` | Active (Mozilla) | Single-source Swift & Kotlin bindings for iOS/macOS AutoFill `.appex`, Safari WebExt handler, and Android `AutofillService`/`CredentialProviderService`. |
| **WASM Bindings** | `wasm-bindgen`, `web-sys`, `serde-wasm-bindgen` | `=0.2.130` (match Private Base) | `MIT OR Apache-2.0` | Active | Exposes `basepass-wasm` to the MV3 TypeScript Browser Extension and WebAuthn PRF browser calls. |
| **App Directories** | `directories` | `6.0.0` | `MIT OR Apache-2.0` | Active | Standard OS config/data/runtime/cache paths for CLI and headless daemon (`XDG_*`, macOS Application Support, Windows AppData). ([crates.io/crates/directories](https://crates.io/crates/directories)) |

---

## 5. CLI Architecture & Command Surface

### 5.1 Design Philosophy (`bw` / `op` Synthesis)

BasePass ships a standalone native Rust binary **`basepass`** (recommended short alias/symlink **`bp`**) compiled with **zero Rune GUI dependencies** so it installs cleanly on headless Linux servers, containers, SSH jump boxes, and developer workstations.

The CLI synthesizes the strongest ergonomic patterns from both **1Password CLI (`op`)** and **Bitwarden CLI (`bw`)**:
- **From `op` (1Password CLI):**
  - Clean noun-verb hierarchy (`item`, `vault`, `send`, `request`, `attachment`, `passkey`) alongside ultra-fast top-level ergonomic verbs (`read`, `run`, `inject`, `generate`, `totp`).
  - **Secret Reference URIs (`bp://<vault>/<item>/<field>[?attr=...]`)** for `bp read`, `bp run --env-file=.env -- <cmd>`, and `bp inject --in-file tpl --out-file cfg`, keeping plaintext secrets out of dotfiles and shell history.
  - **Desktop App Biometric Integration:** When BasePass Desktop is running locally, the CLI authenticates over `basepass-ipc` so a single Touch ID / Windows Hello prompt unlocks both the GUI and CLI without pasting session tokens.
- **From `bw` (Bitwarden CLI):**
  - **Explicit stateless/scriptable session tokens (`BP_SESSION`)** via `export BP_SESSION=$(bp unlock --raw)` for headless servers, CI pipelines, and environments without the desktop app.
  - **Fast single-value getters** (`bp get password <query>`, `bp get totp <query>`, `bp get username <query>`) and `--raw` output for Unix pipe composability.
  - **Local-first offline operation** (because Private Base is local-first encrypted SQLite, every read and write works 100% offline and syncs opportunistically via `bp sync` or background daemon).

### 5.2 Authentication, Unlock, Session & Desktop-App IPC

The CLI supports **three unlock modes** selected automatically (or forced via `--mode`):

1. **Desktop App Bridge (Default on macOS/Windows/Linux desktop):** `basepass-cli` connects to `basepass-app`'s local `basepass-ipc` socket/pipe. If locked, `basepass-app` presents a native biometric (Touch ID / Windows Hello) or master password prompt and authorizes the CLI caller PID (verifying peer UID/SID and showing the calling terminal/binary name in the prompt).
2. **Standalone Local Unlock / Ephemeral Agent (Headless & SSH):**
   - `bp unlock --raw` prompts via `/dev/tty` (`rpassword`)—or `--password-file` / `--password-fd`—derives the vault key, starts (or attaches to) a short-lived local `bp agent` background process holding the zeroizable key in RAM with an inactivity timeout (default 15 min), and prints an opaque `BP_SESSION` bearer token that binds CLI invocations to that local agent socket (never putting the raw vault master key into `env`, which is readable via `/proc/<pid>/environ` or `ps e` on some systems!).
3. **Non-Interactive CI / Service Account (`BP_SERVICE_TOKEN`):** For automated pipelines, a scoped, read-only vault key / service token (tied to a dedicated Private Base vault) unlocks directly in-process without TTY prompts.

### 5.3 Command Tree & Flags

**Global Flags** (available on all subcommands):
- `--vault <NAME|ID>` (`BP_VAULT`): Target vault (defaults to primary/personal vault).
- `--format <table|json|raw>` (`-f`): Output format (`table` when stdout is a TTY, `json` or `raw` when piped; `--raw` shorthand prints bare value without trailing formatting/borders).
- `--session <TOKEN>` (`BP_SESSION`): Session token for headless agent mode.
- `--no-color` (honors `NO_COLOR`), `--quiet` (`-q`), `--verbose` (`-v`), `--offline`.

```text
basepass (bp)
├── auth
│   ├── login                     # Sign in / pair device with Private Base account (or init local-only vault)
│   ├── logout                    # Revoke device session and lock/wipe local key cache
│   ├── unlock [--raw] [--passkey] [--password-fd <N>] [--ttl 15m]
│   ├── lock [--all]              # Immediately zeroize vault key in agent / desktop app
│   └── status                    # Show lock state, active vaults, sync status, device ID, IPC mode
│
├── vault
│   ├── list                      # List vaults (ID, name, item count, sync status)
│   ├── create <name>             # Create a new isolated Private Base vault
│   ├── rename <vault> <new-name>
│   └── delete <vault> [--confirm]
│
├── item  (shortcuts: `list`, `search`, `get`, `create`, `edit`, `delete`)
│   ├── list [--vault] [--category login|note|card|identity|passkey|ssh|api] [--tag <t>] [--favorite]
│   ├── search <query> [--url <uri>]   # Fuzzy search or exact URI/PSL match
│   ├── get <id|name> [--field <name>] [--reveal] [--copy [-t 30s]]
│   ├── create --category <cat> --title <t> [--field k=v ...] [--stdin-json] [--generate-password]
│   ├── edit <id|name> [--title] [--field k=v ...] [--add-uri <u...>] [--tag <t...>]
│   ├── delete <id|name> [--permanent] # Soft-delete to Trash by default; --permanent purges
│   ├── restore <id>              # Restore from Trash
│   └── history <id|name>         # Show password/field revision history (from Private Base audit/versions)
│
├── get                           # Ergonomic shortcuts (`bw`-style)
│   ├── item <id|name>
│   ├── username <id|name> [-c|--copy]
│   ├── password <id|name> [-c|--copy]
│   ├── totp <id|name> [-c|--copy] [--watch]
│   ├── notes <id|name>
│   └── uri <id|name>
│
├── read <bp://vault/item/field>  # `op`-style secret reference resolution (e.g. bp://Work/Postgres/password)
├── run  [--env-file <path>...] [--no-masking] -- <COMMAND...>
│                                 # Resolves `bp://...` values in env vars / `.env` files in memory, spawns
│                                 # child process, and optionally scrubs resolved secret values from stdout/stderr
├── inject [--in-file <tpl>] [--out-file <dst>] [--file-mode 0600]
│                                 # Replaces `{{ bp://vault/item/field }}` templates (stdin→stdout by default)
│
├── totp
│   ├── code <id|name> [--watch] [--copy]  # Live 30s countdown in TTY or single code when piped
│   └── add <id|name> [--uri <otpauth://...>]  # Prompts secret from TTY/stdin if omitted
│
├── passkey
│   ├── list [--rp <domain>]      # List stored FIDO2/WebAuthn passkeys (RP ID, user, created, last used)
│   └── inspect <id>              # Show public credential metadata (credential ID, RP, AAGUID, flags)
│
├── generate (alias: `gen`)
│   ├── password [--length 24] [--upper] [--lower] [--digits] [--symbols] [--no-ambiguous] [--copy]
│   ├── passphrase [--words 5] [--separator -] [--capitalize] [--include-number] [--copy]
│   └── username [--type random|email-alias]
│
├── send                          # Private Base E2EE share links (Feature 1)
│   ├── create [--text | --file <path> | --item <id>] [--title <t>] [--expires 24h] [--max-views 1]
│   │          [--passcode] [--qr]       # Prints share URL (with `#key` fragment) + optional terminal QR
│   ├── list                      # List active/expired Sends with view counts & expiry
│   ├── info <send-id>
│   └── revoke <send-id>          # Immediately invalidate share link on Private Base relay
│
├── request                       # Private Base collaborative request links (Feature 2)
│   ├── create --title <t> --field <label[:secret|text|file]>... [--expires 7d] [--max-submissions 1] [--qr]
│   │                             # Generates requester keypair & collaborative share link; responder fills
│   │                             # secrets encrypted directly to requester's public key
│   ├── list                      # List open / fulfilled / expired Requests
│   ├── status <request-id>       # Check whether responder has submitted encrypted payload
│   ├── receive <request-id> [--save-to <vault>]
│   │                             # Decrypts submitted secrets locally (only requester can decrypt) & imports
│   └── revoke <request-id>
│
├── attachment
│   ├── list <item-id>
│   ├── upload <item-id> <file-path>
│   ├── download <item-id> <attachment-id> --out <path>
│   └── delete <item-id> <attachment-id>
│
├── sync [--watch]                # Trigger immediate Private Base peer/relay sync
├── audit                         # Watchtower CLI report: weak (zxcvbn), reused, duplicate, missing 2FA
├── import --format <1pux|bitwarden-json|csv|cxf> <path>
├── export --format <basepass-encrypted|cxf|json> --out <path>  # Requires fresh master-password confirmation
├── agent                         # Manage headless local key-holding daemon (`start`, `stop`, `status`)
└── completions <bash|zsh|fish|powershell>
```

### 5.4 `clap` Implementation & CLI Security Hardening

1. **Derive Structure (`clap 4.6.10`):** Use `#[derive(Parser)]` + `#[derive(Subcommand)]` with a top-level `Cli` struct and modular subcommand files (`src/cmd/{auth,vault,item,send,request,run,inject,generate,totp,sync,agent}.rs`, mirroring `privatebase-cli`'s clean modular pattern).
2. **Never Accept Plaintext Secrets in Process `argv`:**
   - Do **not** provide `--password <VALUE>` flags that expose secrets in `ps aux` / `/proc/<pid>/cmdline` / shell history.
   - Instead accept secrets strictly via **(a)** interactive TTY prompt (`rpassword::prompt_password` into `Zeroizing<String>`), **(b)** `--password-stdin` (read from `stdin`), **(c)** `--password-fd <N>` (Unix file descriptor), or **(d)** `--password-file <PATH>` (verifying `0600` mode warning on Unix).
3. **TTY-Aware Redaction & Safe Piping:**
   - `bp item get <id>` prints masked bullets (`••••••••`) for password/concealed fields when stdout is an interactive TTY unless `--reveal` is passed; explicit single-secret commands (`bp get password`, `bp read bp://...`) emit the value directly (or copy with auto-wipe when `-c` is passed).
   - `bp run` masks resolved secrets in child stdout/stderr by default (disable with `--no-masking`) and strips `BP_SESSION` from the child process environment so spawned apps cannot hijack the caller's vault session!
4. **Clipboard Auto-Clear from CLI:** When `-c` / `--copy` is used on `bp get password` or `bp generate`:
   - If connected to `basepass-app` over IPC, delegate the clipboard write to the desktop app's `Tx::copy_secret` so macOS/Windows/Linux concealed markers and the 30-second background wipe run cleanly even after the short-lived CLI process exits!
   - If running standalone without the desktop app, write via `arboard` (+ platform concealed flags where possible) and spawn a tiny detached self-re-exec timer (`basepass __internal-wipe-clipboard --hash <keyed-hash> --after 30`) so the CLI returns immediately while still clearing the clipboard after 30 seconds if unchanged.
5. **Memory & Crash Hygiene:** Call `zeroize` on all secret structs on drop; disable core dumps at `main()` startup (`prctl(PR_SET_DUMPABLE, 0)` on Linux, `setrlimit(RLIMIT_CORE, 0)` on macOS/Unix) so a panic never dumps decrypted vault entries to disk.

---

## 6. Open Questions for the Owner

*(Pending)*

---

## 7. Proposed Implementation Work Packages

*(Pending)*
