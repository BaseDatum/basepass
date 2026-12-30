<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 7 Seam Review (`W7-SEAM-REVIEW`)

**Verdict:** **BLOCKED — 4 blockers must be fixed before the Integrator verification gate** (2 Rust compile errors, 1 `Cargo.lock` edge refresh, 1 incomplete headless `basepass-app` CLI/desktop-shell guard).  
**Baseline:** `HEAD = d4bbbd9` · Contract `docs/contracts/wave-7.md` · `BaseDatum/privatebase = 9ad18789` · `anomalyco/rune = 9f5126a`  
**Scope audited:** All 6 writer lanes (`W7-ANDROID`, `W7-APPLE-MEM`, `W7-CI-FIX`, `W7-IMPORT-HARDENING`, `W7-WINDOWS`, `W7-E2E`), 90 working-tree paths (70 modified, 20 untracked), verified strictly read-only against pinned dependency sources under `~/.cargo/registry/src` and `~/.cargo/git/checkouts`.

---

## 1. Blockers (Must Fix Before Gate)

### BLOCKER 1 — Compile error + ZIP auto-detect fall-through on `ImportError::ResourceLimitExceeded`
- **Seam:** `W7-IMPORT-HARDENING` → `crates/basepass-cli` (`crates/basepass-cli/src/commands/portability.rs`)
- **Locations:**
  - `crates/basepass-cli/src/commands/portability.rs:1039-1060` (`map_import_error`) — **hard compile error (`E0004`)**: exhaustive `match err` has no arm for the new `ImportError::ResourceLimitExceeded { format, detail }` variant added in `crates/basepass-import/src/error.rs:40-44`.
  - `crates/basepass-cli/src/commands/portability.rs:723-755` (`parse_import_bundle_auto`) — **semantic bug**:
    1. Lines `745-750` early-return on `PasswordRequired | InvalidCredentials | BitwardenAccountRestricted | ArchiveLimitExceeded`, omitting `ImportError::ResourceLimitExceeded { .. }`. A Bitwarden ZIP exceeding entry/attachment/KDF caps therefore falls through to `import_proton_zip` and gets masked as `MalformedInput`.
    2. Line `723` (`if let Ok(bundle) = import_1pux(...)`) swallows `ArchiveLimitExceeded` and `ResourceLimitExceeded` from a 1PUX ZIP and falls through to Bitwarden/Proton probing.
- **Workspace exhaustive-match audit:** Searched every occurrence of `ImportError` across all workspace crates (`basepass-app`, `basepass-cli`, `basepass-ffi`, `basepass-wasm`, `basepass-import`, tests). The only other `match` on `ImportError` outside `basepass-import` is `crates/basepass-app/src/w4_views_state.rs:723-733`, which has a catch-all `Err(other) => Err(other)` arm and compiles cleanly.
- **Exact fix:**
```diff
diff --git a/crates/basepass-cli/src/commands/portability.rs b/crates/basepass-cli/src/commands/portability.rs
--- a/crates/basepass-cli/src/commands/portability.rs
+++ b/crates/basepass-cli/src/commands/portability.rs
@@ -720,8 +720,13 @@ fn parse_import_bundle_auto(
         || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06])
         || has_extension_ci(source_path, "zip")
     {
-        if let Ok(bundle) = import_1pux(bytes, vault_id, now_ms) {
-            return Ok(bundle);
+        match import_1pux(bytes, vault_id, now_ms) {
+            Ok(bundle) => return Ok(bundle),
+            Err(
+                err @ (ImportError::ArchiveLimitExceeded(_)
+                | ImportError::ResourceLimitExceeded { .. }),
+            ) => return Err(err),
+            Err(_) => {}
         }
         match parse_bitwarden_zip(bytes, password, vault_id, now_ms) {
             Ok(bw_bundle) => {
@@ -746,7 +751,8 @@ fn parse_import_bundle_auto(
                 err @ (ImportError::PasswordRequired { .. }
                 | ImportError::InvalidCredentials { .. }
                 | ImportError::BitwardenAccountRestricted
-                | ImportError::ArchiveLimitExceeded(_)),
+                | ImportError::ArchiveLimitExceeded(_)
+                | ImportError::ResourceLimitExceeded { .. }),
             ) => return Err(err),
             Err(_) => {
                 return import_proton_zip(bytes, vault_id, now_ms);
@@ -1054,6 +1060,9 @@ fn map_import_error(err: ImportError) -> CliError {
         ImportError::ArchiveLimitExceeded(msg) => {
             CliError::usage(format!("archive safety limit exceeded: {msg}"))
         }
+        ImportError::ResourceLimitExceeded { format, detail } => {
+            CliError::usage(format!("{format} resource limit exceeded: {detail}"))
+        }
         ImportError::Store(store_err) => CliError::from_store(store_err),
         ImportError::Io(io_err) => CliError::general(format!("I/O error: {io_err}")),
     }
```

---

### BLOCKER 2 — Compile error (`E0368`: `f64 += Duration`) in `e2e_desktop_rune.rs`
- **Seam:** `W7-E2E` → `basepass-app` (`AppState::clock`)
- **Location:** `crates/basepass-app/tests/e2e_desktop_rune.rs:1346-1350` (`desktop_e2e_passkey_prf_e2006_error_banner_and_master_password_fallback`)
- **Root cause:** `AppState::clock` is `pub clock: f64` (`crates/basepass-app/src/state.rs:1012`). Line `1347` writes `s.clock += Duration::from_millis(600);`, which fails to compile (`AddAssign<Duration>` is not implemented for `f64`). In addition, advancing `s.clock` inside `rt.update(...)` without advancing Rune's virtual frame clock would cause the next `rt.frame(...)` inside `settle_runtime(&mut rt)` to overwrite `s.clock` backwards.
- **Exact fix:** Advance the virtual frame clock via `rt.frame(0.6);` (matching line `337`'s `rt.frame(0.35);`). `Duration` remains used at lines `453`, `464`, `1463`, and `1476`, so no unused-import warning is created.
```diff
diff --git a/crates/basepass-app/tests/e2e_desktop_rune.rs b/crates/basepass-app/tests/e2e_desktop_rune.rs
--- a/crates/basepass-app/tests/e2e_desktop_rune.rs
+++ b/crates/basepass-app/tests/e2e_desktop_rune.rs
@@ -1343,11 +1343,7 @@ fn desktop_e2e_passkey_prf_e2006_error_banner_and_master_password_fallback() {
         "E2006 rejection must trigger the lock-screen reject shake"
     );
 
-    rt.update(|s, tx| {
-        s.clock += Duration::from_millis(600);
-        let now = s.clock;
-        let _ = s.poll(now, tx);
-    });
+    rt.frame(0.6);
     settle_runtime(&mut rt);
     assert_clean_frame_at_rest(&mut rt, size, "passkey-prf-e2006-banner");
```

---

### BLOCKER 3 — `Cargo.lock` missing 4 newly-direct edges in `basepass-import`
- **Seam:** `W7-IMPORT-HARDENING` (`crates/basepass-import/Cargo.toml`) → root `Cargo.lock` (frozen to Integrator)
- **Location:** `crates/basepass-import/Cargo.toml:30-45` vs `Cargo.lock`
- **Verification against `Cargo.lock` and `~/.cargo/registry/src`:**
  - `chacha20 = "0.10.2"` → already locked at `0.10.2` (transitive via `keepass 0.18.14`; same `cipher 0.5.3`).
  - `flate2 = "1.2.0"` → already locked at `1.2.0` (transitive via `keepass 0.18.14` and `zip 4.6.1`).
  - `subtle.workspace = true` → already locked at `2.6.1` (workspace dependency).
  - `twofish = "0.8.0"` → already locked at `0.8.0` (transitive via `keepass 0.18.14`; same `cipher 0.5.3`).
  - `keepass = "0.18.14"` (tightened from `"0.18"`) → already locked at `0.18.14`.
  - **Result:** **0 new crates** will be added to `Cargo.lock`; only the `dependencies` list of `[[package]] name = "basepass-import"` changes. Until refreshed, `--locked` builds and `cargo deny` will fail.
- **Exact fix (Integrator command):**
  ```bash
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace
  ```
  Then confirm `git diff Cargo.lock` adds only the 4 existing crate edges under `basepass-import` and zero new `[[package]]` entries.

---

### BLOCKER 4 — `basepass-app` headless CLI gating and `configure_app_desktop_shell` shortcut/menu registration
- **Seam:** `W7-E2E` (`crates/basepass-app/tests/e2e_desktop_rune.rs:1405`) → `crates/basepass-app/src/{main.rs,lib.rs,desktop/mod.rs}`
- **Finding against pinned `anomalyco/rune@9f5126a`:**
  - Contrary to the note in `lane-reports/W7-E2E.md`, `rune::is_headless()` **does** inspect process CLI args before `App::run()` when built with `--features tooling` (`rune-host/src/app/tooling_hooks.rs:204` → `rune_devtools::tooling::args::parse_process().headless()`), returning `true` for `--tree` and `--snap`.
  - **However, `rune::is_headless()` alone is NOT sufficient** for three concrete reasons:
    1. `Args::headless()` (`rune-devtools/src/tooling/args.rs`) returns `false` for `--scene <name>` alone and for `--help`/`-h` — so `basepass-app --scene workspace-dark` or `basepass-app --help` still spawns `VaultWorkerHandle`, opens `personal.db`, starts IPC/SSH agent, spawns the native tray, and calls `.keep_running()`.
    2. Without `--features tooling` (default build), `rune::is_headless()` unconditionally returns `false` (`tooling_hooks.rs:205-217`), so passing `--scene`/`--tree`/`--snap`/`--help` to a default build still launches background services.
    3. `crates/basepass-app/src/lib.rs:203` calls `crate::desktop::configure_app_desktop_shell(app)` unconditionally, which registers `.on_close_request(tray::handle_close_request)`, `shortcuts::register_global_shortcuts(...)`, and `shortcuts::register_native_menus(...)` (`crates/basepass-app/src/desktop/mod.rs:29-37`) even on headless invocations.
- **Exact fix:** Add a shared `is_headless_cli_invocation()` helper in `crates/basepass-app/src/desktop/mod.rs` (or `lib.rs`) checking `rune::is_headless()` OR CLI flags `--scene` / `--tree` / `--snap` / `--help` / `-h` (including `--flag=value` forms), use it in `main.rs:80`, and gate `on_close_request`, `register_global_shortcuts`, and `register_native_menus` on `!is_headless_cli_invocation()` inside `configure_app_desktop_shell` (keeping `.chrome(shortcuts::desktop_chrome())` intact so layout chrome stays deterministic).
```diff
diff --git a/crates/basepass-app/src/desktop/mod.rs b/crates/basepass-app/src/desktop/mod.rs
--- a/crates/basepass-app/src/desktop/mod.rs
+++ b/crates/basepass-app/src/desktop/mod.rs
@@ -26,14 +26,33 @@ use crate::state::{AppState, ZeroizingVaultState};
 /// Configure desktop-shell hooks (chrome, global shortcuts, native menus, close-request policy)
 /// on a [`rune::App<AppState>`] builder.
+///
+/// On headless CLI audit/help invocations (`--scene`, `--tree`, `--snap`, `--help`, `-h`, or
+/// `rune::is_headless()`), only window chrome is configured — global shortcuts, native menus,
+/// and tray close-request interception are skipped so headless runs stay pure and side-effect-free.
 #[must_use]
 pub fn configure_app_desktop_shell(app: App<AppState>) -> App<AppState> {
+    let app = app.chrome(shortcuts::desktop_chrome());
+    if is_headless_cli_invocation() {
+        return app;
+    }
     let quick_accel = crate::desktop_state::DEFAULT_QUICK_ACCESS_SHORTCUT;
     let lock_accel = crate::desktop_state::DEFAULT_LOCK_SHORTCUT;
-    let app = app
-        .chrome(shortcuts::desktop_chrome())
-        .on_close_request(tray::handle_close_request);
+    let app = app.on_close_request(tray::handle_close_request);
     let app = shortcuts::register_global_shortcuts(app, quick_accel, lock_accel);
     shortcuts::register_native_menus(app)
 }
+
+/// Return `true` when the process was launched for a headless Rune scene/tree/snapshot/help
+/// invocation (works with or without `--features tooling`).
+#[must_use]
+pub fn is_headless_cli_invocation() -> bool {
+    if rune::is_headless() {
+        return true;
+    }
+    std::env::args_os().skip(1).any(|arg| {
+        let s = arg.to_string_lossy();
+        matches!(s.as_ref(), "--scene" | "--tree" | "--snap" | "--help" | "-h")
+            || s.starts_with("--scene=")
+            || s.starts_with("--tree=")
+            || s.starts_with("--snap=")
+    })
+}
diff --git a/crates/basepass-app/src/main.rs b/crates/basepass-app/src/main.rs
--- a/crates/basepass-app/src/main.rs
+++ b/crates/basepass-app/src/main.rs
@@ -77,7 +77,7 @@ fn main() {
     // Keep `--scene ... --tree ... --snap ...` headless audits deterministic with zero background
     // threads or filesystem side effects; load env-overridable client config and spawn the
     // dedicated Tokio worker + native system tray + local X-Wing IPC server on live GUI launches.
-    if !rune::is_headless() {
+    if !basepass_app::desktop::is_headless_cli_invocation() {
         state = state.with_client_config(PrivateBaseClientConfig::from_env());
         if let Ok(worker) = VaultWorkerHandle::spawn(state.inbox.clone()) {
             let db_path = default_personal_vault_path();
```

---

## 2. Integrator Glue List (Strict Apply Order)

1. **Apply Blocker 1** in `crates/basepass-cli/src/commands/portability.rs` (`map_import_error` + `parse_import_bundle_auto` ZIP early-return for `ResourceLimitExceeded` and `1PUX` `ArchiveLimitExceeded`/`ResourceLimitExceeded`).
2. **Apply Blocker 2** in `crates/basepass-app/tests/e2e_desktop_rune.rs:1346-1350` (`rt.frame(0.6);`).
3. **Apply Blocker 4** in `crates/basepass-app/src/desktop/mod.rs` and `crates/basepass-app/src/main.rs` (`is_headless_cli_invocation()` gating worker/tray/IPC/SSH/`.keep_running()` and skipping global shortcuts/menus/close-request in headless mode).
4. **Apply macOS `.window_drag()` glue** (Section 3.1 below — non-blocking, recommended to bundle into the same `basepass-app` pass): add `.window_drag()` drag regions to `lock_screen.rs`, `sidebar.rs`, and `responsive.rs`.
5. **Apply CI tooling-feature follow-up** (Section 3.2 below — optional but recommended): add `cargo test -p basepass-app --features tooling --test e2e_desktop_rune desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services` to `.github/workflows/ci.yml`, and prepend the SPDX header to `lane-reports/W7-E2E.md`.
6. **Refresh `Cargo.lock` (Blocker 3) & run the workspace gate** (one cargo build at a time, `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`):
   - `cargo check --workspace --all-targets` (also refreshes `Cargo.lock`; verify `git diff Cargo.lock` adds 0 new packages)
   - `cargo test -p basepass-import --test hardening_caps` + `cargo test -p basepass-import`
   - `cargo test -p basepass-wasm --test viewer_limits`
   - `cargo test -p basepass-win-plugin --test win_plugin_protocol`
   - `cargo test -p basepass-cli --test e2e_desktop_cli`
   - `cargo test -p basepass-store --test e2e_desktop_vault`
   - `cargo test -p basepass-mcp --test e2e_desktop_mcp`
   - `cargo test -p basepass-ssh --test e2e_desktop_ssh`
   - `cargo test -p basepass-ffi --test e2e_mobile_ffi`
   - `cargo test -p basepass-app --test e2e_desktop_rune`
   - `cargo test -p basepass-app --features tooling --test e2e_desktop_rune desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services`
   - `cargo fmt --all -- --check` & `cargo clippy --workspace --all-targets`
   - Apple RSS benchmark (`platforms/apple/Scripts/measure-autofill-rss.sh`) & Playwright (`portals-chromium`, `extension-chromium`).

---

## 3. Non-Blocking Risks & Follow-Ups

### 3.1 macOS Transparent Titlebar Missing `.window_drag()` (Integrator Glue)
- **Observation:** `crates/basepass-app/src/desktop/shortcuts.rs:97-116` configures macOS with `Chrome { full_size_content: true, traffic_lights: Some((14.0, 14.0)), drag_regions: true }`, but a workspace search confirms **0 calls** to `.window_drag()` anywhere in `crates/basepass-app/src/`.
- **Rune API (`anomalyco/rune@9f5126a`, `crates/rune-el/src/el/layout/pointer.rs:44-76`):**
  - `El::window_drag(self) -> Self` — marks an element as a native macOS titlebar drag handle (press-drag initiates `performWindowDragWithEvent:`, double-click zooms). Companion variants: `El::window_drag_only(self)`, `El::window_drag_thresholded(self)`, and `El::no_window_drag(self)` (for interactive children inside a drag strip).
  - Note: In `LayoutClass::Expanded`, `rune_kit_core::SplitView` and `Toolbar` (`crates/basepass-app/src/views/workspace.rs:248-265`) default `window_drag` to `true` internally (`rune-kit-core/src/shell/{toolbar.rs:117,split.rs:283}`), so the expanded desktop toolbar already gets kit-managed drag regions. However, **three exact views lack any drag region** and make the macOS window completely immovable:
  1. **Lock screen & first-run / Recovery Kit onboarding screen** (`crates/basepass-app/src/views/lock_screen.rs:316-344`, `"lock/root"` and `build_recovery_dialog` at `L347`): No `SplitView`/`Toolbar` and no `.window_drag()` anywhere — on macOS, the window cannot be dragged at all while locked or during Recovery Kit onboarding/setup.
     - *Fix:* Add a dedicated non-interactive macOS top titlebar drag strip (`el().key("lock/titlebar-drag").w_full().h(38.0).window_drag()`) at the top of `"lock/root"` in both the `stack_controls` and centered branches (or mark `"lock/root"` empty outer backdrop with `.window_drag()` while keeping the inner card interactive).
  2. **Workspace sidebar top brand header** (`crates/basepass-app/src/views/sidebar.rs:51-67`, `"sidebar/brand-row"`): Non-interactive Faience brand row directly under the macOS traffic lights (`(14.0, 14.0)`); adding `.window_drag()` makes the sidebar header draggable seamlessly alongside the toolbar.
  3. **Responsive Compact/Medium workspace headers** (`crates/basepass-app/src/views/responsive.rs:280` `phone_list_topbar`, `L405` `phone_detail_topbar`, and `L1783-1797` `medium_tablet_shell` `"responsive/tablet-spacer"`): If a macOS user narrows the window below `1024 pt`, `views::workspace::view` delegates to `views::responsive::workspace_shell`, replacing `SplitView`/`Toolbar` with custom `row()` banners that have no `.window_drag()`. Adding `.window_drag()` to `"responsive/tablet-spacer"` and the non-interactive title/spacer regions in `phone_list_topbar` / `phone_detail_topbar` keeps window dragging working at all widths.

### 3.2 CI & Script Follow-Ups
1. **Headless binary E2E test skipped by default in CI (`.github/workflows/ci.yml`):** `ci.yml` runs `cargo test -p basepass-app --test e2e_desktop_rune` without `--features tooling`, so `desktop_e2e_headless_binary_writes_tree_and_snap_without_starting_background_services` (gated on `#[cfg(all(feature = "tooling", ...))]`) is not executed unless a `--features tooling` invocation is added.
2. **Android `build-rust-android.sh` + `--profile release-small` symbol stripping:** `platforms/android/scripts/build-rust-android.sh:163-199` runs `basepass-bindgen` against the `--profile` `.so` (`release-small` enables `strip = "symbols"` in root `Cargo.toml`). CI currently invokes `--profile debug` (safe), but release-profile UniFFI generation should build an unstripped host `debug` cdylib for `basepass-bindgen`, matching `platforms/apple/Scripts/build-xcframework.sh`.
3. **Private Base CI token provisioning:** `.github/actions/setup-privatebase-git/action.yml` correctly configures `git config` URL rewriting with `PRIVATEBASE_REPO_TOKEN` without leaking secrets, and every action across all 5 workflows is pinned by full 40-char commit SHA. Ensure `PRIVATEBASE_REPO_TOKEN` (read-only access to `BaseDatum/privatebase`) is configured in GitHub repository secrets before remote CI runs.
4. **Playwright `localhost` vs `127.0.0.1` binding (`e2e/web/playwright/extension_chromium.spec.ts:230`):** The passkey hook test navigates to `http://localhost:<port>/fixtures/passkey.html` (required to match Chrome manifest `http://localhost/*`) while `portal_server.ts:265` listens on `127.0.0.1`. Chromium falls back from `::1` to `127.0.0.1` via Happy Eyeballs on standard macOS/Ubuntu runners, but IPv6-only `/etc/hosts` setups could flake unless `portal_server.ts` also checks/binds or test environments keep `127.0.0.1 localhost`.
5. **Contract §9 scene-name drift (informational):** `docs/contracts/wave-7.md` §9 informally listed placeholder snake_case names (`locked`, `vault_list`, etc.), while `crates/basepass-app/src/state.rs:101-132` defines the real 30 `SCENES` (`lock-dark`, `workspace-dark`, etc.). `e2e_desktop_rune.rs` binds directly to `basepass_app::state::SCENES` (30 × 4 contrast modes = 120 checks), which is correct.
6. **Missing SPDX header in `lane-reports/W7-E2E.md`:** Line 1 starts with `# Wave 7 Lane Report — W7-E2E` without the two-line SPDX comment required by Contract §2/§10.

---

## 4. Seam Verification Matrix

| Seam | Status | Verification Summary |
| :--- | :--- | :--- |
| `W7-IMPORT-HARDENING` → `basepass-cli` / workspace `ImportError` matches | **BLOCKED (B1)** | `portability.rs:1039` missing `ResourceLimitExceeded` arm; `portability.rs:723-755` ZIP auto-detect fall-through. `w4_views_state.rs:723` has wildcard arm (OK). Zero other matches in workspace. |
| `W7-IMPORT-HARDENING` → `Cargo.lock` + RustCrypto/keepass/passkey-crypto APIs | **BLOCKED (B3)** | All 4 new direct deps (`chacha20 0.10.2`, `flate2 1.2.0`, `subtle 2.6.1`, `twofish 0.8.0`) + `keepass 0.18.14` already exist in `Cargo.lock` (0 new packages); lockfile refresh required. All `guard.rs` / `limits.rs` / `zip_guard.rs` / `viewer.rs` APIs verified against pinned registry crates. All 6 new fuzz corpus seeds exist and are non-empty. |
| `W7-E2E` Desktop Rune (`e2e_desktop_rune.rs`) → `basepass-app` / `rune@9f5126a` | **BLOCKED (B2, B4)** | B2: `s.clock += Duration::from_millis(600)` compile error at L1347. B4: `main.rs`/`desktop/mod.rs` headless gating incomplete for `--scene`/`--help` and `configure_app_desktop_shell`. Verified clean: 30 `SCENES` × 4 contrast modes, `PaintCommand` enum variants in `rune@9f5126a` (`types.rs:142-257`), zero `#c84b31` Carnelian, `2.0x` text scale, `E2006` banner. |
| `W7-E2E` MCP / SSH / Store / CLI / FFI tests → workspace `pub` APIs | **PASS** | Verified every API exists and is `pub`: `rmcp =3.17.0`, `BasePassMcpHandler::builder_from_runtime`, `call_tool_direct`, `serve_io`, `serve_http`, `DenyAllApprover`, `CallbackApprover`, `E8504`/`E8507`, `mark_revoked`, `SeatBearerToken::generate`, `NonLoopbackBindRefused`, `SshAgentServerHandle`, `SshApprovalGate`, `sign_git_sshsig`, `verify_git_sshsig`, `TravelModeManager::{set_vault_safe_for_travel, enable_travel_mode}`, `EmergencyAccessManager::revoke_grant`, `SendService::{cleanup_expired, read_ephemeral_payload}`. |
| `W7-E2E` Web Playwright → Chrome MV3 manifest & fixtures | **PASS** | Verified `extension/manifests/chrome.manifest.json`, `extension/scripts/build.mjs`, `extension/tokens/basepass.css`, `extension/src/popup/popup.html`, `extension/src/content/overlay.ts`, and `e2e/web/fixtures/portal_server.ts` match every assertion in `extension_chromium.spec.ts` (MV3, zero `host_permissions`, CSP `'self' 'wasm-unsafe-eval'`, MAIN-world `passkey_hook.js`, Closed Shadow DOM, `#12100e`/`#e8dcc8`, `-49`/`-7`). |
| `W7-APPLE-MEM` ↔ `W7-E2E` Apple | **PASS** | All 9 frozen W7-S2 accessibility IDs match 1:1 (`basepass.lockScreen`, `basepass.masterPasswordField`, `basepass.unlockButton`, `basepass.biometricUnlockButton`, `basepass.lockButton`, `basepass.privacyShield`, `basepass.vaultWorkspace`, `basepass.searchField`, `basepass.credentialList`). `Options.relay_presence_discovery = false`, `Options.wake = Wake::Off`, `PRAGMA shrink_memory;`, `malloc_zone_pressure_relief` (`// SAFETY:` documented), `512 KiB`/`1 MiB` PQ stack, standalone `ItemType::Passkey` with `origin`, and `basepass-autofill-rss-bench` all verified. |
| `W7-ANDROID` ↔ `W7-E2E` Android | **PASS** | `WebAuthnJsonCodec`, `FakeVaultGateway`, `MainActivity` view IDs (`res/values/ids.xml`), and `CredentialProviderActivity` API 26–33 safety match 1:1 across all unit and instrumented tests. |
| `W7-WINDOWS` (`AppxManifest.xml`, PS1 script, `basepass-win-plugin`) | **PASS** | CLSID/IID/AAGUID, `basepass-app.exe` / `basepass-win-plugin.exe`, `windows 0.62.2` / `windows-core 0.62.2` (`GUID::try_from(&str)` verified), `#[cfg(windows)]` gating, CTAP2 `is_valid_rp_id_syntax` + nested duplicate text-key + depth-16 guards, and `FUZZ-12` corpus seeds all verified. |
| `W7-CI-FIX` (5 workflows + composite action) | **PASS** | Every script path, Playwright project, Cargo test target, and fuzz target exists; all third-party actions pinned by 40-char SHA; private Private Base auth wired safely via `setup-privatebase-git`. |
| Hygiene (`todo!()`, `#[ignore]`, Carnelian `#c84b31`, `unsafe`) | **PASS** | Zero `todo!()` / `unimplemented!()` / `#[ignore]` introduced; `#c84b31` appears only in assertions banning it; all `unsafe` blocks remain strictly in OS/FFI crates with `// SAFETY:` comments. |

---

## 5. Ownership Violations Audit

- **Ownership violations count:** **0**
- **Overlap count (files touched by >1 lane):** **0**
- **Forbidden/frozen files modified (`Cargo.toml`, `Cargo.lock`, `crates/basepass-app/src/`, `crates/basepass-cli/src/`, `crates/basepass-core/`, `crates/basepass-crypto/`, `crates/basepass-ipc/`, `crates/basepass-theme/`, `crates/basepass-agent/`, `xtask/`, `assets/`, `tokens/`, `extension/src/`, `web/`):** **0**
- **Per-lane file breakdown (90 working-tree paths = 70 modified + 20 untracked, exact match to Contract §5):**
  - `W7-ANDROID`: `platforms/android/**` (excluding `app/src/test/**` and `app/src/androidTest/**`), `lane-reports/W7-ANDROID.md`.
  - `W7-APPLE-MEM`: `crates/basepass-ffi/{Cargo.toml,src/vault.rs,src/bin/basepass-autofill-rss-bench.rs}`, `crates/basepass-store/src/{schema.rs,vault.rs,items.rs}`, `platforms/apple/{BasePassShared/**,BasePassMobile/**,BasePassCredentialProvider/**,Scripts/**,project.yml}`, `lane-reports/W7-APPLE-MEM.md`.
  - `W7-CI-FIX`: `.github/workflows/{ci,apple,android,windows,release}.yml`, `.github/actions/setup-privatebase-git/action.yml`, `lane-reports/W7-CI-FIX.md`.
  - `W7-IMPORT-HARDENING`: `crates/basepass-import/**`, `crates/basepass-wasm/{src/viewer.rs,tests/viewer_limits.rs}`, `fuzz/fuzz_targets/import_parsers.rs`, `fuzz/corpus/import_parsers/01_bitwarden_enc_argon2_cap`, `04_keepass_kdbx{3_high_rounds,4_high_kdf}`, `06_proton_malformed_passkey`, `docs/threat-model.md` (Section 11.1 & 14), `lane-reports/W7-IMPORT-HARDENING.md`.
  - `W7-WINDOWS`: `crates/basepass-win-plugin/**`, `platforms/windows/{AppxManifest.xml,scripts/build-dev-msix.ps1}`, `fuzz/fuzz_targets/cbor_authdata.rs`, `fuzz/corpus/cbor_authdata/{09_adversarial_nested_dup_text_keys,10_adversarial_public_suffix_rpid}`, `docs/threat-model.md` (`FUZZ-12` row — cleanly scoped with `W7-IMPORT-HARDENING` per Contract §5), `lane-reports/W7-WINDOWS.md`.
  - `W7-E2E`: `crates/basepass-{app,store,cli,mcp,ssh,ffi}/tests/e2e_*.rs`, `crates/basepass-{mcp,ssh}/Cargo.toml` (dev-deps only), `e2e/web/**`, `platforms/apple/Tests/**`, `platforms/android/app/src/{test,androidTest}/**`, `lane-reports/W7-E2E.md`.

---

## 6. Post-Quantum (PQ) Register

### 6.1 Regression Check
**Zero PQ regressions** were introduced by any Wave 7 lane:
- Private Base remains pinned to `9ad18789` (hybrid `X-Wing = X25519 + ML-KEM-768` KEM, hybrid `ML-DSA-65 + Ed25519` signatures, `XChaCha20-Poly1305` / `BLAKE3` / `Argon2id`, boxed `ml-dsa 0.1.3` signing matrix on mobile `512 KiB` stack).
- Local IPC (`basepass-ipc`, desktop ↔ browser extension ↔ native host ↔ `basepass-win-plugin`) remains exclusively hybrid `X-Wing` + `XChaCha20-Poly1305`.
- Passkey creation/assertion and CTAP2 / browser / mobile E2E tests continue to advertise and exercise PQ `COSE alg -49` (`ML-DSA-65`) alongside compatibility fallback.
- Send/Request links and WASM viewer remain backed by `link-core` (`X-Wing` + `ML-DSA-65 + Ed25519`).
- `W7-APPLE-MEM` retains full PQ vault/sync/passkey crypto on the bounded `512 KiB` release (`1 MiB` debug) Tokio worker stack without downgrading any primitive.

### 6.2 Classical-Only Paths Still Present (with Justification)

| Surface / Path | Algorithms Used | Scope | Reason Classical-Only Remains Required |
| :--- | :--- | :--- | :--- |
| **External Vault Importers** (`crates/basepass-import/src/{bitwarden,keepass,onepassword,proton,dashlane}/`) | Bitwarden: PBKDF2-HMAC-SHA256 / Argon2id + AES-256-CBC + HMAC-SHA256. KeePass KDB1/KDBX3/KDBX4: AES-256-CBC / Twofish-256-CBC / ChaCha20 + AES-KDF / Argon2d / Argon2id + HMAC-SHA256. | Inbound migration only (one-time decrypt in RAM; immediately re-encrypted into BasePass PQ vault). | Dictated by third-party export file formats; Wave 7 added KDF/decompression resource caps (`FUZZ-02`..`FUZZ-06`), not new classical output formats. |
| **WebAuthn / Passkey Relying-Party Compatibility** (`basepass-core`, `basepass-store`, `basepass-win-plugin`, Apple `ASAuthorization`, Android `CredentialManager`, Chrome `passkey_hook.js`) | `COSE alg -7` (ES256 / P-256), `-8` (EdDSA), `-257` (RS256) negotiated when RP does not accept `-49` (ML-DSA-65). | External website WebAuthn assertions/registrations. | Public WebAuthn RPs and OS WebAuthn brokers (Windows `webauthn.dll`, Apple `ASAuthorization`, Android `CredentialManager`) predominantly require ES256 (`-7`) today; BasePass prefers `-49` whenever advertised by the RP. |
| **Windows `webauthn.dll` Plugin Request Signature** (`crates/basepass-win-plugin/src/webauthn_dll.rs`) | OS-generated DER SPKI operation signing key (ECDSA P-256 / RSA per Windows 11 24H2 broker). | Local OS broker → `basepass-win-plugin` COM call authentication. | Fixed by Microsoft's Windows 11 24H2 `webauthn.dll` ABI (`WebAuthNPluginAddAuthenticator`); the subsequent plugin → desktop hop uses PQ `X-Wing` (`basepass-ipc`). |
| **SSH Agent & Git `SSHSIG`** (`crates/basepass-ssh/`) | Ed25519 (`ssh-ed25519`), ECDSA (`ecdsa-sha2-nistp256`), RSA (`rsa-sha2-256`/`512`) via `ssh-key 0.7.1` / `ssh-agent-lib`. | Local OpenSSH agent protocol & Git commit signing. | Constrained by OpenSSH / Git `SSHSIG` protocol specification and upstream `ssh-key 0.7.1` key types (no standardized PQ SSH user-key signature type in OpenSSH yet; OpenSSH hybrid `mlkem768x25519-sha256` applies to transport KEX, not agent keys). |
| **TOTP One-Time Codes** (`crates/basepass-core/src/totp.rs`) | HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512. | 6–8 digit 2FA codes. | Mandated by RFC 6238 / external relying parties (symmetric MACs are already Grover-resistant for 30 s codes). |
| **FIDO CXF Import/Export & Proton/Bitwarden Imported Passkeys** (`crates/basepass-import/src/{cxf,proton,bitwarden}/`) | PKCS#8 DER / `COSE_Key` ECDSA P-256 / Ed25519. | Cross-manager credential portability. | Required by FIDO Credential Exchange Format (CXF) and third-party passkey exports; stored inside BasePass's PQ-encrypted vault. |
| **Web E2E Loopback Fixture Harness** (`e2e/web/fixtures/portal_server.ts:622-818`) | Node `node:crypto` AES-256-GCM + HKDF-SHA256 + scrypt. | Strictly test-only loopback HTTP fixture harness (`e2e/web/`); never shipped as product code. | Lightweight JS test harness emulating opaque sealed wire blobs for Playwright header/wire-privacy tests; production Send/Request crypto lives exclusively in Rust `link-core` + `basepass-wasm` (`X-Wing` + `ML-DSA-65 + Ed25519`). |
