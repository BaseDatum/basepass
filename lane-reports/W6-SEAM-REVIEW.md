<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Seam Review (`W6-SEAM-REVIEW`)

- **Base Commit:** `adba072` (`docs/contracts/wave-6.md`)
- **Review Scope:** Read-only static audit of all 6 Wave 6 writer lanes (`W6-CI-MATRIX`, `W6-SECURITY`, `W6-DEPS`, `W6-APPLE-PERF`, `W6-LINUX`, `W6-PHONE-UI`) across 110 working-tree files (25 modified, 85 untracked), cross-checked against pinned upstream sources (`anomalyco/rune@9f5126a`, `BaseDatum/privatebase@f51b6f8f`, and `~/.cargo/registry/src`).
- **Execution Mode:** Strict read-only review (zero `cargo`, `rustc`, build, test, formatter, or mutating `git` commands executed).

---

## (a) Verdict

**`BLOCKED — 8 BLOCKERS (3 writer-file fixes + 5 mandatory Integrator glue patches) required before Integrator Gate`**

All 6 writer lanes stayed strictly inside their contracted file ownership (0 violations across 110 files), preserved all post-quantum paths (0 PQ regressions), and aligned their cross-lane APIs, scripts, workflows, and manifests cleanly against the pinned dependencies. However, the workspace will not pass the Integrator Gate (`cargo check --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `test-rune-launch.sh --macos --ios-sim`, and `fuzz` smoke runs) until the **8 blockers** below are applied in order.

### Seam-by-Seam Verification Summary

| Seam | Lanes | Status | Summary |
|---|---|---|---|
| **W6-S1** | `W6-CI-MATRIX` ↔ all lanes | **PASS** | All 40 `uses:` pins across 5 workflows are 40-char SHAs. All referenced scripts (`validate-manifests.sh`, `build-rust-android.sh`, `bootstrap-wrapper.sh`, `build-dev-msix.ps1`, `build-xcframework.sh`, `measure-autofill-rss.sh`, `test-rune-launch.sh`), Rust test targets, `package.json` scripts, Android classes/XMLs, and `e2e/web/fixtures/` IDs exist and match. `deny.toml` and `.cargo/audit.toml` ignores agree with `security-and-web.yml` (`cargo-deny-action` `check all` + `cargo audit` + `Cargo.lock` guard against `crypto-bigint 0.5.` / `rsa 0.9.`). |
| **W6-S2** | `W6-SECURITY` ↔ workspace crates | **BLOCKED (B-2, B-6)** | All 4 fuzz targets call `pub` APIs with verified signatures across `basepass-import` (12 importers + `BrowserFlavor::AutoDetect`), `basepass-ipc::codec`, `basepass-native-host::framing`, `basepass-win-plugin::ctap`, `basepass-wasm::viewer`, `link-core` (`privatebase@f51b6f8f`), `passkey-types 0.6.1`, `passkey-crypto 0.1.2`, and `ciborium 0.2.2`. All 39 corpus seeds are `< 500 B` with zero real secrets. **B-2** (`FUZZ-01` UTF-8 panic in `basepass-import/src/util.rs:65,74`) and **B-6** (root `Cargo.toml` `exclude = ["fuzz"]`) must be fixed before gate. |
| **W6-S3** | `W6-DEPS` ↔ `basepass-ssh`, `basepass-app`, `security-and-web.yml` | **BLOCKED (B-3, B-8)** | Verified against local `ssh-key-0.7.0`, `rsa-0.10.0`, `sha2-0.11.3`, `getrandom-0.4.4`, `rand_core-0.10.1`, `ssh-encoding-0.4.2`: `Comment::as_str_lossy(&self) -> &str`, `rsa::PrivateKey::try_from(&RsaKeypair)`, `SigningKey::<Sha256\|Sha512>::new`, `SysRng`, `UnwrapErr`, and shared `signature = "3"` all match. **B-3** (`basepass-app` dev-dep `getrandom`) is required for `e2e_desktop_rune.rs` to compile; **B-8** (`rsa` missing `"getrandom"` disables PKCS#1 v1.5 blinding) must be fixed before gate. |
| **W6-S4** | `W6-APPLE-PERF` ↔ `basepass-app`, `basepass-ffi`, `W6-PHONE-UI` | **BLOCKED (B-4, B-5, B-7)** | `basepass-ios-sim.rs` uses only `basepass-theme`, `rune`, `rune-kit-core` (`#![forbid(unsafe_code)]`, verified against `rune@9f5126a` `App::run` / `RuneIosSceneDelegate`). `basepass-autofill-rss-bench.rs` matches `FfiVaultHandle` verbatim; `AutoFillMemoryBudgetTests.swift` matches `LiveFfiVaultClient`, `CredentialProviderEngine`, and `MockBasePassVaultClient`. Scene names in `apple_rune_launch.rs:229-239` match `W6-PHONE-UI` verbatim. **B-4** (`state.rs` + `e2e_desktop_rune.rs`), **B-5** (`basepass-app/Cargo.toml` + `lib.rs` iOS target-gating), and **B-7** (`basepass-autofill-rss-bench.rs` clippy lints) must be fixed. |
| **W6-S5** | `W6-LINUX` ↔ `basepass-{app,cli,native-host}`, `ci.yml` | **PASS** | All 18 files under `platforms/linux/` match actual binary names (`basepass-app`, `bp`, `basepass`, `basepass-native-host`), root license files (`LICENSE-APACHE`, `LICENSE-MIT`), and all 11 read-only hicolor icons under `assets/brand/out/linux/hicolor/`. All 8 executable scripts (`validate-manifests.sh`, `build-{deb,rpm,appimage,flatpak}.sh`, `AppRun`, `postinst`, `prerm`, `install-native-messaging.sh`) have `+x` mode bits. |
| **W6-S6** | `W6-PHONE-UI` ↔ `state.rs`, `e2e_desktop_rune.rs`, `apple_rune_launch.rs` | **BLOCKED (B-1, B-4)** | All 8 compact views + `responsive.rs` + `responsive_state.rs` + `responsive_headless.rs` match `rune@9f5126a`, `rune-kit-core`, and `basepass-theme` APIs cleanly, enforce `>= 44 pt` touch targets, include `"inspector-root"` / `"responsive/open-inspector-btn"` hooks, and have zero `.unwrap()`/`todo!()`/`#[ignore]` regressions. **B-1** (unused `Button`/`ControlSize` imports in `views/passkeys.rs:19`) and **B-4** (`state.rs` 26 → 30 + `e2e_desktop_rune.rs` 26 → 30) must be fixed. |

---

## (b) Numbered BLOCKERS (Must Fix Before Gate)

### BLOCKER-1 — Unused Imports in `crates/basepass-app/src/views/passkeys.rs` (`W6-PHONE-UI`)
- **Location:** `crates/basepass-app/src/views/passkeys.rs:19`
- **Root Cause:** `Button` and `ControlSize` remain in the `use rune_kit_core::{ ... };` import list after `inspector_view` switched to `compact_button(...)`, while neither type is referenced anywhere in the file (only `IconButton` and `ButtonVariant` are used). This fails `cargo clippy --workspace --all-targets -- -D warnings` (Gate Step 3 and `.github/workflows/ci.yml`).
- **Exact Fix:**
```diff
--- a/crates/basepass-app/src/views/passkeys.rs
+++ b/crates/basepass-app/src/views/passkeys.rs
@@ -16,7 +16,7 @@ use basepass_core::ids::ItemId;
 use basepass_theme::{BasePassExt, Kit, icons};
 use rune::{El, LiveRegion, ScrollSpec, Tx, col, row, text};
 use rune_kit_core::{
-    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Divider, IconButton,
+    Badge, BadgeVariant, ButtonVariant, Callout, Divider, IconButton,
     IconButtonVariant, Switch, TextInput,
 };
```

---

### BLOCKER-2 — Confirmed `FUZZ-01`: UTF-8 Char-Boundary Slicing Panic in `crates/basepass-import/src/util.rs` (`W6-SECURITY`)
- **Location:** `crates/basepass-import/src/util.rs:65` and `crates/basepass-import/src/util.rs:74`
- **Root Cause:** `trimmed[..10]` and `trimmed[..8]` slice `&str` at raw byte offsets without checking UTF-8 character boundaries. Any untrusted import containing a multi-byte UTF-8 string whose byte 8 or 10 lands mid-codepoint (e.g., `"€€€€"` [12 bytes, char boundary at 9/12] or `"€€€"` [9 bytes, char boundary at 6/9]) triggers a panic across every importer and will immediately crash `fuzz/fuzz_targets/import_parsers.rs`.
- **Exact Fix:**
```diff
--- a/crates/basepass-import/src/util.rs
+++ b/crates/basepass-import/src/util.rs
@@ -62,7 +62,7 @@ pub(crate) fn parse_totp(
         return Err(TotpError::EmptySecret);
     }
 
-    if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
+    if trimmed.get(..10).is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://")) {
         let normalized = if trimmed.starts_with("otpauth://") {
             Zeroizing::new(trimmed.to_owned())
         } else {
@@ -71,7 +71,7 @@ pub(crate) fn parse_totp(
         return TotpSecret::from_otpauth_uri(&normalized);
     }
 
-    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("steam://") {
+    if trimmed.get(..8).is_some_and(|prefix| prefix.eq_ignore_ascii_case("steam://")) {
         let seed = trimmed[8..].trim();
         return TotpSecret::from_base32(
             seed,
```
*(Also add a regression unit test in `crates/basepass-import/src/util.rs` verifying `parse_totp("€€€€", None, None)` and `parse_totp("€€€", None, None)` return `Err(...)` without panicking.)*

---

### BLOCKER-3 — Missing `getrandom` Dev-Dependency in `crates/basepass-app/Cargo.toml` (`W6-DEPS` Glue)
- **Location:** `crates/basepass-app/Cargo.toml:71-74` (referenced by `crates/basepass-app/tests/e2e_desktop_rune.rs:17,1140`)
- **Root Cause:** `W6-DEPS` migrated `crates/basepass-app/tests/e2e_desktop_rune.rs` from `ssh_key::rand_core::OsRng` to `getrandom::SysRng` + `ssh_key::rand_core::UnwrapErr`, but `crates/basepass-app/Cargo.toml` is Integrator-owned and does not declare `getrandom` in `[dev-dependencies]`. `e2e_desktop_rune` will not compile until added.
- **Exact Fix:** *(Applied together with BLOCKER-5 in `crates/basepass-app/Cargo.toml`.)*
```diff
--- a/crates/basepass-app/Cargo.toml
+++ b/crates/basepass-app/Cargo.toml
@@ -69,6 +69,7 @@ basepass-platform = { workspace = true, features = ["fido2"] }
 privatebase-native = { workspace = true, features = ["fido2"] }
 
 [dev-dependencies]
+getrandom = { version = "0.4.4", features = ["sys_rng"] }
 rune = { workspace = true, features = ["cpu-boot", "headless"] }
 rune-headless.workspace = true
 tempfile = "3.27.0"
```

---

### BLOCKER-4 — Wire 4 New `RESPONSIVE_SCENES` into `state.rs` (26 → 30) and Update `e2e_desktop_rune.rs` in Lockstep (`W6-PHONE-UI` ↔ `W6-APPLE-PERF` Glue)
- **Locations:**
  - `crates/basepass-app/src/state.rs:2065-2077` (`SCENES` currently has 26 entries)
  - `crates/basepass-app/tests/e2e_desktop_rune.rs:158-195` (`expected_scene_names` and `assert_eq!(actual_names.len(), 26, ...)`)
- **Root Cause:** `W6-PHONE-UI` added 4 new scenes to `RESPONSIVE_SCENES` (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`), and `W6-APPLE-PERF`'s `crates/basepass-app/tests/apple_rune_launch.rs:229-239` asserts that `basepass-app --list-scenes` prints all 4. Until `state.rs::SCENES` appends them, `test-rune-launch.sh --macos` fails; once `state.rs::SCENES` appends them, `e2e_desktop_rune.rs:194` fails unless updated from 26 to 30 in lockstep.
- **Exact Fix (`crates/basepass-app/src/state.rs`):**
```diff
--- a/crates/basepass-app/src/state.rs
+++ b/crates/basepass-app/src/state.rs
@@ -2065,13 +2065,29 @@ pub const SCENES: &[(&str, fn(&mut AppState))] = &[
     (
         "responsive-phone-drawer",
         crate::responsive_state::scene_responsive_phone_drawer,
     ),
     (
         "responsive-tablet-split",
         crate::responsive_state::scene_responsive_tablet_split,
     ),
+    (
+        "responsive-phone-watchtower",
+        crate::responsive_state::scene_responsive_phone_watchtower,
+    ),
+    (
+        "responsive-phone-import-export",
+        crate::responsive_state::scene_responsive_phone_import_export,
+    ),
+    (
+        "responsive-phone-audit",
+        crate::responsive_state::scene_responsive_phone_audit,
+    ),
+    (
+        "responsive-phone-passkeys",
+        crate::responsive_state::scene_responsive_phone_passkeys,
+    ),
 ];
```
- **Exact Fix (`crates/basepass-app/tests/e2e_desktop_rune.rs`):**
```diff
--- a/crates/basepass-app/tests/e2e_desktop_rune.rs
+++ b/crates/basepass-app/tests/e2e_desktop_rune.rs
@@ -155,7 +155,7 @@ fn assert_clean_frame_at_rest(
 }
 
 #[test]
-fn all_26_named_scenes_preserved_and_clean_across_all_4_contrast_modes() {
+fn all_30_named_scenes_preserved_and_clean_across_all_4_contrast_modes() {
     let expected_scene_names = [
         // Wave 2 core (8)
         "lock-dark",
@@ -188,10 +188,15 @@ fn all_26_named_scenes_preserved_and_clean_across_all_4_contrast_modes() {
         "responsive-phone-detail",
         "responsive-phone-drawer",
         "responsive-tablet-split",
+        // Wave 6 phone views (4)
+        "responsive-phone-watchtower",
+        "responsive-phone-import-export",
+        "responsive-phone-audit",
+        "responsive-phone-passkeys",
     ];
 
     let actual_names: Vec<&str> = SCENES.iter().map(|&(name, _)| name).collect();
-    assert_eq!(actual_names.len(), 26, "must preserve all 26 named scenes");
+    assert_eq!(actual_names.len(), 30, "must preserve all 30 named scenes");
     assert_eq!(actual_names, expected_scene_names);
```

---

### BLOCKER-5 — Wire `ios-sim` Feature, Binary, and iOS Target-Gating in `crates/basepass-app/{Cargo.toml,src/lib.rs}` (`W6-APPLE-PERF` Glue)
- **Locations:**
  - `crates/basepass-app/Cargo.toml:18-64`
  - `crates/basepass-app/src/lib.rs:11-12`
- **Root Cause:** `platforms/apple/Scripts/test-rune-launch.sh:289-293` invokes `cargo build -p basepass-app --bin basepass-ios-sim --features ios-sim --target aarch64-apple-ios-sim`. Without registering `[[bin]] name = "basepass-ios-sim"`, `ios-sim = []`, scoping desktop-only crates (`basepass-ssh`, `basepass-ipc`, `basepass-platform`, `basepass-agent`, `basepass-import`, `basepass-store`, `basepass-watchtower`, `passkey-*`, `privatebase*`, `tokio`) under `[target.'cfg(not(target_os = "ios"))'.dependencies]`, and gating `crates/basepass-app/src/lib.rs` with `#![cfg(not(target_os = "ios"))]`, the iOS Simulator Rune build fails immediately.
- **Compatibility Verified:**
  - Target-gated optional dependencies referenced via `dep:` in `[features]` (`fido2 = ["basepass-platform/fido2", "dep:privatebase-native", "privatebase-native/fido2"]`) are standard Cargo syntax (verified in cached `jiff-0.2.35/Cargo.toml:90-91,220-248`).
  - Crate-root `#![cfg(not(target_os = "ios"))]` below `#![forbid(unsafe_code)]` is standard Rust (verified in cached `clipboard-win-5.5.1/src/lib.rs:1`, `dns-lookup-4.0.2/src/lib.rs:77`, `flexaudio-os-linux-0.8.2/src/lib.rs:26`) and leaves macOS/Linux/Windows builds 100% unchanged.
  - `crates/basepass-app/src/bin/basepass-ios-sim.rs` imports only `basepass_theme`, `rune`, and `rune_kit_core` (zero `basepass_app` or desktop crate imports, zero `#[cfg]` platform-specific calls, so it also compiles cleanly on macOS/Linux under `--features ios-sim` or `--all-features`).
- **Exact Fix (`crates/basepass-app/Cargo.toml` — combines BLOCKER-3 + BLOCKER-5):**
```diff
--- a/crates/basepass-app/Cargo.toml
+++ b/crates/basepass-app/Cargo.toml
@@ -19,29 +19,24 @@ path = "src/lib.rs"
 name = "basepass-app"
 path = "src/main.rs"
 
+[[bin]]
+name = "basepass-ios-sim"
+path = "src/bin/basepass-ios-sim.rs"
+required-features = ["ios-sim"]
+
 [features]
 default = []
 # Enable Rune CLI headless tooling (`--scene`, `--tree`, `--snap`, `--help`) for audits.
 tooling = ["rune/tooling", "rune/cpu-boot", "rune/png"]
 # Opt-in USB FIDO2 CTAP2 hardware security key unlock (requires libudev on Linux).
 fido2 = ["basepass-platform/fido2", "dep:privatebase-native", "privatebase-native/fido2"]
+# Standalone iOS Simulator Rune launch binary (BP-42 / Seam W6-S4).
+ios-sim = []
 
 [lints]
 workspace = true
 
 [dependencies]
 base64.workspace = true
-basepass-agent.workspace = true
 basepass-core.workspace = true
 basepass-crypto.workspace = true
-basepass-import.workspace = true
-basepass-ipc.workspace = true
-basepass-platform.workspace = true
-basepass-ssh.workspace = true
-basepass-store.workspace = true
 basepass-theme.workspace = true
-basepass-watchtower.workspace = true
-passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
-passkey-types = "0.6.1"
-privatebase.workspace = true
-privatebase-native = { workspace = true, optional = true }
 rune.workspace = true
 rune-kit-core = { workspace = true, features = [
     "extra-widgets",
@@ -54,10 +49,23 @@ rune-kit-core = { workspace = true, features = [
 ] }
 serde.workspace = true
 serde_json.workspace = true
-tokio.workspace = true
 url = "2.5.9"
 uuid.workspace = true
 zeroize.workspace = true
+
+[target.'cfg(not(target_os = "ios"))'.dependencies]
+basepass-agent.workspace = true
+basepass-import.workspace = true
+basepass-ipc.workspace = true
+basepass-platform.workspace = true
+basepass-ssh.workspace = true
+basepass-store.workspace = true
+basepass-watchtower.workspace = true
+passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
+passkey-types = "0.6.1"
+privatebase.workspace = true
+privatebase-native = { workspace = true, optional = true }
+tokio.workspace = true
 
 # Wave 4 Ruling #4: FIDO2 CTAP2 is enabled by default on macOS and Windows desktop builds,
 # while staying opt-in (`--features fido2`) on Linux so headless Linux CI needs no libudev.
@@ -66,6 +74,7 @@ basepass-platform = { workspace = true, features = ["fido2"] }
 privatebase-native = { workspace = true, features = ["fido2"] }
 
 [dev-dependencies]
+getrandom = { version = "0.4.4", features = ["sys_rng"] }
 rune = { workspace = true, features = ["cpu-boot", "headless"] }
 rune-headless.workspace = true
 tempfile = "3.27.0"
```
- **Exact Fix (`crates/basepass-app/src/lib.rs`):**
```diff
--- a/crates/basepass-app/src/lib.rs
+++ b/crates/basepass-app/src/lib.rs
@@ -9,6 +9,7 @@
 //! the UI frame loop performs zero blocking I/O and returns `false` from `poll()` at rest.
 
 #![forbid(unsafe_code)]
+#![cfg(not(target_os = "ios"))]
```

---

### BLOCKER-6 — Root `Cargo.toml` Missing `exclude = ["fuzz"]` & `.gitignore` Missing Wave 6 Output Directories (`W6-SECURITY` / `W6-APPLE-PERF` Glue)
- **Locations:**
  - `Cargo.toml:4-10`
  - `.gitignore:1-29`
- **Root Cause:** `fuzz/` is a standalone `[workspace]` with `libfuzzer-sys` (required by `cargo-fuzz` and Contract §5.2). Without `exclude = ["fuzz"]` in root `Cargo.toml`, Cargo tools and `cargo deny` warn or mis-resolve nested workspace boundaries; without ignoring `fuzz/target/`, `fuzz/artifacts/`, and `target/apple/`, Integrator Gate runs dirty the working tree.
- **Exact Fix (`Cargo.toml`):**
```diff
--- a/Cargo.toml
+++ b/Cargo.toml
@@ -6,6 +6,7 @@ resolver = "3"
 members = [
     "crates/*",
     "xtask",
 ]
+exclude = ["fuzz"]
```
- **Exact Fix (`.gitignore`):**
```diff
--- a/.gitignore
+++ b/.gitignore
@@ -1,6 +1,11 @@
 # Build artifacts
 target/
+target/apple/
 /dist
+
+# Fuzzing build & crash artifacts
+fuzz/target/
+fuzz/artifacts/
```

---

### BLOCKER-7 — Clippy `-D warnings` Violations in `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs` (`W6-APPLE-PERF`)
- **Locations:**
  - `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs:161`
  - `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs:477`
- **Root Cause:**
  1. Line 161 calls `return Err(usage().to_owned());`, where `usage()` already returns `String` (line 105: `fn usage() -> String`), triggering `clippy::redundant_clone`.
  2. Line 477 writes `index % 4 == 0`, triggering `clippy::manual_is_multiple_of` (warn-by-default Clippy lint on Rust 1.94+ / edition 2024).
  While default `cargo clippy --workspace --all-targets` skips this binary due to `required-features = ["rss-bench"]`, any `cargo clippy -p basepass-ffi --features rss-bench --all-targets -- -D warnings` or `--all-features` check fails.
- **Exact Fix:**
```diff
--- a/crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs
+++ b/crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs
@@ -158,7 +158,7 @@ fn parse_args() -> Result<CliArgs, String> {
                 items = parsed;
             }
             "-h" | "--help" => {
-                return Err(usage().to_owned());
+                return Err(usage());
             }
             other => {
                 return Err(format!("unknown argument '{other}'\n{}", usage()));
@@ -474,7 +474,7 @@ fn build_seeded_login(index: u32, now_ms: u64) -> Result<VaultItem, String> {
             format!("Service Entry #{index}"),
             format!("user-{index}@service-{index}.bench.example"),
             format!("https://app-{index}.bench.example/login"),
-            index % 4 == 0,
+            index.is_multiple_of(4),
         )
     };
```

---

### BLOCKER-8 — Unblinded RSA PKCS#1 v1.5 Signing in `crates/basepass-ssh/Cargo.toml` (`W6-DEPS`)
- **Location:** `crates/basepass-ssh/Cargo.toml:25`
- **Root Cause:** `W6-DEPS` upgraded `rsa` from `0.9.10` to `0.10.0` specifically to remediate `RUSTSEC-2023-0071` (Marvin RSA timing side-channel), setting `rsa = { version = "0.10.0", default-features = false, features = ["std", "pkcs1v15"] }`. In `rsa-0.10.0/src/pkcs1v15/signing_key.rs:132`, `SigningKey::<D>::try_sign` delegates to `sign_with_default_rng`, which uses `getrandom::SysRng` for RSA blinding **only** when `rsa`'s `"getrandom"` feature is enabled — otherwise it silently falls back to `DummyRng` (unblinded signing). Verified directly in `ssh-key-0.7.0/Cargo.toml:94-97`: `ssh-key`'s `"getrandom"` feature enables `"cipher/getrandom"` and `"rand_core"`, **not** `"rsa/getrandom"`. Re-enabling `"getrandom"` on `rsa` restores OS-RNG RSA blinding with zero new crates (`getrandom 0.4.4` is already in `basepass-ssh`).
- **Exact Fix:**
```diff
--- a/crates/basepass-ssh/Cargo.toml
+++ b/crates/basepass-ssh/Cargo.toml
@@ -22,7 +22,7 @@ basepass-platform.workspace = true
 basepass-store.workspace = true
 futures = "0.3.34"
 hex = "0.4.3"
-rsa = { version = "0.10.0", default-features = false, features = ["std", "pkcs1v15"] }
+rsa = { version = "0.10.0", default-features = false, features = ["std", "pkcs1v15", "getrandom"] }
 serde.workspace = true
 sha2 = "0.11.3"
```

---

## (c) Integrator Glue List (In Exact Apply Order)

Apply these edits sequentially **before** running any `cargo` / Xcode / Playwright / Linux gate commands:

1. **Root workspace & ignore hygiene (BLOCKER-6):**
   - Edit `Cargo.toml`: add `exclude = ["fuzz"]` under `[workspace]`.
   - Edit `.gitignore`: add `target/apple/`, `fuzz/target/`, and `fuzz/artifacts/`.
2. **Security & crypto hardening fixes (BLOCKER-2, BLOCKER-8):**
   - Edit `crates/basepass-import/src/util.rs:65,74`: replace byte slicing (`trimmed[..10]`, `trimmed[..8]`) with `.get(..10).is_some_and(...)` / `.get(..8).is_some_and(...)` and add a UTF-8 boundary regression unit test.
   - Edit `crates/basepass-ssh/Cargo.toml:25`: add `"getrandom"` to `rsa` features (`["std", "pkcs1v15", "getrandom"]`).
3. **Writer clippy fixes (BLOCKER-1, BLOCKER-7):**
   - Edit `crates/basepass-app/src/views/passkeys.rs:19`: remove unused `Button` and `ControlSize` imports.
   - Edit `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs:161,477`: replace `usage().to_owned()` with `usage()` and `index % 4 == 0` with `index.is_multiple_of(4)`.
4. **`basepass-app` manifest & iOS crate gate (BLOCKER-3, BLOCKER-5):**
   - Edit `crates/basepass-app/Cargo.toml`: add `[[bin]] name = "basepass-ios-sim"`, `ios-sim = []`, `[target.'cfg(not(target_os = "ios"))'.dependencies]` split, and `getrandom = { version = "0.4.4", features = ["sys_rng"] }` in `[dev-dependencies]`.
   - Edit `crates/basepass-app/src/lib.rs:12`: add `#![cfg(not(target_os = "ios"))]` immediately below `#![forbid(unsafe_code)]`.
5. **Scene registry & E2E lockstep update (BLOCKER-4):**
   - Edit `crates/basepass-app/src/state.rs:2065-2077`: append the 4 new `RESPONSIVE_SCENES` (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`) to `SCENES` (26 → 30).
   - Edit `crates/basepass-app/tests/e2e_desktop_rune.rs:158-195`: update `expected_scene_names` and `assert_eq!(actual_names.len(), 30, ...)` (and optionally add the 4 Wave 6 scene names to `crates/basepass-app/tests/apple_rune_launch.rs:174-181`, see NB-3).
6. **Optional quick polish before Gate (NB-1, NB-2):**
   - Edit `platforms/apple/Scripts/test-rune-launch.sh:272,319`: fix `x86_64-apple-ios-sim` → `x86_64-apple-ios`.
   - Edit `platforms/linux/README.md:50-53`: fix `--features fido2` → `--features basepass-app/fido2`.
7. **Run formatting & lockfile update, then execute Integrator Gate (single cargo process at a time, `CARGO_BUILD_JOBS=4`, `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`):**
   - `cargo fmt --all` (no-compile writer lanes could not run `rustfmt`)
   - `cargo check --workspace` (fetches `ssh-key 0.7.1`, `ssh-agent-lib 0.7.0-rc.0`, updates `Cargo.lock`; verify `Cargo.lock` has zero `crypto-bigint 0.5.` and zero `rsa 0.9.`)
   - `cargo clippy --workspace --all-targets -- -D warnings` and `cargo clippy -p basepass-ffi --features rss-bench --all-targets -- -D warnings` and `cargo clippy -p basepass-app --features ios-sim --bin basepass-ios-sim -- -D warnings`
   - `cargo test -p basepass-ssh`, `cargo test -p basepass-import`, `cargo test -p basepass-app --test responsive_headless --test e2e_desktop_rune --test apple_rune_launch`
   - `cargo check --manifest-path fuzz/Cargo.toml` (fetches `libfuzzer-sys 0.4.13`) + fuzz smoke tests
   - `platforms/linux/tests/validate-manifests.sh`
   - `platforms/apple/Scripts/measure-autofill-rss.sh --profile release-small` and `platforms/apple/Scripts/test-rune-launch.sh --macos --ios-sim`
   - `cargo deny check all` and `cargo audit`

---

## (d) Non-Blocking Risks & Follow-Ups

1. **NB-1 — Invalid Intel iOS Simulator Target Triple in `platforms/apple/Scripts/test-rune-launch.sh:272,319` (`W6-APPLE-PERF`):**
   - Line 272 sets `x86_64) sim_target="x86_64-apple-ios-sim" ;;` and line 319 checks `if [ "$sim_target" = "x86_64-apple-ios-sim" ]; then`. Rust's actual Intel iOS Simulator target triple is `x86_64-apple-ios` (as `measure-autofill-rss.sh:362` correctly uses). Harmless on Apple Silicon (`arm64` → `aarch64-apple-ios-sim`), fails on Intel Macs.
   - Fix: replace both occurrences of `x86_64-apple-ios-sim` with `x86_64-apple-ios`.
2. **NB-2 — Multi-Package Feature Syntax in `platforms/linux/README.md:50-53` (`W6-LINUX`):**
   - The example command `cargo build --release -p basepass-app --features fido2 -p basepass-cli -p basepass-native-host` fails in Cargo because `basepass-cli` and `basepass-native-host` do not define a `fido2` feature.
   - Fix: change `--features fido2` to `--features basepass-app/fido2`.
3. **NB-3 — Unconditional Scene Assertion Coverage in `crates/basepass-app/tests/apple_rune_launch.rs:172-187` (`W6-APPLE-PERF`):**
   - `scenes_registry_exposes_wave4_and_wave6_apple_launch_scenes` currently asserts only the 6 Wave 2/4 scenes in the unconditional test (the 4 Wave 6 scenes are asserted inside `#[cfg(all(target_os = "macos", feature = "tooling"))]` at L229-239). Once BLOCKER-4 wires `state.rs`, adding the 4 Wave 6 scene names to L174-181 makes the cross-platform unit test match its name.
4. **NB-4 — Pre-Existing Byte-Slice Pattern in `crates/basepass-ssh/src/transport.rs:77` (Pre-W6):**
   - `trimmed[..WINDOWS_PIPE_PREFIX.len()]` uses the same raw byte-slice pattern as `FUZZ-01`. Low severity (input comes from local socket/pipe configuration rather than untrusted import files), but worth replacing with `.get(..WINDOWS_PIPE_PREFIX.len())` in a follow-up.
5. **NB-5 — Uncached Crates & Prerelease Pin (`W6-DEPS` / `W6-SECURITY`):**
   - `ssh-key 0.7.1`, `ssh-agent-lib 0.7.0-rc.0`, and `libfuzzer-sys 0.4.13` are not yet in `~/.cargo/registry/src`; the Integrator Gate will fetch them from crates.io for the first time (local review verified APIs against cached `ssh-key-0.7.0`, `rsa-0.10.0`, `sha2-0.11.3`, `getrandom-0.4.4`, `rand_core-0.10.1`, and `ssh-encoding-0.4.2`).
   - Track upgrading `ssh-agent-lib = "=0.7.0-rc.0"` to stable `0.7.0` once upstream tags it.
6. **NB-6 — Runtime Verifications Pending Integrator Gate on Machine `333` & CI:**
   - **30 MiB iOS AutoFill peak `phys_footprint`:** 19 MiB mobile Argon2id leaves ~11 MiB headroom for SQLite, `basepass-ffi`, Tokio, and `ML-DSA-65`; validate live with `measure-autofill-rss.sh --profile release-small`.
   - **Dynamic `2.0x` text scale & `cargo fmt --all`:** Verify handwritten no-compile Rust formatting and compact phone overflow behavior at runtime.
   - **`FUZZ-02..16`:** 15 non-panic hardening items logged in `docs/threat-model.md` and `lane-reports/W6-SECURITY.md` (ZIP ratio/entry limits, KDBX4 Argon2 ceiling, CBOR nesting limits) remain scheduled for Wave 7.
   - **Xcode / Signing:** `platforms/apple/project.yml` splits macOS vs iOS `TEST_HOST`; verify `xcodegen` + `xcodebuild test CODE_SIGNING_ALLOWED=NO` for `BasePassUnitTests` and `BasePassUITests`.
   - **Future PQ SSH Opportunity:** `ssh-key 0.7.x` now includes optional `mldsa44-ed25519` and `mldsa87-p384` features; evaluate once OpenSSH standardizes PQ SSH user key types.

---

## (e) Ownership Violations

**0 ownership violations.**

All 110 modified/untracked files in `git status --short --untracked-files=all` were verified against `docs/contracts/wave-6.md §5`:
- **`W6-CI-MATRIX` (10 files):** `.github/workflows/{ci,android,apple,security-and-web,windows}.yml`, `e2e/web/playwright.config.ts`, `e2e/web/playwright/extension_firefox.spec.ts`, `platforms/android/app/build.gradle.kts`, `platforms/android/app/src/test/kotlin/app/basepass/android/RobolectricServicesUnitTest.kt`, `lane-reports/W6-CI-MATRIX.md`.
- **`W6-SECURITY` (47 files):** `docs/threat-model.md`, `fuzz/{Cargo.toml,README.md,fuzz_targets/*.rs,corpus/**}` (39 corpus seeds), `lane-reports/W6-SECURITY.md`.
- **`W6-DEPS` (8 files):** `crates/basepass-ssh/{Cargo.toml,src/keys.rs,src/git.rs,tests/ssh_agent_integration.rs}`, `crates/basepass-app/tests/e2e_desktop_rune.rs` (confirmed diff touches only the 2 `OsRng` → `UnwrapErr(SysRng)` / `getrandom::SysRng` lines per Contract §5.3), `deny.toml`, `.cargo/audit.toml`, `lane-reports/W6-DEPS.md`.
- **`W6-APPLE-PERF` (11 files):** `crates/basepass-ffi/{Cargo.toml,src/bin/basepass-autofill-rss-bench.rs}`, `crates/basepass-app/{src/bin/basepass-ios-sim.rs,tests/apple_rune_launch.rs}`, `platforms/apple/{project.yml,Scripts/{phys_footprint.py,measure-autofill-rss.sh,test-rune-launch.sh},Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift,Tests/BasePassUITests/BasePassRuneLaunchUITests.swift}`, `lane-reports/W6-APPLE-PERF.md`.
- **`W6-LINUX` (19 files):** all 18 files under `platforms/linux/**`, `lane-reports/W6-LINUX.md`.
- **`W6-PHONE-UI` (15 files):** `crates/basepass-app/src/responsive_state.rs`, `crates/basepass-app/src/views/{workspace,responsive,sidebar,lock_screen,audit,watchtower,shared_vaults,import_export,passkeys,sends,requests,seats}.rs`, `crates/basepass-app/tests/responsive_headless.rs`, `lane-reports/W6-PHONE-UI.md`.

No file was touched by two lanes, no unowned root/glue file (`Cargo.toml`, `.gitignore`, `crates/basepass-app/{Cargo.toml,src/lib.rs,src/state.rs}`, `crates/basepass-import/src/util.rs`, `xtask/`, `assets/`) was modified by any writer lane, and static hygiene checks passed cleanly (0 missing SPDX headers, 0 `todo!()`/`unimplemented!()`, 0 `#[ignore]`, 0 `.unwrap()`/`.expect()` in production code, `#![forbid(unsafe_code)]` on every new pure-Rust binary/test).

---

## (f) Post-Quantum Register

**Zero post-quantum regressions across all 6 lanes.**

### Verified Post-Quantum & Grover-Safe Paths Preserved / Exercised in Wave 6
- **Hybrid KEM & Key Wrapping:** Private Base `X-Wing` (`ML-KEM-768 + X25519`) for vault sharing, device-link, Sends, Sensitive-Data Requests (`sk_req`), and local X-Wing IPC (`basepass-ipc`) — untouched and exercised in `fuzz/fuzz_targets/{ipc_framing,share_link_decoding}.rs` and `W6-PHONE-UI` compact views.
- **Post-Quantum WebAuthn Passkeys:** `ML-DSA-65` (COSE `-49`) default (`pq-passkeys` feature) preserved across `basepass-core`/`basepass-ffi`/`basepass-app`, explicitly benchmarked inside the 30 MiB iOS AutoFill RSS harness (`basepass-autofill-rss-bench.rs` and `AutoFillMemoryBudgetTests.swift`), and fuzzed in `fuzz/fuzz_targets/cbor_authdata.rs`.
- **Symmetric Vault & Record Encryption / KDF / Hashing:** 256-bit Grover-safe `XChaCha20-Poly1305` / `AES-256-GCM-SIV`, `BLAKE3`, and `Argon2id` (`KdfTargetProfile::MobileLowMemory` 19 MiB on iOS AutoFill; full desktop parameters on desktop) preserved across all lanes.
- **Zero Server Component:** No backend crate, relay, or hosted API was introduced by any lane; Private Base remains the sole backend.

### Classical-Only Paths Still Present (Approved External-Protocol / OS-Hardware Exceptions)

| Classical Primitive | Locations | Justification |
|---|---|---|
| **SSH User Keys (`Ed25519`, `ECDSA P-256/P-384/P-521`, `RSA >= 2048` w/ SHA-256/SHA-512)** | `crates/basepass-ssh/{src/keys.rs,src/git.rs,tests/ssh_agent_integration.rs}`, `W6-DEPS` | External OpenSSH (`RFC 8332` / `PROTOCOL.agent` / `SSHSIG`) interoperability with Git forges and SSH servers. Legacy SHA-1 `ssh-rsa` and DSA are strictly rejected; `rsa 0.10.0` removes `RUSTSEC-2023-0071` (`crypto-bigint 0.5`); **BLOCKER-8** restores OS-RNG RSA blinding via `rsa/getrandom`. |
| **WebAuthn Fallback (`ES256`, COSE `-7`, ECDSA P-256 + SHA-256)** | `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`, `platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`, `fuzz/fuzz_targets/cbor_authdata.rs` | W3C WebAuthn Level 3 fallback strictly when an external Relying Party omits `ML-DSA-65` (`-49`) / `ML-DSA-44` (`-48`) from `pubKeyCredParams`. |
| **USB Hardware FIDO2 / CTAP2 (`P-256` / `HMAC-Secret`)** | `crates/basepass-win-plugin`, `fuzz/fuzz_targets/cbor_authdata.rs`, `platforms/linux/udev/70-basepass-fido2.rules` | Hardware authenticator silicon and FIDO Alliance CTAP 2.1 specification constraint. |
| **TOTP / HOTP (`HMAC-SHA1` / `SHA-256` / `SHA-512`)** | `crates/basepass-import/src/util.rs`, `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs` | Mandated by RFC 6238 / RFC 4226 for existing Relying Party 2FA interoperability. |
| **Third-Party Legacy Import Formats (Bitwarden AES-256-CBC/PBKDF2, KeePass KDBX4, Proton OpenPGP, 1Password 1PUX)** | `crates/basepass-import/`, `fuzz/fuzz_targets/import_parsers.rs` | Read-only migration from external password managers; imported items are immediately re-encrypted under BasePass's 256-bit / X-Wing PQ vault model. |
| **OS Keychain / Keystore / Code Signing (Apple Secure Enclave, Android Keystore, Linux libsecret/TPM, `codesign`, GPG/RPM/DEB signing)** | `platforms/{apple,android,linux,windows}/` | External OS platform security enclave and package-manager verification boundaries. |
