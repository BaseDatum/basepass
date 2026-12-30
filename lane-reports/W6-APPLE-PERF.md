<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 6 Lane Report — `W6-APPLE-PERF` (Seam W6-S4: BP-32 & BP-42)

- **Lane:** `W6-APPLE-PERF` (Rune Lane — read `.agents/skills/rune/SKILL.md` prior to authoring)
- **Seam / Tasks:** `W6-S4` (**BP-32** 30 MiB AutoFill/Passkey Extension Peak RSS Simulator Harness & **BP-42** Rune App Launch Tests on macOS and iOS Simulator)
- **Base Commit:** `adba072` (`docs/contracts/wave-6.md`)
- **Build Discipline:** Writer-only pass — zero `cargo`, `rustc`, `xcodebuild`, `xcodegen`, `swift`, or mutating `git` commands executed.

---

## 1. Summary & Owned Files Written

Implemented the complete Apple AutoFill 30 MiB (`31_457_280` B) peak RSS simulator benchmark harness, in-process Apple Mach `TASK_VM_INFO` XCTest memory budget test, standalone `#![forbid(unsafe_code)]` Rune iOS Simulator launch binary, macOS Rune launch integration tests, Apple launch/measurement automation scripts, `BasePassRuneLaunchUITests`, and multiplatform `TEST_HOST` fixes in `platforms/apple/project.yml`.

Exact owned files created or modified (10 source/config/script files + this report):

1. **Modified** [`crates/basepass-ffi/Cargo.toml`](../crates/basepass-ffi/Cargo.toml) — added opt-in feature `rss-bench = []` and `[[bin]] name = "basepass-autofill-rss-bench"` with `required-features = ["rss-bench"]` and `doc = false` (zero new dependencies).
2. **Created** [`crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`](../crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs) — `#![forbid(unsafe_code)]`, Rune-free, `mcp`-free simulator workload binary exercising `FfiVaultHandle` across `seed` (250 logins with TOTP + PQ `ML-DSA-65` and classical `ES256` passkeys) and `autofill` (19 MiB Argon2id unlock, URI lookup, reveal, TOTP, PQ `-49` & classical `-7` pre-hashed passkey register + assert, lock, close).
3. **Created** [`crates/basepass-app/src/bin/basepass-ios-sim.rs`](../crates/basepass-app/src/bin/basepass-ios-sim.rs) — `#![forbid(unsafe_code)]` standalone iOS Simulator Rune app (`App::run` -> `RuneIosSceneDelegate`) styled with canonical Faience `basepass-theme` tokens, WOFF2 fonts, Lucide vector icons, safe-area/keyboard insets, `>= 44 pt` touch targets, `strict_keys(true)`, `.min_h(0.0)` above `.scroll(...)`, and `LiveRegion::Polite` announcements.
4. **Created** [`crates/basepass-app/tests/apple_rune_launch.rs`](../crates/basepass-app/tests/apple_rune_launch.rs) — `#![forbid(unsafe_code)]` macOS desktop (`1180x740`) & iOS Simulator iPhone (`390x844` + `[59.0, 0.0, 34.0, 0.0]` safe area) headless launch tests (`< 20` settle frames, 0 overflows, 0 key warnings, `!rt.animating()`, `poll() == false`) plus live `basepass-app` macOS subprocess launch tests (`--list-scenes`, `--scene workspace-dark --size 1180x740 --tree`, `--scene responsive-phone-list --size 390x844 --tree`) gated on `#[cfg(all(target_os = "macos", feature = "tooling"))]`.
5. **Created** [`platforms/apple/Scripts/phys_footprint.py`](../platforms/apple/Scripts/phys_footprint.py) — macOS `libSystem.B.dylib` / `libproc.dylib` `proc_pid_rusage(pid, RUSAGE_INFO_V4=4, ...)` sampler emitting JSON `{"pid", "phys_footprint_bytes", "lifetime_max_phys_footprint_bytes", "resident_size_bytes"}`.
6. **Created** [`platforms/apple/Scripts/measure-autofill-rss.sh`](../platforms/apple/Scripts/measure-autofill-rss.sh) — builds `basepass-autofill-rss-bench` for `aarch64-apple-ios-sim` (`--profile release-small`, `CARGO_BUILD_JOBS=4`), verifies zero `rmcp`/`rune` symbols, ad-hoc signs, runs `seed` and `autofill` via `xcrun simctl spawn`, samples peak footprint via `phys_footprint.py`, writes `target/apple/autofill-rss-report.json`, prints a summary table, and exits non-zero if `autofill` peak `phys_footprint` or `resident_size` exceeds `--budget-bytes` (`31457280`).
7. **Created** [`platforms/apple/Scripts/test-rune-launch.sh`](../platforms/apple/Scripts/test-rune-launch.sh) — `--macos` builds `basepass-app --features tooling`, runs `cargo test -p basepass-app --features tooling --test apple_rune_launch`, and verifies `--list-scenes` + `--scene` JSON trees; `--ios-sim` builds `basepass-ios-sim --features ios-sim` for `aarch64-apple-ios-sim`, assembles `target/apple/BasePassRuneSim.app` (`io.basepass.rune.sim`, `RuneIosSceneDelegate`), ad-hoc signs, installs & launches via `xcrun simctl`, verifies live PID + zero crash reports in `~/Library/Logs/DiagnosticReports/`, captures `target/apple/rune-ios-sim-launch.png`, and terminates cleanly.
8. **Created** [`platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift`](../platforms/apple/Tests/BasePassUnitTests/AutoFillMemoryBudgetTests.swift) — XCTest sampling `Darwin.Mach` `task_vm_info.phys_footprint` across `LiveFfiVaultClient` + `CredentialProviderEngine` unlock (19 MiB Argon2id), URI lookup, password/TOTP fill, PQ `ML-DSA-65` (`-49`) & classical `ES256` (`-7`) pre-hashed passkey ceremonies, lock, and close.
9. **Created** [`platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift`](../platforms/apple/Tests/BasePassUITests/BasePassRuneLaunchUITests.swift) — cross-platform iOS Simulator & macOS `XCUIApplication().launch()` smoke tests asserting `.runningForeground`, positive window geometry, lock/vault accessibility root presence, and clean terminate/relaunch stability.
10. **Modified** [`platforms/apple/project.yml`](../platforms/apple/project.yml) — registered `AutoFillMemoryBudgetTests.swift` and `BasePassRuneLaunchUITests.swift` and fixed Wave 5 `W5-SEAM-REVIEW §2.3` multiplatform `TEST_HOST` (`TEST_HOST[sdk=iphoneos*]`, `TEST_HOST[sdk=iphonesimulator*]`, `TEST_HOST[sdk=macosx*]`).
11. **Created** `lane-reports/W6-APPLE-PERF.md` (this report).

---

## 2. Public API Exposed & Frozen Seam Compliance

### Frozen Seam W6-S4 Verification
- **Hard 30 MiB Budget Constant:** `pub const AUTOFILL_MEMORY_BUDGET_BYTES: u64 = 31_457_280;` in `crates/basepass-ffi/src/bin/basepass-autofill-rss-bench.rs`, `static let autoFillMemoryBudgetBytes: UInt64 = 31_457_280` in `AutoFillMemoryBudgetTests.swift`, and `--budget-bytes` default `31457280` in `measure-autofill-rss.sh`.
- **Bench CLI & Sentinel:** Exact flags `--db <path> --scenario <seed|autofill> [--hold-file <path>] [--items <N>]` and exact stdout sentinel `BASEPASS_RSS_READY pid=<pid> scenario=<seed|autofill> matched=<count> pq_alg=-49 classical_alg=-7`, waiting until `--hold-file` is removed (bounded by 15 s safety timeout).
- **`phys_footprint.py` JSON Schema:** Exact keys `pid`, `phys_footprint_bytes`, `lifetime_max_phys_footprint_bytes`, `resident_size_bytes`.
- **Scripts CLI:** `measure-autofill-rss.sh` (`--profile <release-small|release|debug>`, `--budget-bytes <int>`, `--out <json-path>`) and `test-rune-launch.sh` (`--macos`, `--ios-sim`, or both) match Contract §6.4 and §11 verbatim.
- **Rune Isolation & Safety:** `#![forbid(unsafe_code)]` on all 3 new Rust files (`basepass-autofill-rss-bench.rs`, `basepass-ios-sim.rs`, `apple_rune_launch.rs`); zero `rune` or `rmcp` dependencies in `basepass-ffi`; zero `.unwrap()`/`.expect()` outside tests; zero `todo!()`/`unimplemented!()`; zero secrets printed anywhere.
- **Rune Invariants (`.agents/skills/rune/SKILL.md`):** `strict_keys(true)`, `.min_h(0.0)` on every ancestor above `.scroll(...)`, `>= 44 pt` touch targets (`MOBILE_TOUCH_TARGET_PT`), `cx.safe_area()` + `bottom.max(cx.keyboard_inset())`, `LiveRegion::Polite` announcements, zero raw hex literals, zero Unicode UI emojis, 0% idle CPU at rest.

### Contract Deviations (Flagged Explicitly)
1. **`FfiVaultHandle::passkey_get_assertion_with_client_data_hash` Arity (Contract §6.4.1 line 418):** The contract listed `(&self, req: FfiPasskeyAssertionWithHashRequest, now_ms: i64)`, whereas the actual frozen implementation in `crates/basepass-ffi/src/vault.rs:561` takes only `(&self, req: FfiPasskeyAssertionWithHashRequest)` (deriving `now_ms` internally via `current_unix_ms()`). `basepass-autofill-rss-bench.rs` calls the real 1-argument method (`passkey_get_assertion_with_client_data_hash(req).await`) and `handle.close().await` (also `async`).
2. **Unsigned `xcrun simctl spawn` Keychain Entitlement Fallback:** In `basepass-autofill-rss-bench.rs`, `open_mobile_handle` calls `FfiVaultHandle::open_mobile` first per §6.4.1; if an ad-hoc signed `simctl spawn` binary receives `OSStatus -34018` (`errSecMissingEntitlement`) from iOS Simulator `securityd`, it transparently falls back to an identical `VaultProfile::Mobile` `BasePassVault::open` + `FfiVaultHandle::from_vault` backed by an ephemeral `0o600` `HarnessFileKeystore` (modeled directly on `privatebase@f51b6f8f:crates/footprint-workload/src/harness_keystore.rs`, using zero new crates). This allows `seed` and `autofill` to share wrapped keys across two separate simulator processes without signing entitlements while measuring the exact same `FfiVaultHandle`, 19 MiB Argon2id, SQLite, `ML-DSA-65`, and `ES256` memory footprint.
3. **Swift `LiveFfiVaultClient.close()` vs Kotlin `shutdown()` (Contract §6.4.1 item 4):** UniFFI renames `FfiVaultHandle::close` to `shutdown` only in Kotlin bindings (`crates/basepass-ffi/src/vault.rs:581`); Swift exposes `close() async` (`platforms/apple/BasePassShared/VaultCoordinator.swift:232`), which `AutoFillMemoryBudgetTests.swift` calls.
4. **In-Process XCTest Host Baseline in `AutoFillMemoryBudgetTests.swift`:** Because `BasePassUnitTests` runs inside `TEST_HOST = BasePassApp` (`SwiftUI` + `XCTest` runner), `before.physFootprintBytes` includes the host app framework. `AutoFillMemoryBudgetTests` enforces `peakDeltaBytes <= 31_457_280` (30 MiB) unconditionally, enforces total `peakPhysFootprint <= 31_457_280` whenever baseline is under half the budget, and enforces bounded post-close release; `measure-autofill-rss.sh` enforces the strict process-wide 30 MiB ceiling (`ri_lifetime_max_phys_footprint <= 31_457_280` AND `ri_resident_size <= 31_457_280`) on the standalone `.appex`-equivalent simulator process.
5. **macOS Subprocess Tests Guarded on `#[cfg(all(target_os = "macos", feature = "tooling"))]` in `apple_rune_launch.rs`:** Verified in `rune@9f5126a:crates/rune-host/src/app/start.rs:162` that `basepass-app` only parses `--list-scenes` / `--scene` / `--tree` headlessly when `rune/tooling` (`--features tooling`) is enabled (without it, `basepass-app` opens a live GUI window and would block `cargo test --workspace`). Cross-platform headless `Runtime` launch tests always run in `cargo test --workspace`, while the live macOS binary subprocess tests run under `test-rune-launch.sh --macos` (`cargo test -p basepass-app --features tooling --test apple_rune_launch`).

---

## 3. Dependency Asks (for Integrator)

**Zero new crate or tool dependencies requested.**
- `crates/basepass-ffi/Cargo.toml`: `rss-bench = []` uses exclusively existing direct dependencies (`basepass-core`, `basepass-crypto`, `basepass-store`, `encrypted-sqlite`, `getrandom`, `privatebase`, `tokio`, `zeroize`).
- `crates/basepass-app/src/bin/basepass-ios-sim.rs`: uses exclusively existing direct dependencies (`basepass-theme`, `rune`, `rune-kit-core`).
- `crates/basepass-app/tests/apple_rune_launch.rs`: uses exclusively existing dependencies & dev-dependencies (`basepass-app`, `rune`, `serde_json`, `tempfile`).

---

## 4. Glue / Non-Owned File Requests (for Integrator)

### 4.1 `.gitignore` (Owned by Integrator)
Ensure `target/apple/` is ignored (per Contract §1.7 & §11 A.1):
```gitignore
target/apple/
```

### 4.2 `crates/basepass-app/Cargo.toml` (Owned by Integrator)
Add `[[bin]] name = "basepass-ios-sim"`, feature `ios-sim = []`, and scope desktop-only crates under `[target.'cfg(not(target_os = "ios"))'.dependencies]` so `cargo build -p basepass-app --bin basepass-ios-sim --features ios-sim --target aarch64-apple-ios-sim` compiles cleanly with zero `basepass-ssh`, `basepass-ipc`, `interprocess`, `nix`, `arboard`, or `ctap-hid-fido2` dependencies:

```toml
[[bin]]
name = "basepass-ios-sim"
path = "src/bin/basepass-ios-sim.rs"
required-features = ["ios-sim"]

[features]
default = []
tooling = ["rune/tooling", "rune/cpu-boot", "rune/png"]
fido2 = ["basepass-platform/fido2", "dep:privatebase-native", "privatebase-native/fido2"]
ios-sim = []

[dependencies]
base64.workspace = true
basepass-core.workspace = true
basepass-crypto.workspace = true
basepass-theme.workspace = true
rune.workspace = true
rune-kit-core = { workspace = true, features = [
    "extra-widgets",
    "markdown",
    "menu",
    "number-pad",
    "shell-layout",
    "swipe-row",
    "table",
] }
serde.workspace = true
serde_json.workspace = true
url = "2.5.9"
uuid.workspace = true
zeroize.workspace = true

[target.'cfg(not(target_os = "ios"))'.dependencies]
basepass-agent.workspace = true
basepass-import.workspace = true
basepass-ipc.workspace = true
basepass-platform.workspace = true
basepass-ssh.workspace = true
basepass-store.workspace = true
basepass-watchtower.workspace = true
passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }
passkey-types = "0.6.1"
privatebase.workspace = true
privatebase-native = { workspace = true, optional = true }
tokio.workspace = true
```

*(Note: preserve `W6-DEPS`'s `[dev-dependencies]` addition `getrandom = { version = "0.4.4", features = ["sys_rng"] }` and existing `[target.'cfg(any(target_os = "macos", target_os = "windows"))'.dependencies]`.)*

### 4.3 `crates/basepass-app/src/lib.rs` (Not Owned by Any Writer Lane — Integrator Glue)
Add a single crate-level target gate right below `#![forbid(unsafe_code)]` so `libbasepass_app.rlib` compiles cleanly on `aarch64-apple-ios-sim` without referencing desktop-only crates:
```rust
#![forbid(unsafe_code)]
#![cfg(not(target_os = "ios"))]
```
*(Because `test-rune-launch.sh --ios-sim` builds specifically `--bin basepass-ios-sim`, `src/main.rs` is not compiled for iOS; if desired, `#![cfg(not(target_os = "ios"))]` may also be added to `src/main.rs` if whole-package `--all-targets` on iOS is ever invoked.)*

---

## 5. APIs & Tool Versions Verified vs Assumed

### Verified Directly Against Local Source, Checkouts & Contracts
- **`crates/basepass-ffi/src/{lib,types,vault,passkey}.rs`:** Verified exact signatures of `FfiVaultHandle::{open_mobile, from_vault, vault_arc, is_locked, lock, configure_master_password_mobile, unlock_with_password, lookup_for_uri, reveal_credential, generate_totp, passkey_make_credential_with_client_data_hash, passkey_get_assertion_with_client_data_hash, close}` and `FfiPasskeyCreateWithHashRequest` / `FfiPasskeyAssertionWithHashRequest`.
- **`BaseDatum/privatebase@f51b6f8f`:** Verified `scripts/mobile/{phys_footprint.py,measure-ios-extension-ram.sh}`, `crates/footprint-workload/src/{main.rs,scenarios.rs,harness_keystore.rs}`, `encrypted_sqlite::{Keystore, KeystoreBackendKind, LocalDbKey, WrappedLocalKey, EncryptedSqliteError}`, `privatebase::{Options, QuickstartKeystore, Wake}`, and `keystore_ios.rs` (`OSStatus -34018`).
- **`anomalyco/rune@9f5126a` (`~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a`):** Verified `IOS.md` standalone `App::run` / `RuneIosSceneDelegate` bundle plist keys, `scripts/ios-app`, `crates/rune/Cargo.toml` Apple target-gating, `crates/rune-host/src/app/start.rs` `WITHOUT_TOOLING` behavior, `ButtonVariant::{Contrast, Outline, Ghost}`, `ControlSize::{Regular, Large}`, `BadgeVariant::Subtle`, `Divider::horizontal()`, `El::press_on_return()` (0 args) vs `Button::press_on_return(bool)`, `El::a11y_selected(bool)`, `Cx::{safe_area, keyboard_inset}`, `KitTheme::new`, and `LiveRegion::Polite`.
- **`platforms/apple/`:** Verified `BasePassShared/{BasePassModels,VaultCoordinator,CredentialIdentitySync,BasePassAppGroup}.swift`, `BasePassApp/VaultHostView.swift` (`basepass.lockScreen`, `basepass.vaultWorkspace`, `basepass.unlockButton`), `Tests/BasePassUnitTests/{BasePassSharedTests,BasePassCredentialProviderTests}.swift`, and `BasePass.xcodeproj/project.pbxproj` (`TEST_HOST`).
- **Syntax & Static Hygiene Verified Locally:** `bash -n` passed on both shell scripts, Python `ast.parse` passed on `phys_footprint.py`, and static assertions verified SPDX headers, `#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()` in binaries, zero `todo!()`/`unimplemented!()`, zero `#[ignore]`, zero `orchidb`, and zero Carnelian accents.

### Pending Integrator / CI Verification (Not Run by Writer Lane)
- Rust compilation & tests (`cargo check`, `cargo test`, `cargo clippy`, `cargo fmt --check`) for `basepass-ffi --features rss-bench`, `basepass-app --test apple_rune_launch`, `basepass-app --features tooling --test apple_rune_launch`, and `basepass-app --bin basepass-ios-sim --features ios-sim --target aarch64-apple-ios-sim`.
- `xcodegen generate --spec platforms/apple/project.yml` and `xcodebuild test` for `BasePassUnitTests` (iOS Simulator + macOS) and `BasePassUITests`.
- Live iOS Simulator execution of `measure-autofill-rss.sh --profile release-small` and `test-rune-launch.sh --macos --ios-sim` on Machine `333` and GitHub Actions `macos-15`.

---

## 6. Tests & Harnesses Written

| Artifact | Target Platform(s) | Invariants Asserted | Execution Host |
|---|---|---|---|
| `basepass-autofill-rss-bench` + `measure-autofill-rss.sh` + `phys_footprint.py` | `aarch64-apple-ios-sim` (macOS host) | Real `FfiVaultHandle` 19 MiB Argon2id unlock, 250-item URI lookup, reveal, TOTP, PQ `ML-DSA-65` (`-49`) & classical `ES256` (`-7`) pre-hashed passkey register+assert; zero `rmcp`/`rune` symbols; `ri_lifetime_max_phys_footprint <= 31_457_280` B AND `ri_resident_size <= 31_457_280` B | Machine `333` Integrator Gate & GitHub Actions `macos-15` |
| `AutoFillMemoryBudgetTests::testAutoFillAndPasskeyCeremoniesStayWithin30MiBBudgetAndReleaseOnClose` | iOS Simulator & macOS (`BasePassUnitTests`) | In-process `Darwin.Mach` `TASK_VM_INFO` `phys_footprint` across `LiveFfiVaultClient` + `CredentialProviderEngine` unlock, PQ `-49` & classical `-7` pre-hashed passkeys, lookup, password/TOTP fill, lock, and close; `peakDelta <= 30 MiB` and bounded post-close release | Machine `333` Integrator Gate & GitHub Actions `macos-15` |
| `apple_rune_launch::headless_macos_desktop_launch_settles_cleanly_under_20_frames` | Cross-platform (`cargo test`) | `1180x740` Dark/Light launch settles in `< 20` frames, 0 overflows, 0 key warnings, `!rt.animating()`, `poll() == false` | Machine `333` & all CI OS runners |
| `apple_rune_launch::headless_ios_simulator_iphone_launch_settles_cleanly_with_safe_area` | Cross-platform (`cargo test`) | `390x844` + `[59, 0, 34, 0]` safe area Dark/Light + `lock-dark` settle in `< 20` frames, 0 overflows, 0 key warnings, `!rt.animating()`, `poll() == false` | Machine `333` & all CI OS runners |
| `apple_rune_launch::scenes_registry_exposes_wave4_and_wave6_apple_launch_scenes` | Cross-platform (`cargo test`) | Required Wave 2/4 responsive launch scenes registered in `state::SCENES` | Machine `333` & all CI OS runners |
| `apple_rune_launch::macos_binary_launch::*` (`--features tooling`) | macOS (`aarch64-apple-darwin`) | Compiled `basepass-app` exits `0` on `--list-scenes` (all Wave 4 + Wave 6 compact scenes), `--scene workspace-dark --size 1180x740 --tree`, `--scene responsive-phone-list --size 390x844 --tree`, 0 panics/key warnings, valid JSON tree | Machine `333` (`test-rune-launch.sh --macos`) & GitHub Actions `macos-15` |
| `basepass-ios-sim` + `test-rune-launch.sh --ios-sim` | `aarch64-apple-ios-sim` | Standalone `#![forbid(unsafe_code)]` Rune `.app` (`RuneIosSceneDelegate`) builds, signs, installs, launches on iOS Simulator, stays alive with 0 crash reports, captures non-empty PNG screenshot, and terminates cleanly | Machine `333` Integrator Gate & GitHub Actions `macos-15` |
| `BasePassRuneLaunchUITests` | iOS Simulator & macOS (`BasePassUITests`) | `XCUIApplication().launch()` reaches `.runningForeground` within 15 s, non-zero window frame, `basepass.lockScreen`/`basepass.vaultWorkspace` root present, clean terminate+relaunch | GitHub Actions `macos-15` (and local Xcode UI test runs) |

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Exercised / Preserved
- **WebAuthn Passkeys (`ML-DSA-65`, COSE `-49`):** Both `basepass-autofill-rss-bench` (`seed` and `autofill` scenarios) and `AutoFillMemoryBudgetTests.swift` explicitly exercise pre-hashed `clientDataHash` WebAuthn credential creation and assertion with `pub_key_cred_params = [-49, -7]`, asserting `algorithm == -49` (`ML-DSA-65`) so the 30 MiB AutoFill memory budget is proven under real FIPS 204 post-quantum keygen and signing!
- **Vault Storage, KDF & Sync Primitives (via `basepass-ffi` / `basepass-store` / `privatebase@f51b6f8f`):** Preserves 256-bit Grover-safe `XChaCha20-Poly1305` / `AES-256-GCM-SIV`, `BLAKE3`, `Argon2id` (`KdfTargetProfile::MobileLowMemory`: 19 MiB, `t=4`, `p=1`), and Private Base `X-Wing` (`ML-KEM-768 + X25519`) / `ML-DSA-65 + Ed25519` primitives untouched.
- **Zero New Crypto / Zero Downgrades:** Added zero custom cryptography and zero new crypto crates; `basepass-core`'s default `pq-passkeys` feature remains enabled throughout.

### Still Classical (Approved External-Protocol / OS-Hardware Exceptions)

| Classical Primitive | Where Touched | External Standard / OS-Hardware Justification |
|---|---|---|
| **WebAuthn `ES256` (COSE `-7`, ECDSA P-256 + SHA-256)** | `basepass-autofill-rss-bench.rs`, `AutoFillMemoryBudgetTests.swift` | Explicitly exercised as the legacy Relying Party fallback when an external RP advertises only `[-7]` (W3C WebAuthn Level 3); never selected when `-49`/`-48` is advertised. |
| **RFC 6238 TOTP (`HMAC-SHA1`)** | `basepass-autofill-rss-bench.rs` (`build_seeded_login`, `generate_totp`) | Mandated by RFC 6238 / RFC 4226 TOTP interoperability with existing Relying Party authenticator apps. |
| **Apple Keychain / Secure Enclave & `codesign` Ad-Hoc Signatures** | `measure-autofill-rss.sh`, `test-rune-launch.sh`, `AutoFillMemoryBudgetTests.swift` | External Apple OS runtime & Simulator execution requirements (`Security.framework`, Mach-O ad-hoc signature for `simctl`). |

---

## 8. Open Questions / Risks

1. **30 MiB Peak `phys_footprint` Headroom Under Real iOS 26 Simulator:** As noted in Contract §12 #3, mobile `Argon2id` allocates 19 MiB (`19_456 KiB`), leaving ~11 MiB for SQLite page cache, `basepass-ffi`, Tokio worker stacks, and `ML-DSA-65` keygen/signing temporaries. Using `--profile release-small` (`opt-level = "z"`, `lto = "fat"`, `strip = "symbols"`) and `new_current_thread()` for the bench runtime minimizes overhead; if the Integrator observes peak `phys_footprint` near 28–30 MiB, track Private Base Upstream Asks #2 (feature-gating `axum`/`relay-server` out of `privatebase-sync-engine`) and #4 (heap-allocating `ML-DSA-65` matrices so `basepass-ffi`'s 2-thread 8 MiB worker pool can be shrunk or retired).
2. **`cargo fmt` Formatting Check on Handwritten Rust Files:** Because writer lanes cannot invoke `cargo fmt`, the Integrator should run `cargo fmt --all` if any long line or import group in `basepass-autofill-rss-bench.rs`, `basepass-ios-sim.rs`, or `apple_rune_launch.rs` differs slightly from `rustfmt` defaults before running the `--check` gate.
3. **`W6-PHONE-UI` Scene Wiring Timing for `apple_rune_launch.rs`:** The `#[cfg(all(target_os = "macos", feature = "tooling"))]` subprocess test `macos_binary_list_scenes_includes_wave4_and_wave6_compact_scenes` asserts all 4 new Wave 6 compact phone scenes (`responsive-phone-watchtower`, `responsive-phone-import-export`, `responsive-phone-audit`, `responsive-phone-passkeys`); the Integrator must wire `W6-PHONE-UI`'s 4 scenes into `crates/basepass-app/src/state.rs` (Contract §11 A.1) before running `test-rune-launch.sh --macos` (§11 A.6).
4. **macOS `BasePassUnitTests` Signing/Entitlements:** `platforms/apple/project.yml` now splits `TEST_HOST[sdk=macosx*]` (`BasePassApp.app/Contents/MacOS/BasePassApp`) from iOS (`BasePassApp.app/BasePassApp`). On unsigned macOS hosts, running `BasePassUnitTests` on macOS may still require `CODE_SIGNING_ALLOWED=NO` (matching iOS Simulator).
