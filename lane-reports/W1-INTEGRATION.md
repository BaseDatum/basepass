<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 1 Integration Report

**Repository:** `/Users/sky/Develop/skymoore/basepass` (`main` -> `https://github.com/BaseDatum/basepass`)  
**Contract:** `docs/contracts/wave-1.md` (frozen 2026-12-29, including binding Post-quantum section)  
**Seam review:** `lane-reports/SEAM-REVIEW.md`  
**Host:** macOS `aarch64-apple-darwin` (Rust stable toolchain, `CARGO_BUILD_JOBS=4`)

---

## 1. Gate Results

| # | Gate Step | Status | Counts / Notes |
|---|---|---|---|
| 1 | `cargo check --workspace --all-targets` | **PASS** | All 15 workspace crates (lib, bin, test targets) checked cleanly with 0 errors and 0 warnings. |
| 2 | `cargo test --workspace` | **PASS** | **138 run, 138 passed, 0 failed, 0 ignored** (plus 11/11 `basepass-core` passkey tests verified with `--no-default-features`). |
| 3 | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | 0 errors, 0 warnings across all 15 workspace crates. |
| 4 | `cargo check --target wasm32-unknown-unknown` | **PASS** | Checked `-p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --all-targets` (0 errors, 0 warnings) and standalone `-p basepass-ipc --all-targets` (0 errors, 0 warnings). |
| 5 | `cargo deny check` | **NOT RUN** | `cargo-deny` is not installed on this host (`command -v cargo-deny` returned not found). |
| 6 | `cargo fmt --all` & `cargo fmt --all -- --check` | **PASS** | Zero formatting diffs across workspace. |

### Per-Crate Test Breakdown (`cargo test --workspace`)

| Crate / Target | Run | Passed | Failed | Ignored |
|---|---:|---:|---:|---:|
| `basepass-core` (unit + proptest, default `pq-passkeys` enabled) | 69 | 69 | 0 | 0 |
| `basepass-crypto` (unit) | 17 | 17 | 0 | 0 |
| `basepass-crypto` (`tests/proptest_crypto.rs`) | 6 | 6 | 0 | 0 |
| `basepass-ipc` (unit + proptest) | 19 | 19 | 0 | 0 |
| `basepass-platform` (unit) | 6 | 6 | 0 | 0 |
| `basepass-platform` (`tests/ipc_cross_process.rs`) | 2 | 2 | 0 | 0 |
| `basepass-theme` (`tests/headless_smoke.rs`) | 3 | 3 | 0 | 0 |
| `basepass-theme` (`tests/theme_contrast.rs`) | 7 | 7 | 0 | 0 |
| `xtask` (`tests/contrast.rs`) | 7 | 7 | 0 | 0 |
| `xtask` (`tests/tokens_codegen.rs`) | 2 | 2 | 0 | 0 |
| Remaining workspace crates (`agent`, `app`, `cli`, `ffi`, `mcp`, `native-host`, `store`, `wasm`, `win-plugin`, doc-tests) | 0 | 0 | 0 | 0 |
| **Total (`cargo test --workspace`)** | **138** | **138** | **0** | **0** |

### Additional Verification Run
- `cargo test -p basepass-core --no-default-features -- passkey`: **PASS** (11 run, 11 passed, 0 failed — exercises `pq_algorithms_disabled_by_default_and_fallback_to_es256`).
- `cargo run -p xtask -- tokens --check`: **PASS** (5 generated token/icon files match canonical sources and pass WCAG/APCA contrast checks).
- `cargo run -p xtask -- brand --check`: **PASS** (16 masters linted, 59 outputs verified).
- `cargo check -p basepass-platform --target aarch64-apple-ios`: **PASS** (0 errors, 0 warnings after target-gating `dirs` to non-mobile Unix).

---

## 2. Seam Review Items (Applied / Rejected)

### Blockers
1. **Blocker #1 (`eff-wordlist` -> `diceware_wordlists` in `crates/basepass-core/Cargo.toml`) — APPLIED:** Replaced `eff-wordlist = "1.0.3"` (`AGPL-3.0`, breaks `wasm32`) with `diceware_wordlists = "1.2.3"` (`MIT OR Apache-2.0`, zero runtime deps). Confirmed `passphrase.rs` already imported `diceware_wordlists`.
2. **Blocker #2 (`rune` features `"json"`, `"woff2"` in root `Cargo.toml`) — APPLIED:** Added `"json"` and `"woff2"` (plus `"dbus"`, `"direct-vulkan"`, `"x11"` — see Platform Gap #4) to root `[workspace.dependencies].rune`.
3. **Blocker #3 (`rune-kit-core` & `rune-headless` hoisted to root `Cargo.toml`) — APPLIED:** Added both pinned to `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"` (`rune-kit-core` with `default-features = false`) in root `[workspace.dependencies]`, and switched `crates/basepass-theme/Cargo.toml` to `.workspace = true`.
4. **Blocker #4 (`crates/basepass-native-host/src/main.rs` exhaustive `IpcRequest` match) — APPLIED:** Imported `IpcErrorCode` and added catch-all `_ => IpcResponse::Error { code: IpcErrorCode::InvalidRequest, message: "unsupported native-host request".into() }`.
5. **Blocker #5 (`crates/basepass-store/src/lib.rs` stale S4 imports) — APPLIED:** Updated re-exports to `basepass_core::ItemType`, `basepass_core::ids::{ItemId, VaultId}`, and `basepass_core::item::ItemMetadata`.
6. **Blocker #6 (`crates/basepass-wasm/src/lib.rs` stale `ItemKind` import) — APPLIED:** Replaced `ItemKind` with `ItemType` and returned `ItemType::ALL.len()`.
7. **Blocker #7 (`proptest` `wasm32` features & `failure_persistence: None`) — APPLIED:** Hoisted `proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }` to root `[workspace.dependencies]`, switched `basepass-crypto`, `basepass-core`, and `basepass-ipc` to `proptest.workspace = true`, and added `#![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]` to `ids.rs`, `uri/matcher.rs`, and `codec.rs`.
8. **Blocker #8 (`uuid` `js` feature on `wasm32` in `crates/basepass-ipc/Cargo.toml`) — APPLIED:** Added `uuid = { workspace = true, features = ["js"] }` under `[target.'cfg(target_arch = "wasm32")'.dependencies]` and verified standalone `cargo check --target wasm32-unknown-unknown -p basepass-ipc --all-targets`.

### Additional Compile / Test / Clippy Fixes Discovered During Integration
- **`crates/basepass-theme/src/lib.rs` (compile error `E0616`):** `k.metrics.hour_cycle` and `k.metrics.touch_controls` are `pub(crate)` in `rune-kit-core`. Replaced direct field assignments with `k.with_hour_cycle(env.hour_cycle).with_touch_controls(env.touch_controls)`.
- **`crates/basepass-crypto/tests/proptest_crypto.rs` (compile error):** Format capture `{sk_a:?}` inside `prop_assert!` fails macro expansion; bound `sk_dbg` / `sk_disp` locals before `prop_assert!`.
- **`crates/basepass-theme/src/icons.rs` (test failure in `xtask/tests/tokens_codegen.rs` + clippy `redundant_static_lifetimes`):** Regenerated token/icon artifacts via `cargo run -p xtask -- tokens` and updated both `xtask/src/tokens/icons.rs` and generated `crates/basepass-theme/src/icons.rs` to emit `pub const ALL: &[&Icon]`.
- **`xtask/src/tokens/schema.rs` (clippy `self_named_constructors`):** Renamed unused `Rgba::rgba` constructor to `Rgba::new`.
- **`crates/basepass-ipc/src/pairing.rs` (clippy `too_many_arguments`):** Grouped `compute_pair_transcript` parameters into a private `PairTranscriptInputs<'a>` struct.
- **`crates/basepass-core/src/totp/mod.rs` (clippy `manual_filter`):** Simplified `normalize_optional_label` to `label.filter(|s| !s.is_empty())`.
- **`crates/basepass-platform/tests/ipc_cross_process.rs` (clippy `chunks_exact_to_as_chunks`):** Switched `chunks_exact(2)` to `as_chunks::<2>().0.iter()`.
- **`crates/basepass-platform/Cargo.toml` (iOS unused-dependency warning):** Scoped `dirs = "7.0.0"` under `[target.'cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))'.dependencies]` so `aarch64-apple-ios` checks with 0 warnings.

### Duplicates
1. **Duplicate #1 (`SecretString` / `SecretBytes` serde adapters) — APPLIED:** Consolidated `secret_string`, `opt_secret_string`, `secret_bytes`, and `opt_secret_bytes` into `basepass_crypto::secret::serde_helpers` (with JSON round-trip unit test). Updated `basepass-core::item` (preserving deserialize-only compile-time sealing guard and deleting `crates/basepass-core/src/item/secret_serde.rs`), `basepass-core::passkey::stored`, and `basepass-ipc::messages` to use it, and removed duplicated/dead helpers from `crates/basepass-ipc/src/serde_secret.rs`. Kept Base32-specific serde local to `totp/mod.rs` and base64 wire helpers local to `basepass-ipc/src/serde_secret.rs`.
2. **Duplicate #2 (`IpcItemType` vs `basepass_crypto::ItemType`) — APPLIED:** Replaced the duplicated `enum IpcItemType` in `crates/basepass-ipc/src/messages.rs` with `pub use basepass_crypto::ItemType as IpcItemType;` (zero wire change, zero `basepass-core` coupling).
3. **Duplicate #3 (`XChaCha20-Poly1305` stack key zeroization in `basepass-ipc/src/session.rs`) — APPLIED:** Changed `let key = Key::from(self.key);` to `let mut key = ...; key.zeroize();` immediately after `XChaCha20Poly1305::new(&key)` in both `DirectionState::encrypt` and `DirectionState::decrypt`. Kept counter-nonce IPC path separate from `basepass-crypto`'s random-nonce API.
4. **Duplicate #4 (`EphemeralRng` & `XWingKeypair` in `basepass-ipc/src/crypto.rs`) — DEFERRED (PER REVIEWER RECOMMENDATION):** Kept `XWingKeypair` and `EphemeralRng` local to `basepass-ipc` for raw forward-secret KEM handshakes in Wave 1; can be shared from `basepass-crypto` in Wave 2 if another crate needs raw KEM encapsulation.
5. **Duplicate #5 (Hardcoded `"[REDACTED]"` & `redacted_opt`) — APPLIED:** Added `pub fn redacted_opt<T>(opt: &Option<T>) -> Option<&'static str>` in `basepass_crypto::secret` and replaced hardcoded `"[REDACTED]"` literals in `Debug` impls across `basepass-core` (`item`, `passkey`, `generator`, `qr`, `totp`) and `basepass-ipc` (`crypto`, `session`) with `basepass_crypto::secret::REDACTED` / `redacted_opt`.

### Manifest Fixes
- **Root `Cargo.toml` — APPLIED:** Hoisted `base64`, `getrandom`, `proptest`, `secrecy`, `subtle`, `x-wing`, `rune-kit-core`, and `rune-headless`; enabled `blake3 = { version = "1.8.9", features = ["zeroize"] }`; added `"dbus"`, `"direct-vulkan"`, `"json"`, `"woff2"`, and `"x11"` to workspace `rune` features.
- **`crates/basepass-core/Cargo.toml` — APPLIED:** Swapped to `diceware_wordlists = "1.2.3"`, switched shared deps to `.workspace = true`, tightened `totp-rs` (`default-features = false`) and `zxcvbn` (`default-features = false`), and enabled `default = ["pq-passkeys"]` (see Post-quantum Gap #1).
- **`crates/basepass-crypto/Cargo.toml`, `crates/basepass-ipc/Cargo.toml`, `crates/basepass-theme/Cargo.toml` — APPLIED:** Switched all hoisted deps to `.workspace = true` and added `uuid/js` on `wasm32` in `basepass-ipc`.
- **Note on `nix` duplicate major version (Manifest fix #6):** `nix 0.32.0` is retained in `basepass-platform` (as required by `W1-IPC` for safe `LocalPeerPid` / `geteuid` APIs); `nix 0.29.0` remains a transitive dependency in `Cargo.lock` from pre-existing workspace crates.

### Post-Quantum Gaps
- **PQ Gap #1 (`pq-passkeys` default feature in `basepass-core`) — APPLIED:** Enabled `default = ["pq-passkeys"]` in `crates/basepass-core/Cargo.toml` so PQ-capable WebAuthn relying parties advertising COSE `ML_DSA_65 (-49)` or `ML_DSA_44 (-48)` upgrade automatically, while classical-only RPs fall back seamlessly to `ES256`/`EdDSA`/`Ed25519`. Verified both default (`pq-passkeys` on) and `--no-default-features` (`pq-passkeys` off) test suites pass, plus `wasm32-unknown-unknown`.

### Platform Gaps
- **Platform Gap #1 (iOS / Android `default_ipc_endpoint()`) — APPLIED:** Added explicit `#[cfg(any(target_os = "ios", target_os = "android"))]` returning `Err(IpcTransportError::UnsupportedPlatform)` in `crates/basepass-platform/src/ipc/mod.rs`, preventing desktop `dirs::*` fallback on mobile sandboxes, and target-gated `dirs` out of iOS/Android in `crates/basepass-platform/Cargo.toml`.
- **Platform Gap #2 (`LOCAL_PEERPID` on `target_vendor = "apple"`) — VERIFIED ON `aarch64-apple-ios`:** Confirmed `basepass-platform` (including `nix::sys::socket::sockopt::LocalPeerPid`) compiles cleanly with 0 warnings on `aarch64-apple-ios`. Runtime sandbox verification on iOS App Group sockets waits for Wave 2 Swift integration.
- **Platform Gap #3 (`interprocess` & `nix` on iOS/Android) — VERIFIED ON iOS / DEFERRED ANDROID:** Confirmed `interprocess 2.4.11` and `nix 0.32.0` compile cleanly on `aarch64-apple-ios` (so explicit App Group socket paths work if needed). Android cross-compilation was not run on this host (no Android NDK C toolchain configured for `blake3`/C builds).
- **Platform Gap #4 (`rune` Linux/Android GPU & windowing features) — APPLIED:** Added `"direct-vulkan"`, `"x11"`, and `"dbus"` to root `[workspace.dependencies].rune` (all target-gated internally by `rune`, zero impact on macOS/Windows).

### Rule Violations & Security Hygiene
- **`#![forbid(unsafe_code)]` — VERIFIED:** Active on all pure-Rust crates (`basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-theme`, `basepass-native-host`, `basepass-store`, `basepass-wasm`, `xtask`). `basepass-platform` retains `#![deny(unsafe_code)]` with 7 documented `#[allow(unsafe_code)]` blocks strictly under `#[cfg(windows)]` per contract line 19 and `AGENTS.md`.
- **Zero `unwrap()` / `expect()` outside tests — VERIFIED:** Zero in wave-1 library/binary code. (Pre-existing brand-asset tooling in `xtask/src/brand/{mod,sheet}.rs` was untouched per workspace rules.)
- **Secret hygiene fixes — APPLIED:**
  - Zeroized stack `Key` copies immediately after `XChaCha20Poly1305::new(&key)` in `crates/basepass-ipc/src/session.rs`.
  - Rewrote `CardItem::display_last_four` (`crates/basepass-core/src/item/types.rs`) to scan the last 4 ASCII digits directly without collecting the full PAN into a non-zeroized `String`.
  - Enabled `blake3` `zeroize` feature in root `Cargo.toml`.
  - Noted (not altered to avoid breaking S7 wire ergonomics): `IpcRequest`/`IpcResponse` derive `Serialize` directly on secret-bearing variants and rely on `Session`'s `Zeroizing` serialization path; `PasskeyAccessor::key` returns `Cow::Owned(CoseKey)` due to upstream `passkey-authenticator` trait constraints.

---

## 3. Deviations from `docs/contracts/wave-1.md`

1. **`eff-wordlist 1.0.3` -> `diceware_wordlists 1.2.3`:** Explicitly permitted by contract line 112 ("If a version above does not exist or does not fit, pick the nearest working one and say so in the report"). `eff-wordlist 1.0.3` is `AGPL-3.0` (forbidden by `deny.toml`) and pulls `rand 0.8` -> `getrandom 0.2` (breaking `wasm32`). `diceware_wordlists 1.2.3` is `MIT OR Apache-2.0`, zero-dependency, `wasm32`-clean, and bundles the exact official EFF Large & Short wordlists.
2. **S7 IPC handshake uses X-Wing (`x-wing 0.1.1`) instead of bare X25519 (`x25519-dalek`):** Contract line 106 mentions `x25519-dalek`, which is superseded by the binding Post-quantum section (lines 114–124: "Never bare X25519"). `basepass-ipc` uses X-Wing (`X25519 + ML-KEM-768`) everywhere with `alg_id: u8`.
3. **`pq-passkeys` enabled by default in `basepass-core`:** Contract line 123 states "accept ML-DSA COSE -48/-49 if passkey-types supports it cleanly behind a feature". The `pq-passkeys` feature is preserved (and tested both on and off), and enabled in `default = ["pq-passkeys"]` per the binding PQ-wherever-possible owner rule since classical-only RPs fall back seamlessly to ES256/Ed25519.
4. **`psl` resolved to `2.1.284`:** Cargo resolved `"2.1.280"` to the latest compatible patch `2.1.284` in `Cargo.lock`.
5. **No Private Base `combined-integration` rev change required:** Wave 1 does not yet implement `basepass-store` vault persistence (Wave 2 / BP-15), so Private Base stays pinned at `a829525fa42371256d92f010820d67c9dcf9047a` on `main`.

---

## 4. Post-Quantum

### Post-Quantum / Hybrid / Quantum-Safe Primitives in Wave 1
- **Recipient key wrapping (`basepass-crypto::recipient`):** X-Wing (`X25519 + ML-KEM-768`) RFC 9180 Base HPKE (`XWingRejectNonContrib` + `HkdfSha256` + `ChaCha20Poly1305`) via Private Base `sealed-envelope`, carrying a 1-byte `alg_id` (`0x01`) bound into AAD.
- **BasePass signatures (`basepass-crypto::signature`):** RFC 10073 `id-MLDSA65-Ed25519-SHA512` strict AND-gate composite signatures (`pk = mldsaPK || ed25519PK`, `sig = mldsaSig || ed25519Sig`) via Private Base `sealed-envelope`, with 1-byte `alg_id` (`0x01`) bound into the signing context.
- **Local IPC pairing & forward-secret session handshake (`basepass-ipc`):** X-Wing (`X25519 + ML-KEM-768`, `x-wing 0.1.1`, `DecapsulationKeyRejectNonContrib`) with 1-byte `alg_id` (`0x01`) and 1-byte `aead_id` (`0x01`).
- **Website passkeys (PQ-capable RPs, `basepass-core::passkey`):** COSE `ML_DSA_65 (-49)` and `ML_DSA_44 (-48)` via `passkey-crypto 0.1.2` (`rust-crypto` / `ml-dsa 0.1`), enabled by default via `pq-passkeys` and preferred automatically whenever a Relying Party advertises ML-DSA.
- **Symmetric encryption, KDF, MAC, PRF, and CSPRNG (`basepass-crypto`, `basepass-core`, `basepass-ipc`):** 256-bit `XChaCha20-Poly1305`, 256-bit `BLAKE3` (with `zeroize` enabled), 256-bit `HMAC-SHA-256` for WebAuthn PRF / `hmac-secret`, and OS CSPRNG via `getrandom 0.4.4` (unbiased rejection sampling).

### Still Classical (with reasons)
- **Website passkeys (`ES256` / COSE `-7`, `EdDSA` / `-8`, `Ed25519` / `-19`, plus `RS256` / `-257` metadata):** Forced by external W3C WebAuthn relying parties that do not yet advertise ML-DSA; used strictly as fallback when an RP does not offer ML-DSA.
- **OpenSSH user keys (`basepass-core::item::SshKeyType`, `basepass-ipc::IpcRequest::SshSign`):** `Ed25519`, `Rsa`, `EcdsaP256/384/521`, `SkEd25519`, `SkEcdsaP256` are forced by external OpenSSH servers; `SshKeyType::Other(String)` provides forward agility for PQ OpenSSH user keys.
- **TOTP / HOTP / Steam (`basepass-core::totp`):** Defaults to `HMAC-SHA1` (with 160-bit / legacy 80-bit imported seeds) as mandated by RFC 6238, RFC 4226, and Steam Guard relying parties. `HMAC-SHA256` (256-bit) and `HMAC-SHA512` (512-bit) are supported whenever services accept them.
- **`basepass-theme`, `basepass-platform`, `xtask`:** Contain no asymmetric cryptographic primitives.

---

## 5. What Was Not Run

- **`cargo deny check`:** `cargo-deny` is not installed in the host environment.
- **Windows native build/test (`x86_64-pc-windows-msvc`):** Attempted `cargo check -p basepass-platform --target x86_64-pc-windows-msvc` on this macOS host, which failed in `blake3`'s build script due to missing `ml64.exe` MSVC assembler. Windows-only FFI code (`crates/basepass-platform/src/ipc/{peer,security}.rs` under `#[cfg(windows)]`) remains to be compiled and tested on a Windows host/CI runner.
- **Linux (`x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`) and Android (`aarch64-linux-android`) builds/tests:** Not executed on this macOS host (no Linux/Android cross-compilation C toolchains/NDK configured).
- **Runtime `wasm32` test execution (`wasm-bindgen-test` / headless browser):** Only `cargo check --target wasm32-unknown-unknown --all-targets` was executed per Gate Step 4.
- **Swift & Kotlin compiler checks (`swiftc` / `kotlinc`):** Generated `platforms/apple/BasePassTokens/BasePassTokens.swift` and `platforms/android/tokens/BasePassTokens.kt` were verified for determinism and token fidelity by `xtask/tests/tokens_codegen.rs`, not compiled with `swiftc`/`kotlinc`.
