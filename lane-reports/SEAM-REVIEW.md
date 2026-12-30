<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 1 Seam Review

**Reviewer scope:** `docs/contracts/wave-1.md`, all six lane reports (`W1-CRYPTO`, `W1-PASSKEY`, `W1-GEN`, `W1-MODEL`, `W1-THEME`, `W1-IPC`), all wave-1 crates, workspace consumers, `xtask`, root `Cargo.toml`, `Cargo.lock`, and `deny.toml`.  
**Method:** Static source and manifest audit (no `cargo`/`rustc` executed). External crate checks are tagged `[verified]` (from `~/.cargo` cache or crates.io/docs.rs) or `[unverified]`.

---

## Verdict

**BLOCKED — 8 blockers must be fixed before `cargo check --workspace`, `cargo test --workspace`, `cargo deny check`, and `wasm32-unknown-unknown` builds can pass.**

All seven frozen seams (`S1`–`S7`) and the binding post-quantum addendum are implemented cleanly across the six writer lanes. Four blockers match the four already-known fixes (with one correction: `passphrase.rs` already imports `diceware_wordlists`), and four are newly discovered workspace/wasm32 compile blockers.

---

## Blockers

1. **`crates/basepass-core/Cargo.toml:30`** *(Known fix #1 — confirmed, with note on `passphrase.rs`)*
   - **Problem:** Declares `eff-wordlist = "1.0.3"`, which is licensed `AGPL-3.0` (`[verified]`, forbidden by `deny.toml`) and pulls `rand 0.8` -> `getrandom 0.2` (breaking `wasm32-unknown-unknown`). Meanwhile `crates/basepass-core/src/generator/passphrase.rs:7,37-39` **already** imports and uses `diceware_wordlists::{EFF_LONG_WORDLIST, EFF_SHORT_WORDLIST_1, EFF_SHORT_WORDLIST_2_0}`, so `basepass-core` fails to compile with an unresolved crate error until `Cargo.toml` is updated.
   - **Exact fix:** Replace `eff-wordlist = "1.0.3"` with `diceware_wordlists = "1.2.3"` (`MIT OR Apache-2.0`, zero runtime deps, `[verified]`). No changes needed in `crates/basepass-core/src/generator/passphrase.rs`.

2. **`Cargo.toml:43-58`** *(Known fix #2 — confirmed)*
   - **Problem:** Root `[workspace.dependencies].rune` omits `"json"` and `"woff2"` (`[verified]` in local `rune` checkout `crates/rune/Cargo.toml:19,265` as the features gating `Theme::from_json` / `rune_json` and `rune::text::decode_woff2`). `crates/basepass-theme/Cargo.toml:18` adds them locally, leaving `basepass-app` and workspace-level feature resolution out of sync.
   - **Exact fix:** Add `"json"` and `"woff2"` to `rune.features` in root `Cargo.toml:43-58`.

3. **`crates/basepass-theme/Cargo.toml:19,24` & `Cargo.toml:43-58`** *(Known fix #3 — confirmed)*
   - **Problem:** `rune-kit-core` and `rune-headless` are declared as inline `git = ...` dependencies inside `crates/basepass-theme/Cargo.toml` instead of root `[workspace.dependencies]`.
   - **Exact fix:** Add both crates (pinned to `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"`, `rune-kit-core` with `default-features = false`) to root `[workspace.dependencies]` in `Cargo.toml`, and change lines 19 and 24 of `crates/basepass-theme/Cargo.toml` to `rune-kit-core.workspace = true` and `rune-headless.workspace = true`.

4. **`crates/basepass-native-host/src/main.rs:15,41-45`** *(Known fix #4 — confirmed)*
   - **Problem:** Exhaustive `match request { IpcRequest::Ping => ... }` fails to compile (`E0004`) because `basepass-ipc` added 10 new `IpcRequest` variants (`Status`, `Unlock`, `Lock`, `ItemQuery`, `ItemGet`, `TotpCode`, `PasskeyCreate`, `PasskeyGet`, `ClipboardCopy`, `SshSign`).
   - **Exact fix:** Update line 15 to `use basepass_ipc::{IpcErrorCode, IpcRequest, IpcResponse, PROTOCOL_VERSION};` and add a catch-all arm at lines 41-45:
     ```rust
     let response = match request {
         IpcRequest::Ping => IpcResponse::Pong {
             protocol_version: PROTOCOL_VERSION,
         },
         _ => IpcResponse::Error {
             code: IpcErrorCode::InvalidRequest,
             message: "unsupported native-host request".into(),
         },
     };
     ```

5. **`crates/basepass-store/src/lib.rs:25`** *(New blocker)*
   - **Problem:** `pub use basepass_core::{ItemId, ItemKind, ItemSummary, VaultId};` fails to compile (`E0432`) on all four symbols. Per Contract S4 (`crates/basepass-core/src/lib.rs:16-27`), `ItemId` and `VaultId` live in `basepass_core::ids`, `ItemKind` was replaced by `basepass_core::ItemType`, and `ItemSummary` was replaced by `basepass_core::item::ItemMetadata`.
   - **Exact fix:** Replace line 25 with:
     ```rust
     pub use basepass_core::ItemType;
     pub use basepass_core::ids::{ItemId, VaultId};
     pub use basepass_core::item::ItemMetadata;
     ```

6. **`crates/basepass-wasm/src/lib.rs:12,29-43`** *(New blocker)*
   - **Problem:** `use basepass_core::ItemKind;` and `ItemKind::{Login, Passkey, Totp, SshKey, SecureNote, Card, Identity}` fail to compile (`E0432`) because `ItemKind` no longer exists (replaced by `basepass_core::ItemType`, where `Totp` is a field on `LoginItem` and `ApiCredential` is the 7th variant). Note: `basepass_crypto::keyed_domain_digest` on line 13 was preserved and compiles cleanly.
   - **Exact fix:** Replace line 12 with `use basepass_core::ItemType;` and replace lines 32-43 with:
     ```rust
     pub fn supported_item_kind_count() -> usize {
         ItemType::ALL.len()
     }
     ```

7. **`crates/basepass-core/Cargo.toml:49`, `crates/basepass-ipc/Cargo.toml:35`, `crates/basepass-core/src/ids.rs:199`, `crates/basepass-core/src/uri/matcher.rs:552`, `crates/basepass-ipc/src/codec.rs:333`** *(New blocker — `wasm32 --tests`)*
   - **Problem:** `basepass-core` and `basepass-ipc` depend on `proptest = "1.12.0"` with default features (`std`, `fork`, `timeout`, `bit-set`; `[verified]` in local `proptest-1.12.0/Cargo.toml`), pulling `rusty-fork` and `tempfile` which fail to compile on `wasm32-unknown-unknown --tests`. In addition, the `proptest!` blocks at `ids.rs:199`, `matcher.rs:552`, and `codec.rs:333` omit `failure_persistence: None`, causing filesystem persistence attempts on failure in `wasm32`.
   - **Exact fix:** Hoist `proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }` into root `[workspace.dependencies]`, use `proptest.workspace = true` in `basepass-crypto`, `basepass-core`, and `basepass-ipc`, and add `#![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]` to the three `proptest!` blocks.

8. **`crates/basepass-ipc/Cargo.toml:31-32`** *(New blocker — `wasm32`)*
   - **Problem:** `basepass-ipc` depends on `uuid.workspace = true` (`v7` feature) without enabling `uuid`'s `js` feature under `[target.'cfg(target_arch = "wasm32")'.dependencies]`. `uuid 1.29.3`/`1.30.0` emits a hard `compile_error!` on `wasm32-unknown-unknown` when `v7`/`rng` is active without `js` (`[verified]` in local `uuid-1.29.3/src/rng.rs:99-104`); `basepass-ipc` currently only passes by accidental feature unification from `basepass-crypto`.
   - **Exact fix:** Add `uuid = { workspace = true, features = ["js"] }` under `[target.'cfg(target_arch = "wasm32")'.dependencies]` in `crates/basepass-ipc/Cargo.toml`.

---

## Seam mismatches

No breaking mismatches were found across frozen seams `S1`–`S7` inside the six wave-1 lanes. Two minor non-breaking notes and one contract-internal supersession are recorded below:

- **S1 (`basepass_crypto::secret`):** Exact match (`ExposeSecret`, `ExposeSecretMut`, `SecretBox`, `SecretString`, `SecretBytes = SecretBox<[u8]>`, `secret_bytes(Vec<u8>) -> SecretBytes`). Consumed cleanly by `basepass-core` and `basepass-ipc`.
- **S2 (`basepass_crypto`):** Exact match on `VaultKey`, `ItemKey`, `WrappedItemKey`, `SealedPayload`, `ItemType` (`#[repr(u8)]` `1..=7`, `snake_case` serde), `ItemKey::generate()`, `wrap_item_key`, `unwrap_item_key`, `seal_item`, `open_item`, `attachment_key` (`"BasePass 2026 attachment key v1"`), `CryptoError`, and big-endian AAD layouts (`0x01` 37 B wrap, `0x02` 42 B payload). Note: `basepass-crypto` additionally derives internal subkeys (`"BasePass 2026 vault item key v1"`, `"BasePass 2026 item payload key v1"`) for key separation — compatible with S2 since all callers go through the S2 functions.
- **S3 (`basepass_core::ids`):** Exact match (`VaultId`, `ItemId`, `FolderId`, `AttachmentId` with `pub uuid::Uuid`, `new_v7(u64, [u8; 10]) -> Self`, transparent hyphenated serde).
- **S4 (`basepass_core/src/lib.rs`):** Exact match (`ids`, `item`, `uri`, `generator`, `strength`, `totp`, `qr`, `passkey`, `pub use basepass_crypto::ItemType;`, per-module error enums). *Downstream pre-wave-1 crates `basepass-store` and `basepass-wasm` were not updated to S4 — see Blockers #5 and #6.*
- **S5 (Cross-lane `basepass-core` types):** Exact match on `totp::TotpSecret` + `TotpCode`, `passkey::StoredPasskey`, `uri::registrable_domain`, and `uri::is_valid_rp_id`. Consumed cleanly across `item`, `totp`, `passkey`, and `uri`.
- **S6 (`uri::MatchMode`):** Exact match (all 6 variants, `snake_case` serde, linear-time `regex` with 1 KiB pattern cap and 256 KiB NFA/DFA caps).
- **S7 (`basepass-ipc` + `basepass-platform::ipc`):** Exact match on framing (4-byte BE length prefix + JSON, 1 MiB max, `"v": 1`, `#[serde(tag = "op")]`, UUID strings, no `basepass-core` dependency).
  - **Contract supersession (non-mismatch):** S7 prose mentions "X25519 (`x25519-dalek`)", which is explicitly overridden by the binding Post-quantum section ("X-Wing ... Never bare X25519"). `W1-IPC` correctly implemented X-Wing (`x-wing 0.1.1`) everywhere.
  - **Minor mismatch — `IpcItemType` duplication:** `crates/basepass-ipc/src/messages.rs:25` defines a new `IpcItemType` enum instead of reusing `basepass_crypto::ItemType` (even though `basepass-ipc` already depends on `basepass-crypto`). See Duplicates #2.

---

## Duplicates

1. **`SecretString` / `SecretBytes` serde adapters (4 copies across 2 crates):**
   - `crates/basepass-core/src/item/secret_serde.rs` (`secret_string`, `opt_secret_string`, `#[allow(dead_code)] secret_bytes`, `opt_secret_bytes` — raw bytes/seq).
   - `crates/basepass-core/src/passkey/stored.rs:505-588` (`serde_secret_bytes`, `serde_opt_secret_bytes` — raw bytes/seq, functionally identical to `item/secret_serde.rs`).
   - `crates/basepass-core/src/totp/mod.rs:629-706` (`serde_secret_bytes` — Base32 when human-readable, raw bytes when binary).
   - `crates/basepass-ipc/src/serde_secret.rs` (`secret_string`, `opt_secret_string`, `#[allow(dead_code)] secret_bytes_b64`, `bytes_b64`, `array32_b64`).
   - **Winner:** Consolidate `secret_string`, `opt_secret_string`, `secret_bytes`, and `opt_secret_bytes` (raw byte-seq) into `basepass_crypto::secret::serde_helpers` (gated or always-on since `basepass-crypto` already depends on `serde`) so `item`, `passkey`, and `basepass-ipc` share one copy; keep TOTP's Base32-specific serde local to `totp/mod.rs` and base64 wire helpers local to `basepass-ipc/src/serde_secret.rs`. Delete the unused `#[allow(dead_code)]` helpers (`item/secret_serde.rs:41-111` and `ipc/src/serde_secret.rs:62-97`).

2. **`IpcItemType` vs `basepass_crypto::ItemType`:**
   - `crates/basepass-ipc/src/messages.rs:25-33` duplicates all 7 variants and `#[serde(rename_all = "snake_case")]` of `basepass_crypto::ItemType` (`crates/basepass-crypto/src/item.rs:317-332`), despite `basepass-ipc` already depending on `basepass-crypto`.
   - **Winner:** `basepass_crypto::ItemType`. Replace `enum IpcItemType` in `basepass-ipc/src/messages.rs` with `pub use basepass_crypto::ItemType as IpcItemType;` (zero wire-format change, zero `basepass-core` coupling).

3. **XChaCha20-Poly1305 AEAD wrapper:**
   - `crates/basepass-crypto/src/item.rs:496-544` (`xchacha_seal` / `xchacha_open`, which explicitly zeroizes the stack `Key` copy after `XChaCha20Poly1305::new`).
   - `crates/basepass-ipc/src/session.rs:378-437` (`DirectionState::encrypt` / `decrypt`, which creates `let key = Key::from(self.key);` and forgets to zeroize `key`).
   - **Winner:** Keep `basepass-ipc`'s deterministic counter-nonce path separate from `basepass-crypto`'s random-nonce API (to avoid exposing a nonce-misuse footgun publicly), **but** zeroize `mut key` immediately after `XChaCha20Poly1305::new(&key)` in `crates/basepass-ipc/src/session.rs:386-387,421-422` (matching `basepass-crypto/src/item.rs:509-511`).

4. **`EphemeralRng` (BLAKE3 XOF over `getrandom`) & `XWingKeypair`:**
   - `crates/basepass-ipc/src/crypto.rs:32-65` duplicates `sealed_envelope::hpke_wrap::EphemeralRng` verbatim and wraps `x_wing` directly.
   - **Winner:** Keep `XWingKeypair` in `basepass-ipc` (raw KEM encapsulation for ephemeral forward-secret sessions vs. `basepass-crypto::recipient`'s HPKE key-wrap), or expose a shared `EphemeralRng` helper in `basepass-crypto` in Wave 2.

5. **Redacted `"[REDACTED]"` literal & `redacted_opt`:**
   - `basepass_crypto::secret::REDACTED` and `Redacted` already exist, yet `item/{common,types,secret_serde}.rs`, `generator/mod.rs`, `totp/mod.rs`, `qr/mod.rs`, `passkey/stored.rs`, and `basepass-ipc/src/{crypto,session}.rs` hardcode `"[REDACTED]"` and custom `redacted_opt` helpers.
   - **Winner:** `basepass_crypto::secret::REDACTED` (and optionally add `pub fn redacted_opt<T>(opt: &Option<T>) -> Option<&'static str>` there).

---

## Manifest fixes

Apply these manifest edits in order before running `cargo check --workspace`:

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Add `"json"` and `"woff2"` to `rune.features`:
     ```toml
     rune = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a", default-features = false, features = [
         "full-runtime",
         "accessibility",
         "a11y-tree",
         "css-grid",
         "desktop-shell",
         "dx12-backend",
         "icons",
         "json",
         "metal-backend",
         "partial-damage",
         "retained-paint",
         "text-edit",
         "text-full",
         "text-selection",
         "virtual-list",
         "woff2",
     ] }
     ```
   - Add `rune-kit-core` and `rune-headless` at the exact same `rev`:
     ```toml
     rune-kit-core = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a", default-features = false }
     rune-headless = { git = "https://github.com/anomalyco/rune.git", rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a" }
     ```
   - Hoist shared third-party wave-1 dependencies into `[workspace.dependencies]` (all `[verified]` versions & `deny.toml`-compatible licenses):
     ```toml
     base64 = "0.23.1"
     getrandom = "0.4.4"
     proptest = { version = "1.12.0", default-features = false, features = ["std", "bit-set"] }
     secrecy = { version = "0.10.3", features = ["serde"] }
     subtle = "2.6.1"
     x-wing = { version = "0.1.1", features = ["zeroize"] }
     ```
   - *(Recommended security hardening)* Enable `zeroize` on workspace `blake3`:
     ```toml
     blake3 = { version = "1.8.9", features = ["zeroize"] }
     ```
   - *(Recommended for Linux/Android GUI in Wave 2)* Note that root `rune` enables `metal-backend` and `dx12-backend` but omits `"direct-vulkan"`, `"x11"`, and `"dbus"` (`[verified]` in local `crates/rune/Cargo.toml:478-506`); add them (or target-gate them in `basepass-app/Cargo.toml`) before Linux/Android UI testing.

2. **`crates/basepass-core/Cargo.toml`:**
   - Line 30: replace `eff-wordlist = "1.0.3"` with `diceware_wordlists = "1.2.3"` *(Blocker #1)*.
   - Lines 32, 38, 49: switch `getrandom`, `secrecy`, and `proptest` to `.workspace = true` (fixes `proptest` on `wasm32`, *Blocker #7*).
   - Line 44 (`[target.'cfg(target_arch = "wasm32")'.dependencies]`): switch `getrandom` to `getrandom = { workspace = true, features = ["wasm_js"] }`.
   - *(Optional slimming, `[verified]`)* Set `totp-rs = { version = "6.0.0", default-features = false, features = ["zeroize", "otpauth", "steam"] }` (drops unused `SystemTime` / `migration`) and `zxcvbn = { version = "3.1.2", default-features = false }` (drops unused `derive_builder`).

3. **`crates/basepass-theme/Cargo.toml`:**
   - Line 18: simplify `rune = { workspace = true, features = ["icons", "json", "text-full", "woff2"] }` to `rune.workspace = true` (once root `rune` has `"json"` and `"woff2"`).
   - Line 19: replace inline git dep with `rune-kit-core.workspace = true` *(Blocker #3)*.
   - Line 23: simplify dev-dep to `rune = { workspace = true, features = ["cpu-boot", "headless"] }`.
   - Line 24: replace inline git dep with `rune-headless.workspace = true` *(Blocker #3)*.

4. **`crates/basepass-ipc/Cargo.toml`:**
   - Lines 19, 22, 25, 28, 35: switch `base64`, `getrandom`, `subtle`, `x-wing`, and `proptest` to `.workspace = true` (*Blocker #7*).
   - Lines 31-32 (`[target.'cfg(target_arch = "wasm32")'.dependencies]`): change `getrandom` to `getrandom = { workspace = true, features = ["wasm_js"] }` and **add** `uuid = { workspace = true, features = ["js"] }` *(Blocker #8)*.

5. **`crates/basepass-crypto/Cargo.toml`:**
   - Lines 20, 22, 24, 30, 34: switch `getrandom`, `secrecy`, `subtle`, and `proptest` to `.workspace = true` (keep `getrandom = { workspace = true, features = ["wasm_js"] }` on `wasm32`).

6. **Version-conflict & license summary (`Cargo.lock` + `deny.toml`):**
   - **Workspace membership:** All 14 crates under `crates/*` plus `xtask` are workspace members via `members = ["crates/*", "xtask"]` (`[verified]`).
   - **Forbidden license:** `eff-wordlist 1.0.3` (`AGPL-3.0`, `[verified]`) — fixed by item 2 above. All other wave-1 dependencies satisfy `deny.toml` (`interprocess 2.4.11` is `0BSD OR Apache-2.0` -> allowed via `Apache-2.0`, `[verified]`).
   - **Duplicate major versions to note (`cargo deny` warns):** `crates/basepass-platform/Cargo.toml:27` requests `nix = "0.32.0"` while `Cargo.lock:3808` already contains `nix 0.29.0` from transitive dependencies. (`base64 0.22.1/0.23.1`, `thiserror 1.0.69/2.0.27`, `getrandom 0.2.17/0.4.4`, `rand 0.8.8/0.10.5`, and `windows-sys 0.45..0.101` are pre-existing transitive duplicates in `Cargo.lock`; wave-1 crates align with the latest Private Base versions on each.)

---

## Post-quantum gaps

All BasePass-owned cryptography in Wave 1 is post-quantum or PQ-hybrid:
- `basepass-crypto`: X-Wing (`X25519 + ML-KEM-768`) HPKE recipient wrapping with 1-byte `alg_id`, RFC 10073 `ML-DSA-65 + Ed25519` composite signatures with 1-byte `alg_id`, 256-bit `XChaCha20-Poly1305`, and 256-bit `BLAKE3`.
- `basepass-ipc`: X-Wing (`x-wing 0.1.1`, `DecapsulationKeyRejectNonContrib`) for both pairing and per-connection forward-secret handshakes with 1-byte `alg_id`, plus 256-bit `XChaCha20-Poly1305` and `BLAKE3`.

**Classical-only primitives and PQ gaps found:**

1. **WebAuthn passkeys default to classical-only (`crates/basepass-core/Cargo.toml:19`, `crates/basepass-core/src/passkey/authenticator.rs:211-230`):**
   - `pq-passkeys` (COSE `ML_DSA_65 = -49`, `ML_DSA_44 = -48`) is **disabled by default** (`ES256`, `EdDSA`, `Ed25519` only). Because `passkey-authenticator` only selects ML-DSA when the Relying Party explicitly advertises it in `pub_key_cred_params` and seamlessly falls back to `ES256`/`Ed25519` for classical-only RPs, **consider enabling `pq-passkeys` in `basepass-core`'s `default` features** (after verifying `passkey-crypto 0.1.2` ML-DSA tests pass) so PQ-capable RPs upgrade automatically under owner rule 4(a).
   - Classical `ES256`/`EdDSA`/`Ed25519` (and `RS256` metadata) remain required as fallbacks by external W3C WebAuthn relying parties.
2. **SSH keys (`crates/basepass-core/src/item/types.rs:193-204`, `crates/basepass-ipc/src/messages.rs:238-247`):**
   - Classical-only OpenSSH key types (`Ed25519`, `Rsa`, `EcdsaP256/384/521`, `SkEd25519`, `SkEcdsaP256`), forced by external OpenSSH servers; `SshKeyType::Other(String)` already provides forward agility for future PQ SSH user keys.
3. **TOTP / HOTP / Steam (`crates/basepass-core/src/totp/mod.rs:32-46`):**
   - Defaults to `HMAC-SHA1` (160-bit key / 80-bit legacy import) as forced by RFC 6238 / RFC 4226 / Steam relying parties. `HMAC-SHA256` (256-bit) and `HMAC-SHA512` (512-bit) are supported whenever services accept them (symmetric HMAC is already quantum-safe at 256-bit+ keys).
4. **No PQ gap in `basepass-theme` / `xtask` / `basepass-platform`:** Contain no asymmetric crypto primitives.

---

## Platform gaps

Required target matrix: **Linux, macOS, Windows, iOS, Android** (plus `wasm32-unknown-unknown` for `basepass-core`, `basepass-crypto`, `basepass-ipc`).

1. **`crates/basepass-platform/src/ipc/mod.rs:168-179` — iOS and Android `default_ipc_endpoint()` fallback is unusable in mobile sandboxes:**
   - `ios` and `android` both match `#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]`, calling `dirs::runtime_dir().or_else(dirs::state_dir).or_else(dirs::home_dir)`. `dirs 7.0.0` targets desktop XDG/macOS/Windows (`[verified]` in local `dirs-7.0.0/Cargo.toml:22`) and does not resolve iOS App Group containers (`group.io.basepass.vault`) or Android `Context.filesDir` / Binder IPC.
   - **Fix:** Add explicit `#[cfg(target_os = "ios")]` and `#[cfg(target_os = "android")]` handling (return `Err(IpcTransportError::UnsupportedPlatform)` for default desktop socket resolution or accept an explicit container path injected from Swift/Kotlin via `basepass-ffi`).
2. **`crates/basepass-platform/src/ipc/peer.rs:94-103` — `LOCAL_PEERPID` on iOS (`target_vendor = "apple"`):**
   - Uses `#[cfg(target_vendor = "apple")]` (which matches both `macos` and `ios`) to call `nix::sys::socket::getsockopt(uds.inner(), LocalPeerPid)`. While `nix 0.32.0` compiles `LocalPeerPid` on `apple` targets (`[verified]` in local `nix-0.32.0/src/sys/socket/sockopt.rs`), iOS sandboxing restricts cross-process Unix sockets outside App Groups; verify/gate for `ios` when iOS builds are wired.
3. **`crates/basepass-platform/Cargo.toml:21,27` — `interprocess` and `nix` compiled unconditionally on `ios` / `android`:**
   - `interprocess = "2.4.11"` (with `tokio`) and `nix = "0.32.0"` are compiled for all `unix` targets including `ios` and `android` (and `wasm32` if `basepass-platform` were ever checked on `wasm32`, though `basepass-platform` is not required to be `wasm32`-clean). `interprocess` local sockets are desktop IPC; consider gating `pub mod ipc;` or its desktop socket implementation on `#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", target_os = "freebsd", target_os = "openbsd"))]` (or verifying `aarch64-apple-ios` and `aarch64-linux-android` cross-compilation in CI).
4. **`Cargo.toml:43-58` — `rune` GPU/windowing features missing for Linux & Android:**
   - Root `rune` enables `metal-backend` (macOS/iOS) and `dx12-backend` (Windows) with `default-features = false`, omitting `direct-vulkan` (Linux & Android), `x11` (Linux X11), and `dbus` (Linux portals/theme/tray). See Manifest fixes #1.
5. **`crates/basepass-core`, `crates/basepass-crypto`, `crates/basepass-ipc`:**
   - Zero OS-specific calls without `cfg` gates; zero `SystemTime::now()` / `Instant::now()` / filesystem I/O calls (`[verified]`). Clean across Linux, macOS, Windows, iOS, Android, and `wasm32` once Blockers #1, #7, #8 are fixed.

---

## Rule violations

1. **Rule 4(d) — `unsafe` code (`crates/basepass-platform`):**
   - All pure-Rust wave-1 crates (`basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-theme`, `basepass-native-host`, `xtask`) enforce `#![forbid(unsafe_code)]` with zero `unsafe`.
   - `crates/basepass-platform/src/lib.rs:12` uses `#![deny(unsafe_code)]` with 7 documented `#[allow(unsafe_code)]` blocks strictly under `#[cfg(windows)]` (`crates/basepass-platform/src/ipc/peer.rs:125`, `security.rs:101,118,138,154,218,227`) for Win32 token/SID queries (`OpenProcess`, `OpenProcessToken`, `GetTokenInformation`, `EqualSid`, `ConvertSidToStringSidW`, `CloseHandle`, `LocalFree`). This is permitted by `AGENTS.md` and Contract line 19 ("basepass-platform may use `#![deny(unsafe_code)]` with local, documented `allow` only if a dependency forces it"), but flagged explicitly against hard rule 4(d).
2. **Rule 4(d) — `unwrap()` / `expect()` outside tests:**
   - **Zero** in all wave-1 library/binary code (`basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-platform`, `basepass-theme`, `basepass-native-host`, `xtask/src/tokens/**`).
   - Pre-existing (non-wave-1) `.expect(...)` calls exist in `xtask/src/brand/mod.rs:35` and `xtask/src/brand/sheet.rs:213` (owned by brand-asset tooling, untouched in wave 1).
   - **Minor panic-hygiene notes:** `crates/basepass-crypto/src/item.rs:129,274` calls `panic!(...)` inside `VaultKey::generate()` / `ItemKey::generate()` on CSPRNG error (to satisfy S2's infallible signature without `unwrap`/`expect`), and `crates/basepass-theme/src/tokens.rs:76` uses `unreachable!(...)`.
3. **Rule 4(b) — No server component:**
   - **Pass.** Zero server crates, custom relays, or hosted APIs added; `basepass-mcp` remains local `stdio`/loopback only on `agent-seat` + `rmcp`.
4. **Secret-handling hygiene (minor, non-blocking):**
   - `crates/basepass-ipc/src/session.rs:386,421`: Stack copy `let key = Key::from(self.key);` is not zeroized after constructing `XChaCha20Poly1305` (fix: `mut key` + `key.zeroize()` immediately after `XChaCha20Poly1305::new(&key)`).
   - `crates/basepass-core/src/item/types.rs:120`: `CardItem::display_last_four` collects all PAN digits into a non-zeroized `String` (fix: wrap in `Zeroizing::new(...)` or extract the last 4 digits directly via `.chars().rev().filter(char::is_ascii_digit).take(4)`).
   - `crates/basepass-ipc/src/messages.rs:147,254`: `IpcRequest`/`IpcResponse` derive `Serialize` directly on secret-bearing variants (`UnlockMethod::Passphrase`, `ClipboardCopy`, `ItemDetail`, `TotpCode`, PRF outputs), relying on caller discipline rather than a compile-time `SealablePayload` guard (contrast `basepass-core/src/item/seal.rs`).
   - `Cargo.toml:73`: `blake3` lacks `features = ["zeroize"]`, so transient `blake3::Hasher` states in `basepass-crypto` and `basepass-ipc` KDFs/MACs are not zeroized on drop.
   - `crates/basepass-core/src/passkey/stored.rs:395-404`: `PasskeyAccessor::key(&self)` returns `Cow::Owned(CoseKey)` which upstream `coset::CoseKey` does not zeroize on drop (upstream `passkey-authenticator` trait constraint; documented).
5. **Global contract rules (SPDX, `orchidb`, stubs):**
   - **Pass.** Zero `orchidb` references, zero `todo!()`/`unimplemented!()`/`#[ignore]`/`dbg!()`, and SPDX headers present across wave-1 files.

---

## Unverified claims

Items that could not be verified from local `~/.cargo` source or full docs.rs signatures without compiling — integrator must verify on first build/test run:

1. **`passkey-types 0.6.1`, `passkey-authenticator 0.6.1`, `passkey-crypto 0.1.2` (`[unverified]` — crates not in local `~/.cargo/registry/src`; `W1-PASSKEY.md` claims direct inspection from `static.crates.io` tarballs):**
   - **High-priority type check (`crates/basepass-core/src/passkey/tests.rs:58-62` vs `store.rs:12-14,292,304,307`):** `tests.rs:58` constructs `make_credential::Request.user` as `webauthn::PublicKeyCredentialUserEntity { id, name: String, display_name: String }`, whereas `store.rs:292` implements `CredentialStore::save_credential` with `user: ctap2::make_credential::PublicKeyCredentialUserEntity` and assigns `user.name` / `user.display_name` directly to `Option<String>` fields (`stored.user_name`, `stored.display_name`). If `passkey-authenticator 0.6.1` converts `webauthn` -> `ctap2` internally, both compile; if both use the same struct, one side will fail to compile and needs `Some(...)` or switching the struct path.
   - Verify `passkey-crypto 0.1.2` `js` feature on `wasm32-unknown-unknown` and native `ML_DSA_44`/`ML_DSA_65` support under `cargo test -p basepass-core --features pq-passkeys -- passkey`.
2. **`interprocess 2.4.11` (`[unverified]` — crate not in local `~/.cargo/registry/src`; `W1-IPC.md` claims direct inspection from `crates.io` tarball):**
   - Verify `ListenerOptions::max_spin_time(Duration)` (`crates/basepass-platform/src/ipc/mod.rs:222`), `ListenerOptions::try_overwrite(true)` (`mod.rs:221`), `os::unix::local_socket::ListenerOptionsExt::mode` (`mod.rs:229-230`), `os::windows::local_socket::ListenerOptionsExt::security_descriptor` (`mod.rs:235-237`), and irrefutable `let LocalSocketStream::UdSocket(uds) = stream;` + `uds.inner()` (`crates/basepass-platform/src/ipc/peer.rs:96-98`). *(Note: web search could not confirm `max_spin_time` on `ListenerOptions` — if absent in `2.4.11`, remove line 222 in `crates/basepass-platform/src/ipc/mod.rs`.)*
   - Verify `interprocess 2.4.11` compiles on `aarch64-apple-ios` and `aarch64-linux-android`.
3. **`fast_qr 0.15.0` & `psl 2.1.280` (`[unverified]` exact minor/patch source — crates not in local `~/.cargo/registry/src`; crate existence, licenses, and high-level APIs `[verified]` via crates.io/docs.rs):**
   - Verify exact `QRCodeError` variants (`EncodedData`, `SpecifiedVersion`, `SpecifiedMode`) and `ModuleType` variants in `crates/basepass-core/src/qr/mod.rs:75-86,121-129`, and exact `psl = "2.1.280"` version availability on crates.io (`crates/basepass-core/Cargo.toml:36`).
4. **Windows-only FFI code (`crates/basepass-platform/src/ipc/{peer,security}.rs`, `#[cfg(windows)]`):**
   - Verified `windows-sys 0.61.2` and `widestring 1.2.1` exist in `Cargo.lock`, but exact Windows API signatures (`OpenProcess`, `OpenProcessToken`, `GetTokenInformation`, `EqualSid`, `ConvertSidToStringSidW`, `CloseHandle`, `LocalFree`) and `SecurityDescriptor::deserialize(&U16CStr)` remain `[unverified]` until compiled on a Windows target (`x86_64-pc-windows-msvc`).
5. **Emitted Swift and Kotlin token files (`platforms/apple/BasePassTokens/BasePassTokens.swift`, `platforms/android/tokens/BasePassTokens.kt`):**
   - `[unverified]` against `swiftc` and `kotlinc` (as noted in `W1-THEME.md`).
6. **Locally verified crates (`[verified]` directly from `~/.cargo/registry/src` or `~/.cargo/git/checkouts`):**
   - `sealed-envelope` (`a829525`), `rune` / `rune-core` / `rune-kit-core` / `rune-headless` (`9f5126a`), `chacha20poly1305 0.11.0`, `secrecy 0.10.3`, `x-wing 0.1.1`, `rand_core 0.10.1`, `uuid 1.29.3`, `getrandom 0.4.4`, `subtle 2.6.1`, `nix 0.32.0`, `totp-rs 6.0.0`, `zxcvbn 3.1.2`, `dirs 7.0.0`, `proptest 1.12.0`.
