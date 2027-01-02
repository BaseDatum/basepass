<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 2 Contract

Status: **frozen for wave 2 (2026-12-30)**.
Base commit: `990f153` on `main` of `https://github.com/BaseDatum/basepass` (Wave 1 integrated and verified; 138/138 tests passing).
Board tasks covered (full briefs in `docs/contracts/wave-2-board.md`; this contract wins where they differ):
**BP-15** (`basepass-store`), **BP-16** (multi-method unlock, Recovery Kit, desktop OS adapters), **BP-17** (Sends), **BP-18** (Requests), **BP-19** (Watchtower + padded HIBP), **BP-20** (full importers & exporters, Bitwarden complete), **BP-26** (Rune app shell, lock screen, 3-pane workspace), **BP-31** (Rune-free `basepass-ffi` UniFFI facade), **BP-37** (`basepass-native-host` WebExtension bridge + `bp browser install`), **BP-48** (`basepass-agent` scoped AI agent seats; `basepass-mcp` is BP-49 in Wave 3).

**Explicitly out of scope for Wave 2:** distribution, code signing, notarization, and app store submission.

---

## 1. How Wave 2 Works (Swarm Rules)

1. Ten writer lanes write code simultaneously in this single checkout (`/Users/sky/Develop/skymoore/basepass`). **Writers never compile, never run `cargo`, `rustc`, tests, or any build, and never run any `git` command that changes state** (no `add`, `commit`, `stash`, `checkout`, `reset`, `push`).
2. The Private Base repository at `/Users/sky/Develop/BaseDatum/privatebase` (pinned `main` rev `3e12d06799c0dc15796041d88f084756082569e8`) is strictly **READ-ONLY**. Never modify any file there and never run `cargo` there. Read files at the pinned revision via `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>` (or from `~/.cargo/git/checkouts/privatebase-*/3e12d067/`). Do **not** reference `/Users/sky/Develop/BaseDatum/privatebase-wt-combined` (that worktree is being deleted).
3. Each lane writes **only** the files and directories it owns (Section 6). If a lane needs a change in a file it does not own (root `Cargo.toml`, another lane's `Cargo.toml`, `crates/basepass-cli/src/main.rs`, etc.), it records the exact request in its lane report.
4. Every lane finishes by writing `lane-reports/W2-<LANE>.md` using the exact template in Section 10.
5. After all writer lanes finish, **one integrator** updates root `Cargo.toml` (workspace dependencies pinned to `privatebase` rev `3e12d06799c0dc15796041d88f084756082569e8` + new crate wiring), wires `crates/basepass-cli/src/main.rs`, makes the entire workspace compile, passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo check --target wasm32-unknown-unknown`, commits, and pushes `main`.

---

## 2. Global Rules (Binding on Every Lane)

1. **No server component:** BasePass is 100% client-side over Private Base client SDK crates. Do **not** add any backend server, custom sync relay, hosted API, or server deployment. **Have I Been Pwned (HIBP)** is the sole external HTTP service in BasePass, and it is strictly opt-in and queried only via 5-character SHA-1 k-anonymity prefixes with `Add-Padding: true`.
2. **Every platform, behind `cfg` gates:** BasePass targets **Linux, macOS, Windows, iOS, Android**, plus **`wasm32-unknown-unknown`** (web & browser extension). Gate all OS-specific code and dependencies behind `#[cfg(...)]` and `[target.'cfg(...)'.dependencies]`. Never pull desktop-only crates (`dirs`, `oo7`, `ctap-hid-fido2`, `interprocess` desktop defaults, `reqwest`) into iOS/Android FFI or `wasm32` builds unless strictly gated.
3. **Do not reinvent the wheel:** Anything Private Base does not provide comes from an audited, mature third-party crate (Section 9). Never hand-roll ciphers, KDFs, MACs, AES-CBC/HMAC, Bitwarden EncString crypto, ZIP/KDBX/CSV parsers, CBOR/COSE/WebAuthn logic, QR encoders, IPC transport, or JSON-RPC/MCP servers.
4. **Private Base dependency pinning (exact git `rev` on `main`):** All Wave 2 Private Base packages are pushed on `https://github.com/BaseDatum/privatebase.git` `main` at rev **`3e12d06799c0dc15796041d88f084756082569e8`**. Every Private Base crate MUST be declared in root `[workspace.dependencies]` with `git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8"` (Section 5.1) — **never** a local path dependency (and never `/Users/sky/Develop/BaseDatum/privatebase-wt-combined`). Lanes reference Private Base crates ONLY via `<crate>.workspace = true` in their own crate's `Cargo.toml` and **never** edit root `Cargo.toml`.
5. **Third-party crates:** Each lane writes third-party crates it uses into its own owned crate `Cargo.toml` with exact versions from Section 9 (or lists them in its lane report if it does not own that crate's `Cargo.toml`). Before calling any crate API, verify the source in `~/.cargo/registry/src/*/<crate>-<version>/` or `docs.rs`, and record read-vs-assumed APIs in the lane report.
6. **Isolate Rune:** `rune`, `rune-kit-core`, and `rune-headless` are strictly confined to `crates/basepass-app` and `crates/basepass-theme`. Every other crate (`basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-store`, `basepass-platform`, `basepass-watchtower`, `basepass-import`, `basepass-ffi`, `basepass-native-host`, `basepass-agent`, `basepass-cli`, `basepass-wasm`, `basepass-mcp`) MUST remain 100% Rune-free.
7. **Memory safety (`unsafe_code`):**
   - `#![forbid(unsafe_code)]` is mandatory on all pure-Rust crates: `basepass-crypto`, `basepass-core`, `basepass-ipc`, `basepass-theme`, `basepass-store`, `basepass-watchtower`, `basepass-import`, `basepass-agent`, `basepass-native-host`, `basepass-app`, `basepass-cli`, `basepass-wasm`, `basepass-mcp`.
   - Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) may use `#![deny(unsafe_code)]` with minimal, locally scoped `#[allow(unsafe_code)]` blocks and `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"` are enforced at workspace level).
8. **Secret hygiene:** Every secret lives in `basepass_crypto::secret::{SecretString, SecretBytes, SecretBox}` or `zeroize::Zeroizing<T>`, zeroizes on drop, and prints `basepass_crypto::secret::REDACTED` (`"[REDACTED]"`) in `Debug`/`Display` (use `basepass_crypto::secret::redacted_opt` for `Option`). Never log, format, panic-message, or write plaintext secrets or decrypted exports to disk. Never serialize plaintext secrets except into a buffer that is immediately encrypted (e.g. `ItemPayload::to_sealable_json()`).
9. **No panics, no silent stubs:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"` (workspace toolchain `stable` for `rune`). **Zero `unwrap()` or `expect()` outside `#[cfg(test)]`**. Zero `todo!()`, `unimplemented!()`, or `#[ignore]` committed.
10. **Wasm32 cleanliness:** `basepass-crypto`, `basepass-core`, `basepass-ipc`, `basepass-wasm`, and `basepass-watchtower` (with `--no-default-features`, i.e., offline engine) must stay `wasm32-unknown-unknown`-clean: no OS I/O, no threads, no `SystemTime::now()` (accept `now_ms: u64` / `unix_secs: u64`).
11. **Brand palette:** Use canonical tokens from `crates/basepass-theme` (Faience turquoise `#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`). Zero raw hex literals in Rust UI code, zero Carnelian accents, zero Unicode UI emojis (use `basepass_theme::icons`).
12. **License header & naming:** Every new source file starts with:
    ```rust
    // SPDX-FileCopyrightText: 2026 BaseDatum
    // SPDX-License-Identifier: Apache-2.0 OR MIT
    ```
    **Never write the old name `orchidb` anywhere** (not in code, comments, tests, error strings, or lane reports). The platform is **"Private Base"**.
13. **Tests:** Every module ships thorough unit tests (and integration/fixture tests where specified in Done-When criteria). Use published test vectors where applicable and mock external endpoints (HIBP, platform gates) so `cargo test --workspace` needs zero internet access and zero hardware tokens.
14. **Mandatory `rune` skill for Rune UI lanes:** Every lane that writes Rune UI code (**`W2-APP`**, and any future/current lane touching `crates/basepass-app` or `crates/basepass-theme`) **gets the `rune` skill loaded and MUST follow it in full**:
    - Read real `rune` and `rune-kit-core` APIs directly from the workspace-pinned Rune checkout (`anomalyco/rune`, `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"`, under `~/.cargo/git/checkouts/rune-*/9f5126a/`, starting with `docs/api-index.md` and `docs/kit-api-index.md`). **Never guess or invent an `El`, `Cx`, `Tx`, `App`, `AppSpec`, or `rune-kit-core` method.**
    - Follow `REACT.md` (single owned state `S`, pure `fn(&S, &mut Cx<S>) -> El`, `.key(..)` identity, `El::hidden(true)` to preserve state, zero hover-state booleans in `S` — use `.hover_fill(..)`/`.press_fill(..)`, `AppSpec::poll` returning `true` **only** when visible state changed) and all Rune layout/centering/key-routing rules (`.items_center()` vs `.justify_center()` axis flip between `row()` and `col()`, `.min_h(0.0)` on every intermediate flex column between a bounded-height ancestor and `.scroll(..)`, `.truncate().grow(1.0).min_w(0.0)` on row text, `.window_drag()` only on empty spacers, `.press_on_return()` on web-style buttons, `.return_inserts_newline(true)` on `TextArea`, `.on_key_preview(..)` / `App::on_key_capture` for shortcuts while a `TextEdit` is focused).
    - Respect `docs/memory.md` invariants: **zero file/DB/network I/O in the frame loop** (offload all `BasePassVault`, Argon2id, biometric, and `watch()` work to background tasks bridged via `Latest<T>` / `AppHandle::update_if`), respect three-tier trim cadence, use `Tx::live_only()` for `Live<f32>` ticks, and avoid `format!` in hot paths.
    - Verify with headless tooling: `App::strict_keys(true)` / `Runtime::strict_keys(true)`, `App::headless_runtime` / `Runtime::new` tests, and named `AppSpec::scenes` supporting `--scene <name> --tree <path> --snap <path>` (remember `--tree` requires a file path argument; bare `--tree` exits with code 2).

---

## 3. Post-Quantum (Owner Ruling 2026-12-29, Extended for Wave 2 — Binding on Every Lane)

BasePass is post-quantum anywhere it can be. Reuse Wave 1 `basepass-crypto` and Private Base's `sealed-envelope` primitives; add no other PQ crates and roll no custom crypto.

### 3.1 Mandatory Post-Quantum / Quantum-Safe Primitives

- **Key wrapping to a public key** (vault sharing, Request Links `pk_req`, agent seats, device enrolment, recovery to a device, browser-extension / native-host pairing): **X-Wing (`X25519 + ML-KEM-768`)** via `basepass_crypto::recipient` (`sealed-envelope` HPKE X-Wing `0x647a` + HKDF-SHA256 + ChaCha20-Poly1305) or `x-wing = { version = "0.1.1", features = ["zeroize"] }` (`DecapsulationKeyRejectNonContrib`, as shipped in `basepass-ipc`). **Never bare X25519.**
  - *BP-37 override:* Where the BP-37 board brief mentions "X25519 pairing-code verification", `W2-NATIVEHOST` MUST use Wave 1's shipped `basepass-ipc` **X-Wing** pairing and forward-secret session (`KEM_ALG_XWING_V1 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`).
- **Signatures BasePass makes** (audit log, Send/Request manifests, export signatures, item provenance, agent seat grants/proposals/receipts): **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures (`pk = mldsaPK || ed25519PK`, `sig = mldsaSig || ed25519Sig`) via `basepass_crypto::signature` / `sealed_envelope::signature`. **Never Ed25519 alone.**
- **Algorithm agility:** Every BasePass-defined wrapped-key and signature format carries a 1-byte algorithm ID (`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`, `SignatureAlgorithm::MlDsa65Ed25519 = 0x01`, `KEM_ALG_XWING_V1 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`).
- **TLS & transport:** All HTTPS requests (`W2-WATCH` HIBP client via `reqwest 0.13.5`) MUST use `rustls 0.23` with `prefer-post-quantum` (`X25519MLKEM768`) and **zero OpenSSL**. Private Base peer transport uses `iroh >= 1.7` (hybrid PQ key exchange by default).
- **Already quantum-safe (unchanged):** 256-bit `XChaCha20-Poly1305`, 256-bit `BLAKE3` (with `zeroize`), `Argon2id` (v0x13), `HMAC-SHA-256`/`512`, 256-bit `AES-GCM-SIV` (inside Private Base).
- **Website passkeys:** `basepass-core` enables `pq-passkeys` by default (COSE `ML_DSA_65 (-49)` and `ML_DSA_44 (-48)`), automatically upgrading whenever a Relying Party advertises ML-DSA.

### 3.2 Approved Classical Exceptions ("Still Classical")

Classical algorithms are allowed **only** where an external protocol, hardware chip, or third-party export format mandates them. Every lane report MUST include a **Post-quantum** section listing its PQ primitives and every classical exception below that it touches:

| Primitive / Area | Lane(s) | Reason Forced Classical |
|---|---|---|
| SHA-1 5-char k-anonymity prefix (`sha1 0.11.0`, confined to `basepass-watchtower::hibp`) | `W2-WATCH` | Mandated by external HIBP Pwned Passwords v3 Range API. Never used for any vault cryptography. |
| Bitwarden `EncString` (`AES-256-CBC` + `HMAC-SHA256`, `PBKDF2-SHA256` / `Argon2id`) | `W2-IMPORT-BW` | Mandated by external Bitwarden password-protected encrypted JSON format for import compatibility. |
| KeePass KDB/KDBX v3/v4 (`AES-256` / `Twofish` / `ChaCha20`, `Salsa20` / `ChaCha20`, `AES-KDF` / `Argon2d` / `Argon2id` via `keepass 0.18.9`) | `W2-IMPORT-OTHER` | Mandated by external KeePass KDBX3/4 specification for import and export round-trip compatibility. |
| Proton Pass OpenPGP detection (if `.pgp` archive encountered) | `W2-IMPORT-OTHER` | Mandated by external Proton Pass encrypted archive format. |
| Website passkeys (`ES256` / `-7`, `EdDSA` / `-8`, `Ed25519` / `-19`, `RS256` / `-257`) | `W2-FFI`, `W2-IMPORT-*` | Forced by external W3C WebAuthn RPs that do not yet advertise ML-DSA; fallback only. |
| Hardware FIDO2 / CTAP2 USB keys (`P-256`, `hmac-secret`), macOS Secure Enclave (`P-256` ECIES), Windows Hello TPM (`RSA`/`ECDSA`), Android KeyStore (`AES-256-GCM`) | `W2-UNLOCK`, `W2-FFI` | Forced by OS hardware security modules and CTAP2 authenticators (symmetric PRF / local wrap keys are 256-bit). |
| OpenSSH user keys (`Ed25519`, `RSA`, `ECDSA`, `sk-*`) & TOTP (`HMAC-SHA1` default) | `W2-STORE`, `W2-IMPORT-*`, `W2-FFI`, `W2-APP` | Forced by external OpenSSH servers and RFC 6238 / RFC 4226 / Steam Guard relying parties. |

---

## 4. Wave 1 Shipped Public API Baseline (Real Types & Paths — Do Not Duplicate)

All Wave 1 crates compile and pass tests at commit `990f153`. Wave 2 lanes MUST import these exact paths and types and NEVER define duplicates:

- **`basepass-crypto`** (`#![forbid(unsafe_code)]`, wasm32-clean):
  - `basepass_crypto::secret`: `ExposeSecret`, `ExposeSecretMut`, `SecretBox`, `SecretSlice`, `SecretString`, `SecretBytes`, `REDACTED` (`"[REDACTED]"`), `Redacted`, `secret_bytes`, `secret_string`, `redacted_opt`, `serde_helpers::{secret_string, opt_secret_string, secret_bytes, opt_secret_bytes}`.
  - `basepass_crypto::item` (also re-exported at crate root): `VaultKey`, `VaultItemKey`, `ItemKey`, `ItemType` (`Login=1`, `SecureNote=2`, `Card=3`, `Identity=4`, `SshKey=5`, `ApiCredential=6`, `Passkey=7`, `ItemType::ALL`), `WrappedItemKey { key_ver, nonce, ciphertext }`, `SealedPayload { nonce, ciphertext }`, `derive_vault_item_key`, `wrap_item_key`, `unwrap_item_key`, `wrap_item_key_with`, `unwrap_item_key_with`, `seal_item`, `open_item`, `attachment_key`, `seal_attachment`, `open_attachment`.
  - `basepass_crypto::recipient`: `RecipientWrapAlgorithm`, `RecipientPublicKey`, `RecipientSecretKey`, `RecipientWrappedKey`, `wrap_for_recipient`, `unwrap_from_recipient`, `wrap_item_key_for_recipient`, `unwrap_item_key_from_recipient`, `wrap_vault_key_for_recipient`, `unwrap_vault_key_from_recipient`.
  - `basepass_crypto::signature`: `SignatureAlgorithm`, `HybridSigningKey`, `HybridVerifyingKey`, `HybridSignature`, `TaggedVerifyingKey`, `TaggedSignature`, `generate_signing_key`, `sign_tagged`, `verify_tagged`, `sign_composite`, `verify_composite`.
  - `basepass_crypto::error::CryptoError`, `basepass_crypto::keyed_domain_digest(context: &str, data: &[u8]) -> [u8; 32]`.
- **`basepass-core`** (`#![forbid(unsafe_code)]`, wasm32-clean, default feature `pq-passkeys`):
  - `basepass_core::ItemType` (re-export of `basepass_crypto::ItemType`).
  - `basepass_core::ids`: `VaultId`, `ItemId`, `FolderId`, `AttachmentId` (UUIDv7 newtypes with `new_v7(unix_ms, rand)`, `from_uuid`, `as_uuid`, `timestamp_ms`, `parse_str`).
  - `basepass_core::item`: `ITEM_PAYLOAD_SCHEMA_VERSION (= 1)`, `ItemError`, `VaultItem { metadata, payload }`, `ItemMetadata`, `ItemPayload` (intentionally NOT `Serialize`; use `to_sealable_json()` / `from_opened_json(&SecretBytes)` / `from_opened_json_slice(&[u8])`), `ItemContent::{Login, SecureNote, Card, Identity, SshKey, ApiCredential, Passkey}`, `LoginItem`, `SecureNoteItem`, `NoteFormat`, `CardItem`, `IdentityItem`, `SshKeyItem`, `SshKeyType`, `ApiCredentialItem`, `PasskeyItem`, `Folder`, `AttachmentMeta`, `LoginUri`, `PasswordHistoryEntry`, `CustomField`, `CustomFieldValue`, `LinkedFieldTarget` (`from_bitwarden_linked_id` / `to_bitwarden_linked_id`).
  - `basepass_core::uri`: `UriError`, `MatchMode::{Domain, Host, StartsWith, Exact, RegularExpression, Never}` (`from_bitwarden_code` / `to_bitwarden_code`), `registrable_domain`, `is_public_suffix`, `is_valid_rp_id`, `compile_regex`, `matches`, `extract_primary_domain`.
  - `basepass_core::generator`: `GeneratorError`, `GeneratorConfig`, `GeneratedSecret`, `generate`, `password::PasswordConfig`, `passphrase::{PassphraseConfig, Wordlist, WordCasing}`, `pin::PinConfig`.
  - `basepass_core::strength`: `StrengthScore`, `StrengthReport`, `StrengthFeedback`, `CrackTimeDisplay`, `estimate_password_strength(&SecretString, &[&str])`, `estimate_str_strength(&str, &[&str])`.
  - `basepass_core::totp`: `TotpAlgorithm`, `TotpError`, `TotpCode { code, remaining_secs }`, `TotpSecret` (`new`, `from_base32`, `steam`, `generate`, `from_otpauth_uri`, `to_otpauth_uri`, `code_at`, `verify_at`).
  - `basepass_core::qr`: `ErrorCorrection`, `QrModuleKind`, `QrError`, `QrMatrix` (`encode`, `encode_str`, `encode_secret`, `encode_totp`, `to_bool_rows`, `to_unicode_half_blocks`).
  - `basepass_core::passkey`: `PasskeyError`, `PasskeyAlgorithm`, `BackupFlags`, `PrfSeeds`, `PrfEvaluation`, `StoredPasskey`, `PasskeyStorage` (`#[async_trait]`: `list_for_rp`, `save`, `update`), `InMemoryPasskeyStorage`, `BasePassCredentialStore<B>`, `StaticUserValidation`, `CallbackUserValidation`, `PasskeyAuthenticatorConfig`, `PasskeyAuthenticator<B, U>` (`get_info`, `make_credential`, `get_assertion`), `validate_rp_id`, `hash_prf_salt`, `prf_inputs_from_raw_salts`.
- **`basepass-ipc`** (`#![forbid(unsafe_code)]`, sans-I/O, wasm32-clean):
  - `PROTOCOL_VERSION = 1`, `MAX_FRAME_BYTES = 1_048_576`, `KEM_ALG_XWING_V1 = 0x01`, `AEAD_ALG_XCHACHA20_POLY1305_V1 = 0x01`, `KDF_ALG_BLAKE3_V1 = 0x01`.
  - `IpcError`, `IpcErrorCode`, `IpcItemType` (`= basepass_crypto::ItemType`), `IpcRequest`, `IpcResponse`, `RpcRequestEnvelope`, `RpcResponseEnvelope`, `WireFrame`, `WirePayload`, `UnlockMethod`, `ItemQueryFilter`, `ItemSummary`, `ItemField`, `ItemPayload`, `UserVerificationRequirement`.
  - `ClientCredentials`, `PairedClientRecord`, `PairedClientStore`, `InMemoryPairedClientStore`, `PairingCode`, `PairingKey`, `XWingKeypair`, `XWingPublicKey`, `ClientPairing`, `ServerPairing`, `PendingPairingPrompt`, `ClientHandshake`, `ServerHandshake`, `Session`.
- **`basepass-platform`** (`#![deny(unsafe_code)]`):
  - `PlatformKind`, `PlatformError`, `current_platform()`, `pub use device_keys;`.
  - `basepass_platform::ipc`: `MACOS_APP_GROUP_ID = "group.io.basepass.vault"`, `DEFAULT_SOCKET_FILENAME = "ipc.sock"`, `IpcTransportError`, `IpcEndpoint`, `default_ipc_endpoint()`, `IpcListener`, `IpcConnection`, `AuthenticatedServerChannel`, `AuthenticatedClientChannel`, `pair_client_over_connection`, `ServerPairingTransport`, `peer::{PeerIdentity, PeerPolicy, verify_peer_credentials}`.
- **`basepass-theme`** (`#![forbid(unsafe_code)]`, Rune-only):
  - `kit_theme()`, `kit_for_env(&KitEnv)`, `BasePassExt`, `Kit`, `KitCx`, `KitEnv`, `KitExt`, `KitTheme`, `motion::{CONTROL, OVERLAY, DISCLOSURE, ECLIPSE_UNLOCK_SECS, AUTH_REJECT_SECS, kit_motion}`, `typography::{DISPLAY_H1, DISPLAY_H2, CARD_HEADING, BODY, BODY_MEDIUM, COMPACT, METADATA, CAPTION, SECRET_MONO, SECRET_MONO_MEDIUM, TOTP_HERO}`, `fonts::{FONTS, font_config, isolated_font_config, SECRET_FEATURES}`, `tokens::{ThemeMode, Palette, palette, theme, try_theme}`, `icons::{render, named, raw, GLYPHS, ALL, ...}`.

---

## 5. Verified Private Base API Baseline (`main` @ `3e12d06799c0dc15796041d88f084756082569e8`)

All signatures below were verified directly against Private Base source at `3e12d06799c0dc15796041d88f084756082569e8` (with every contract's Amendments section applied). Lanes needing to inspect any Private Base file do so read-only via `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>` or `~/.cargo/git/checkouts/privatebase-*/3e12d067/`.

### 5.1 Root `[workspace.dependencies]` Entries (Owned by Integrator)

The integrator updates root `Cargo.toml` to pin all Private Base crates to this single exact git `rev` on `BaseDatum/privatebase` `main`:

```toml
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
blob-chunks = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
```

Note Rust lib names vs Cargo package names:
- `privatebase-crdt-merge` imports in Rust as `crdt_merge`
- `privatebase-native` imports in Rust as `privatebase_native` (optional feature `fido2` enables `ctap-hid-fido2 = "=3.7.0"` on Linux/macOS)
- `privatebase` needs **no extra feature flags** for vault lock, secret columns, column history, blobs, KDF profiles, passkey PRF gate, share links, counted open links, request links, recovery kit, agent seats, or `watch()` (all compiled unconditionally with default `bundled` SQLite).
- `sync_engine` is re-exported at `privatebase::sync_engine`.

### 5.2 Confirmed Private Base Types & Methods Used in Wave 2

- **Vaulted facade & SQL (`privatebase::*`):**
  - `PrivateBase::{open, open_with, join, join_with, close, execute, query, transaction, transaction_async, sync_table, sync_table_with, unsync_table, list_synced_tables, database, with_service, lock_controller, database_id, database_name, local_peer_addr, virtual_device_endpoint, recovery_phrase, start_sync, stop_sync, is_sync_running}`
  - `Options` (`= QuickstartOptions`, includes `.platform_key_store(Arc<dyn PlatformKeyStore>)`), `Tx`, `SqlValue`, `QueryResult`, `QueryRow`, `IntoParams`, `IntoSqlValue`, `QueryRowExt`, `SqlValueExt`, `params!`, `SyncTableOptions`, `SyncedTableInfo`.
- **CRDT Merge Rules & Schema Validation (`crdt_merge::*`, `sqlite_change_capture::*`, `privatebase::sync_engine::SyncedDatabase`):**
  - `crdt_merge::{ColumnMergeRule::{Lww, Counter, Max, Min, Ranked}, RankTable, TableMergeRules}`
  - Called on `db.database()?` (`Arc<SyncedDatabase>`): `sync_table_with_rules(table, &SyncTableOptions, &TableMergeRules)`, `set_column_merge_rule(table, col, rule)`, `column_merge_rules(table)`.
  - `sqlite_change_capture::{validate_table_for_sync, COLUMN_HISTORY_TABLE}` (`"privatebase_col_history"`).
- **Secret Columns, Column History, Lock & Park (`privatebase::*`):**
  - `declare_secret_column`, `undeclare_secret_column`, `list_secret_columns`, `get_secret`, `set_secret`, `secret_handle_from_token`
  - `SecretValue::{text, blob, Text, Blob}`, `SecretHandle::{token, kind, is_valid, reveal_text, reveal_bytes, expose_text, expose_bytes, close}` (`E7201` after lock)
  - `set_column_history_depth`, `list_history_policies`, `list_column_history`, `restore_column_history`, `purge_column_history`, `ColumnHistoryEntry`, `ColumnHistoryValue::{Plain, Secret}`, `PurgeHistoryScope`
  - `LockConfig` (NOT `LockPolicy`), `LockScope::{WholeDatabase, SecretsOnly, PerReveal { grace_window }}`, `LockedSyncMode::{Stop, ReceiveAndPark { max_parked_bytes }, FullSync}` (`receive_and_park_default()`), `PlatformLockSignal::{AppBackgrounded, AppForegrounded, ScreenLocked, SystemSleep, SystemWake}`, `LockGroup`, `LockController`, `LockState`, `LockStateEvent`, `LockStatusSnapshot`, `UnlockConfigStatus` (includes `password_kdf: Option<KdfCost>`)
  - `lock`, `is_locked`, `lock_state`, `lock_status`, `set_lock_config`, `lock_config`, `touch_activity`, `extend_lock_deadline`, `notify_platform_signal`, `subscribe_lock_state`, `set_park_config`, `park_config`, `park_status`, `subscribe_park_status`, `clear_park_store`, `ParkConfig`, `ParkState`, `ParkStatusSnapshot`
- **Multi-Method Unlock, KDF Profiles, Passkey PRF & Keychain Sharing (`privatebase::*`, `device_keys::*`, `privatebase_native::*`):**
  - `KdfProfile::{Standard, MobileLowMemory}` (`Standard`: 65,536 KiB, t=3, p=1; `MobileLowMemory`: 19,456 KiB, t=4, p=1), `KdfCost`, `KdfParamRecord::{standard, mobile_low_memory, test_fast}`
  - `configure_master_password`, `configure_master_password_with(&self, pw, profile: KdfProfile)`, `change_master_password`, `change_master_password_with(&self, cur, new, profile: KdfProfile)`, `unlock_with_password`, `disable_unlock_gate`, `list_key_gates`, `enroll_key_gate`, `remove_key_gate`, `unlock_with_key_gate`, `configure_biometric_unlock`, `remove_biometric_unlock`, `unlock_with_biometric`
  - `KeyGate`, `KeyGateKind`, `KeyGateSummary`, `BiometricProvider`, `BiometricAvailability`, `BiometricPlatformKind`, `BiometricPromptOptions`, `BiometricKeyGate`, `UnsupportedBiometricProvider`, `TestBiometricProvider`
  - `PasskeyAuthenticator`, `PasskeyPrfKeyGate::new(gate_id, display_name, rp_id, auth)` (`.with_credential_id(Vec<u8>)`, `.rp_id()`); M22 periodic self-test helpers in `device_keys::passkey_factor::{DEFAULT_RECOVERY_TEST_INTERVAL_SECS, RecoveryTestPolicy, test_passkey_recovery, maybe_run_periodic_recovery_test, recovery_test_due, check_factor_removal_allowed}`
  - `KeychainAccessGroup`, `KeychainSharingRole::{Owner, Reader}`, `AppleKeychainSharing`, `configure_apple_keychain_sharing`, `apple_keychain_sharing`
  - `privatebase_native::{NativeBiometricOptions, default_biometric_provider, default_platform_key_store, provision_prf_credential}`, `apple::{MacSecureEnclaveBiometricProvider, ApplePlatformKeyStore}` (`macos`), `windows::{WindowsHelloBiometricProvider, WindowsWebAuthnAuthenticator}` (`windows`), `ctap::{CtapPasskeyAuthenticator, CtapUserInteraction, CtapAccount}` (`feature = "fido2"`, `linux`/`macos`)
- **Recovery Kit (`privatebase::*`):**
  - `PrivateBase::{recovery, recover, recover_with, recover_request, recover_request_with}`
  - `RecoveryCenter::{status, subscribe, kit, confirm_kit, replace_kit, approve, add_passkey, export_backup, devices, factors, remove_device, object_to_removal, reset_lock_with_kit}`
  - `RecoveryKit::{app_label, fingerprint, created_at_unix_secs, reveal_words, qr_text, text, pdf, confirmation_positions, check_answers}`
  - `Recover::{kit, platform_key, passkey_prf, backup, peer, replace_local, remove_previous_device, search_timeout, device_name, on_progress}`, `PlatformKeyStore`
- **Blobs & Bounded Sync (`privatebase::*`):**
  - `BlobId`, `BlobRef` (`IntoSqlValue`), `BlobStorageMode::{Sealed, Plaintext}`, `BlobFetchPolicy::{Eager, OnDemand { cache_budget_bytes }}`, `BlobColumnSettings`, `OpenBlobOptions`, `BlobReader`, `BlobStatus`, `DatabaseBlobStatus`, `BlobEvent`, `BlobSubscription`, `blob_id_hex`, `blob_ref_from_sql_value`
  - `PrivateBase::{put_blob, put_blob_from_path, put_blob_stream, open_blob, export_blob, blob_path, blob_status, blobs_status, database_blob_status, subscribe_blobs, pin_blob, unpin_blob, is_blob_pinned, set_blob_policy, blob_policy, sync_for_at_most, sync_for_at_most_with}`
- **Live Queries (`privatebase::*`):**
  - `PrivateBase::{watch, watch_with, watch_as, watch_stats}`, `Watch`, `WatchOptions`, `WatchEvent::{Rows(WatchUpdate), Locked, Failed(WatchFailure)}`, `WatchUpdate`, `RowChangeKind::{Initial, Diff, Reset}`
- **Share Links & Request Links (`privatebase::*`, `link_core::*`):**
  - `PrivateBase::{share_link, share_link_with, share_links, revoke_link, revoke_link_with, open_link, open_link_with, join_link, set_link_config, link_config}`
  - `LinkTarget::{Row, Rows, Path, Blob}`, `LinkMode::{View, Edit}`, `Expiry::{Default, After, AtUnixMs, Never}`, `LinkPassword::{None, Generate, Custom}`, `LinkReach::{Auto, Devices, SameNetwork}`, `LinkOptions`, `LinkConfig` (construct with `..LinkConfig::default()`), `LinkStoreConfig`, `BrandedViewerPin`, `ShareLink`, `OpenLinkOptions`, `OpenedLink`, `RevokeLinkOptions`, `RevokeLinkReport`
  - `PrivateBase::{create_request_link, request_links, revoke_request_link, fetch_request_submissions, request_submissions, open_request_submission, delete_request_submission, open_request_link}`
  - `RequestLinkId`, `RequestSubmissionId`, `RequestFieldKind::{Text, Secret, Multiline, File}`, `RequestField`, `RequestLinkOptions`, `RequestIntake::{Store, Device}`, `RequestLink`, `RevokeRequestLinkOptions`, `RevokeRequestLinkReport`, `FetchSubmissionsReport`, `RequestSubmissionInfo`, `RequestValue::{Text, File}`, `RequestAnswer`, `RequestSubmission`, `OpenedRequestLink`, `RequestSubmitReceipt`
  - `link_core::{LINK_HINT_COUNTED_STORE, LINK_FLAG_COLLECT, LINK_COLLECT_MAX_SUBMISSION_BYTES (= 32_764), LINK_COLLECT_MAX_SEALED_BYTES (= 36_864), LINK_COLLECT_MAX_FIELDS (= 16), LINK_COLLECT_MAX_SUBMISSIONS (= 100), LINK_COLLECT_MAX_EXPIRY_SECS (= 2_592_000), CollectManifestV1, CollectSubmissionV1, seal_collect_submission, open_collect_submission, ...}`
- **Agent Seats (`agent_seat::*`, `privatebase::agents::*`, `device_keys::agent_*`):**
  - `db.agents() -> AgentsHandle<'_>`: `plan`, `grant` (`async`), `confirm` (`async`), `list`, `extend` (`async`), `revoke` (`async`), `proposals`, `proposal`, `merge` (`async`), `reject` (`async`), `on_event`, `unsubscribe`, `audit_log`; scope helpers `privatebase::agents::{tables, rows, path, AgentScopeExt}` (`AllTables` intentionally absent).
  - `privatebase::agents::AgentSeat`: `create` (`async`), `public_key`, `claim` (`async`), `accept_welcome` (`async`), `deliver_to(&db)`, `refresh_from(&db)`, `sync_status_from(&db)`, `runtime() -> &agent_seat::AgentSeat`, `serve_stdio` (`async`), `serve_http` (`async`), `status`, `close` (`async`).
  - `agent_seat::AgentSeat` (`create` is **sync**; `deliver_local`, `refresh_from_local`, `sync_status_from_local`, `close(&self)` is sync; implements `SeatBackend`), `SeatOptions`, `SeatKeystoreMode`, `SeatError` (`E8500`–`E8519`), `SeatStatus`, `SeatScopeSummary`, `EffectiveSeatLimits`, `SeatProposalRecord`, `SeatRefreshReport`, `mcp::{SeatMcpHandler, SeatServer, SeatHttpConfig, SeatBearerToken, SeatTokenVerifier, HttpAuthPolicy, serve_stdio, serve_http}`.
  - `device_keys::agent_types::{AgentCapabilities, AgentPlacement, AgentModelDisclosure, AgentLimits, AgentScopeItem, AgentGrantV1, AgentGrantState, ProposalOp, ProposalState, OpResult}`.

### 5.3 Verified Contract / Board Discrepancies & Unconfirmed Items (Workaround Mandates)

Every writer lane MUST follow the verified source truth below — do **not** code against stale names in board briefs or older docs:

| Board / Doc Reference | Verified Source Truth at `3e12d06799c0dc15796041d88f084756082569e8` | Mandatory BasePass Handling |
|---|---|---|
| **Known open gap:** VD-stored share-link reachability (BP-17 Sends, Private Base **SQ-321**) | **In progress on Private Base (`vd-share-links`, not on `main` yet):** Conformance case 220 is being fixed in **SQ-321**. Planning direction (not final until merged): the Virtual Device server decides who has paid, with **NO** manual `"entitled"` setter in the SDK/FFI; VD-stored share links work with `store = VirtualDevice` and no flag, returning a typed server refusal for unpaid accounts (expected **`E6012`**); the gate on share copies is unchanged. **Never read or build from `privatebase-wt-vd-share-links`.** | `W2-SENDREQ` MUST **NEVER** set `offline_shares_entitled`. Code Sends against the narrow `VdShareLinkBackend` trait (Seam W2-S3) that maps the server's typed refusal (expected `E6012`) to `StoreError::SendPlanRequired`. Mark the concrete `PrivateBase` facade binding as pending the `privatebase` `main` rev containing SQ-321, and test Send decryption, `max_opens = 1` (`E7806`), unpaid refusal (`SendPlanRequired`), and revocation via `link-core` + mock `VdShareLinkBackend`. |
| `LinkMode::Collect` + chunked request attachments (BP-18) | **Does not exist.** `LinkMode` only has `View` and `Edit`. Request links use the dedicated 8-method API (`create_request_link`, etc.) with `LINK_FLAG_COLLECT = 0x10` and inline `RequestValue::File` capped at `LINK_COLLECT_MAX_SUBMISSION_BYTES = 32_764` bytes in v1. | `W2-SENDREQ` uses `PrivateBase::{create_request_link, ...}` and documents/enforces the 32 KiB inline attachment cap in v1 (storing unwrapped files as sealed `BlobRef`s in `data_request_submissions.attachment_ref`). |
| `MergeRule` on `PrivateBase` (BP-15) | **Does not exist on `PrivateBase`.** Actual type is `crdt_merge::ColumnMergeRule` (`Lww`, `Counter`, `Max`, `Min`, `Ranked(RankTable)`) + `TableMergeRules` on `SyncedDatabase::sync_table_with_rules` / `set_column_merge_rule`. | `W2-STORE` depends on `privatebase-crdt-merge` and configures rules via `pb.database()?.sync_table_with_rules(...)`. |
| `PrivateBase::validate_table_for_sync` (BP-15) | **Does not exist on `PrivateBase`.** Actual function is `sqlite_change_capture::validate_table_for_sync(conn, table_name)`. | `W2-STORE` verifies all 14 synced tables in unit/integration tests via `sqlite_change_capture::validate_table_for_sync` (and `sync_table_with_rules` invokes it internally). |
| `LockPolicy` / `KdfParamRecord::mobile()` / `WatchEvent::Unlocked` | **Do not exist.** Actual names: `privatebase::LockConfig`, `KdfParamRecord::mobile_low_memory()` (or `KdfProfile::MobileLowMemory`), and `WatchEvent::Rows(WatchUpdate)` with `RowChangeKind::Reset`/`Initial`. | Use exact verified names across `W2-STORE`, `W2-UNLOCK`, `W2-APP`, `W2-FFI`. |
| `PrivateBase::open_link` / `open_request_link` while locked | Contract doc claimed they work locked; actual code calls `self.database()?` which returns `E7200` when sealed. | Call `open_link`/`open_request_link` only while unlocked (or call `privatebase::sync_engine::links::open::open_link_with_fetch` / `request::respond::open_request_link_native` in responder-only tests). |
| BP-16 `objc2-local-authentication` / `objc2-security 0.3.2`, `windows 0.101.0`, Linux `webauthn-authenticator-rs 0.6.3` + `oo7 0.6.0` | **Contradicted by `privatebase-native`:** macOS `MacSecureEnclaveBiometricProvider` uses safe `security-framework 3.7.0` + `core-foundation 0.10.1` (`#![forbid(unsafe_code)]`, zero `objc2`); Windows uses `windows 0.62.2` + `webauthn-authenticator-rs =0.6.3` (`win10`, identity-only `PrfSupport::NotSupported`); Linux/macOS FIDO2 `hmac-secret` PRF uses **`ctap-hid-fido2 = "=3.7.0"`** behind `privatebase-native` feature `fido2`. `oo7` is NOT in Private Base (`keyring 3.6.3` is used inside `encrypted-sqlite`). | `W2-UNLOCK` reuses `privatebase-native` directly instead of duplicating OS biometric/FIDO2 code! Add `oo7 = "0.6.0"` ONLY behind `#[cfg(target_os = "linux")]` if needed for headless-aware Secret Service probing (or rely on `privatebase-native` + `keyring` / `InMemoryKeystore` fallback — must never crash when D-Bus Secret Service is absent). Note: `privatebase-native` Windows & `fido2` modules were not compiled in PB's combined integration; verify cfg gates carefully. |
| BP-16 `PasskeyPrfKeyGate` 90-day self-test & `remove_key_gate("password", None)` `E2007` | `PasskeyPrfKeyGate` does double-ceremony (`E2006`) and sole-factor enrollment refusal (`E2007`), but (a) has **no** built-in 90-day self-test (that lives in `device_keys::passkey_factor`), and (b) `LockController::remove_key_gate("password", None)` only checks `extra_gates.is_empty()` (`E7206`), not whether remaining gates are all `PasskeyPrf`. | `W2-UNLOCK` enforces both in `UnlockController`: (1) refuse removing the last non-passkey gate with `UnlockError::PasskeySoleFactorForbidden` (mapping `E2007`), and (2) expose 90-day periodic self-test tracking backed by `device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS`. |
| `agent_seat::AgentSeat::create` async vs sync & P2 remote delivery | `agent_seat::AgentSeat::create` is **sync**; `privatebase::agents::AgentSeat::create` is **async**. P2 remote network delivery of agent proposals/receipts is **not wired** in v1 (P1 local delivery via `deliver_to(&db)` / `refresh_from(&db)` / `sync_status_from(&db)` IS wired). | `W2-SEATS` wraps `privatebase::agents` for vault-side management and `agent_seat::AgentSeat` for runtime/MCP seam, using P1 local delivery in Wave 2 tests. |

---

## 6. Lanes, New Crates, `Cargo.toml` Ownership & Dependency DAG

### 6.1 New Crates Introduced in Wave 2

Root `Cargo.toml` already has `members = ["crates/*", "xtask"]`, so any crate placed under `crates/<name>` is automatically a workspace member. The integrator adds both new crates to root `[workspace.dependencies]`:

1. **`crates/basepass-watchtower`** — owned by **`W2-WATCH`** (`#![forbid(unsafe_code)]`, Rune-free; `default = ["hibp"]`; `--no-default-features` is `wasm32`-clean and zero-network).
2. **`crates/basepass-import`** — `Cargo.toml`, `lib.rs`, `model.rs`, `error.rs`, `commit.rs`, `bitwarden/**`, `csv_generic/**` owned by **`W2-IMPORT-BW`**; the 7 other format modules owned by **`W2-IMPORT-OTHER`** (`#![forbid(unsafe_code)]`, Rune-free).

### 6.2 Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

| Lane | Board Task(s) | Owned Paths (Exclusive) | Owns `Cargo.toml`? |
|---|---|---|---|
| **W2-STORE** | BP-15 | `crates/basepass-store/Cargo.toml`, `crates/basepass-store/src/lib.rs`, `src/error.rs`, `src/schema.rs`, `src/vault.rs`, `src/traits.rs`, `src/items.rs`, `src/folders.rs`, `src/tags.rs`, `src/attachments.rs`, `src/history.rs`, `src/trash.rs`, `src/search.rs`, `src/watch.rs`, `src/activity.rs`, `crates/basepass-store/tests/store_*.rs` | `crates/basepass-store/Cargo.toml` (pre-populates `link-core` for `W2-SENDREQ`) |
| **W2-UNLOCK** | BP-16 | `crates/basepass-platform/Cargo.toml`, `crates/basepass-platform/src/lib.rs`, `src/unlock/**`, `src/recovery/**`, `src/hardening/**`, `src/keychain/**`, `crates/basepass-platform/tests/unlock_*.rs` *(Leave Wave 1 `src/ipc/**` & `tests/ipc_cross_process.rs` untouched)* | `crates/basepass-platform/Cargo.toml` |
| **W2-SENDREQ** | BP-17, BP-18 | `crates/basepass-store/src/sends/**`, `crates/basepass-store/src/requests/**`, `crates/basepass-store/tests/sendreq_*.rs` | None (list any extra deps in lane report) |
| **W2-WATCH** | BP-19 | `crates/basepass-watchtower/**` *(new crate)* | `crates/basepass-watchtower/Cargo.toml` |
| **W2-IMPORT-BW** | BP-20 (Bitwarden + generic CSV + shared import model/commit) | `crates/basepass-import/Cargo.toml`, `crates/basepass-import/src/lib.rs`, `src/model.rs`, `src/error.rs`, `src/commit.rs`, `src/bitwarden/**`, `src/csv_generic/**`, `crates/basepass-import/tests/bitwarden_*.rs` *(new crate)* | `crates/basepass-import/Cargo.toml` (pre-populates `keepass`, `zip`, `csv` for `W2-IMPORT-OTHER`) |
| **W2-IMPORT-OTHER** | BP-20 (KDBX, 1PUX, Proton, Dashlane, browser CSV, backup, CXF) | `crates/basepass-import/src/keepass/**`, `src/onepassword/**`, `src/proton/**`, `src/dashlane/**`, `src/browser_csv/**`, `src/backup/**`, `src/cxf/**`, `crates/basepass-import/tests/other_formats_*.rs` | None (list any extra deps in lane report) |
| **W2-APP** | BP-26 (+ BP-48 app seat UI & audit view) | `crates/basepass-app/**` | `crates/basepass-app/Cargo.toml` |
| **W2-FFI** | BP-31 | `crates/basepass-ffi/**` (incl. `uniffi.toml`, `src/bin/basepass-bindgen.rs`) | `crates/basepass-ffi/Cargo.toml` |
| **W2-NATIVEHOST** | BP-37 | `crates/basepass-native-host/**`, `crates/basepass-cli/src/browser.rs` | `crates/basepass-native-host/Cargo.toml` |
| **W2-SEATS** | BP-48 | `crates/basepass-agent/**`, `crates/basepass-cli/src/agent.rs` | `crates/basepass-agent/Cargo.toml` |
| **integrator** | Integration | Root `Cargo.toml`, `Cargo.lock`, `deny.toml`, `crates/basepass-cli/Cargo.toml`, `crates/basepass-cli/src/main.rs`, `.github/**`, cross-lane compile/clippy fixes | Root `Cargo.toml`, `crates/basepass-cli/Cargo.toml` |

### 6.3 Acyclic Crate Dependency DAG

- **Wave 1 (frozen):** `basepass-crypto` <- `basepass-core`, `basepass-ipc`; `basepass-theme` (Rune-only).
- **Wave 2 mid-tier (Rune-free):**
  - `basepass-store` -> `basepass-crypto`, `basepass-core`, `privatebase`, `privatebase-crdt-merge`, `sqlite-change-capture`, `link-core`, `blob-chunks`, `device-keys`
  - `basepass-platform` -> `basepass-ipc`, `basepass-crypto`, `device-keys`, `privatebase`, `privatebase-native` *(NO `basepass-store` dep)*
  - `basepass-watchtower` -> `basepass-crypto`, `basepass-core`, `zxcvbn`, (`reqwest`, `sha1` behind `hibp` feature) *(NO `basepass-store`, NO `privatebase`)*
  - `basepass-import` -> `basepass-crypto`, `basepass-core`, `basepass-store`, `privatebase`, `keepass`, `zip`, `csv`, `argon2`, `pbkdf2`, `aes`, `cbc`, `hmac`, `sha2`
  - `basepass-agent` -> `basepass-crypto`, `basepass-core`, `basepass-store`, `agent-seat`, `privatebase`, `device-keys`, `rmcp`
  - `basepass-native-host` -> `basepass-ipc`, `basepass-platform` *(NO `basepass-store`, NO GUI)*
- **Wave 2 surfaces:**
  - `basepass-ffi` -> `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-platform`, `privatebase`, `device-keys`, `uniffi` *(strictly NO `rune`, NO `basepass-import`, NO `basepass-watchtower`, NO `basepass-agent` — enforces `<25 MiB` mobile extension RSS)*
  - `basepass-app` -> `basepass-theme`, `basepass-crypto`, `basepass-core`, `basepass-ipc`, `basepass-store`, `basepass-platform`, `basepass-agent`, `basepass-watchtower`, `basepass-import`, `rune`, `rune-kit-core` *(ONLY app crate using `rune`)*
  - `basepass-cli` (integrator wires `main.rs`) -> `basepass-ipc`, `basepass-native-host`, `basepass-agent`, `basepass-store`, `basepass-platform`, `clap`

---

## 7. Shared Cross-Lane Frozen Seams & Per-Lane Public APIs

Every shared type, trait, and function below is defined **ONCE** under its single owning lane. Every consuming lane codes against these exact Rust signatures. A lane may add private helpers or extra public items, but MUST NOT rename, weaken, or alter any frozen signature below.

---

### Seam W2-S1 — `basepass-store` Core Schema, `BasePassVault`, `VaultStore` Trait & Events (Owner: `W2-STORE`, BP-15)

#### Module layout (`crates/basepass-store/src/lib.rs`)
```rust
#![forbid(unsafe_code)]

pub mod activity;
pub mod attachments;
pub mod error;
pub mod folders;
pub mod history;
pub mod items;
pub mod requests; // owned by W2-SENDREQ
pub mod schema;
pub mod search;
pub mod sends;    // owned by W2-SENDREQ
pub mod tags;
pub mod traits;
pub mod trash;
pub mod vault;
pub mod watch;

pub use basepass_core::ItemType;
pub use basepass_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
pub use basepass_core::item::{Folder, ItemMetadata, VaultItem};
pub use error::StoreError;
pub use traits::VaultStore;
pub use vault::{BasePassVault, VaultOpenOptions, VaultProfile};
pub use privatebase;
```

#### Error type (`crates/basepass-store/src/error.rs`)
```rust
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("vault is locked")]
    Locked, // Private Base E7200
    #[error("secret handle invalidated by lock")]
    SecretHandleInvalidated, // Private Base E7201
    #[error("record not found: {kind} {id}")]
    NotFound { kind: &'static str, id: String },
    #[error("validation error: {0}")]
    Validation(String),
    #[error("schema error: {0}")]
    Schema(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] basepass_crypto::CryptoError),
    #[error("item model error: {0}")]
    Item(#[from] basepass_core::item::ItemError),
    #[error("uri error: {0}")]
    Uri(#[from] basepass_core::uri::UriError),
    #[error("passkey error: {0}")]
    Passkey(#[from] basepass_core::passkey::PasskeyError),
    #[error("link error (E{code}): {message}")]
    Link { code: u32, message: String },
    #[error("virtual device plan required for offline sends (E{code}): {message}")]
    SendPlanRequired { code: u32, message: String }, // maps VD server typed refusal (expected E6012)
    #[error("blob error: {0}")]
    Blob(String),
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase { code: u32, message: String },
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

impl StoreError {
    pub fn from_privatebase(err: privatebase::Error) -> Self; // maps E7200 -> Locked, E7201 -> SecretHandleInvalidated, E6012 -> SendPlanRequired, 7800..=7828 -> Link
    pub fn privatebase_code(&self) -> Option<u32>;
}
```

#### Synced SQLite Schema (14 Tables — All 9 Private Base CRDT Rules Enforced)

Every table uses `TEXT PRIMARY KEY NOT NULL` (UUIDv7 36-char hyphenated string, or composite TEXT PK for `item_tags`), constant non-NULL `DEFAULT` on every `NOT NULL` column, zero `AUTOINCREMENT`, zero secondary `UNIQUE` constraints/indexes, zero `CHECK` constraints, zero `ON DELETE/UPDATE CASCADE`, and zero synced FTS5 virtual tables. All 14 tables MUST pass `sqlite_change_capture::validate_table_for_sync` with zero violations.

| # | Table | Key Columns (Non-exhaustive; all `NOT NULL` have constant `DEFAULT`) | `ColumnMergeRule` (`sync_table_with_rules`) | Secret Columns (`declare_secret_column`) | History Depth (`set_column_history_depth`) |
|---|---|---|---|---|---|
| 1 | `vault_meta` | `vault_id TEXT PK`, `vault_name`, `vault_item_key BLOB`, `key_version INTEGER`, `created_at_ms`, `updated_at_ms` | LWW | `vault_item_key` | — |
| 2 | `folders` | `id TEXT PK`, `parent_id`, `name`, `icon`, `sort_order`, `created_at_ms`, `updated_at_ms`, `trashed_at_ms` | LWW | — | — |
| 3 | `vault_items` | `id TEXT PK`, `item_type`, `folder_id`, `title`, `subtitle`, `icon_hint`, `favorite`, `reprompt`, `wrapped_item_key BLOB`, `key_version`, `rev`, `username_secret`, `password_secret`, `totp_secret`, `notes_secret`, `payload_secret BLOB`, `use_count`, `last_used_at_ms`, `password_changed_at_ms`, `created_at_ms`, `updated_at_ms`, `trashed_at_ms` | `use_count => Counter`, `last_used_at_ms => Max`, `password_changed_at_ms => Max` | `wrapped_item_key`, `username_secret`, `password_secret`, `totp_secret`, `notes_secret`, `payload_secret` | `payload_secret => 50`, `password_secret => 20`, `totp_secret => 5`, `notes_secret => 10` |
| 4 | `item_custom_fields` | `id TEXT PK`, `item_id`, `field_type`, `label`, `value_plain`, `value_secret`, `sort_order`, `updated_at_ms` | LWW | `value_secret` | `value_secret => 10` |
| 5 | `item_uris` | `id TEXT PK`, `item_id`, `uri`, `registered_domain`, `host`, `scheme`, `match_type`, `sort_order` | LWW | — | — |
| 6 | `item_passkeys` | `id TEXT PK`, `item_id`, `credential_id BLOB`, `rp_id`, `rp_name`, `user_handle BLOB`, `user_name`, `user_display_name`, `key_algorithm`, `private_key_secret BLOB`, `prf_secret_seed BLOB`, `sign_count`, `discoverable`, `created_at_ms`, `last_used_at_ms` | `sign_count => Max`, `last_used_at_ms => Max` | `private_key_secret`, `prf_secret_seed` | — |
| 7 | `item_attachments` | `id TEXT PK`, `item_id`, `file_name`, `media_type`, `size_bytes`, `blob_ref BLOB`, `wrapped_file_key BLOB`, `created_at_ms` | LWW | `wrapped_file_key` | — |
| 8 | `tags` | `id TEXT PK`, `name`, `color`, `created_at_ms` | LWW | — | — |
| 9 | `item_tags` | `item_id TEXT`, `tag_id TEXT`, `PRIMARY KEY (item_id, tag_id)` | LWW | — | — |
| 10 | `send_payloads` | `id TEXT PK`, `send_kind`, `title`, `payload_json`, `attachment_ref BLOB`, `hide_sender`, `created_at_ms` | LWW | **NONE** (intentional so `share_link` exports it in `rows.json`; hard-deleted on expiry/revoke) | — |
| 11 | `sends` | `id TEXT PK`, `payload_id`, `pb_link_id`, `source_item_id`, `name`, `status`, `max_opens`, `expires_at_ms`, `created_at_ms`, `revoked_at_ms` | `status => Ranked(["active", "expired", "revoked"])`, `revoked_at_ms => Max` | — | — |
| 12 | `data_requests` | `id TEXT PK`, `pb_collect_link_id`, `title`, `prompt_schema_json`, `target_folder_id`, `status`, `max_submissions`, `submission_count`, `expires_at_ms`, `created_at_ms`, `revoked_at_ms` | `status => Ranked(["open", "fulfilled", "expired", "revoked"])`, `submission_count => Counter`, `revoked_at_ms => Max` | — | — |
| 13 | `data_request_submissions` | `id TEXT PK`, `request_id`, `pb_submission_id`, `responder_label`, `payload_secret BLOB`, `attachment_ref BLOB`, `imported_item_id`, `received_at_ms` | LWW | `payload_secret` | — |
| 14 | `activity_events` | `id TEXT PK`, `item_id`, `action`, `actor_device_id`, `detail_json`, `occurred_at_ms` | LWW | — (strictly metadata-only, zero secrets) | — |

- **Blob column policy:** `item_attachments.blob_ref`, `send_payloads.attachment_ref`, `data_request_submissions.attachment_ref` MUST call `set_blob_policy(table, col, BlobColumnSettings { fetch, storage: BlobStorageMode::Sealed, inline_threshold: None })` where `fetch` is `BlobFetchPolicy::Eager` on `VaultProfile::Desktop` and `BlobFetchPolicy::OnDemand { cache_budget_bytes: 128 * 1024 * 1024 }` on `VaultProfile::Mobile`.
- **Hybrid item encryption:** On `put_item`, generate/reuse `ItemKey`, wrap under `VaultKey` (`vault_meta.vault_item_key`) via `basepass_crypto::wrap_item_key`, seal `ItemPayload::to_sealable_json()` via `basepass_crypto::seal_item` into `vault_items.payload_secret`, and populate `password_secret` / `totp_secret` / `username_secret` / `notes_secret` (Secret Columns) so both AEAD row-swap protection AND `privatebase_col_history` merge-loser password history work simultaneously.
- **Trash auto-purge:** `TRASH_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000` (30 days). `purge_expired_trash(now_ms)` permanently deletes items/folders with `trashed_at_ms > 0 && now_ms.saturating_sub(trashed_at_ms) >= TRASH_RETENTION_MS`.
- **In-memory search index (`crates/basepass-store/src/search.rs`):** Built strictly in RAM while unlocked (zero FTS5 on disk); completely zeroized and cleared on lock (`LockStateListener` / `BasePassVault::lock()`).

#### Shared Types & `VaultStore` Trait (`crates/basepass-store/src/traits.rs`, `vault.rs`, `watch.rs`, `activity.rs`, `search.rs`, `history.rs`, `trash.rs`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultProfile {
    Desktop, // BlobFetchPolicy::Eager, KdfProfile::Standard
    Mobile,  // BlobFetchPolicy::OnDemand(128 MiB), KdfProfile::MobileLowMemory
}

impl VaultProfile {
    pub const fn platform_default() -> Self;
}

pub struct VaultOpenOptions {
    pub profile: VaultProfile,
    pub vault_name: String,
    pub lock_config: privatebase::LockConfig, // defaults to WholeDatabase + ReceiveAndPark
    pub privatebase_options: privatebase::Options,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ItemFilter {
    pub item_type: Option<ItemType>,
    pub folder_id: Option<FolderId>,
    pub tag: Option<String>,
    pub favorites_only: bool,
    pub include_trashed: bool,
    pub trashed_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SearchQuery {
    pub text: String,
    pub filter: ItemFilter,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub metadata: ItemMetadata,
    pub score: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagRecord {
    pub id: uuid::Uuid,
    pub name: String,
    pub color: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashPurgeReport {
    pub purged_items: usize,
    pub purged_folders: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityAction {
    ItemViewed,
    PasswordCopied,
    TotpCopied,
    Autofilled,
    SendCreated,
    RequestReceived,
    VaultUnlocked,
    AgentSeatRead,
    AgentSeatProposal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvent {
    pub id: uuid::Uuid,
    pub item_id: Option<ItemId>,
    pub action: ActivityAction,
    pub actor_device_id: String,
    pub detail_json: String, // strictly metadata-only, zero secrets
    pub occurred_at_ms: u64,
}

#[derive(Debug, Clone)]
pub struct PasswordHistorySnapshot {
    pub entry_id: String,
    pub hlc_physical_ms: u64,
    pub author_device_id: String,
    pub password: basepass_crypto::SecretString, // redacted Debug
}

#[derive(Debug, Clone)]
pub enum ItemChangeEvent {
    VaultLocked,
    VaultUnlocked,
    ItemsChanged { revision: u64 },
    FoldersChanged,
    TagsChanged,
    SendsChanged,
    RequestsChanged,
    ActivityRecorded,
    BlobArrived { blob_id: String },
}

#[async_trait::async_trait]
pub trait VaultStore: Send + Sync {
    fn vault_id(&self) -> VaultId;
    fn is_locked(&self) -> bool;

    async fn list_items(&self, filter: &ItemFilter) -> Result<Vec<ItemMetadata>, StoreError>;
    async fn get_item(&self, id: ItemId) -> Result<VaultItem, StoreError>;
    async fn put_item(&self, item: &VaultItem, now_ms: u64) -> Result<ItemMetadata, StoreError>;
    async fn trash_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError>;
    async fn restore_item(&self, id: ItemId, now_ms: u64) -> Result<(), StoreError>;
    async fn purge_item(&self, id: ItemId) -> Result<(), StoreError>;
    async fn purge_expired_trash(&self, now_ms: u64) -> Result<TrashPurgeReport, StoreError>;

    async fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, StoreError>;
    async fn match_uri(
        &self,
        target_uri: &str,
        default_mode: basepass_core::uri::MatchMode,
    ) -> Result<Vec<ItemMetadata>, StoreError>;

    async fn list_folders(&self) -> Result<Vec<Folder>, StoreError>;
    async fn upsert_folder(&self, folder: &Folder) -> Result<(), StoreError>;
    async fn delete_folder(&self, id: FolderId, now_ms: u64) -> Result<(), StoreError>;

    async fn list_tags(&self) -> Result<Vec<TagRecord>, StoreError>;
    async fn upsert_tag(&self, tag: &TagRecord) -> Result<(), StoreError>;
    async fn set_item_tags(&self, item_id: ItemId, tag_ids: &[uuid::Uuid]) -> Result<(), StoreError>;

    async fn put_attachment(
        &self,
        item_id: ItemId,
        file_name: &str,
        mime_type: Option<&str>,
        data: &basepass_crypto::SecretBytes,
        now_ms: u64,
    ) -> Result<basepass_core::item::AttachmentMeta, StoreError>;
    async fn read_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<basepass_crypto::SecretBytes, StoreError>;
    async fn delete_attachment(
        &self,
        item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<(), StoreError>;

    async fn list_password_history(
        &self,
        item_id: ItemId,
        limit: Option<u32>,
    ) -> Result<Vec<PasswordHistorySnapshot>, StoreError>;
    async fn restore_password_history(
        &self,
        item_id: ItemId,
        entry_id: &str,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    async fn list_passkeys_for_rp(
        &self,
        rp_id: &str,
    ) -> Result<Vec<basepass_core::passkey::StoredPasskey>, StoreError>;
    async fn save_passkey(
        &self,
        item_id: ItemId,
        passkey: &basepass_core::passkey::StoredPasskey,
        now_ms: u64,
    ) -> Result<(), StoreError>;
    async fn update_passkey(
        &self,
        passkey: &basepass_core::passkey::StoredPasskey,
        now_ms: u64,
    ) -> Result<(), StoreError>;

    async fn record_activity(&self, event: &ActivityEvent) -> Result<(), StoreError>;
    async fn list_activity(&self, limit: usize) -> Result<Vec<ActivityEvent>, StoreError>;
}

pub struct BasePassVault { /* wraps Arc<privatebase::PrivateBase> + zeroizing RAM search index */ }

impl BasePassVault {
    pub async fn open(path: impl AsRef<std::path::Path>, options: VaultOpenOptions) -> Result<Self, StoreError>;
    pub fn from_privatebase(pb: std::sync::Arc<privatebase::PrivateBase>, profile: VaultProfile) -> Result<Self, StoreError>;
    pub fn privatebase(&self) -> &std::sync::Arc<privatebase::PrivateBase>;
    pub fn lock_controller(&self) -> std::sync::Arc<privatebase::LockController>;
    pub fn lock(&self) -> Result<privatebase::LockStateEvent, StoreError>;
    pub fn unlock_with_password(&self, password: &basepass_crypto::SecretString) -> Result<privatebase::LockStateEvent, StoreError>;
    pub fn unlock_with_key_gate(&self, gate: &dyn privatebase::KeyGate) -> Result<privatebase::LockStateEvent, StoreError>;
    pub fn unlock_with_biometric(
        &self,
        prompt: &privatebase::BiometricPromptOptions,
        provider: &dyn privatebase::BiometricProvider,
    ) -> Result<privatebase::LockStateEvent, StoreError>;
    pub fn subscribe_changes(&self) -> Result<tokio::sync::broadcast::Receiver<ItemChangeEvent>, StoreError>;
    pub fn watch_items_query(&self) -> Result<privatebase::Watch, StoreError>;
    pub fn schema_tables() -> &'static [&'static str]; // all 14 synced table names
    pub async fn close(self);
}
// impl VaultStore for BasePassVault
// Also provide `pub struct VaultPasskeyStorage` implementing `basepass_core::passkey::PasskeyStorage` over `Arc<BasePassVault>`!
```

---

### Seam W2-S2 — Multi-Method Unlock, Recovery Kit & Desktop OS Adapters (Owner: `W2-UNLOCK`, BP-16)

Lives in `crates/basepass-platform` (`#![deny(unsafe_code)]`; keeps Wave 1 `src/ipc/**` intact).

#### Module additions (`crates/basepass-platform/src/lib.rs`)
```rust
pub mod hardening;
pub mod ipc; // Wave 1 — untouched
pub mod keychain;
pub mod recovery;
pub mod unlock;
```

#### Public API (`crates/basepass-platform/src/{unlock,recovery,hardening,keychain}/mod.rs`)
```rust
// --- unlock ---
#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("wrong master password")]
    WrongMasterPassword, // E7202
    #[error("unlock rate limited: retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 }, // E7203
    #[error("biometric authentication unavailable: {0}")]
    BiometricUnavailable(String), // E7204
    #[error("biometric authentication failed")]
    BiometricFailed, // E7205
    #[error("passkey PRF outputs did not match across double ceremony (E2006)")]
    PasskeyPrfMismatch, // E2006
    #[error("cannot remove or rely on passkey as the sole unlock/recovery factor (E2007)")]
    PasskeySoleFactorForbidden, // E2007
    #[error("unlock method not configured (E7206)")]
    MethodNotConfigured, // E7206
    #[error("headless environment: OS secret service unavailable")]
    HeadlessSecretServiceUnavailable,
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase { code: u32, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfTargetProfile {
    DesktopStandard, // privatebase::KdfProfile::Standard (64 MiB, t=3, p=1)
    MobileLowMemory, // privatebase::KdfProfile::MobileLowMemory (19 MiB, t=4, p=1)
}
impl KdfTargetProfile {
    pub const fn platform_default() -> Self;
    pub const fn to_privatebase(self) -> privatebase::KdfProfile;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeystoreBackendStatus {
    NativeHardware,
    LinuxSecretService,
    HeadlessPasswordOnly,
}

#[derive(Debug, Clone)]
pub struct DesktopAdapterBundle {
    pub biometric: std::sync::Arc<dyn privatebase::BiometricProvider>,
    pub platform_key_store: Option<std::sync::Arc<dyn privatebase::PlatformKeyStore>>,
    pub keystore_status: KeystoreBackendStatus,
}

/// Constructs desktop OS adapters via `privatebase-native`.
/// On headless Linux without D-Bus Secret Service, returns `KeystoreBackendStatus::HeadlessPasswordOnly`
/// with `UnsupportedBiometricProvider` and never panics or fails.
pub fn desktop_adapters(
    service: &str,
    apple_access_group: Option<String>,
) -> DesktopAdapterBundle;

/// Build a CTAP2 HID FIDO2 `hmac-secret` PRF authenticator on Linux/macOS when `fido2` feature is enabled.
#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]
pub fn fido2_prf_authenticator(
    origin: Option<String>,
    interaction: std::sync::Arc<dyn privatebase_native::ctap::CtapUserInteraction>,
) -> std::sync::Arc<dyn privatebase::PasskeyAuthenticator>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeySelfTestStatus {
    pub last_tested_unix_secs: Option<u64>,
    pub next_due_unix_secs: u64,
    pub is_due: bool, // 90 days = device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS
}

pub struct UnlockController;
impl UnlockController {
    pub fn configure_master_password(
        pb: &privatebase::PrivateBase,
        password: &basepass_crypto::SecretString,
        profile: KdfTargetProfile,
    ) -> Result<(), UnlockError>;

    pub fn unlock_with_password(
        pb: &privatebase::PrivateBase,
        password: &basepass_crypto::SecretString,
    ) -> Result<privatebase::LockStateEvent, UnlockError>;

    pub fn configure_biometric(
        pb: &privatebase::PrivateBase,
        current_password: &basepass_crypto::SecretString,
        prompt: &privatebase::BiometricPromptOptions,
        provider: &dyn privatebase::BiometricProvider,
    ) -> Result<(), UnlockError>;

    pub fn unlock_with_biometric(
        pb: &privatebase::PrivateBase,
        prompt: &privatebase::BiometricPromptOptions,
        provider: &dyn privatebase::BiometricProvider,
    ) -> Result<privatebase::LockStateEvent, UnlockError>;

    /// Enrolls a `PasskeyPrfKeyGate` with M22 double-ceremony (E2006) & sole-factor refusal (E2007).
    pub fn enroll_passkey_prf(
        pb: &privatebase::PrivateBase,
        gate: &privatebase::PasskeyPrfKeyGate,
        current_password: Option<&basepass_crypto::SecretString>,
    ) -> Result<privatebase::KeyGateSummary, UnlockError>;

    pub fn unlock_with_passkey_prf(
        pb: &privatebase::PrivateBase,
        gate: &privatebase::PasskeyPrfKeyGate,
    ) -> Result<privatebase::LockStateEvent, UnlockError>;

    /// Removes a key gate. Explicitly refuses removing the last non-passkey gate with
    /// `UnlockError::PasskeySoleFactorForbidden` (E2007) before calling Private Base.
    pub fn remove_key_gate(
        pb: &privatebase::PrivateBase,
        gate_id: &str,
        gate: Option<&dyn privatebase::KeyGate>,
    ) -> Result<(), UnlockError>;

    pub fn passkey_self_test_status(
        last_tested_unix_secs: Option<u64>,
        now_unix_secs: u64,
    ) -> PasskeySelfTestStatus;

    pub fn run_passkey_self_test(
        gate: &privatebase::PasskeyPrfKeyGate,
        expected_credential_id: &[u8],
    ) -> Result<(), UnlockError>;
}

// --- recovery ---
pub struct RecoveryKitArtifact {
    pub fingerprint: String,
    pub created_at_unix_secs: u64,
    pub confirmation_positions: [u8; 3],
    pub words: basepass_crypto::SecretString,
    pub qr_text: basepass_crypto::SecretString,
    pub pdf_bytes: Vec<u8>,
}

pub struct RecoveryService;
impl RecoveryService {
    pub fn prepare_kit(pb: &privatebase::PrivateBase) -> Result<(privatebase::RecoveryKit, RecoveryKitArtifact), UnlockError>;
    pub fn confirm_kit(pb: &privatebase::PrivateBase, kit: &privatebase::RecoveryKit, answers: &[(u8, &str)]) -> Result<(), UnlockError>;
    pub fn reset_lock_with_kit(pb: &privatebase::PrivateBase, kit_words: &basepass_crypto::SecretString) -> Result<(), UnlockError>;
    pub fn remove_device_delayed(
        pb: &privatebase::PrivateBase,
        device_id_hex: &str,
        authorizing_kit: Option<&basepass_crypto::SecretString>,
    ) -> Result<privatebase::DeviceRemovalOutcome, UnlockError>;
    pub fn object_to_device_removal(pb: &privatebase::PrivateBase, request_id_hex: &str) -> Result<(), UnlockError>;
}

// --- hardening ---
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessHardeningReport {
    pub core_dumps_disabled: bool,
    pub ptrace_denied: bool,
    pub error_dialogs_suppressed: bool,
    pub notes: Vec<&'static str>,
}
/// Applies RLIMIT_CORE=0 (Unix), PR_SET_DUMPABLE=0 (Linux), PT_DENY_ATTACH (macOS release),
/// SetErrorMode (Windows); returns cleanly on mobile/other targets.
pub fn harden_current_process() -> ProcessHardeningReport;

// --- keychain ---
pub fn configure_apple_keychain_group(
    access_group: &str,
    role: privatebase::KeychainSharingRole,
) -> Result<(), UnlockError>;
```

---

### Seam W2-S3 — BasePass Sends & Sensitive-Data Requests (Owner: `W2-SENDREQ`, BP-17 + BP-18)

Lives in `crates/basepass-store/src/sends/**` and `crates/basepass-store/src/requests/**`.

> **Pending Private Base Binding (BP-17 Sends, SQ-321 / Conformance Case 220):** Private Base is fixing VD-stored share-link reachability in **SQ-321** (not on `main` yet; **do NOT read or build from `privatebase-wt-vd-share-links`**). Planning direction (not final until SQ-321 merges): the Virtual Device server determines paid status with **no** manual `"entitled"` setter in the SDK or FFI; VD-stored share links use `LinkStoreConfig::VirtualDevice` with no entitlement flag, and an unpaid account receives a typed server error (expected **`E6012`**); the gate on share copies is unchanged.
> - **Hard rule:** Sends MUST **NEVER** set `offline_shares_entitled`.
> - **Narrow seam:** Implement Sends against `VdShareLinkBackend` below (create/resolve/revoke VD-stored link, mapping the VD server's typed refusal to `StoreError::SendPlanRequired`).
> - **Pending concrete facade binding:** Mark `PrivateBaseVdShareLinkBackend` concrete facade calls as pending final binding to the `privatebase` `main` rev that includes SQ-321, and record this open dependency in `sends/mod.rs` and `lane-reports/W2-SENDREQ.md`.

```rust
// --- crates/basepass-store/src/sends/mod.rs ---
pub const DEFAULT_SEND_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60; // 7 days
pub const DEFAULT_SEND_LINK_BASE: &str = "https://send.basepass.app";

/// Narrow seam isolating VD-stored share-link creation, resolution, and revocation from
/// the pending SQ-321 Private Base facade binding.
/// Never sets `offline_shares_entitled`; maps VD server paid-plan refusal (expected E6012)
/// to `StoreError::SendPlanRequired`.
#[async_trait::async_trait]
pub trait VdShareLinkBackend: Send + Sync {
    async fn create_vd_stored_link(
        &self,
        target: privatebase::LinkTarget,
        options: privatebase::LinkOptions,
    ) -> Result<privatebase::ShareLink, StoreError>;

    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: privatebase::OpenLinkOptions,
    ) -> Result<privatebase::OpenedLink, StoreError>;

    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        options: privatebase::RevokeLinkOptions,
    ) -> Result<privatebase::RevokeLinkReport, StoreError>;
}

/// Concrete adapter over `&PrivateBase` (`store = LinkStoreConfig::VirtualDevice`, no entitlement flag).
/// Concrete VD-stored link calls are marked pending final binding to the `privatebase` `main` rev
/// containing SQ-321.
pub struct PrivateBaseVdShareLinkBackend<'a> { /* &'a privatebase::PrivateBase */ }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind { Text, Credential, File }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendStatus { Active, Expired, Revoked }

#[derive(Clone)] // redacted Debug
pub struct CreateSendRequest {
    pub name: String,
    pub kind: SendKind,
    pub source_item_id: Option<ItemId>,
    pub text: Option<basepass_crypto::SecretString>,
    pub username: Option<String>,
    pub password: Option<basepass_crypto::SecretString>,
    pub notes: Option<basepass_crypto::SecretString>,
    pub file_name: Option<String>,
    pub file_mime: Option<String>,
    pub file_bytes: Option<basepass_crypto::SecretBytes>,
    pub hide_sender: bool,
    pub expires: privatebase::Expiry,
    pub password_mode: privatebase::LinkPassword,
    pub max_opens: Option<u32>,
    pub link_base: Option<String>, // defaults to DEFAULT_SEND_LINK_BASE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRecord {
    pub id: uuid::Uuid,
    pub payload_id: uuid::Uuid,
    pub pb_link_id: String,
    pub source_item_id: Option<ItemId>,
    pub name: String,
    pub kind: SendKind,
    pub status: SendStatus,
    pub max_opens: Option<u32>,
    pub opens: u32,
    pub expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Clone)] // redacted Debug
pub struct CreatedSend {
    pub record: SendRecord,
    pub url: basepass_crypto::SecretString, // contains #1 fragment key
    pub generated_password: Option<basepass_crypto::SecretString>,
    pub availability: privatebase::LinkAvailability,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SendCleanupReport {
    pub expired_marked: usize,
    pub payloads_deleted: usize,
}

pub struct SendService<'a> { /* holds &'a BasePassVault + std::sync::Arc<dyn VdShareLinkBackend> */ }
impl<'a> SendService<'a> {
    /// Default constructor using `PrivateBaseVdShareLinkBackend` (pending final SQ-321 binding).
    pub fn new(vault: &'a crate::BasePassVault) -> Self;
    /// Explicit narrow-trait constructor for custom/mock `VdShareLinkBackend` implementations and tests.
    pub fn with_backend(
        vault: &'a crate::BasePassVault,
        backend: std::sync::Arc<dyn VdShareLinkBackend>,
    ) -> Self;
    /// Copies explicitly selected fields/file into ephemeral `send_payloads` (NOT a secret column),
    /// creates a `LinkMode::View` link (live: false), using VD atomic `max_opens` when VD is configured
    /// or automatically falling back to `LinkReach::Devices` on raw S3 stores when `max_opens.is_some()`.
    pub async fn create(&self, req: CreateSendRequest, now_ms: u64) -> Result<CreatedSend, StoreError>;
    pub fn list(&self) -> Result<Vec<SendRecord>, StoreError>;
    pub fn get(&self, id: uuid::Uuid) -> Result<SendRecord, StoreError>;
    /// Revokes remote link (`revoke_link`), marks `sends.status = 'revoked'`, and hard-deletes `send_payloads` row.
    pub async fn revoke(&self, id: uuid::Uuid, now_ms: u64) -> Result<privatebase::RevokeLinkReport, StoreError>;
    /// Marks expired sends and hard-deletes expired `send_payloads` rows.
    pub async fn cleanup_expired(&self, now_ms: u64) -> Result<SendCleanupReport, StoreError>;
}

// --- crates/basepass-store/src/requests/mod.rs ---
pub const DEFAULT_REQUEST_LINK_BASE: &str = "https://request.basepass.app";
pub const MAX_REQUEST_SUBMISSION_BYTES: usize = link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES; // 32_764

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus { Open, Fulfilled, Expired, Revoked }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestFieldSpec {
    pub name: String,
    pub label: String,
    pub kind: RequestFieldKindDto,
    pub required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestFieldKindDto { Text, Secret, Multiline, File }

#[derive(Clone)] // redacted Debug
pub struct CreateDataRequest {
    pub title: String,
    pub message: Option<String>,
    pub requester_label: Option<String>,
    pub fields: Vec<RequestFieldSpec>, // max 16 per link_core::LINK_COLLECT_MAX_FIELDS
    pub target_folder_id: Option<FolderId>,
    pub expires: privatebase::Expiry,
    pub password_mode: privatebase::LinkPassword,
    pub max_submissions: u32, // 1..=100
    pub auto_revoke_on_fulfilled: bool,
    pub link_base: Option<String>, // defaults to DEFAULT_REQUEST_LINK_BASE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataRequestRecord {
    pub id: uuid::Uuid,
    pub pb_collect_link_id: String,
    pub title: String,
    pub fields: Vec<RequestFieldSpec>,
    pub target_folder_id: Option<FolderId>,
    pub status: RequestStatus,
    pub max_submissions: u32,
    pub submission_count: u32,
    pub auto_revoke_on_fulfilled: bool,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

#[derive(Clone)] // redacted Debug
pub struct CreatedDataRequest {
    pub record: DataRequestRecord,
    pub url: basepass_crypto::SecretString, // contains #1 fragment (sk_req NEVER in URL)
    pub generated_password: Option<basepass_crypto::SecretString>,
    pub availability: privatebase::LinkAvailability,
    pub warnings: Vec<String>,
}

#[derive(Clone)] // redacted Debug
pub struct RequestSubmissionRecord {
    pub id: uuid::Uuid,
    pub request_id: uuid::Uuid,
    pub pb_submission_id: String,
    pub responder_label: Option<String>,
    pub answers: Vec<SubmittedAnswer>,
    pub imported_item_id: Option<ItemId>,
    pub received_at_ms: u64,
}

#[derive(Clone)] // redacted Debug
pub struct SubmittedAnswer {
    pub name: String,
    pub value: SubmittedAnswerValue,
}

#[derive(Clone)] // redacted Debug
pub enum SubmittedAnswerValue {
    Text(basepass_crypto::SecretString),
    File { name: String, mime: String, bytes: basepass_crypto::SecretBytes },
}

pub struct RequestService<'a> { /* holds &'a BasePassVault */ }
impl<'a> RequestService<'a> {
    pub fn new(vault: &'a crate::BasePassVault) -> Self;
    pub async fn create(&self, req: CreateDataRequest, now_ms: u64) -> Result<CreatedDataRequest, StoreError>;
    pub fn list(&self) -> Result<Vec<DataRequestRecord>, StoreError>;
    pub async fn poll_submissions(&self, now_ms: u64) -> Result<Vec<RequestSubmissionRecord>, StoreError>;
    pub fn list_submissions(&self, request_id: uuid::Uuid) -> Result<Vec<RequestSubmissionRecord>, StoreError>;
    /// Imports a received submission into `vault_items` (and seals any file answer as a `BlobRef` attachment).
    pub async fn import_submission_as_item(
        &self,
        submission_id: uuid::Uuid,
        item_type: ItemType,
        title: String,
        folder_id: Option<FolderId>,
        now_ms: u64,
    ) -> Result<ItemMetadata, StoreError>;
    pub async fn revoke(&self, id: uuid::Uuid, purge: bool, now_ms: u64) -> Result<privatebase::RevokeRequestLinkReport, StoreError>;
}
```

---

### Seam W2-S4 — Watchtower & Padded HIBP Engine (Owner: `W2-WATCH`, BP-19)

Lives in new crate `crates/basepass-watchtower` (`#![forbid(unsafe_code)]`, Rune-free, `default = ["hibp"]`; `--no-default-features` is `wasm32`-clean).

- **`sha1 0.11.0` confinement rule:** `sha1` MUST be an optional dependency enabled ONLY by feature `hibp` and imported ONLY inside `crates/basepass-watchtower/src/hibp/mod.rs`. Zero other files in the entire workspace may import `sha1`.

```rust
// crates/basepass-watchtower/src/lib.rs
#![forbid(unsafe_code)]

pub mod directory; // bundled static 2FA-capable domains JSON
pub mod error;
#[cfg(feature = "hibp")]
pub mod hibp;      // ONLY module allowed to import `sha1` and `reqwest`
pub mod offline;

#[derive(Debug, thiserror::Error)]
pub enum WatchtowerError {
    #[error("hibp http error: {0}")]
    Http(String),
    #[error("hibp invalid response: {0}")]
    InvalidResponse(String),
    #[error("invalid directory data: {0}")]
    Directory(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity { Critical, Warning, Info }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchtowerIssueKind {
    WeakPassword { score: u8, warning: Option<String> },
    ReusedPassword { reuse_group_id: String, count: usize }, // keyed salted BLAKE3 digest group
    AgedPassword { age_days: u64 },
    InsecureHttpUri { uri: String },
    ExpiringCard { exp_month: u8, exp_year: u16, expired: bool },
    MissingTwoFactor { domain: String, docs_url: Option<String> },
    BreachedPassword { prevalence: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerFinding {
    pub item_id: basepass_core::ids::ItemId,
    pub item_title: String,
    pub severity: IssueSeverity,
    pub issue: WatchtowerIssueKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerSummary {
    pub total_items_scanned: usize,
    pub weak_count: usize,
    pub reused_count: usize,
    pub aged_count: usize,
    pub insecure_uri_count: usize,
    pub expiring_card_count: usize,
    pub missing_2fa_count: usize,
    pub breached_count: usize,
    pub health_score: u8, // 0..=100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchtowerReport {
    pub generated_at_ms: u64,
    pub summary: WatchtowerSummary,
    pub findings: Vec<WatchtowerFinding>,
}

#[derive(Debug, Clone)]
pub struct WatchtowerConfig {
    pub aged_threshold_days: u64,           // default: 365
    pub card_expiring_horizon_days: u64,    // default: 60
    pub weak_score_max: u8,                 // default: 1 (zxcvbn score <= 1)
}
impl Default for WatchtowerConfig { ... }

pub struct WatchtowerEngine { /* holds bundled TwoFactorDirectory */ }
impl WatchtowerEngine {
    pub fn new() -> Self;
    /// Runs all 6 offline checks with ZERO network calls.
    pub fn audit_offline(
        &self,
        items: &[basepass_core::item::VaultItem],
        now_ms: u64,
        config: &WatchtowerConfig,
    ) -> WatchtowerReport;
}

// --- crates/basepass-watchtower/src/hibp/mod.rs (#[cfg(feature = "hibp")]) ---
pub const HIBP_DEFAULT_BASE_URL: &str = "https://api.pwnedpasswords.com";
pub const HIBP_ADD_PADDING_HEADER: &str = "Add-Padding";
pub const HIBP_USER_AGENT: &str = "BasePass-Watchtower/0.1";

#[derive(Debug, Clone)]
pub struct HibpConfig {
    pub base_url: String,   // default HIBP_DEFAULT_BASE_URL; overridable for mocked tests
    pub user_agent: String, // default HIBP_USER_AGENT
    pub timeout_secs: u64,  // default 15
}
impl Default for HibpConfig { ... }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HibpCheckResult {
    pub breached: bool,
    pub prevalence: u64,
}

pub struct HibpClient { /* reqwest::Client with rustls (prefer-post-quantum) */ }
impl HibpClient {
    pub fn new(config: HibpConfig) -> Result<Self, WatchtowerError>;
    /// Sends ONLY `GET {base_url}/range/{5-char-uppercase-SHA1-prefix}` with `Add-Padding: true`,
    /// ignores `:0` padded dummy entries, and compares the remaining 35-char suffix locally.
    pub async fn check_password(&self, password: &basepass_crypto::SecretString) -> Result<HibpCheckResult, WatchtowerError>;
    /// Deduplicates by 5-char prefix locally before querying HIBP.
    pub async fn audit_items(&self, items: &[basepass_core::item::VaultItem]) -> Result<Vec<WatchtowerFinding>, WatchtowerError>;
}
```

---

### Seam W2-S5 — Full Importers & Exporters (Owners: `W2-IMPORT-BW` + `W2-IMPORT-OTHER`, BP-20)

Lives in new crate `crates/basepass-import` (`#![forbid(unsafe_code)]`, Rune-free). **Never write decrypted export data to disk** (all parsing happens in RAM from `&[u8]` / `std::io::Read + Seek` into `SecretString`/`SecretBytes`).

#### Module layout (`crates/basepass-import/src/lib.rs`, owned by `W2-IMPORT-BW`)
```rust
#![forbid(unsafe_code)]

pub mod backup;      // owned by W2-IMPORT-OTHER (.privatebase-backup)
pub mod bitwarden;   // owned by W2-IMPORT-BW
pub mod browser_csv; // owned by W2-IMPORT-OTHER (Chrome/Safari/Firefox/Edge CSV)
pub mod commit;      // owned by W2-IMPORT-BW
pub mod csv_generic; // owned by W2-IMPORT-BW
pub mod cxf;         // owned by W2-IMPORT-OTHER (FIDO CXF JSON import & export)
pub mod dashlane;    // owned by W2-IMPORT-OTHER (Dashlane JSON & CSV)
pub mod error;       // owned by W2-IMPORT-BW
pub mod keepass;     // owned by W2-IMPORT-OTHER (KDB/KDBX v3/v4 import & export)
pub mod model;       // owned by W2-IMPORT-BW
pub mod onepassword; // owned by W2-IMPORT-OTHER (1PUX ZIP)
pub mod proton;      // owned by W2-IMPORT-OTHER (Proton Pass ZIP/JSON)
```

#### Shared Frozen Import/Export Model (`crates/basepass-import/src/{model,error,commit}.rs`, owned by `W2-IMPORT-BW`)
```rust
pub const BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE: &str =
    "This Bitwarden export is account-restricted and can only be decrypted by your Bitwarden account key. Re-export from Bitwarden as a password-protected encrypted JSON or an unencrypted JSON/ZIP, then import again.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFlavor { Chrome, Safari, Firefox, Edge, AutoDetect }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenEncryptedJson,
    BitwardenCsv,
    BitwardenZip,
    GenericCsv,
    KeePassKdbx,
    OnePassword1Pux,
    ProtonPassZip,
    DashlaneJson,
    DashlaneCsv,
    BrowserCsv(BrowserFlavor),
    PrivateBaseBackup,
    FidoCxf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    KeePassKdbx4,
    FidoCxf,
    PrivateBaseBackup,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE}")]
    BitwardenAccountRestricted,
    #[error("password required to decrypt {format:?} export")]
    PasswordRequired { format: ImportFormat },
    #[error("wrong password or corrupted MAC while decrypting {format:?} export")]
    InvalidCredentials { format: ImportFormat },
    #[error("unsupported kdf or encryption scheme: {0}")]
    UnsupportedCipher(String),
    #[error("malformed or truncated {format:?} input: {detail}")]
    MalformedInput { format: ImportFormat, detail: String },
    #[error("archive limit exceeded: {0}")]
    ArchiveLimitExceeded(String),
    #[error("store error: {0}")]
    Store(#[from] basepass_store::StoreError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedFolder {
    pub source_id: Option<String>,
    pub name: String,
    pub parent_name: Option<String>,
}

/// Bitwarden organization collections become BasePass shared vault descriptors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedCollection {
    pub source_id: Option<String>,
    pub name: String,
    pub organization_id: Option<String>,
}

#[derive(Clone)] // redacted Debug
pub struct ImportedAttachment {
    pub file_name: String,
    pub mime_type: Option<String>,
    pub bytes: basepass_crypto::SecretBytes,
}

#[derive(Clone)] // redacted Debug
pub struct ImportedItem {
    pub item: basepass_core::item::VaultItem,
    pub folder_name: Option<String>,
    pub collection_names: Vec<String>,
    pub attachments: Vec<ImportedAttachment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedItem {
    pub index: usize,
    pub source_id: Option<String>,
    pub title: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub total_items: usize,
    pub counts_by_type: std::collections::BTreeMap<basepass_core::ItemType, usize>,
    pub folder_count: usize,
    pub collection_count: usize,
    pub attachment_count: usize,
    pub passkey_count: usize,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}

#[derive(Clone)] // redacted Debug
pub struct ImportedVaultBundle {
    pub format: ImportFormat,
    pub folders: Vec<ImportedFolder>,
    pub collections: Vec<ImportedCollection>,
    pub items: Vec<ImportedItem>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}
impl ImportedVaultBundle {
    pub fn preview(&self) -> ImportPreview;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub format: ImportFormat,
    pub imported_items: usize,
    pub imported_folders: usize,
    pub imported_attachments: usize,
    pub collections_requiring_shared_vaults: Vec<String>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}

#[derive(Debug, Clone, Default)]
pub struct ImportCommitOptions {
    pub folders_as_tags: bool, // false -> create Folders; true -> attach as Tags
    pub target_folder_id: Option<basepass_core::ids::FolderId>,
}

/// Preview-before-write commit engine writing an `ImportedVaultBundle` into `VaultStore`.
pub async fn commit_import(
    store: &dyn basepass_store::VaultStore,
    bundle: ImportedVaultBundle,
    options: &ImportCommitOptions,
    now_ms: u64,
) -> Result<ImportReport, ImportError>;
```

#### Bitwarden + Generic CSV API (`W2-IMPORT-BW`)
- `bitwarden::parse_bitwarden_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (handles personal & organization unencrypted JSON; detects encrypted JSON and routes or returns `PasswordRequired` / `BitwardenAccountRestricted`)
- `bitwarden::parse_bitwarden_encrypted_json(bytes: &[u8], password: &SecretString, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (reads `kdfType` `0`=PBKDF2-SHA256 / `1`=Argon2id + `kdfIterations` / `kdfMemory` / `kdfParallelism` from the file, derives key, decrypts `EncString` type 2 `AES-256-CBC + HMAC-SHA256`, rejects account-restricted with `ImportError::BitwardenAccountRestricted`)
- `bitwarden::parse_bitwarden_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (personal & org CSV layouts)
- `bitwarden::parse_bitwarden_zip(bytes: &[u8], password: Option<&SecretString>, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (reads `data.json` + `attachments/<item_id>/<file>` strictly in memory with zip-bomb caps)
- `csv_generic::parse_generic_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- Must map ALL 5 Bitwarden item types (login=1, secure note=2, card=3, identity=4, SSH key=5) + TOTP + URIs with `MatchMode::from_bitwarden_code` + custom fields (`text`, `hidden`, `boolean`, `linked` via `LinkedFieldTarget::from_bitwarden_linked_id`) + `passwordHistory` + notes + favorite + reprompt + `fido2Credentials` as `StoredPasskey` + folders + org collections.

#### Other 7 Formats API (`W2-IMPORT-OTHER`)
- `keepass::import_kdbx(bytes: &[u8], password: Option<&SecretString>, keyfile: Option<&SecretBytes>, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (KDB / KDBX v3 & v4 via `keepass 0.18.9` including groups, history, TOTP, custom fields, attachments)
- `keepass::export_kdbx(items: &[VaultItem], attachments: &HashMap<ItemId, Vec<ImportedAttachment>>, password: &SecretString, now_ms: u64) -> Result<SecretBytes, ImportError>` (`keepass 0.18.9` with `save_kdbx4`, round-tripping cleanly)
- `onepassword::import_1pux(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (`export.data` + `files/` via `zip`)
- `proton::import_proton_zip(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (Proton Pass ZIP/JSON; returns actionable `UnsupportedCipher` error if `.pgp` encrypted without key)
- `dashlane::import_dashlane_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `dashlane::import_dashlane_csv(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>`
- `browser_csv::import_browser_csv(bytes: &[u8], flavor: BrowserFlavor, vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` (Chrome, Safari, Firefox, Edge)
- `backup::export_privatebase_backup(pb: &privatebase::PrivateBase, dest: &Path) -> Result<privatebase::BackupExportReport, ImportError>` + `async fn backup::recover_privatebase_backup(backup_path: &Path, target_db_path: &Path, kit_words: &SecretString) -> Result<privatebase::PrivateBase, ImportError>` (emits warning that `.privatebase-backup` v1 excludes attachments)
- `cxf::import_cxf_json(bytes: &[u8], vault_id: VaultId, now_ms: u64) -> Result<ImportedVaultBundle, ImportError>` + `cxf::export_cxf_json(items: &[VaultItem], exporter_name: &str, now_ms: u64) -> Result<SecretBytes, ImportError>` (FIDO Credential Exchange Format JSON including stored passkeys, round-tripping cleanly)

---

### Seam W2-S6 — Rune App Shell, Lock Screen & 3-Pane Workspace (Owner: `W2-APP`, BP-26 + BP-48 App UI)

Lives in `crates/basepass-app` (`#![forbid(unsafe_code)]`; `lib.rs` + `main.rs` so headless runtime & snapshot tests live cleanly in `tests/`). **`W2-APP` MUST have the `rune` skill loaded and follow Global Rule 14.**

- **Dependencies:** `rune.workspace = true` (pinned `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"`, includes `"woff2"`, `"virtual-list"`, `"text-edit"`, `"text-full"`, `"text-selection"`, `"a11y-tree"`, `"desktop-shell"`), `rune-kit-core = { workspace = true, features = ["shell-layout", "menu", "table", "extra-widgets", "swipe-row", "number-pad", "markdown"] }`, `basepass-theme`, `basepass-store`, `basepass-platform`, `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-agent`, `basepass-watchtower`, `basepass-import`, `tokio`, `uuid`, `zeroize`. Dev-deps: `rune = { workspace = true, features = ["cpu-boot", "headless"] }`, `rune-headless.workspace = true`.
- **Verified Pinned Rune & `rune-kit-core` APIs (`~/.cargo/git/checkouts/rune-*/9f5126a/`, `docs/api-index.md`, `docs/kit-api-index.md`):**
  - **App & Runtime lifecycle (`rune::*`):**
    - `AppSpec::new(title, size, init, view)` / `AppSpec::without_init(title, size, view)` / `AppSpec::with_state(state)` / `AppSpec::with_init(f)`
    - `AppSpec::fonts` configured with `basepass_theme::fonts::font_config()` (WOFF2 Inter / Space Grotesk / JetBrains Mono)
    - `AppSpec::poll(&mut AppState, now: f64, &mut Tx) -> bool` (drains `rune::Latest<T>` / background vault replies; MUST return `false` at rest for 0% idle CPU)
    - `AppSpec::scenes` registering named scenes (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`) for `--scene <name> --tree <path> --snap <path>`
    - `App::strict_keys(true)` (panics on duplicate sibling keys), `App::exclude_from_capture(true)`, `App::on_power(fn(&mut AppState, PowerEvent, &mut Tx))` (auto-lock on `PowerEvent::WillSleep` / `PowerEvent::ScreenLocked`), `App::on_ready(..)`, `App::headless_runtime(size, env) -> Runtime<AppState>`
  - **Theme & Extension Tokens (`basepass_theme` + `rune_kit_core`):**
    - Wrap root view in `cx.with_kit(&basepass_theme::kit_theme(), |cx| { let k = cx.kit(); let ext = k.ext::<BasePassExt>(); ... })` (using `KitCx::with_kit`, `KitCx::kit`, `KitEnv::of(cx)`).
    - Mount overlays at the root with `rune_kit_core::root(body, layer)` (`let mut layer: Vec<El> = Vec::new();`) and `PopupBackdrop::frosted(12.0, 0.85)`.
  - **Session State & Zero-Leak Locking:**
    - Single owned session enum: `pub enum VaultSession { Locked(LockedState), Unlocked(Box<ZeroizingVaultState>) }`.
    - Locking immediately replaces `VaultSession::Unlocked(..)` with `VaultSession::Locked(..)` (dropping and zeroizing every secret buffer, `SecretInput` / `TextEdit`, and search cache in `ZeroizingVaultState`), calls `tx.instant()` so secret views blank immediately with zero fade-out residue, and never leaves plaintext in `AppState`.
  - **Lock Screen (Faience Eclipse):**
    - Password entry via `rune_kit_core::TextInput::new(&s.password_edit).secure().placeholder("Master password").label("Master password").width(None).on_edit(|s: &mut AppState| &mut s.password_edit).on_submit(..).build(&k)` (or `rune::secret_input(&s.secret_input, style)` backed by `rune::SecretInput::empty()`, whose `Drop` performs a volatile full-capacity wipe; explicitly clear & drop `TextEdit`/`SecretInput` on unlock/lock).
    - Biometric & passkey unlock triggers (`Button::new(..).variant(ButtonVariant::Contrast)` / `IconButton` with `.press_on_return()`), damped rejected-shake using `ext.auth_reject_secs` (`0.28 s`), eclipse reveal using `ext.eclipse_unlock_secs` (`0.32 s`) and `ext.primary_glow`, and Recovery Kit onboarding/3-word confirmation flow (`Dialog`).
  - **3-Pane Vault Workspace (`rune_kit_core::shell`, `feature = "shell-layout"`):**
    - `SplitView::new(list_pane).key("workspace/split").pane_keys("workspace/sidebar", "workspace/list", "workspace/detail").sidebar(&s.sidebar_pane, |s: &mut AppState| &mut s.sidebar_pane, sidebar_el).inspector(&s.detail_pane, |s: &mut AppState| &mut s.detail_pane, detail_el).main_min_width(300.0).reduced_motion(cx.reduced_motion()).build(&k)` (using `PaneState`).
    - Left pane: `Sidebar::new()` + `SidebarSection::new(..).count(..).collapsed(..).on_toggle(..).rows(..).build(&k)` + `SidebarRow` (`on_select`) for All Items, Favorites, Item Types, Folders, Tags, Trash, Agent Seats, and Audit Trail.
    - Middle pane (10,000+ virtualized rows): `col().key("workspace/list").grow(1.0).min_h(0.0).scroll(ScrollSpec::vertical()).virtual_rows(count, 56.0, |s: &AppState, i| ..., |s: &AppState, i| ...).virtual_rows_version(s.list_rev)` (enforcing `.min_h(0.0)` on every intermediate flex column between the bounded-height `.h_full()` root and `.scroll(..)` so the viewport never collapses to `0 pt`; row text uses `.truncate().grow(1.0).min_w(0.0)`).
    - Right pane (detail/editor): Resend-style Secret Wells using `El::border_gradient(1.0, ext.rim_specular, k.c.border_base)` (or `El::border_linear_gradient`), character-class password syntax coloring (`ext.secret_alpha`, `ext.secret_digit`, `ext.secret_symbol`, `ext.secret_mono`), copy-to-clipboard via `Tx::copy_secret(&mut tx, secret, Duration::from_secs(30))`, multi-line secure notes via `TextArea::new(&s.notes_edit).rows(6).return_inserts_newline(true).on_edit(..).build(&k)` (mandatory `.return_inserts_newline(true)`!), and live `BasePassVault::watch_items_query()` / `subscribe_changes()` bindings bridged off the UI thread.
  - **Key Routing & Layout Discipline (`REACT.md` & `docs/memory.md`):**
    - Attach `.window_drag()` **only** to empty spacers, never a full header row.
    - Use `.hover_fill(..)` / `.press_fill(..)` for hover/press feedback (never booleans in `AppState`).
    - Place global/search shortcuts that must fire while typing in `.on_key_preview(..)` or `App::on_key_capture` (step 2/4 of Rune's 13-step key router, before `TextEdit` consumes keys at step 10).
    - Respect centering axis flips: `.items_center()` is vertical in `row()` and **horizontal** in `col()`; `.justify_center()` is horizontal in `row()` and **vertical** in `col()`; `.align()`/`.align_y()` apply only to text elements.
    - Zero file/SQLite/crypto I/O on the UI thread; zero `format!` allocations in hot virtual-row paths where avoidable.
  - **BP-48 GUI integration:** Agent Seats sidebar section calling `basepass_agent::BasePassAgentManager` for grant, list, revoke, and audit trail display (`Table`); grant dialog MUST render `cloud_model_warning(...)` prominently whenever the agent's model is remote/hosted.
  - **Headless verification (Done-When):** `App::headless_runtime` / `Runtime::new` tests with `strict_keys(true)` pass in **Light**, **Dark**, and **Increased Contrast** modes (`KitEnv::new(dark).increased_contrast(ic)`), `--scene ... --tree <path> --snap <path>` produces zero child-overflow violations and zero `rune: duplicate sibling key` warnings, a 10,000-item `El::virtual_rows` test verifies bounded mounted rows and `poll() == false` at rest, and a lock test verifies immediate drop + zeroization of `ZeroizingVaultState` and blanking of secret views.

```rust
// crates/basepass-app/src/lib.rs
#![forbid(unsafe_code)]

pub mod state;
pub mod views;
pub mod worker;

pub use state::{AppState, LockedState, NavSection, VaultSession, ZeroizingVaultState};
pub fn view(state: &AppState, cx: &mut rune::Cx<AppState>) -> rune::El;
pub fn build_app_spec(initial: AppState) -> rune::AppSpec<AppState>;
pub fn build_app(initial: AppState) -> rune::App<AppState>; // sets strict_keys(true), exclude_from_capture(true), on_power
```

---

### Seam W2-S7 — Rune-Free UniFFI Facade (Owner: `W2-FFI`, BP-31)

Lives in `crates/basepass-ffi` (`#![deny(unsafe_code)]`; `crate-type = ["cdylib", "staticlib", "rlib"]`; **ZERO `rune` dependencies**; `[profile.release-small]` keeps `panic = "unwind"`).

- **Features:** `default = []`, `bindgen-cli = ["uniffi/cli"]`, `no-jni-onload = []`.
- **Bindgen binary:** `crates/basepass-ffi/src/bin/basepass-bindgen.rs` (`required-features = ["bindgen-cli"]`) invoking `uniffi::uniffi_bindgen_main()` so `uniffi-bindgen` generates Swift and Kotlin bindings cleanly with pinned `uniffi = "0.31.0"`.
- **Kotlin `crates/basepass-ffi/uniffi.toml`:** Follow Private Base's `ffi-bindings` pattern — rename `FfiVaultHandle.close` -> `shutdown` (avoids Kotlin `AutoCloseable.close`) and error `message` fields -> `detail` (avoids Kotlin `Throwable.message`). Keep `FfiError` compact (well under UniFFI's 32 KiB metadata buffer limit).
- **Android JNI:** Under `#[cfg(all(target_os = "android", not(feature = "no-jni-onload")))]`, re-export/retain `JNI_OnLoad` / Android keystore init hook following Private Base `ffi-bindings/src/android_jni.rs`.
- **Memory budget:** Extension-path RSS `<25 MiB`; default mobile Argon2id is ALWAYS `KdfTargetProfile::MobileLowMemory` (`19 MiB, t=4, p=1`).

```rust
// crates/basepass-ffi/src/lib.rs (uniffi::setup_scaffolding!())
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("vault is locked")]
    Locked,
    #[error("invalid credentials: {detail}")]
    InvalidCredentials { detail: String },
    #[error("not found: {detail}")]
    NotFound { detail: String },
    #[error("platform error: {detail}")]
    Platform { detail: String },
    #[error("passkey error: {detail}")]
    Passkey { detail: String },
    #[error("internal error: {detail}")]
    Internal { detail: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiKeychainSharingRole { Owner, Reader }

#[uniffi::export]
pub fn basepass_ffi_version() -> String;

#[uniffi::export]
pub fn configure_apple_keychain_sharing(access_group: String, role: FfiKeychainSharingRole) -> Result<(), FfiError>;

#[uniffi::export(callback_interface)]
pub trait FfiBiometricProvider: Send + Sync {
    fn is_available(&self) -> bool;
    fn seal_secret(&self, label: String, prompt: String, secret: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    fn unseal_secret(&self, label: String, prompt: String, sealed: Vec<u8>) -> Result<Vec<u8>, FfiError>;
    fn delete_secret(&self, label: String) -> Result<(), FfiError>;
}

#[uniffi::export(callback_interface)]
pub trait FfiPasskeyAuthenticator: Send + Sync {
    fn supports_prf(&self) -> bool;
    fn create_credential_json(&self, request_json: String) -> Result<String, FfiError>;
    fn get_assertion_json(&self, request_json: String) -> Result<String, FfiError>;
}

#[uniffi::export(callback_interface)]
pub trait FfiPlatformKeyStore: Send + Sync {
    fn is_available(&self) -> bool;
    fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError>;
    fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError>;
    fn delete_item(&self, label: String) -> Result<(), FfiError>;
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCredentialMatch {
    pub item_id: String,
    pub vault_id: String,
    pub title: String,
    pub username: Option<String>,
    pub primary_domain: Option<String>,
    pub has_totp: bool,
    pub has_passkey: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiCredentialSecret {
    pub item_id: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_code: Option<String>,
    pub totp_remaining_secs: Option<u32>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTotpCode {
    pub code: String,
    pub remaining_secs: u32,
    pub period_secs: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyCreateRequest {
    pub origin: String,
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: Vec<u8>,
    pub pub_key_cred_params: Vec<i32>,
    pub user_verification_required: bool,
    pub user_verified: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyCreateResponse {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub algorithm: i32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyAssertionRequest {
    pub origin: String,
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub allow_credential_ids: Vec<Vec<u8>>,
    pub user_verification_required: bool,
    pub user_verified: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiPasskeyAssertionResponse {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

#[derive(uniffi::Object)]
pub struct FfiVaultHandle { /* Arc<BasePassVault> */ }

#[uniffi::export(async_runtime = "tokio")]
impl FfiVaultHandle {
    #[uniffi::constructor]
    pub async fn open_mobile(db_path: String, vault_name: String) -> Result<std::sync::Arc<Self>, FfiError>;
    pub fn is_locked(&self) -> bool;
    pub fn lock(&self) -> Result<(), FfiError>;
    pub fn configure_master_password_mobile(&self, password: String) -> Result<(), FfiError>;
    pub fn unlock_with_password(&self, password: String) -> Result<(), FfiError>;
    pub fn unlock_with_biometric(&self, prompt: String, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>;
    pub async fn lookup_for_uri(&self, uri: String) -> Result<Vec<FfiCredentialMatch>, FfiError>;
    pub async fn reveal_credential(&self, item_id: String, now_unix_secs: u64) -> Result<FfiCredentialSecret, FfiError>;
    pub async fn generate_totp(&self, item_id: String, now_unix_secs: u64) -> Result<FfiTotpCode, FfiError>;
    pub async fn passkey_make_credential(&self, req: FfiPasskeyCreateRequest, now_ms: i64) -> Result<FfiPasskeyCreateResponse, FfiError>;
    pub async fn passkey_get_assertion(&self, req: FfiPasskeyAssertionRequest) -> Result<FfiPasskeyAssertionResponse, FfiError>;
    pub async fn close(&self);
}
```

---

### Seam W2-S8 — Browser WebExtension Native Host & Manifest Registration (Owner: `W2-NATIVEHOST`, BP-37)

Lives in `crates/basepass-native-host` (`#![forbid(unsafe_code)]`, zero GUI deps, zero SQLite/store deps; exposes both `src/lib.rs` and `src/main.rs`) + `crates/basepass-cli/src/browser.rs`.

- **Wire framing (`src/framing.rs`):** Standard Chrome/Firefox/Edge WebExtension Native Messaging — **4-byte native-endian `u32`** (`u32::from_ne_bytes` / `to_ne_bytes`) length prefix + UTF-8 JSON payload, strictly bounded at `MAX_NATIVE_FRAME_BYTES: usize = 1024 * 1024` (1 MiB); clean `Ok(None)` on EOF at frame boundary, error on truncated frame or oversized length.
- **IPC Bridge (`src/bridge.rs`):** Bridges incoming extension JSON requests to `basepass-app` over `basepass_platform::ipc::{IpcEndpoint, IpcConnection, AuthenticatedClientChannel, pair_client_over_connection}` using Wave 1's **X-Wing** pairing + forward-secret session (`basepass-ipc`). Unpaired extensions receive `IpcErrorCode::PairingRequired` / `NotPaired` until pairing completes; pairing credentials are stored with `0600` permissions (Unix) / user-only ACL (Windows).
- **Manifest installer (`src/manifest.rs` + `crates/basepass-cli/src/browser.rs`):** Installs Native Messaging Host manifest JSON (`io.basepass.native_host.json`) for Chrome, Chromium, Brave, Edge, and Firefox (and Windows registry `.reg` / HKCU key helper under `#[cfg(windows)]`).

```rust
// crates/basepass-native-host/src/lib.rs
#![forbid(unsafe_code)]

pub mod bridge;
pub mod framing;
pub mod manifest;

pub const NATIVE_HOST_NAME: &str = "io.basepass.native_host";
pub const MAX_NATIVE_FRAME_BYTES: usize = 1024 * 1024;

// framing.rs
pub fn read_native_frame<R: std::io::Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>>;
pub fn write_native_frame<W: std::io::Write>(writer: &mut W, payload: &[u8]) -> std::io::Result<()>;

// manifest.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserTarget { Chrome, Chromium, Brave, Edge, Firefox }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestInstallConfig {
    pub binary_path: std::path::PathBuf,
    pub chrome_extension_ids: Vec<String>,
    pub firefox_extension_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledManifest {
    pub browser: BrowserTarget,
    pub manifest_path: std::path::PathBuf,
}

pub fn render_chromium_manifest(cfg: &ManifestInstallConfig) -> serde_json::Value;
pub fn render_firefox_manifest(cfg: &ManifestInstallConfig) -> serde_json::Value;
pub fn install_manifests(
    targets: &[BrowserTarget],
    cfg: &ManifestInstallConfig,
    override_root: Option<&std::path::Path>, // for hermetic tests
) -> std::io::Result<Vec<InstalledManifest>>;

// crates/basepass-cli/src/browser.rs (wired into basepass-cli/src/main.rs by integrator)
#[derive(Debug, clap::Args)]
pub struct BrowserArgs {
    #[command(subcommand)]
    pub command: BrowserCommand,
}
#[derive(Debug, clap::Subcommand)]
pub enum BrowserCommand {
    /// Register WebExtension native messaging host manifests for installed browsers.
    Install {
        #[arg(long)]
        binary: Option<std::path::PathBuf>,
        #[arg(long = "browser")]
        browsers: Vec<String>, // default: all supported browsers
    },
}
pub fn run_browser_command(args: BrowserArgs) -> Result<(), String>;
```

---

### Seam W2-S9 — Agent Seats (`basepass-agent` + CLI `agent` subcommand) (Owner: `W2-SEATS`, BP-48)

Lives in `crates/basepass-agent` (`#![forbid(unsafe_code)]`, Rune-free) + `crates/basepass-cli/src/agent.rs`. Built **exclusively** on Private Base's `agent-seat` + `privatebase::agents` + `device-keys::agent_*` — zero reimplemented seat crypto. Designed so Wave 3 **BP-49 (`basepass-mcp`)** mounts `agent_seat::mcp::{SeatMcpHandler, serve_stdio, serve_http}` directly on top of `BasePassAgentRuntime::as_seat_backend()`.

```rust
// crates/basepass-agent/src/lib.rs
#![forbid(unsafe_code)]

pub mod audit;
pub mod disclosure;
pub mod manager;
pub mod runtime;
pub mod scope;

pub use agent_seat::{
    self, AgentSeat, EffectiveSeatLimits, HttpAuthPolicy, SeatBackend, SeatBearerToken, SeatError,
    SeatHttpConfig, SeatKeystoreMode, SeatMcpHandler, SeatOptions, SeatProposalRecord,
    SeatRefreshReport, SeatScopeSummary, SeatServer, SeatServerError, SeatStatus,
    SeatTokenVerifier,
};
pub use device_keys::agent_types::{AgentCapabilities, AgentModelDisclosure, AgentPlacement};
pub use rmcp;

pub const CLOUD_MODEL_DISCLOSURE_PREFIX: &str = "CLOUD MODEL WARNING:";

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("agent seat error: {0}")]
    Seat(#[from] agent_seat::SeatError),
    #[error("store error: {0}")]
    Store(#[from] basepass_store::StoreError),
    #[error("invalid seat scope: {0}")]
    InvalidScope(String),
    #[error("cloud model disclosure must be acknowledged before granting a remote/hosted seat")]
    CloudDisclosureNotAcknowledged,
    #[error("privatebase error (E{code}): {message}")]
    PrivateBase { code: u32, message: String },
}

/// Returns a plain-language warning string whenever `disclosure` is `Remote` or `Unknown`,
/// or `placement` is `Hosted`. Both GUI and CLI grant screens MUST display this string.
pub fn cloud_model_warning(
    placement: &AgentPlacement,
    disclosure: &AgentModelDisclosure,
    provider_display_name: Option<&str>,
) -> Option<String>;

/// BasePass-domain scope builder (strictly forbids `AllTables`, `vault_meta`, `send_payloads`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasePassSeatScope {
    pub item_ids: Vec<basepass_core::ids::ItemId>,
    pub allow_proposals: bool, // false -> read-only; true -> read + propose
    pub include_attachments: bool,
}

#[derive(Debug, Clone)]
pub struct GrantSeatRequest {
    pub label: String,
    pub scope: BasePassSeatScope,
    pub expires_in_secs: u64,
    pub placement: AgentPlacement,
    pub model_disclosure: AgentModelDisclosure,
    pub provider_display_name: Option<String>,
    pub cloud_warning_acknowledged: bool, // required true when cloud_model_warning().is_some()
    pub max_reads_per_minute: Option<u32>,
    pub max_rows_per_read: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeatGrantSummary {
    pub grant_id: String,
    pub label: String,
    pub status: String, // "active" | "expired" | "revoked"
    pub expires_at_unix_secs: u64,
    pub allow_proposals: bool,
    pub is_cloud_model: bool,
    pub scope_description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantedSeatInvite {
    pub grant: SeatGrantSummary,
    pub invite_url: String, // privatebase://agent/v1/...
    pub cloud_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAuditEntry {
    pub occurred_at_ms: u64,
    pub grant_id: String,
    pub label: String,
    pub action: String, // "read" | "propose" | "grant" | "revoke" | "merge" | "reject"
    pub target_summary: String,
}

/// Vault-owner side seat administration (used by both `basepass-app` GUI and `basepass-cli`).
pub struct BasePassAgentManager<'a> { /* &'a BasePassVault */ }
impl<'a> BasePassAgentManager<'a> {
    pub fn new(vault: &'a basepass_store::BasePassVault) -> Self;
    pub async fn grant_seat(&self, req: GrantSeatRequest) -> Result<GrantedSeatInvite, AgentError>;
    pub async fn confirm_seat(&self, grant_id: &str) -> Result<(), AgentError>;
    pub fn list_seats(&self) -> Result<Vec<SeatGrantSummary>, AgentError>;
    pub async fn revoke_seat(&self, grant_id: &str, wipe_advisory: bool) -> Result<(), AgentError>;
    pub fn list_proposals(&self) -> Result<Vec<SeatProposalRecord>, AgentError>;
    pub async fn merge_proposal(&self, proposal_id: &str) -> Result<(), AgentError>;
    pub async fn reject_proposal(&self, proposal_id: &str, reason: Option<&str>) -> Result<(), AgentError>;
    /// Unified audit trail for the vault audit view (combines `db.agents().audit_log()` and seat activity events).
    pub fn audit_trail(&self, limit: usize) -> Result<Vec<AgentAuditEntry>, AgentError>;
}

/// Agent-side runtime handle designed so Wave 3 BP-49 (`basepass-mcp`) mounts directly on top.
pub struct BasePassAgentRuntime { /* privatebase::agents::AgentSeat */ }
impl BasePassAgentRuntime {
    pub async fn create(options: SeatOptions) -> Result<Self, AgentError>;
    pub fn public_key(&self) -> Result<String, AgentError>;
    pub async fn claim(&self, invite_url: &str) -> Result<(), AgentError>;
    pub async fn accept_welcome(&self) -> Result<bool, AgentError>;
    pub fn deliver_to(&self, vault: &basepass_store::BasePassVault) -> Result<usize, AgentError>;
    pub fn refresh_from(&self, vault: &basepass_store::BasePassVault) -> Result<SeatRefreshReport, AgentError>;
    pub fn sync_status_from(&self, vault: &basepass_store::BasePassVault) -> Result<u32, AgentError>;
    pub fn status(&self) -> SeatStatus;
    /// Seam for Wave 3 BP-49 (`basepass-mcp`) to build `SeatMcpHandler` without reimplementing seat crypto.
    pub fn seat_runtime(&self) -> &agent_seat::AgentSeat;
    pub async fn close(self);
}

// crates/basepass-cli/src/agent.rs (wired into basepass-cli/src/main.rs by integrator)
#[derive(Debug, clap::Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommand,
}
#[derive(Debug, clap::Subcommand)]
pub enum AgentCommand {
    Grant {
        #[arg(long)] vault: std::path::PathBuf,
        #[arg(long)] label: String,
        #[arg(long = "item")] item_ids: Vec<String>,
        #[arg(long, default_value_t = 3600)] ttl_secs: u64,
        #[arg(long)] allow_propose: bool,
        #[arg(long)] cloud_provider: Option<String>,
        #[arg(long)] acknowledge_cloud: bool,
    },
    List { #[arg(long)] vault: std::path::PathBuf },
    Revoke { #[arg(long)] vault: std::path::PathBuf, #[arg(long)] grant_id: String },
    Audit { #[arg(long)] vault: std::path::PathBuf, #[arg(long, default_value_t = 50)] limit: usize },
}
pub async fn run_agent_command(args: AgentArgs) -> Result<(), String>;
```

---

## 8. Fixed Cross-Lane Literals (Must Match Exactly)

Every literal below is frozen across lanes, tests, and documentation:

### 8.1 Error Codes & Required Messages
- **Bitwarden account-restricted export message:**
  `"This Bitwarden export is account-restricted and can only be decrypted by your Bitwarden account key. Re-export from Bitwarden as a password-protected encrypted JSON or an unencrypted JSON/ZIP, then import again."`
- **Cloud model disclosure prefix:** `"CLOUD MODEL WARNING:"` — must explicitly state that secrets read by the agent will be sent to a cloud-hosted model provider.
- **Private Base error codes (match via `privatebase::error_code(&err)`):**
  - `7200` (`DATABASE_LOCKED`), `7201` (`SECRET_HANDLE_INVALIDATED`), `7202` (`WRONG_MASTER_PASSWORD`), `7203` (`UNLOCK_RATE_LIMITED`), `7204` (`BIOMETRIC_UNAVAILABLE`), `7205` (`BIOMETRIC_AUTH_FAILED`), `7206` (`UNLOCK_METHOD_NOT_CONFIGURED`)
  - `2006` (`PASSKEY_PRF_MISMATCH`), `2007` (`PASSKEY_SOLE_FACTOR_FORBIDDEN`), `2008` (`KEYCHAIN_ACCESS_GROUP_DENIED`), `2009` (`KEYCHAIN_SHARED_ITEM_MISSING`)
  - `6012` (expected typed VD server refusal for unpaid accounts on VD-stored share links under Private Base **SQ-321** / conformance case 220; mapped to `StoreError::SendPlanRequired`)
  - `7805` (`LINK_MAX_OPENS_NEEDS_DEVICE`), `7806` (`LINK_MAX_OPENS_REACHED`), `7818` (`LINK_PASSWORD_TOO_WEAK`), `7821` (`LINK_REQUEST_FULL`), `7822` (`LINK_KIND_MISMATCH`), `7823` (`LINK_SUBMISSION_INVALID`)
  - `8500`–`8519` (`agent-seat` error range)

### 8.2 File Names, Identifiers & Paths
- Default personal database file name: `personal.db`
- Apple App Group ID: `group.io.basepass.vault` (already in `basepass_platform::ipc::MACOS_APP_GROUP_ID`)
- Apple Keychain Access Group suffix: `io.basepass.shared` (full Apple entitlement: `$(AppIdentifierPrefix)io.basepass.shared`)
- Native messaging host identifier: `io.basepass.native_host`
- Native messaging manifest filename: `io.basepass.native_host.json`
- Native messaging manifest install directories (relative to `$HOME` on Unix):
  - Linux Chrome: `.config/google-chrome/NativeMessagingHosts/io.basepass.native_host.json`
  - Linux Chromium: `.config/chromium/NativeMessagingHosts/io.basepass.native_host.json`
  - Linux Brave: `.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/io.basepass.native_host.json`
  - Linux Edge: `.config/microsoft-edge/NativeMessagingHosts/io.basepass.native_host.json`
  - Linux Firefox: `.mozilla/native-messaging-hosts/io.basepass.native_host.json`
  - macOS Chrome: `Library/Application Support/Google/Chrome/NativeMessagingHosts/io.basepass.native_host.json`
  - macOS Chromium: `Library/Application Support/Chromium/NativeMessagingHosts/io.basepass.native_host.json`
  - macOS Brave: `Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/io.basepass.native_host.json`
  - macOS Edge: `Library/Application Support/Microsoft Edge/NativeMessagingHosts/io.basepass.native_host.json`
  - macOS Firefox: `Library/Application Support/Mozilla/NativeMessagingHosts/io.basepass.native_host.json`
  - Windows HKCU registry keys: `Software\Google\Chrome\NativeMessagingHosts\io.basepass.native_host`, `Software\Microsoft\Edge\NativeMessagingHosts\io.basepass.native_host`, `Software\Mozilla\NativeMessagingHosts\io.basepass.native_host`
- Native host pairing credentials file: `native-host-pairing.json` (in user config dir `basepass/`, mode `0600` on Unix)
- Local unsynced SQLite tables prefix: `_basepass_` (never `_privatebase_`)
- Private Base synced column history table: `privatebase_col_history`

### 8.3 URLs, Headers & Prefixes
- Send link base: `https://send.basepass.app` (fragment `#1<base64url>`)
- Request link base: `https://request.basepass.app` (fragment `#1<base64url>`, `LINK_FLAG_COLLECT = 0x10`)
- Recovery Kit QR URI: `privatebase-kit:v1:...`
- Device recovery URI: `privatebase-recover://v1/...`
- HIBP Range API endpoint: `GET https://api.pwnedpasswords.com/range/{PREFIX5}` (uppercase 5-char hex SHA-1 prefix), required header `Add-Padding: true`, `User-Agent: BasePass-Watchtower/0.1`
- Agent seat prefixes (from Private Base `agent-seat`): bearer token `pbseat_`, seat public key `pbseatpk1_`, MCP server name `"privatebase-seat"`, 9 MCP tools (`seat_status`, `list_tables`, `list_files`, `read_rows`, `query`, `read_file`, `propose`, `proposal_status`, `withdraw_proposal`)

### 8.4 Rune Widget Keys (`App::strict_keys(true)`)
- Lock screen root & controls: `"lock/root"`, `"lock/password"`, `"lock/unlock-btn"`, `"lock/biometric-btn"`, `"lock/passkey-btn"`, `"lock/recovery-btn"`
- Workspace panes: `"workspace/split"`, `"workspace/sidebar"`, `"workspace/list"`, `"workspace/detail"`
- Virtualized list rows: `"list/item/{uuid}"`
- Sidebar items: `"sidebar/nav/{slug}"`, `"sidebar/folder/{uuid}"`, `"sidebar/tag/{uuid}"`
- Detail secret wells: `"detail/field/{name}"`, `"detail/notes"`, `"detail/totp"`
- Agent seats panel: `"seats/list"`, `"seats/row/{grant_id}"`, `"seats/grant-modal"`, `"seats/cloud-warning"`

---

## 9. Verified Third-Party Crates & Versions

Every version below was verified in `~/.cargo/registry/src`, Private Base's `Cargo.lock`, or `crates.io`/`docs.rs`. Use these exact versions (do not introduce duplicate major versions).

| Crate | Exact Version & Features | Used By | Verification Source |
|---|---|---|---|
| `async-trait` | `"0.1.92"` (already in `basepass-core`) | `basepass-store`, `basepass-ffi` | `~/.cargo/registry/src` + Wave 1 |
| `tokio` | workspace (`"1.54.2"`) | `store`, `platform`, `watchtower`, `import`, `agent`, `app`, `ffi`, `native-host` | Workspace `Cargo.toml` |
| `serde` / `serde_json` | workspace (`"1.0.230"` / `"1.0.157"`) | All lanes | Workspace `Cargo.toml` |
| `uuid` | workspace (`"1.29.3"`, `["v7", "serde"]`) | All lanes | Workspace `Cargo.toml` |
| `thiserror` | workspace (`"2.0.21"`) | All lanes | Workspace `Cargo.toml` |
| `secrecy` / `zeroize` | workspace (`"0.10.3"` / `"1.9.2"`) | All lanes | Workspace `Cargo.toml` |
| `base64` | workspace (`"0.23.1"`) | `import`, `ffi`, `native-host` | Workspace `Cargo.toml` |
| `blake3` / `chacha20poly1305` / `x-wing` | workspace (`"1.8.9"` / `"0.11.0"` / `"0.1.1"`) | `store`, `watchtower`, `import` | Workspace `Cargo.toml` |
| `zxcvbn` | `{ version = "3.1.2", default-features = false }` | `basepass-watchtower` | `~/.cargo/registry/src` + Wave 1 |
| `reqwest` | `{ version = "0.13.5", default-features = false, features = ["rustls", "http2"] }` | `basepass-watchtower` (`hibp` feature only) | `~/.cargo/registry/src` + PB `Cargo.toml` |
| `rustls` | `{ version = "0.23.49", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum", "std", "tls12"] }` | `basepass-watchtower` (`hibp` feature, ensures PQ TLS) | `~/.cargo/registry/src` + PB `Cargo.toml` |
| `sha1` | `"0.11.0"` (**strictly `hibp` module ONLY**) | `basepass-watchtower` (`hibp` feature only) | `~/.cargo/registry/src` + PB `Cargo.lock` |
| `keepass` | `{ version = "0.18.9", features = ["save_kdbx4"] }` | `basepass-import` (`W2-IMPORT-OTHER`) | `crates.io` / `docs.rs` |
| `zip` | `{ version = "9.10.1", default-features = false, features = ["deflate"] }` *(note: `9.9.0` also cached locally if offline)* | `basepass-import` (`W2-IMPORT-BW`, `W2-IMPORT-OTHER`) | `crates.io` (`9.9.0` in `~/.cargo/registry/src`) |
| `csv` | `"1.4.0"` | `basepass-import` (`W2-IMPORT-BW`, `W2-IMPORT-OTHER`) | `~/.cargo/registry/src` |
| `argon2` | `"0.6.0"` | `basepass-import` (Bitwarden Argon2id KDF) | `~/.cargo/registry/src` + PB `Cargo.toml` |
| `pbkdf2` | `{ version = "0.13.0", default-features = false, features = ["hmac"] }` | `basepass-import` (Bitwarden PBKDF2-SHA256) | `~/.cargo/registry/src` + PB `Cargo.lock` |
| `sha2` / `hmac` | `"0.11.3"` / `"0.13.0"` | `basepass-import` (Bitwarden EncString HMAC/HKDF) | `~/.cargo/registry/src` + PB `Cargo.toml` |
| `aes` / `cbc` | `"0.9.4"` / `"0.2.1"` | `basepass-import` (Bitwarden AES-256-CBC EncString) | `~/.cargo/registry/src` + PB `Cargo.lock` |
| `hex` | `"0.4.3"` | `basepass-watchtower`, `basepass-store`, `basepass-agent` | `~/.cargo/registry/src` |
| `libc` | `"0.2.192"` (Unix only, process hardening) | `basepass-platform` (`#[cfg(unix)]`) | `~/.cargo/registry/src` |
| `oo7` | `"0.6.0"` (optional Linux Secret Service check, `#[cfg(target_os = "linux")]`) | `basepass-platform` (`W2-UNLOCK`, optional) | `crates.io` / `docs.rs` |
| `dirs` | `"7.0.0"` (`#[cfg(all(unix, not(target_os = "ios"), not(target_os = "android")))]` & Windows) | `basepass-platform`, `basepass-native-host` | `~/.cargo/registry/src` + Wave 1 |
| `uniffi` | workspace (`"0.31.0"`, `features = ["tokio"]`; `cli` behind `bindgen-cli`) | `basepass-ffi` | `~/.cargo/registry/src` + Workspace |
| `rmcp` | workspace (`"=3.17.0"`) | `basepass-agent` | Workspace `Cargo.toml` |
| `rune` / `rune-kit-core` / `rune-headless` | workspace pinned rev `9f5126a8ce8e92dda7b061b36487900e30b3219a` | `basepass-app` ONLY | Workspace `Cargo.toml` |
| `tempfile` | `"3.27.0"` (dev-dependency) | Tests across lanes | Wave 1 `basepass-platform` |

*(If a crate feature/version has a conflict during integration, pick the nearest compatible version from `Cargo.lock` and document the deviation in the lane/integration report.)*

---

## 10. Required Lane Report Format (`lane-reports/W2-<LANE>.md`)

Every writer lane MUST conclude by writing `lane-reports/W2-<LANE>.md` (e.g. `lane-reports/W2-STORE.md`, `lane-reports/W2-IMPORT-BW.md`) containing these exact 7 sections:

```markdown
<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-<LANE>

**Board task(s):** BP-...
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written
- `path/to/file.rs` — short purpose

## 2. Public API Exposed
- Exact module paths, types, traits, and function signatures exposed.

## 3. Dependencies (with Exact Versions)
- `crate = "x.y.z"` (features, target cfg, reason)

## 4. Crate APIs Read vs Assumed
- **Verified from source:** list crates and exact files read (`~/.cargo/registry/src/...`, `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>` or `~/.cargo/git/checkouts/privatebase-*/3e12d067/`, and for Rune UI lanes `~/.cargo/git/checkouts/rune-*/9f5126a/docs/{api-index,kit-api-index}.md` & crate source).
- **Assumed / unverified:** list any symbol not directly read in source (must be empty for Private Base and pinned Rune/rune-kit-core symbols).

## 5. Tests Written
- List each test file/module and what each test proves (mapping directly to board Done-When criteria).

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:** ...
- **Still classical (with reasons):** ... (or "None — no asymmetric/legacy crypto in this lane.")

## 7. Requests for Unowned Files
- Exact patches/additions needed in root `Cargo.toml`, `crates/basepass-cli/Cargo.toml`, `crates/basepass-cli/src/main.rs`, or another lane's `Cargo.toml`.
```

---

## 11. Wave 3 Preview (What Depends on Wave 2)

Wave 3 and later waves build directly on the frozen Wave 2 seams above:

| Board ID | Task | Wave 2 Seams Consumed |
|---|---|---|
| **BP-21** (T14) | Shared Vaults, RBAC (`shares-v1` + `roles-v1`, `<=50` members), `LockGroup`, enterprise `tenant-v1` anchoring, `.pbevidence` export | `W2-S1` (`BasePassVault`, `VaultStore`), `W2-S2` (`UnlockController`, `LockGroup`) |
| **BP-23** (T16) | `bp` CLI core (`vault`, `item`, `totp`, `passkey`, `generate`, `send`, `request`, `sync`, `device`, concealed clipboard, `BP_SESSION`) | `W2-S1`, `W2-S2`, `W2-S3`, `W2-S8` (`browser`), `W2-S9` (`agent`) |
| **BP-24** (T17) | `bp read` (`bp://`), `bp inject`, `bp run` (env masking), `BP_SERVICE_TOKEN`, `bp health`, full CLI import/export | `W2-S4` (`WatchtowerEngine`/`HibpClient`), `W2-S5` (`basepass-import`), `W2-S9`, BP-23 |
| **BP-25** (T18) | Desktop OpenSSH agent (`ssh-agent-lib` + `ssh-key`) & `git commit -S` | Wave 1 `basepass-ipc`, `W2-S1`, BP-23 |
| **BP-27** (T20) | Rune GUI: live TOTP `ProgressCircle` (`Live<f32>`), generator popover, attachments, Sends & Requests views | `W2-S3` (`SendService`, `RequestService`), `W2-S6` (`basepass-app`) |
| **BP-28** (T21) | Rune GUI: desktop security (`Tx::copy_secret`, `exclude_from_capture`, `on_power`, `system_idle_time`), Tray, Quick Access overlay, IPC approval server | `W2-S2` (`hardening`), `W2-S6` (`basepass-app`), `W2-S8` (IPC pairing) |
| **BP-29** (T22) | Rune GUI: Watchtower dashboard (`Table`), Shared Vaults RBAC UI, Import/Export wizard (preview-before-write), Passkey inventory, History restore drawer | `W2-S4` (`WatchtowerEngine`, `HibpClient`), `W2-S5` (`ImportPreview`, `commit_import`), `W2-S6`, BP-21 |
| **BP-30** (T23) | Rune GUI: responsive mobile (`<640 pt` `NavigationStack` + bottom 4-tab bar, `SwipeRow`, `Sheet`, `NumberPad`) & tablet (`MasterDetail` + `Drawer`) layouts | `W2-S6` (`basepass-app`), BP-27 |
| **BP-32** (T25) & **BP-33** (T26) | Apple Xcode host (`ASCredentialProviderViewController`, `ASCredentialImportManager` CXP) & Android Gradle host (`AutofillService`, `CredentialProviderService`) | `W2-S7` (`basepass-ffi` Swift/Kotlin bindings, `configure_apple_keychain_sharing`), BP-30 |
| **BP-34** (T27) & **BP-35** (T28) | Windows 11 Passkey Plugin (`basepass-win-plugin`) & Linux desktop packages + native messaging manifests | `W2-S2`, `W2-S8` (`manifest`), BP-23, BP-28 |
| **BP-36** (T29) & **BP-38** (T31) | `basepass-wasm` browser crypto/vault core (`<1.5 MiB` gzipped) & MV3 cross-browser + Safari WebExtension | `W2-S1` (schema/model compatibility), `W2-S8` (`basepass-native-host` framing & pairing) |
| **BP-39** (T32) | Branded static WASM Send & Request web portals (`web/send/`, `web/request/`, strict CSP, SRI) | `W2-S3` (`SendService`, `RequestService`, URL shapes) |
| **BP-47** (T40) | Emergency Access & guardian recovery (configurable N-day wait + owner veto) | `W2-S2` (`RecoveryService`, 72 h delayed removal), BP-21 |
| **BP-49** | Built-in local BasePass MCP server (`crates/basepass-mcp`: `stdio` + loopback Streamable HTTP over `rmcp =3.17.0`) | `W2-S9` (`BasePassAgentRuntime::seat_runtime()` + `agent_seat::mcp::{SeatMcpHandler, serve_stdio, serve_http}`) |
