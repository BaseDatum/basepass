<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 3 Contract

Status: **frozen for wave 3 (2026-12-30)**.
Base commit: `92746f3` on `main` of `https://github.com/BaseDatum/basepass` (Wave 2 integrated and verified; 309/310 tests passing, 1 upstream-blocked test in `basepass-store --test store_sync_history`).
Board tasks covered: **BP-21** (`W3-SHARE`), **BP-23** (`W3-CLI`), **BP-27** (`W3-VIEWS`), **BP-28** (`W3-DESKTOP`), **BP-36** (`W3-WASM`), **BP-49** (`W3-MCP`), plus **W3-POLISH** (SQ-321 backend binding, `current_apple_keychain_sharing` FFI parity, and Wave 2 deferred refactors).

---

## 1. How Wave 3 Works (Swarm Rules)

1. **Seven writer lanes** write code simultaneously in `/Users/sky/Develop/skymoore/basepass`. **Writers never compile, never run `cargo`, `rustc`, tests, or any build, and never run any mutating `git` command** (no `add`, `commit`, `stash`, `checkout`, `reset`, `push`).
2. **Read-only upstream checkout:** `/Users/sky/Develop/BaseDatum/privatebase` is strictly **READ-ONLY**. Never modify files or run `cargo` there. Inspect files at the pinned revision via `git -C /Users/sky/Develop/BaseDatum/privatebase show e8e67b90:<path>`.
3. **Disjoint file ownership:** Each lane writes **only** the files and directories listed in Section 5. If a lane needs a change outside its owned paths (including root `Cargo.toml`, `Cargo.lock`, or glue files owned by the integrator), it records the exact request in its lane report.
4. **Lane reports:** Every lane finishes by writing `lane-reports/W3-<LANE>.md` using the mandatory template in Section 10 (including **Dependency Asks** and **Post-Quantum** sections).
5. **Root `Cargo.toml` and `Cargo.lock` belong exclusively to the integrator.** Lanes that own a crate's `Cargo.toml` may reference existing workspace deps (`<crate>.workspace = true`) or list new crates with exact verified versions from Section 8; lanes that do not own their crate's `Cargo.toml` list every dependency ask in their lane report.
6. **Single integrator:** Wires root `Cargo.toml` (pinning `privatebase` to `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`, or a newer Counter-merge fix rev if the root desk supplies one), wires the frozen `basepass-app` / `basepass-store` glue, runs the full Integrator Gate (Section 11), commits **crate by crate**, and pushes `main`.

---

## 2. Global Rules (Binding on Every Lane)

1. **Zero server component:** BasePass is 100% client-side over Private Base client SDK crates. Never add a backend server, relay, hosted API, or cloud deployment. `basepass-mcp` is strictly a local process on the user's machine (`stdio` or loopback-only HTTP).
2. **Five OS targets + `wasm32`:** BasePass targets **Linux, macOS, Windows, iOS, Android**, plus **`wasm32-unknown-unknown`**. Gate every OS-specific API and dependency behind `#[cfg(...)]` and `[target.'cfg(...)'.dependencies]`. Never pull desktop crates (`arboard`, `inquire`, `interprocess`, `dirs`, `ctap-hid-fido2`) into `basepass-ffi` or `basepass-wasm`.
3. **Do not reinvent the wheel:** Reuse `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-ipc`, `basepass-platform`, `basepass-agent`, Private Base crates, and the verified third-party crates in Section 8. Never hand-roll crypto, CBOR/COSE/WebAuthn, clipboard protocol code, JSON-RPC, MCP framing, or ZIP decompression.
4. **Isolate Rune:** `rune`, `rune-kit-core`, and `rune-headless` remain strictly confined to `crates/basepass-app` and `crates/basepass-theme`. Every other crate (`basepass-store`, `basepass-cli`, `basepass-wasm`, `basepass-mcp`, `basepass-ffi`, `basepass-import`, `basepass-native-host`, `basepass-agent`, `basepass-platform`) MUST remain 100% Rune-free.
5. **Memory safety (`unsafe_code`):**
   - `#![forbid(unsafe_code)]` is mandatory on `basepass-store`, `basepass-cli`, `basepass-app`, `basepass-wasm`, `basepass-mcp`, `basepass-import`, `basepass-native-host`, `basepass-agent`, `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-theme`.
   - Only `basepass-platform`, `basepass-ffi`, and `basepass-win-plugin` may use `#![deny(unsafe_code)]` with locally scoped `#[allow(unsafe_code)]` and `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`).
6. **Secret hygiene:** All secret material lives in `basepass_crypto::secret::{SecretString, SecretBytes, SecretBox}` or `zeroize::Zeroizing<T>` with redacted `Debug`/`Display` (`basepass_crypto::secret::REDACTED` / `redacted_opt`). Never log secrets, never pass plaintext secrets on subprocess command lines (`ps`-visible), never write decrypted secrets to disk, and never print secrets in CLI output unless `--reveal` or `--field` is explicitly passed.
7. **No panics, no silent stubs:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`. Zero `.unwrap()` / `.expect()` outside `#[cfg(test)]`. Zero `todo!()`, `unimplemented!()`, or `#[ignore]` committed.
8. **Brand palette (Rune lanes):** Use only canonical tokens from `basepass-theme` (Faience turquoise `#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`, status & secret syntax tokens). Zero raw hex literals in Rust UI code, zero Carnelian accents, zero Unicode UI emojis (use `basepass_theme::icons`). Pair every status indicator with icon + text unconditionally (WCAG 1.4.1).
9. **License header & naming:** Start every new `.rs` file with:
   ```rust
   // SPDX-FileCopyrightText: 2026 BaseDatum
   // SPDX-License-Identifier: Apache-2.0 OR MIT
   ```
   Never write `orchidb` anywhere. The platform is **Private Base**.
10. **Mandatory `rune` skill for `W3-VIEWS` and `W3-DESKTOP`:** Both Rune UI lanes MUST read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` before writing code and follow every rule in it:
    - Verify every `rune` and `rune-kit-core` API against the workspace-pinned Rune checkout (`anomalyco/rune` `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"` at `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/docs/{api-index,kit-api-index}.md`). Never guess or invent methods.
    - Follow layout/centering rules: `.items_center()` vs `.justify_center()` axis flip between `row()` and `col()`, `.min_h(0.0)` on every intermediate flex column between a bounded ancestor and `.scroll(..)`, `.truncate().grow(1.0).min_w(0.0)` on flexible row text, `.window_drag()` only on empty spacers, `.max_w_full()` on `.self_start()`/`.w_fit()` children.
    - Follow key-routing rules: `.press_on_return()` on buttons, `.return_inserts_newline(true)` on multi-line `TextArea`, `.on_key_preview(..)` / `App::on_key_capture` for shortcuts while a `TextEdit` is focused, `.modal_tx(..)` / `.on_escape(..)` / `.focus_return(..)` on overlays.
    - Follow `docs/memory.md` and zero-idle-CPU rules: zero file/SQLite/crypto/network I/O in `view()` or `poll()`; return `false` from `poll()` at rest; zero hover-state booleans in state (use `.hover_fill(..)`/`.press_fill(..)`); use `Tx::live_only()` when stepping `Live<f32>` animations; use scoped `.key(..)` everywhere (`App::strict_keys(true)`).
    - Ship deterministic headless scenes listed in Section 9 so the integrator can run `basepass-app --features tooling -- --scene <name> --tree <path> --snap <path>` (note: `--tree` requires a file path argument; bare `--tree` exits with code 2).

---

## 3. Post-Quantum Mandate (Binding on Every Lane)

BasePass is post-quantum wherever it controls the protocol. Reuse `basepass-crypto` and Private Base's `sealed-envelope` primitives; add no new PQ crates and roll no custom crypto.

- **Key exchange & recipient wrapping** (shared vault key wrapping, member handoff, agent seats, IPC pairing/sessions, Request Link `pk_req`, WASM envelope wrapping): **X-Wing (`X25519 + ML-KEM-768`)** via `basepass_crypto::recipient` (`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`) or `basepass-ipc` (`KEM_ALG_XWING_V1 = 0x01`). **Never bare X25519.**
- **BasePass-authored signatures** (shared vault key-rotation attestations, agent audit receipts, `.pbevidence` packs, Send/Request manifests): **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures via `basepass_crypto::signature` (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`) / `sealed_envelope::signature`. **Never Ed25519 alone.**
- **Symmetric / hashing / KDF (already quantum-safe):** 256-bit `XChaCha20-Poly1305`, 256-bit `AES-GCM-SIV` (inside Private Base), 256-bit `BLAKE3` (with `zeroize`, including CLI clipboard digests), `Argon2id` (64 MiB desktop / 19 MiB mobile).
- **Website passkeys (WASM / IPC / FFI):** Enable `basepass-core`'s default `pq-passkeys` feature (COSE `ML_DSA_65 (-49)` and `ML_DSA_44 (-48)`), falling back to classical `ES256`/`EdDSA`/`Ed25519`/`RS256` only when an external Relying Party does not advertise ML-DSA.
- **Classical exceptions (must be documented in each lane's "Post-quantum" report section):**
  - External WebAuthn RPs requiring `ES256 (-7)` / `EdDSA (-8)` / `Ed25519 (-19)` / `RS256 (-257)` (`W3-WASM`, `W3-DESKTOP`).
  - Hardware FIDO2 CTAP2 USB authenticators (`P-256`, `hmac-secret`), Touch ID Secure Enclave (`P-256`), Windows Hello TPM (`W3-DESKTOP`, `W3-CLI`).
  - RFC 6238 / RFC 4226 / Steam Guard TOTP (`HMAC-SHA1` default) (`W3-CLI`, `W3-VIEWS`, `W3-WASM`).
  - OpenSSH user key formats (`Ed25519`, `RSA`, `ECDSA`) (`W3-CLI`, `W3-DESKTOP`).
  - External third-party import formats (Bitwarden `AES-256-CBC`+`HMAC-SHA256`, KeePass KDBX, Proton PGP) (`W3-POLISH`).
  - Upstream `privatebase` `link-core` Ed25519 submit-auth key and time-attestor Ed25519 `[u8; 32]` verifying keys (payload confidentiality remains X-Wing HPKE; manifest/pack chains remain ML-DSA-65 + Ed25519) (`W3-SHARE`, `W3-WASM`, `W3-POLISH`).

---

## 4. Private Base Pin (`e8e67b90`) & Upstream Deltas

Wave 2 pinned `BaseDatum/privatebase` at `3e12d06799c0dc15796041d88f084756082569e8`.
Wave 3 pins `BaseDatum/privatebase` `origin/main` at **`e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`** across all Private Base entries in root `[workspace.dependencies]`:

```toml
# Root Cargo.toml (Integrator only)
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
blob-chunks = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0", default-features = false }
evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" } # optional feature in basepass-wasm
```

### 4.1 Upstream Commit `128219e3` (SQ-321 — VD-Stored Share Links)
- `resolve_link_store` in `sync-engine/src/links/publisher.rs` no longer reads `ShareSetupConfig.offline_shares_entitled`. The Virtual Device is the sole payment authority.
- `VdLinkStore` (`sync-engine/src/links/store_vd.rs`) maps VD `payment_required` and `storage_expired_and_deleted` refusals to `SyncEngineError::ShareOfflineEntitlementRequired` (`E6012`); all other VD refusals stay `SyncEngineError::LinkStoreFailed` (`E7817`).
- `LinkStoreConfig::VirtualDevice` requires a configured, paid VD (`E6012` if unpaid); `LinkStoreConfig::Auto` uses the VD when it accepts the account and falls back to device-only serving otherwise.
- **`W3-POLISH` action:** Finalize `PrivateBaseVdShareLinkBackend` in `crates/basepass-store/src/sends/backend.rs` and `sends/mod.rs` (removing `PENDING(SQ-321)` comments), ensure zero references to `offline_shares_entitled`, and add direct backend tests verifying `E6012 -> StoreError::SendPlanRequired` and `E7817 -> StoreError::Link { code: 7817, .. }`.

### 4.2 Upstream Commit `9b335402` (`apple_keychain_sharing` -> `current_apple_keychain_sharing`) — Exhaustive BasePass Call-Site Audit
Verified against `privatebase@e8e67b90`:
- `9b335402` renamed the **UniFFI export** in `privatebase/crates/ffi-bindings/src/keychain_sharing.rs:60` from `apple_keychain_sharing()` to `current_apple_keychain_sharing()` (to prevent Go bindings from colliding with the `AppleKeychainSharing` record name).
- Upstream **Rust** `encrypted_sqlite::apple_keychain_sharing()` (`crates/encrypted-sqlite/src/keychain_sharing.rs:123`, re-exported at `privatebase::apple_keychain_sharing` in `crates/privatebase/src/lib.rs:190`) was **NOT** renamed.

Every BasePass occurrence in `crates/` (complete grep audit at `92746f3`):

| BasePass File & Lines | Current Symbol / Call | Required Wave 3 Action (`W3-POLISH`) |
|---|---|---|
| `crates/basepass-platform/src/keychain/mod.rs:10,49-51` | `pub fn current_apple_keychain_sharing() -> Option<AppleKeychainSharing>` calls `privatebase::apple_keychain_sharing()` | **Already named `current_apple_keychain_sharing` on BasePass's public API!** Keep calling `privatebase::apple_keychain_sharing()` (the unchanged Rust symbol in `privatebase@e8e67b90`) and update doc comment noting upstream `9b335402` FFI parity. |
| `crates/basepass-ffi/src/keychain.rs:62-77` | Exports `configure_apple_keychain_sharing(...)`; has no getter export yet | Add `#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)] pub struct FfiAppleKeychainSharing { pub access_group: String, pub role: FfiKeychainSharingRole }` and `#[uniffi::export] pub fn current_apple_keychain_sharing() -> Option<FfiAppleKeychainSharing>` delegating to `basepass_platform::keychain::current_apple_keychain_sharing()` (matching `privatebase@9b335402`, never naming the FFI getter `apple_keychain_sharing`). |
| `crates/basepass-ffi/src/lib.rs:48-51` | Re-exports `configure_apple_keychain_sharing` | Also re-export `FfiAppleKeychainSharing` and `current_apple_keychain_sharing`. |
| `crates/basepass-ffi/tests/ffi_facade.rs:25,473` | Tests `configure_apple_keychain_sharing` | Import and test `current_apple_keychain_sharing()` alongside `configure_apple_keychain_sharing`. |

### 4.3 Upstream Counter-Merge `forged author` Sync Bug (`store_sync_history`)
- `basepass-store --test store_sync_history` (`two_device_concurrent_edits_merge_and_preserve_losing_password_history`) currently fails honestly due to the upstream `privatebase` `ColumnMergeRule::Counter` + `RelayedAuthorProof` authorship bug (documented in `lane-reports/W2-INTEGRATION.md`).
- **Integrator mandate:** If the root desk sends a newer `privatebase` commit SHA containing the Counter-merge authorship fix before integration closes, re-pin all Private Base entries in root `Cargo.toml` to that exact SHA and re-run `cargo test -p basepass-store --test store_sync_history`. **Never weaken, alter, skip, or `#[ignore]` `store_sync_history`.**

---

## 5. Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

Every file path below belongs to **exactly one** lane or the integrator.

| Lane | Board Task | Exclusive Owned Paths | Owns `Cargo.toml`? |
|---|---|---|---|
| **W3-SHARE** | BP-21 | `crates/basepass-store/src/shared/**` (`mod.rs`, `vault_group.rs`, `rbac.rs`, `rotation.rs`, `tenant.rs`, `evidence.rs`), `crates/basepass-store/tests/share_*.rs` | No (list `evidence-verify` ask in lane report) |
| **W3-CLI** | BP-23 | `crates/basepass-cli/**` (`Cargo.toml`, `src/**` incl. `main.rs`, `lib.rs`, `clipboard.rs`, `session.rs`, `commands/**`, `agent.rs`, `browser.rs`, `tests/**`) | `crates/basepass-cli/Cargo.toml` |
| **W3-VIEWS** | BP-27 | `crates/basepass-app/src/views_state.rs`, `crates/basepass-app/src/views_worker.rs`, `crates/basepass-app/src/views/totp_well.rs`, `crates/basepass-app/src/views/generator.rs`, `crates/basepass-app/src/views/attachments.rs`, `crates/basepass-app/src/views/sends.rs`, `crates/basepass-app/src/views/requests.rs`, `crates/basepass-app/src/views/detail.rs`, `crates/basepass-app/tests/views_headless.rs` | No (list any dep asks in lane report) |
| **W3-DESKTOP** | BP-28 | `crates/basepass-app/src/desktop_state.rs`, `crates/basepass-app/src/desktop/**` (`mod.rs`, `security.rs`, `tray.rs`, `shortcuts.rs`, `quick_access.rs`, `ipc_server.rs`, `ctap_prompt.rs`), `crates/basepass-app/src/views/lock_screen.rs`, `crates/basepass-app/tests/desktop_headless.rs` | No (list any dep asks in lane report) |
| **W3-WASM** | BP-36 | `crates/basepass-wasm/**` (`Cargo.toml`, `src/**`, `tests/**`) | `crates/basepass-wasm/Cargo.toml` |
| **W3-MCP** | BP-49 | `crates/basepass-mcp/**` (`Cargo.toml`, `src/**`, `tests/**`) | `crates/basepass-mcp/Cargo.toml` |
| **W3-POLISH** | Polish / Deferred | `crates/basepass-store/src/lib.rs`, `crates/basepass-store/src/util.rs`, `crates/basepass-store/src/vault.rs`, `crates/basepass-store/src/sends/**`, `crates/basepass-store/src/requests/mod.rs`, `crates/basepass-store/tests/sendreq_sends.rs`, `crates/basepass-platform/src/keychain/mod.rs`, `crates/basepass-ffi/src/keychain.rs`, `crates/basepass-ffi/src/lib.rs`, `crates/basepass-ffi/tests/ffi_facade.rs`, `crates/basepass-import/src/**` (delete `onepassword/zip_guard.rs`, add `zip_guard.rs` & `util.rs`), `crates/basepass-native-host/src/manifest.rs`, `crates/basepass-native-host/src/bridge.rs`, `crates/basepass-native-host/tests/native_host_integration.rs` | No (list `basepass-store/Cargo.toml` cleanup asks in lane report) |
| **Integrator** | Integration | Root `Cargo.toml`, `Cargo.lock`, `crates/basepass-store/Cargo.toml`, `crates/basepass-app/Cargo.toml`, `crates/basepass-app/src/{lib.rs,main.rs,state.rs,worker.rs}`, `crates/basepass-app/src/views/{mod.rs,sidebar.rs,workspace.rs}`, `deny.toml` | Root `Cargo.toml`, `basepass-store/Cargo.toml`, `basepass-app/Cargo.toml` |

> **Zero-overlap guarantee in `basepass-store`:** `W3-POLISH` declares `pub mod shared;` and `pub(crate) mod util;` in `crates/basepass-store/src/lib.rs` (re-exporting Seam W3-S1 items) and refactors `vault.rs`/`sends/**`/`requests/mod.rs`. `W3-SHARE` writes exclusively inside `crates/basepass-store/src/shared/**` and `tests/share_*.rs`.
> **Zero-overlap guarantee in `basepass-app`:** `W3-VIEWS` and `W3-DESKTOP` code against the frozen seams in Sections 6.3 and 6.4; the integrator wires the exact frozen glue into `lib.rs`, `main.rs`, `state.rs`, `worker.rs`, `views/{mod,sidebar,workspace}.rs`, and `Cargo.toml`.

---

## 6. Frozen Cross-Lane Seams & Exact Rust Signatures

All types, constants, and signatures below are frozen. Lanes may add private helpers or additional public items, but MUST NOT rename, remove, or alter any frozen signature or literal.

---

### Seam W3-S1 — `basepass-store::shared` Shared Vaults, RBAC, Tenant Hooks & Evidence (Owner: `W3-SHARE`, BP-21)

Declared as `pub mod shared;` in `crates/basepass-store/src/lib.rs` (wired by `W3-POLISH`). Re-exported at `basepass_store` root: `SharedVaultManager`, `VaultRole`, `VaultGroup`, `VaultGroupLockReport`, `SharedVaultSummary`, `SharedMemberInfo`, `EvictionRotationReport`, `TenantAnchorOptions`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`.

#### Fixed literals
```rust
/// Maximum members permitted in a single BasePass Shared Vault / Collection.
pub const MAX_SHARED_VAULT_MEMBERS: usize = 50;

/// Reserved filename / database name for the user's personal vault (never tenant-escrowed).
pub const PERSONAL_VAULT_DB_NAME: &str = "personal.db";

/// Algorithm ID byte for X-Wing recipient-wrapped shared vault key handoffs (`Standard`).
pub const SHARED_VAULT_WRAP_ALG_XWING_V1: u8 = 0x01;

/// Algorithm ID byte for pure FIPS 203 ML-KEM-1024 recipient-wrapped shared vault key handoffs (`CNSA 2.0`).
pub const SHARED_VAULT_WRAP_ALG_MLKEM1024_V2: u8 = 0x02;

/// Domain tag signed with level-bound keys (`ML-DSA-87` on CNSA 2.0, `ML-DSA-65 + Ed25519` on Standard)
/// on `VaultItemKey` rotation receipts.
pub const KEY_ROTATION_RECEIPT_DOMAIN: &str = "Arxiph 2026 shared-vault key-rotation v2";
```

#### Core types & methods
```rust
use std::path::PathBuf;
use std::sync::Arc;
use basepass_core::ids::VaultId;
use basepass_crypto::recipient::{RecipientPublicKey, RecipientSecretKey, RecipientWrappedKey};
use basepass_crypto::signature::{HybridSigningKey, TaggedSignature, TaggedVerifyingKey};
use basepass_crypto::{SecretString, VaultItemKey};
use privatebase::evidence::{EvidencePack, Period};
use privatebase::roles::{Action, Member, Permissions, PermissionsChange, RemovalReport, Role};
use privatebase::shares::{AcceptShareDestination, ShareInfo, ShareOptions};
use privatebase::tenant::{CreateTenantOptions, TenantAction, TenantPolicy, TenantSummary};
use privatebase::{LockConfig, LockGroup, LockStateEvent};
use serde::{Deserialize, Serialize};
use crate::{BasePassVault, StoreError};

/// BasePass RBAC roles mapped 1:1 onto Private Base `roles-v1` (`privatebase::roles::Role`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VaultRole {
    Owner,
    Admin,
    Editor,
    Custom { name: String },
    Viewer,
}

impl VaultRole {
    /// Convert to Private Base's `privatebase::roles::Role`.
    #[must_use]
    pub fn to_privatebase(&self) -> Role;
    /// Convert from Private Base's `privatebase::roles::Role`.
    #[must_use]
    pub fn from_privatebase(role: &Role) -> Self;
    /// Returns `true` if this role may create, edit, or delete vault items.
    #[must_use]
    pub fn can_write_items(&self) -> bool;
    /// Returns `true` if this role may grant or revoke AI agent seats on this shared vault.
    #[must_use]
    pub fn can_manage_agent_seats(&self) -> bool;
}

/// Summary of a Shared Vault / Collection managed alongside `personal.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedVaultSummary {
    pub vault_id: VaultId,
    pub share_id: String,
    pub name: String,
    pub my_role: VaultRole,
    pub member_count: usize,
    pub key_version: u32,
    pub tenant_id_hex: Option<String>,
}

/// Public member entry inside a Shared Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedMemberInfo {
    pub member_id_hex: String,
    pub label: Option<String>,
    pub role: VaultRole,
    pub is_local: bool,
}

/// Level-polymorphic PQ wrapped `VaultItemKey` envelope + rotation attestation
/// created during member handoff or post-eviction key rotation (`0x02`/`0x12` on CNSA 2.0,
/// `0x01`/`0x01` on Standard).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqVaultKeyEnvelope {
    pub alg_id: u8,           // 0x02 (ML-KEM-1024) or 0x01 (X-Wing)
    pub signature_alg_id: u8, // 0x12 (ML-DSA-87) or 0x01 (ML-DSA-65+Ed25519)
    pub security_level: SecurityLevel,
    pub vault_id: VaultId,
    pub key_version: u32,
    pub recipient_member_id_hex: String,
    pub wrapped_key: RecipientWrappedKey,
    pub issuer_verifying_key: VaultVerifyingKey,
    pub attestation: VaultSignature,
}

/// Report returned after evicting a member, rotating `VaultItemKey`, generating fresh per-item
/// and per-attachment keys, and re-encrypting every item body and attachment atomically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvictionRotationReport {
    pub share_id: String,
    pub removed_member_id_hex: String,
    pub security_level: SecurityLevel,
    pub wrap_alg_id: u8,
    pub signature_alg_id: u8,
    pub previous_key_version: u32,
    pub new_key_version: u32,
    pub items_rewrapped: usize,
    pub attachments_reencrypted: usize,
    pub recipient_envelopes: Vec<PqVaultKeyEnvelope>,
    pub pb_removal_summary: String,
}

/// Report returned by atomic multi-vault `LockGroup` lock/unlock operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultGroupLockReport {
    pub affected_vault_ids: Vec<VaultId>,
    pub skipped_vault_ids: Vec<VaultId>,
}

/// Atomic multi-vault session container uniting `personal.db` and all open Shared Vaults
/// under a single Private Base `LockGroup` (no mixed locked/unlocked multi-vault sessions).
pub struct VaultGroup { /* wraps personal: Arc<BasePassVault>, shared: Vec<Arc<BasePassVault>>, lock_group: LockGroup */ }

impl VaultGroup {
    pub fn new(personal: Arc<BasePassVault>, lock_config: LockConfig) -> Result<Self, StoreError>;
    pub fn register_shared(&mut self, vault: Arc<BasePassVault>) -> Result<(), StoreError>;
    pub fn unregister_shared(&mut self, vault_id: VaultId) -> Option<Arc<BasePassVault>>;
    #[must_use]
    pub fn personal(&self) -> &Arc<BasePassVault>;
    #[must_use]
    pub fn shared_vaults(&self) -> &[Arc<BasePassVault>];
    #[must_use]
    pub fn lock_group(&self) -> &LockGroup;
    pub fn lock_all(&self) -> Result<VaultGroupLockReport, StoreError>;
    pub fn unlock_all_with_password(&self, password: &SecretString) -> Result<VaultGroupLockReport, StoreError>;
}

/// Options for anchoring a Shared Vault to an enterprise Private Base tenant (`tenant-v1`).
/// Personal vaults (`PERSONAL_VAULT_DB_NAME`) are unconditionally refused.
#[derive(Debug, Clone)]
pub struct TenantAnchorOptions {
    pub tenant_id_hex: String,
    pub require_key_log: bool,
}

/// Result of exporting and offline-verifying a `.pbevidence` compliance pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceExportReport {
    pub share_id: String,
    pub period_start_unix_secs: u64,
    pub period_end_unix_secs: u64,
    pub pack_bytes: Vec<u8>,
    pub verified_offline: bool,
    pub summary_json: String,
}

/// High-level manager for Shared Vaults, RBAC, post-eviction PQ key rotation,
/// agent-seat role enforcement, Enterprise Tenant hooks, and `.pbevidence` export.
pub struct SharedVaultManager<'a> { vault: &'a BasePassVault }

impl<'a> SharedVaultManager<'a> {
    #[must_use]
    pub fn new(vault: &'a BasePassVault) -> Self;

    /// Share all synced tables of this vault in Private Base `ShareMode::Roles` mode.
    /// Returns a single-use `privatebase://share/v1/...` invite URI.
    pub async fn create_shared_vault_invite(
        &self,
        options: ShareOptions,
    ) -> Result<String, StoreError>;

    /// Accept a shared-vault invite into a local database destination.
    pub async fn accept_shared_vault_invite(
        &self,
        invite_uri: &str,
        destination: AcceptShareDestination,
    ) -> Result<ShareInfo, StoreError>;

    /// Invite an additional member with a BasePass [`VaultRole`]; enforces `<= MAX_SHARED_VAULT_MEMBERS` (50).
    pub async fn invite_member(
        &self,
        share_id: &str,
        role: VaultRole,
        label: Option<&str>,
    ) -> Result<String, StoreError>;

    /// List members and evaluated BasePass roles for `share_id`.
    pub fn list_members(&self, share_id: &str) -> Result<Vec<SharedMemberInfo>, StoreError>;

    /// Return the local user's effective [`VaultRole`] in `share_id`.
    pub fn my_role(&self, share_id: &str) -> Result<VaultRole, StoreError>;

    /// Check whether the local member may perform `action` on `table` (delegates to `pb.can`).
    pub fn can_perform(&self, share_id: &str, action: Action, table: &str) -> Result<bool, StoreError>;

    /// Guard for AI agent seat grants on shared vaults: returns `Ok(())` only for `Owner`/`Admin`
    /// (and rejects `Viewer`/`Editor` with `StoreError::Validation`).
    pub fn ensure_can_manage_agent_seats(&self, share_id: &str) -> Result<(), StoreError>;

    /// Update a member's role in `share_id`.
    pub async fn set_member_role(
        &self,
        share_id: &str,
        member_id_hex: &str,
        role: VaultRole,
    ) -> Result<SharedMemberInfo, StoreError>;

    /// Configure table-level permissions / custom roles (`pb.set_permissions`).
    pub async fn set_permissions(
        &self,
        share_id: &str,
        change: PermissionsChange,
    ) -> Result<Permissions, StoreError>;

    /// Evict `member_id_hex` via `pb.remove_member`, rotate `vault_meta.vault_item_key`
    /// (incrementing `key_version`), mint a fresh `ItemKey` per item and a fresh file key per
    /// attachment (re-encrypting payloads and blobs) in ONE SQLite transaction, and produce
    /// level-bound `PqVaultKeyEnvelope`s for `remaining_recipients` (ML-KEM-1024 + ML-DSA-87 on
    /// CNSA 2.0, X-Wing + ML-DSA-65/Ed25519 on Standard) persisted in `vault_key_handoffs`.
    pub async fn evict_member_and_rotate_keys(
        &self,
        share_id: &str,
        member_id_hex: &str,
        remaining_recipients: &[(String, RecipientPublicKey)],
        issuer_signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<EvictionRotationReport, StoreError>;

    /// Verify and unwrap a [`PqVaultKeyEnvelope`] for a remaining recipient: refuses envelopes
    /// below `expected_min_level`, compares the embedded issuer key against the pinned
    /// `expected_issuer_vk` in constant time, and verifies the attestation before any KEM
    /// decapsulation.
    pub fn open_vault_key_envelope(
        envelope: &PqVaultKeyEnvelope,
        recipient_sk: &RecipientSecretKey,
        expected_min_level: SecurityLevel,
        expected_issuer_vk: &VaultVerifyingKey,
    ) -> Result<VaultItemKey, StoreError>;

    /// Create an enterprise tenant (`pb.tenant().create`), refusing if `self.vault` is `personal.db`.
    pub fn create_enterprise_tenant(
        &self,
        options: CreateTenantOptions,
    ) -> Result<TenantSummary, StoreError>;

    /// Anchor a Shared Vault (never `personal.db`) to an enterprise tenant via `TenantAction`.
    pub fn anchor_shared_vault_to_tenant(
        &self,
        share_id: &str,
        anchor: &TenantAnchorOptions,
    ) -> Result<TenantSummary, StoreError>;

    /// Export a `.pbevidence` compliance pack via `pb.evidence().export(share_id, period)` and
    /// verify it offline with `evidence_verify` (zero network, zero SQLite) against pinned
    /// `options.attestor_keys`, failing closed on empty trust roots or any audit exceptions.
    pub async fn export_and_verify_evidence(
        &self,
        share_id: &str,
        period: Period,
        options: &VerifyOptions,
    ) -> Result<EvidenceExportReport, StoreError>;
}
```

> **Invariants for `W3-SHARE`:**
> - **Personal vault isolation:** Any call to `create_enterprise_tenant` or `anchor_shared_vault_to_tenant` MUST inspect `self.vault.privatebase().database_name()` (and path basename if applicable) and unconditionally reject `PERSONAL_VAULT_DB_NAME` (`"personal.db"`) or `"personal"` with `StoreError::Validation("personal.db cannot be escrowed or anchored to an enterprise tenant")`.
> - **Member cap:** `invite_member` rejects when `list_members(share_id)?.len() >= MAX_SHARED_VAULT_MEMBERS` (50).
> - **Rotation atomicity:** `evict_member_and_rotate_keys` MUST re-wrap every `vault_items.wrapped_item_key` from the old `VaultItemKey` to the new `VaultItemKey` (`key_ver + 1`), update `vault_meta.vault_item_key` + `vault_meta.key_version`, and zeroize both old and new keys on drop.
> - **Tests (`crates/basepass-store/tests/share_*.rs`):** Two-account role ACL enforcement (`Owner`/`Editor`/`Viewer` write refusal), eviction + `VaultItemKey` rotation + PQ X-Wing envelope open & ML-DSA-65 signature verification, `LockGroup` atomic lock/unlock across `personal.db` + shared vault, personal-vault tenant escrow refusal, 50-member cap check, and offline `.pbevidence` export + `evidence_verify` verification.

---

### Seam W3-S2 — `basepass-cli` (`bp`) Commands, Exit Codes & Concealed Clipboard (Owner: `W3-CLI`, BP-23)

`crates/basepass-cli/Cargo.toml` defines:
- `[lib] name = "basepass_cli" path = "src/lib.rs"`
- `[[bin]] name = "bp" path = "src/main.rs"`
- `[[bin]] name = "basepass" path = "src/main.rs"` (preserved alias for Wave 2 scripts & tests)

#### Fixed exit codes (`crates/basepass-cli/src/exit.rs`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    Success = 0,
    GeneralError = 1,
    UsageOrValidation = 2,
    VaultLockedOrAuth = 3,
    NotFound = 4,
    ClipboardOrIpcUnavailable = 5,
    PlanOrPolicyDenied = 6,
}
```

#### Concealed clipboard seam (`crates/basepass-cli/src/clipboard.rs`)
```rust
use std::time::Duration;
use basepass_crypto::SecretString;

/// Default auto-clear timeout for copied CLI secrets (30 seconds).
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

/// Domain separation context for BLAKE3 clipboard ownership verification.
pub const CLIPBOARD_HASH_DOMAIN: &str = "BasePass 2026 cli clipboard-clear v1";

/// Result of copying a secret to the OS clipboard with concealed/history-exclusion flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardCopyReport {
    pub clear_after_secs: u64,
    pub concealed_hint_applied: bool,
    pub detached_clear_scheduled: bool,
}

/// Platform-abstracted clipboard backend (enables deterministic unit tests without display servers).
pub trait ClipboardBackend: Send + Sync {
    fn set_concealed_text(&mut self, text: &SecretString) -> Result<bool, ClipboardError>;
    fn get_text(&mut self) -> Result<Option<String>, ClipboardError>;
    fn clear(&mut self) -> Result<(), ClipboardError>;
}

/// Compute salted BLAKE3 digest of `text` so the detached clear worker verifies ownership
/// without ever holding or receiving the plaintext secret on its command line.
#[must_use]
pub fn clipboard_digest(salt: &[u8; 32], text: &str) -> [u8; 32];

/// Copy `secret` using `arboard 3.7.0`:
/// - macOS: `arboard::SetExtApple::exclude_from_history`
/// - Windows: `arboard::SetExtWindows::exclude_from_monitoring`
/// - Linux: `arboard` (`wayland-data-control` feature) + detached clear helper
/// Schedules auto-clear after `clear_after` (passing only `salt_hex` + `digest_hex` + `secs` via
/// stdin/env — NEVER the secret on argv). If clipboard contents changed before timeout, leaves
/// the user's new copy untouched!
pub fn copy_secret_with_auto_clear(
    secret: &SecretString,
    clear_after: Duration,
) -> Result<ClipboardCopyReport, ClipboardError>;

/// Pure conditional clear routine invoked by the detached `__clipboard-clear` subcommand and tests:
/// returns `Ok(true)` if the clipboard matched `(salt, expected_digest)` and was cleared,
/// `Ok(false)` if the user copied something else in the meantime.
pub fn clear_if_digest_matches(
    backend: &mut dyn ClipboardBackend,
    salt: &[u8; 32],
    expected_digest: &[u8; 32],
) -> Result<bool, ClipboardError>;
```

#### Mandatory CLI subcommands (`bp <command>`)
- `bp unlock [--vault <PATH>] [--no-ipc] [--raw]` — tries desktop IPC (`basepass-ipc` X-Wing session + biometric/passphrase) unless `--no-ipc`; falls back to `BP_SESSION` / `BASEPASS_MASTER_PASSWORD` / `inquire` zero-echo masked prompt; prints session status cleanly.
- `bp lock [--vault <PATH>] [--no-ipc]` — locks desktop via IPC or clears local session.
- `bp status [--json]` — reports binary version, IPC protocol version, desktop IPC reachability, and vault lock state.
- `bp list [--vault <PATH>] [--type <login|note|card|identity|ssh|api|passkey>] [--folder <NAME_OR_ID>] [--tag <TAG>] [--favorites] [--trash] [--search <QUERY>] [--json]` — non-secret metadata only; never outputs passwords or keys.
- `bp get <ID_OR_TITLE> [--vault <PATH>] [--field <NAME>] [--reveal] [--totp] [--copy] [--clear-after <SECS>] [--json]` — masks secrets by default (`••••••••`); reveals only with `--reveal` or `--field <NAME>`; `--totp` evaluates live RFC 6238/Steam code; `--copy` uses concealed auto-clear clipboard.
- `bp add [--vault <PATH>] [--type <...>] [--title <TITLE>] [--username <USER>] [--password-stdin | --generate] [--uri <URI>] [--notes <NOTES>] [--folder <NAME_OR_ID>] [--tag <TAG>] [--favorite]` — interactive `inquire` prompts when flags omitted on TTY; `--generate` uses `basepass_core::generator`.
- `bp edit <ID_OR_TITLE> [--vault <PATH>] [--title <...>] [--username <...>] [--password-stdin | --generate] [--uri <...>] [--notes <...>] [--favorite <bool>] [--tag <...>]` — updates existing item preserving password history.
- `bp sends <create|list|revoke|cleanup>` — wraps `basepass_store::sends::SendService`; maps `StoreError::SendPlanRequired` (`E6012`) to `CliExitCode::PlanOrPolicyDenied` (`6`) with plain-language message.
- `bp requests <create|list|poll|submissions|import|revoke>` — wraps `basepass_store::requests::RequestService`; displays 32 KiB inline attachment limit note on `create`.
- `bp seats <grant|confirm|list|extend|revoke|proposals|merge|reject|audit>` (with `#[command(visible_alias = "agent")]` so existing `basepass agent ...` commands and tests stay 100% compatible!) — extends `grant` with optional `--seat-key <pbseatpk1_...>` (calling `BasePassAgentManager::grant_seat_for_key` for `basepass-mcp` pairing, closing Wave 2 Seam Mismatch #6).
- `bp browser <install|uninstall>` — preserves Wave 2 `src/browser.rs` and exposes `uninstall` wired to `basepass_native_host::manifest::uninstall_manifests`.
- `bp completions <bash|zsh|fish|powershell|elvish>` — via `clap_complete = "4.6.12"`.
- Hidden `bp __clipboard-clear` — reads `salt_hex digest_hex delay_secs` from stdin (never argv), sleeps `delay_secs`, calls `clear_if_digest_matches`.

---

### Seam W3-S3 — `basepass-app` Wave 3 Views Seam (Owner: `W3-VIEWS`, BP-27; Glue: Integrator)

The integrator wires these **exact** additions into `crates/basepass-app/src/{state.rs,worker.rs,views/mod.rs,views/sidebar.rs,views/workspace.rs}`:

```rust
// In crates/basepass-app/src/state.rs (Integrator glue):
// 1. Add two variants to `pub enum NavSection`:
//    NavSection::Sends     -> slug() = "sends",    label() = "Sends"
//    NavSection::Requests  -> slug() = "requests", label() = "Requests"
// 2. Add field on `ZeroizingVaultState`:
//    pub views: crate::views_state::ViewsState,
//    (ZeroizingVaultState::drop calls `self.views.clear_and_zeroize();`)
// 3. In `AppState::poll(now, tx)`:
//    calls `unlocked.views.poll_live_totp(now, tx)` (returns true ONLY when visible code/tick changed;
//    calls `tx.live_only()` when only the `Live<f32>` TOTP ring progress updated, keeping 0% idle CPU
//    when no TOTP item is selected!).
// 4. In `SCENES`: append `crate::views_state::VIEWS_SCENES` (Section 9.1).

// In crates/basepass-app/src/worker.rs (Integrator glue):
// 1. Add `WorkerCommand::Views(crate::views_state::ViewsCommand)`
// 2. Add `WorkerEvent::Views(crate::views_state::ViewsEvent)`
// 3. Forward `WorkerCommand::Views(cmd)` to `crate::views_worker::handle_views_command(...)`
```

#### Frozen types owned by `W3-VIEWS` (`crates/basepass-app/src/views_state.rs`)
```rust
use basepass_core::generator::{GeneratedSecret, GeneratorConfig};
use basepass_core::ids::{AttachmentId, ItemId};
use basepass_core::item::AttachmentMeta;
use basepass_core::strength::StrengthScore;
use basepass_crypto::secret::{SecretBytes, SecretString};
use basepass_store::requests::{
    CreateDataRequest, CreatedDataRequest, DataRequestRecord, RequestSubmissionRecord,
};
use basepass_store::sends::{CreateSendRequest, CreatedSend, SendRecord};
use rune::{Live, TextEdit, Tx};
use uuid::Uuid;

/// Zero-rebuild TOTP progress ring state (`Live<f32>`).
pub struct TotpLiveState {
    /// Progress fraction `0.0..=1.0` (`remaining / period`), mutated via `Live::set` + `Tx::live_only()`.
    pub progress: Live<f32>,
    /// Last displayed remaining seconds (`<= 5` triggers urgency danger tint + icon + label).
    pub remaining_secs: u32,
    pub period_secs: u32,
    pub show_qr_modal: bool,
}

/// Anchored Password / Passphrase / PIN generator popover state.
pub struct GeneratorPopoverState {
    pub open: bool,
    pub config: GeneratorConfig,
    pub preview: Option<GeneratedSecret>,
    pub preview_strength: Option<StrengthScore>,
}

/// Sealed `BlobRef` attachment panel state for the selected item.
pub struct AttachmentsViewState {
    pub loading: bool,
    pub preview_attachment_id: Option<AttachmentId>,
    pub preview_mime: Option<String>,
    /// Zeroized on drop/lock/item-switch; capped at 2 MiB for inline preview.
    pub preview_bytes: Option<SecretBytes>,
    pub error_message: Option<String>,
}

/// Sends list, creation modal, and `fast_qr` QR preview state.
pub struct SendsViewState {
    pub sends: Vec<SendRecord>,
    pub selected_send_id: Option<Uuid>,
    pub last_created: Option<CreatedSend>,
    pub qr_modal_open: bool,
    pub create_modal_open: bool,
    pub create_name_edit: TextEdit,
    pub create_text_edit: TextEdit,
    pub create_password_edit: TextEdit,
    pub create_max_opens: Option<u32>,
    pub create_expiry_hours: u64,
    pub plan_required_notice: Option<String>,
}

/// Requests list, creation modal, and sealed submission inbox state.
pub struct RequestsViewState {
    pub requests: Vec<DataRequestRecord>,
    pub selected_request_id: Option<Uuid>,
    pub submissions: Vec<RequestSubmissionRecord>,
    pub last_created: Option<CreatedDataRequest>,
    pub create_modal_open: bool,
    pub create_title_edit: TextEdit,
    pub create_message_edit: TextEdit,
    pub create_field_label_edit: TextEdit,
    pub polling: bool,
    pub error_message: Option<String>,
}

/// Aggregated Wave 3 feature-view state embedded inside `ZeroizingVaultState`.
pub struct ViewsState {
    pub totp: TotpLiveState,
    pub generator: GeneratorPopoverState,
    pub attachments: AttachmentsViewState,
    pub sends: SendsViewState,
    pub requests: RequestsViewState,
}

impl ViewsState {
    pub fn clear_and_zeroize(&mut self);
    pub fn poll_live_totp(&mut self, has_totp_selected: bool, now_unix_secs: u64, period_secs: u32, tx: &mut Tx) -> bool;
}

/// Off-UI-thread commands emitted by Wave 3 views.
pub enum ViewsCommand {
    UploadAttachment { item_id: ItemId, file_name: String, mime_type: Option<String>, bytes: SecretBytes },
    LoadAttachmentPreview { item_id: ItemId, attachment_id: AttachmentId, mime_type: Option<String> },
    DeleteAttachment { item_id: ItemId, attachment_id: AttachmentId },
    RefreshSends,
    CreateSend { request: Box<CreateSendRequest> },
    RevokeSend { send_id: Uuid },
    RefreshRequests,
    CreateRequest { request: Box<CreateDataRequest> },
    PollRequestSubmissions { request_id: Uuid },
    ImportSubmission { submission_id: Uuid, title: String },
    RevokeRequest { request_id: Uuid },
}

/// Off-UI-thread events delivered back to `AppState` for Wave 3 views.
pub enum ViewsEvent {
    AttachmentUploaded { item_id: ItemId, meta: AttachmentMeta },
    AttachmentPreviewLoaded { attachment_id: AttachmentId, mime_type: Option<String>, bytes: SecretBytes },
    AttachmentDeleted { item_id: ItemId, attachment_id: AttachmentId },
    SendsLoaded(Vec<SendRecord>),
    SendCreated(Box<CreatedSend>),
    SendRevoked { send_id: Uuid },
    SendPlanRequired { message: String },
    RequestsLoaded(Vec<DataRequestRecord>),
    RequestCreated(Box<CreatedDataRequest>),
    SubmissionsLoaded { request_id: Uuid, submissions: Vec<RequestSubmissionRecord> },
    SubmissionImported { submission_id: Uuid, item_id: ItemId },
    RequestRevoked { request_id: Uuid },
    Error { message: String },
}
```

#### Frozen view entrypoints (`W3-VIEWS`)
- `views::totp_well::view(unlocked: &ZeroizingVaultState, totp: &basepass_core::totp::TotpSecret, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` — uses `rune_kit_core::ProgressCircle::new(...)` + `Live<f32>` zero-rebuild ticks, `<5s` urgency icon+text+danger tint, `Tx::copy_secret`, optional QR modal via `basepass_core::qr::QrMatrix`.
- `views::generator::popover_trigger_and_overlay(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` — anchored frosted `Popover` (`rune_kit_core::Popover` or `El::anchored_fit` + `PopupBackdrop::frosted`), `zxcvbn` strength meter (icon + text label + bar), syntax-colored preview (`detail::build_password_spans`), mode switch (Password / Passphrase / PIN), Copy (`Tx::copy_secret`), and "Use in Field".
- `views::attachments::section_view(unlocked: &ZeroizingVaultState, attachments: &[AttachmentMeta], k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` — attachment cards with MIME/size badges, Preview/Delete/Add buttons, zero-disk preview modal.
- `views::sends::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `views::sends::inspector_view(...) -> El` — Send list, Create Send modal, Send card with vector `fast_qr` Rune `canvas`/`Shape` QR preview (zero raw hex colors), copy bearer URL (`Tx::copy_secret`), revoke, and `E6012` plan-required callout.
- `views::requests::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `views::requests::inspector_view(...) -> El` — Request list, Create Request modal, submission inbox, Poll / Unwrap / Save-to-Vault / Revoke actions.

---

### Seam W3-S4 — `basepass-app` Desktop Security, Tray, Shortcuts, Quick Access, IPC Server & Live CTAP Prompt (Owner: `W3-DESKTOP`, BP-28; Glue: Integrator)

The integrator wires these **exact** additions into `crates/basepass-app/src/{lib.rs,main.rs,state.rs,worker.rs,views/workspace.rs}`:

```rust
// In crates/basepass-app/src/state.rs (Integrator glue):
// 1. Add field on `AppState`:
//    pub desktop: crate::desktop_state::DesktopState,
// 2. Replace `trigger_passkey_unlock` stub with live dispatch:
//    if let Some(worker) = &self.worker {
//        locked.unlocking = true;
//        locked.error_message = None;
//        let _ = worker.send(WorkerCommand::UnlockPasskeyPrf);
//    } else { /* existing headless demo unlock */ }
// 3. In `AppState::poll(now, tx)`:
//    calls `self.poll_desktop(now, tx)` (delegating to `desktop::security::poll_auto_lock_and_clipboard`
//    and draining `desktop` tray/IPC/CTAP events without keeping 120 Hz awake).
// 4. In `SCENES`: append `crate::desktop_state::DESKTOP_SCENES` (Section 9.2).

// In crates/basepass-app/src/worker.rs (Integrator glue):
// 1. Add `WorkerCommand::UnlockPasskeyPrf` and `WorkerCommand::Desktop(crate::desktop_state::DesktopCommand)`
// 2. Add `WorkerEvent::Desktop(crate::desktop_state::DesktopEvent)`
// 3. Forward to `crate::desktop::{ctap_prompt, ipc_server}`.
```

#### Frozen types owned by `W3-DESKTOP` (`crates/basepass-app/src/desktop_state.rs`)
```rust
use std::time::Duration;
use basepass_ipc::PairingCode;
use rune::TextEdit;
use rune_headless::ShortcutRecorderState;
use uuid::Uuid;

/// Default auto-lock idle threshold (5 minutes).
pub const DEFAULT_AUTO_LOCK_IDLE_SECS: u64 = 300;

/// Default Quick Access global shortcut accelerator string (Rune `App::global_shortcut_named`).
pub const DEFAULT_QUICK_ACCESS_SHORTCUT: &str = "CmdOrCtrl+Shift+Space";
pub const QUICK_ACCESS_SHORTCUT_ID: &str = "io.basepass.quick-access";

/// Default global Lock Vault shortcut accelerator string.
pub const DEFAULT_LOCK_SHORTCUT: &str = "CmdOrCtrl+Shift+L";
pub const LOCK_SHORTCUT_ID: &str = "io.basepass.lock-vault";

/// Screen-capture protection capability reported honestly per OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProtectionSupport {
    /// macOS (`NSWindowSharingNone`) and Windows (`WDA_EXCLUDEFROMCAPTURE`).
    Supported,
    /// Linux X11/Wayland (no portable compositor-enforced capture exclusion).
    UnsupportedLinux,
}

/// Auto-lock & screen-capture configuration for the desktop app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopSecurityState {
    pub auto_lock_enabled: bool,
    pub auto_lock_idle_secs: u64,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub exclude_from_capture: bool,
    pub capture_support: CaptureProtectionSupport,
    pub settings_modal_open: bool,
    pub last_idle_poll_at: f64,
}

/// Active concealed clipboard countdown toast state (paired with `Tx::copy_secret`).
#[derive(Debug, Clone, PartialEq)]
pub struct ClipboardCountdownState {
    pub label: String,
    pub started_at: f64,
    pub expires_at: f64,
    pub total_secs: u64,
}

/// Shortcut configuration backed by Rune's `ShortcutRecorderState`.
#[derive(Debug, Clone)]
pub struct ShortcutConfigState {
    pub quick_access_accelerator: String,
    pub lock_accelerator: String,
    pub quick_access_recorder: ShortcutRecorderState,
    pub lock_recorder: ShortcutRecorderState,
}

/// Floating Quick Access overlay state (`"quick-access/overlay"`).
pub struct QuickAccessState {
    pub open: bool,
    pub query_edit: TextEdit,
    pub selected_index: usize,
    pub matched_indices: Vec<usize>,
}

/// Pending local IPC pairing or secret-access approval request from CLI / browser / MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcApprovalPrompt {
    pub request_id: Uuid,
    pub client_label: String,
    pub action_summary: String,
    pub sas_code: Option<String>, // 6-digit SAS code during X-Wing pairing
}

/// Active FIDO2 CTAP2 hardware security key prompt displayed on the lock screen during
/// live `trigger_passkey_unlock` (`privatebase_native::ctap::CtapUserInteraction`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtapPromptKind {
    /// Waiting for physical touch on the USB/NFC security key.
    TouchKey { rp_id: String },
    /// Security key requires FIDO2 client PIN (`retries_left` from `get_pin_retries`).
    EnterPin { rp_id: String, retries_left: Option<u32> },
    /// Multiple discoverable accounts found on key; user picks one index.
    ChooseAccount { rp_id: String, accounts: Vec<String> },
}

pub struct CtapPromptState {
    pub prompt_id: Uuid,
    pub kind: CtapPromptKind,
    pub pin_edit: TextEdit, // TextEdit::new("").secure(); wiped on drop/close
    pub selected_account_index: usize,
}

/// Aggregated desktop shell, security, tray, shortcut, Quick Access, IPC, and CTAP state on `AppState`.
pub struct DesktopState {
    pub security: DesktopSecurityState,
    pub clipboard_countdown: Option<ClipboardCountdownState>,
    pub shortcuts: ShortcutConfigState,
    pub quick_access: QuickAccessState,
    pub pending_ipc_approval: Option<IpcApprovalPrompt>,
    pub ctap_prompt: Option<CtapPromptState>,
    pub tray_host_shown: Option<bool>,
    pub ipc_listening: bool,
}

/// Off-UI-thread desktop commands (IPC approvals & CTAP user interaction replies).
pub enum DesktopCommand {
    StartIpcServer,
    StopIpcServer,
    RespondIpcApproval { request_id: Uuid, approved: bool },
    SubmitCtapPin { prompt_id: Uuid, pin: Option<basepass_crypto::SecretString> },
    SelectCtapAccount { prompt_id: Uuid, index: Option<usize> },
    CancelCtapPrompt { prompt_id: Uuid },
}

/// Events emitted by the IPC server, tray, or CTAP worker to the UI thread.
pub enum DesktopEvent {
    IpcServerStatus { listening: bool, detail: Option<String> },
    IpcApprovalRequested(IpcApprovalPrompt),
    IpcApprovalCleared { request_id: Uuid },
    CtapPromptUpdated(Option<CtapPromptState>),
    TrayHostChanged { shown: bool },
    TrayAction(TrayActionKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayActionKind {
    ShowWindow,
    OpenQuickAccess,
    LockVault,
    Quit,
}
```

#### Verified Rune `9f5126a` APIs for `W3-DESKTOP` (do NOT guess alternatives)
- **Clipboard:** `tx.copy_secret(text, Duration::from_secs(secs))` and `tx.clear_secret_clipboard()`.
- **Capture protection:** `App::exclude_from_capture(true)` (macOS `NSWindowSharingNone`, Windows `WDA_EXCLUDEFROMCAPTURE`; Linux reports `CaptureProtectionSupport::UnsupportedLinux` honestly in UI).
- **Power & idle auto-lock:** `App::on_power(handle_power_event)` (`PowerEvent::{WillSleep, ScreenLocked, SessionInactive}`) and `rune::system_idle_time() -> Option<Duration>` (poll at most once every 5 seconds via `tx.wake_after(Duration::from_secs(5))` while unlocked; NEVER return `true` every frame!).
- **Tray:** `rune::Tray::new(TraySpec::new("io.basepass.app", "BasePass", icon).tooltip("BasePass").menu(items), move |ev: TrayEvent| ...)` — check `tray.host_shown()` (`Option<bool>`) on Linux so closing the window never strands the user when no StatusNotifierItem host is running (`App::keep_running()` only when tray host is shown).
- **Global shortcuts & recorder:** `App::global_shortcut_named(accelerator, id, description, handler)` and `rune_kit_core::ShortcutRecorder::new(key, &state, ...)` (enabled via `rune-kit-core` feature `extra-widgets`, already enabled in `crates/basepass-app/Cargo.toml`).
- **Native menu bar & window chrome:** `App::menu_item(MenuItem<AppState>)` and `App::chrome(Chrome::...)` (respecting Linux SSD vs CSD).
- **Live FIDO2 CTAP prompt (`ctap_prompt.rs`):** Implements `privatebase_native::ctap::CtapUserInteraction` (`request_pin(&self, rp_id, retries_left) -> Option<Zeroizing<String>>`, `prompt_touch(&self, rp_id)`, `choose_account(&self, rp_id, accounts: &[CtapAccount]) -> Option<usize>`) behind `#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]`, plus a clean `CtapPromptBridge` testable on ALL OSes (including headless tests) without hardware USB keys! On platforms/builds without `fido2`, `UnlockPasskeyPrf` falls back gracefully with a clear `UnlockRejected` message instructing the user to use biometrics or master password (never panics, never deadlocks).

---

### Seam W3-S5 — `basepass-wasm` Browser Extension & Web Viewer Core (Owner: `W3-WASM`, BP-36)

Crate: `crates/basepass-wasm` (`#![forbid(unsafe_code)]`, `crate-type = ["cdylib", "rlib"]`, 100% Rune-free).
Must compile cleanly on BOTH native (`cargo test -p basepass-wasm`) AND `wasm32-unknown-unknown` (`cargo check -p basepass-wasm --target wasm32-unknown-unknown`), gating `#[wasm_bindgen]` attributes via `#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]` (or `#[cfg(target_arch = "wasm32")]` JS glue module) so native unit tests exercise 100% of the logic directly!

#### Cargo feature architecture (`crates/basepass-wasm/Cargo.toml`)
- **Default features (lean `< 1.5 MiB` gzipped target):** `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-watchtower (default-features = false)`, `link-core`, `serde`, `serde_json`, `base64`, `hex`, `uuid`, `zeroize`, plus `wasm-bindgen = "=0.2.130"`, `wasm-bindgen-futures = "0.4.80"`, `js-sys = "0.3.107"`, `serde-wasm-bindgen = "0.6.5"`, `getrandom = { workspace = true, features = ["wasm_js"] }` on `wasm32`.
- **Optional feature `standalone-sync`:** Enables `dep:privatebase-wasm` for browser Standalone Mode IndexedDB/OPFS direct sync + WebAuthn PRF unlock (`BrowserKeyProvider`, `PasskeyPrfKeyProvider`, `verify_m22_passkey_prf`). Keeping it opt-in guarantees default `wasm32` builds stay tiny for Paired Mode extensions and Send/Request web viewers while providing the real `privatebase-wasm` bridge when enabled.

#### Frozen exported capabilities (`crates/basepass-wasm/src/`)
1. **Core diagnostics (`lib.rs` — preserve Wave 1 exports verbatim):**
   - `pub fn basepass_wasm_version() -> String`
   - `pub fn digest_for_context(context: &str, data: &[u8]) -> Vec<u8>`
   - `pub fn supported_item_kind_count() -> usize`
2. **URI & RP ID matching (`src/uri.rs`):**
   - `match_uri(stored_uri: &str, target_uri: &str, mode: &str) -> Result<bool, String>`
   - `registrable_domain(host: &str) -> Option<String>`
   - `is_valid_rp_id(rp_id: &str, origin: &str) -> bool`
3. **TOTP, Generator, Strength & Offline Watchtower (`src/tools.rs`):**
   - `totp_code_from_uri(otpauth_uri: &str, unix_secs: u64) -> Result<String, String>` (returns JSON `{"code": "...", "remaining_secs": u32, "period": u32}`; zeroizes intermediate secrets)
   - `generate_secret_json(config_json: &str) -> Result<String, String>`
   - `estimate_strength_json(password: &str, user_inputs_json: &str) -> Result<String, String>`
   - `audit_items_offline_json(items_json: &str, now_ms: u64) -> Result<String, String>` (uses `basepass-watchtower` offline engine, zero network)
4. **Per-Item AEAD & Post-Quantum Crypto (`src/crypto.rs`):**
   - `seal_item_payload(item_key_b64: &str, vault_id: &str, item_id: &str, item_type: u8, rev: u64, plaintext: &[u8]) -> Result<String, String>`
   - `open_item_payload(item_key_b64: &str, vault_id: &str, item_id: &str, item_type: u8, rev: u64, sealed_json: &str) -> Result<Vec<u8>, String>`
   - `wrap_for_recipient_xwing(recipient_pk_b64: &str, plaintext: &[u8], aad: &[u8]) -> Result<String, String>`
   - `verify_hybrid_signature(verifying_key_json: &str, message: &[u8], signature_json: &str) -> Result<bool, String>`
5. **Stored WebAuthn Passkey Authenticator (`src/passkey.rs`):**
   - `passkey_make_credential_json(stored_passkeys_json: &str, request_json: &str, origin: &str, now_ms: u64) -> Result<String, String>` (enables `ML-DSA-65 (-49)` / `ML-DSA-44 (-48)` + classical fallback via `basepass_core::passkey::PasskeyAuthenticator`)
   - `passkey_get_assertion_json(stored_passkeys_json: &str, request_json: &str, origin: &str, now_ms: u64) -> Result<String, String>`
6. **Extension Paired Mode X-Wing IPC Client (`src/ipc_client.rs`):**
   - Stateful `WasmIpcClient` wrapping `basepass_ipc::{ClientPairing, ClientHandshake, Session}` so the MV3 browser extension service worker conducts X-Wing pairing and XChaCha20-Poly1305 RPC framing over WebExtension Native Messaging without touching raw crypto in TypeScript!
7. **Private Base-Served Send & Request Web Viewer Core (`src/viewer.rs`):**
   - Built directly on `link_core` (`LinkFragmentV1`, `CollectManifestV1`, `CollectSubmissionV1`, `seal_collect_submission`, `LinkError`):
     - `parse_link_fragment_json(fragment: &str) -> Result<String, String>` (identifies Send vs Request via `LINK_FLAG_COLLECT`, extracts hints, password-required flag, expiry)
     - `open_send_bundle_json(fragment: &str, manifest_bytes: &[u8], rows_bytes: &[u8], password: Option<String>) -> Result<String, String>` (verifies ML-DSA-65/Ed25519 signature + decrypts Send payload document for `send.basepass.app`)
     - `inspect_request_manifest_json(fragment: &str, manifest_bytes: &[u8]) -> Result<String, String>` (verifies `CollectManifestV1` signature and returns prompt field definitions + `MAX_SUBMISSION_BYTES = 32_764`)
     - `seal_request_submission_json(manifest_bytes: &[u8], answers_json: &str, now_unix_secs: u64) -> Result<Vec<u8>, String>` (seals responder submission to ephemeral X-Wing `pk_req` inside `CollectManifestV1`; zero plaintext on wire).

---

### Seam W3-S6 — `basepass-mcp` Built-in MCP Server on `rmcp =3.17.0` (Owner: `W3-MCP`, BP-49)

Crate: `crates/basepass-mcp` (`#![forbid(unsafe_code)]`, 100% Rune-free).
Add `[lib] name = "basepass_mcp" path = "src/lib.rs"` alongside `[[bin]] name = "basepass-mcp" path = "src/main.rs"` so integration tests in `crates/basepass-mcp/tests/` can test the full MCP server in-process!

#### Verified `rmcp = "=3.17.0"` & `agent-seat` APIs (verified in `privatebase@e8e67b90/crates/agent-seat/src/mcp/server.rs`)
- Trait: `rmcp::ServerHandler`
  - `fn get_info(&self) -> rmcp::model::ServerConfig` (NOT `ServerInfo`!)
  - `async fn list_tools(&self, request: Option<rmcp::model::PaginatedRequestParams>, context: rmcp::service::RequestContext<rmcp::service::RoleServer>) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData>`
  - `fn get_tool(&self, name: &str) -> Option<rmcp::model::Tool>`
  - `async fn call_tool(&self, request: rmcp::model::CallToolRequestParams, context: rmcp::service::RequestContext<rmcp::service::RoleServer>) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData>` (NOT `CallToolResult`!)
- Transports (reusing `agent_seat::mcp` + `rmcp =3.17.0`):
  - Stdio: `handler.serve_with_ct(rmcp::transport::stdio(), cancel).await` (or `serve_io` over `tokio::io::duplex` in tests!)
  - Loopback Streamable HTTP: `agent_seat::mcp::{ensure_loopback_bind, HttpAuthPolicy, SeatTokenVerifier, SeatHttpConfig, mcp_http_auth_middleware}` + `rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager}` + `axum::Router`! **NEVER allow non-loopback bind (`allow_non_loopback` MUST stay `false`).**

#### Frozen BasePass MCP Server Constants & Tool Surface (`crates/basepass-mcp/src/`)
```rust
/// Canonical MCP serverInfo.name for BasePass MCP server.
pub const BASEPASS_MCP_SERVER_NAME: &str = "basepass-mcp";

/// Frozen BasePass MCP tool names (layered alongside `agent_seat::mcp` seat tools).
pub const TOOL_BASEPASS_SEAT_STATUS: &str = "basepass_seat_status";
pub const TOOL_BASEPASS_LIST_SCOPED_ITEMS: &str = "basepass_list_scoped_items";
pub const TOOL_BASEPASS_REQUEST_SECRET: &str = "basepass_request_secret";
pub const TOOL_BASEPASS_PROPOSE_ITEM_UPDATE: &str = "basepass_propose_item_update";
pub const TOOL_BASEPASS_AUDIT_SUMMARY: &str = "basepass_audit_summary";
```

#### Frozen Owner-Approval & Scoped-Disclosure Seam (`crates/basepass-mcp/src/approval.rs`)
```rust
use basepass_core::ids::ItemId;
use basepass_crypto::SecretString;
use serde::{Deserialize, Serialize};

/// Secret field an agent may request disclosure for within its active seat scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestedSecretField {
    Username,
    Password,
    Totp,
    ApiSecret,
    SshPublicKey,
    CustomField { label: String },
}

/// Metadata-only disclosure approval request presented to the vault owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDisclosureRequest {
    pub grant_id: String,
    pub seat_label: String,
    pub item_id: ItemId,
    pub item_title: String,
    pub field: RequestedSecretField,
    pub reason: String,
    pub is_cloud_model: bool,
    pub cloud_warning: Option<String>,
}

/// Owner decision returned by a [`SecretDisclosureApprover`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisclosureDecision {
    /// Approved for single scoped disclosure (with optional lease TTL in seconds).
    Approved { ttl_secs: u64 },
    /// Explicitly denied by the vault owner or policy.
    Denied { reason: String },
}

/// Trait abstracting owner approval for `basepass_request_secret`:
/// - Production desktop mode: `IpcOwnerApprover` routes over authenticated X-Wing `basepass-ipc`
///   to `basepass-app`'s `IpcApprovalPrompt` modal.
/// - Headless / test mode: `CallbackApprover` / `DenyAllApprover` (default fail-closed!).
#[async_trait::async_trait]
pub trait SecretDisclosureApprover: Send + Sync {
    async fn request_approval(
        &self,
        req: &SecretDisclosureRequest,
    ) -> Result<DisclosureDecision, McpError>;
}

/// Secret-free audit record emitted on every MCP tool call (both approved and denied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditEvent {
    pub occurred_at_ms: u64,
    pub grant_id: String,
    pub seat_label: String,
    pub tool_name: String,
    pub item_id: Option<ItemId>,
    pub field_kind: Option<String>,
    pub outcome: String, // "allowed" | "denied" | "out_of_scope" | "rate_limited" | "expired" | "revoked"
    pub reason: Option<String>,
}
```

#### Mandatory security invariants for `W3-MCP`
1. **Default fail-closed:** No active seat grant, expired grant, revoked grant, out-of-scope `item_id`, or missing owner approval MUST fail closed with structured MCP error (`McpStructuredError` / `is_error = true`) and zero secret bytes returned.
2. **Scope verification:** Every `basepass_list_scoped_items`, `basepass_request_secret`, and `basepass_propose_item_update` call MUST verify `SeatToolRouter::check_grant_active(&snapshot)` AND verify `item_id` belongs to the seat's granted scope (never exposing unscoped items, `vault_meta`, or raw `ItemKey`/`VaultItemKey`).
3. **Cloud model transparency:** If the seat grant is remote/hosted or uses a remote/unknown model, every approval request and tool response metadata carries `is_cloud_model: true` + `cloud_warning`.
4. **Tamper-evident audit trail:** Every disclosure request (approved OR denied) appends a secret-free `McpAuditEvent`, flushes Private Base signed read receipts (`BasePassAgentRuntime::flush_receipts`), and records `ActivityAction::AgentSeatRead` / `ActivityAction::AgentSeatProposal` when connected to a local vault.
5. **CLI modes on `basepass-mcp`:**
   - `basepass-mcp --seat-dir <PATH> --print-public-key` (creates or loads PQ seat identity and prints `pbseatpk1_...`)
   - `basepass-mcp --seat-dir <PATH> --claim <INVITE_URL>` (claims grant and prints 6-digit safety code for owner confirmation)
   - `basepass-mcp --seat-dir <PATH> --accept-welcome` (installs confirmed welcome bundle)
   - `basepass-mcp --seat-dir <PATH> --transport stdio` (serves `BasePassMcpHandler` over stdio)
   - `basepass-mcp --seat-dir <PATH> --transport http --bind 127.0.0.1:7460 --token-env BASEPASS_MCP_TOKEN` (loopback-only Streamable HTTP with `pbseat_...` bearer token verification via `SeatTokenVerifier` + `HttpAuthPolicy`; refuses non-loopback addresses and refuses raw secret tokens via insecure defaults).

---

### Seam W3-S7 — `W3-POLISH` Deliverables (SQ-321, `current_apple_keychain_sharing`, Deferred Refactors)

1. **Concrete `PrivateBaseVdShareLinkBackend` (SQ-321 @ `e8e67b90`):**
   - Files: `crates/basepass-store/src/sends/backend.rs`, `crates/basepass-store/src/sends/mod.rs`, `crates/basepass-store/tests/sendreq_sends.rs`.
   - Remove all `PENDING(SQ-321)` comments. Confirm zero references to `offline_shares_entitled`.
   - Verify `PrivateBaseVdShareLinkBackend` passes `LinkStoreConfig::VirtualDevice` (no client plan flag), maps `E6012` (`SHARE_OFFLINE_ENTITLEMENT_REQUIRED`, raised by `VdLinkStore` on VD `payment_required` / `storage_expired_and_deleted`) to `StoreError::SendPlanRequired`, and maps `E7817` (`LINK_STORE_FAILED`) to `StoreError::Link { code: 7817, .. }`.
   - Add direct test coverage in `sendreq_sends.rs` exercising `PrivateBaseVdShareLinkBackend::new(vault.privatebase())` against real `privatebase@e8e67b90` (`E7817` when no VD is attached, `map_vd_link_error(SyncEngineError::ShareOfflineEntitlementRequired(..))` -> `StoreError::SendPlanRequired`).
2. **`current_apple_keychain_sharing` FFI parity (`9b335402`):**
   - Files: `crates/basepass-platform/src/keychain/mod.rs`, `crates/basepass-ffi/src/keychain.rs`, `crates/basepass-ffi/src/lib.rs`, `crates/basepass-ffi/tests/ffi_facade.rs`.
   - Keep `crates/basepass-platform/src/keychain/mod.rs:50` calling `privatebase::apple_keychain_sharing()` (Rust symbol unchanged in `privatebase@e8e67b90`); update doc comment referencing `9b335402`.
   - Add `FfiAppleKeychainSharing` record and `#[uniffi::export] pub fn current_apple_keychain_sharing() -> Option<FfiAppleKeychainSharing>` in `crates/basepass-ffi/src/keychain.rs`, re-export in `lib.rs`, test in `tests/ffi_facade.rs`.
3. **`basepass-import` `zip_guard` & `util` extraction (deferred from `W2-INTEGRATION.md` / `W2-SEAM-REVIEW.md`):**
   - Create `crates/basepass-import/src/zip_guard.rs` (`pub(crate) mod zip_guard`) consolidating the hardened in-memory ZIP reader (`SafeZipContents`, `ZipLimits`, `MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_BYTES = 256 MiB`), keeping BOTH `bitwarden/zip.rs`'s `entry.is_symlink()` skip AND `onepassword/zip_guard.rs`'s streaming `Read::take(max + 1)` decompression cap + `Zeroize` on error. Delete `crates/basepass-import/src/onepassword/zip_guard.rs` and migrate `bitwarden/zip.rs`, `onepassword/mod.rs`, and `proton/mod.rs` to `crate::zip_guard`.
   - Create `crates/basepass-import/src/util.rs` (`pub(crate) mod util`) consolidating the duplicated helpers identified in `W2-SEAM-REVIEW.md`: `strip_utf8_bom`, `derive_item_id`, `parse_totp`, `decode_base64_flexible`, `infer_mime_type`, `parse_ssh_key_type`, `parse_card_expiry`, and `parse_iso8601_ms` (keeping `bitwarden/json.rs`'s battle-tested TOTP/Base64/SSH parsers as canonical). Migrate all format modules (`bitwarden/*`, `csv_generic`, `keepass`, `onepassword`, `proton`, `dashlane`, `browser_csv`, `cxf`) to call `crate::util::*` without changing any public API or breaking any existing test.
4. **`basepass-store` helper deduplication & `pub mod shared` wiring:**
   - Create `crates/basepass-store/src/util.rs` (`pub(crate) mod util`) hosting canonical `new_uuid_v7`, `u64_to_i64`, `i64_to_u64`, `u64_to_i64_clamped`, `system_now_ms`, and `local_device_id_string`.
   - Update `crates/basepass-store/src/vault.rs`, `sends/mod.rs`, and `requests/mod.rs` to use `crate::util::*` and `vault.ensure_unlocked()?` (removing duplicated `generate_uuid_v7`, `to_sql_i64`, `local_device_id_string`, and redundant inline lock checks).
   - Update `crates/basepass-store/src/lib.rs` to declare `pub mod shared;` and `pub(crate) mod util;` and re-export Seam W3-S1's root symbols (`SharedVaultManager`, `VaultRole`, `VaultGroup`, `VaultGroupLockReport`, `SharedVaultSummary`, `SharedMemberInfo`, `EvictionRotationReport`, `TenantAnchorOptions`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`).
   - Audit `crates/basepass-store/Cargo.toml` for unused direct dependencies and list any removals in `lane-reports/W3-POLISH.md` for the integrator.
5. **`basepass-native-host` Windows uninstall & `icacls` fixes:**
   - `crates/basepass-native-host/src/manifest.rs`:
     - Add `#[cfg(windows)] pub fn unregister_windows_hkcu_key(browser: BrowserTarget) -> io::Result<()>` invoking `reg.exe delete HKCU\<key> /f` (ignoring missing-key exit cleanly without failing uninstall).
     - Call `unregister_windows_hkcu_key(browser)` inside `uninstall_manifests` on `#[cfg(windows)]` when `override_root.is_none()`.
     - Add cross-platform `pub fn render_windows_uninstall_reg_script(targets: &[BrowserTarget]) -> String` emitting `[-HKEY_CURRENT_USER\<key>]` entries and test it in `tests/native_host_integration.rs`.
   - `crates/basepass-native-host/src/bridge.rs`:
     - Add pure, cross-platform testable `pub(crate) fn format_windows_acl_principal(domain: Option<&str>, username: Option<&str>) -> Option<String>` producing `"{domain}\\{username}"` when `USERDOMAIN` is non-empty (trimmed) and `"{username}"` otherwise (rejecting empty/whitespace usernames).
     - Update `#[cfg(windows)] fn apply_windows_user_only_acl(path: &Path) -> io::Result<()>` to use `USERDOMAIN` + `USERNAME` via `format_windows_acl_principal`, inspect `icacls.exe`'s `ExitStatus`, and return `Err(io::Error::other(...))` on failure (propagate with `?` in `write_file_atomic_0600`) instead of ignoring `let _ = ...`.
     - Add unit tests for `format_windows_acl_principal` (domain+user, empty domain, whitespace, missing user) that run on all OSes.

---

## 7. Acyclic Crate Dependency DAG (Wave 3 Additions)

- `basepass-store` -> adds `evidence-verify.workspace = true` (Rune-free)
- `basepass-cli` -> `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-platform`, `basepass-store`, `basepass-agent`, `basepass-native-host`, `privatebase`, `clap`, `clap_complete`, `inquire`, `owo-colors`, `dirs`, `arboard`, `tokio`, `serde`, `serde_json`, `hex`, `uuid`, `zeroize` (strictly Rune-free)
- `basepass-wasm` -> `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-watchtower (default-features = false)`, `link-core`, optional `privatebase-wasm` (`standalone-sync` feature), `wasm-bindgen`, `wasm-bindgen-futures`, `js-sys`, `serde-wasm-bindgen`, `serde`, `serde_json`, `base64`, `hex`, `uuid`, `zeroize`, `getrandom` (`wasm_js` on `wasm32`) (strictly Rune-free, `wasm32`-clean)
- `basepass-mcp` -> `agent-seat`, `basepass-agent`, `basepass-store`, `basepass-core`, `basepass-crypto`, `basepass-ipc`, `basepass-platform`, `privatebase`, `rmcp`, `axum`, `tokio`, `tokio-util`, `async-trait`, `clap`, `serde`, `serde_json`, `thiserror`, `uuid`, `zeroize` (strictly Rune-free)
- `basepass-app` -> existing deps + optional `fido2 = ["basepass-platform/fido2"]` feature (ONLY app crate using `rune` / `rune-kit-core`)
- `basepass-ffi` -> **unchanged dependency graph** (remains 100% free of `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `rmcp`, `basepass-agent`, `basepass-import`, `basepass-watchtower`).

---

## 8. Verified Third-Party Crate Versions

All versions below were verified in `~/.cargo/registry/src/index.crates.io-*`, `privatebase@e8e67b90/Cargo.toml`, or `docs.rs` (2026-12-30). Use these exact versions — never invent alternatives:

| Crate | Exact Version / Features | Verified Source | Consuming Lane(s) |
|---|---|---|---|
| `rmcp` | `=3.17.0`, `default-features = false, features = ["server", "transport-io", "transport-streamable-http-server"]` | Root `Cargo.toml` & registry cache | `W3-MCP` |
| `axum` | `0.8.9`, `default-features = false, features = ["http1", "tokio"]` | `privatebase@e8e67b90/Cargo.toml` | `W3-MCP` |
| `tokio-util` | `0.7.20`, `default-features = false` | `privatebase@e8e67b90/Cargo.toml` | `W3-MCP` |
| `async-trait` | `0.1.92` | `privatebase@e8e67b90/Cargo.toml` & cache | `W3-MCP`, `W3-SHARE` |
| `arboard` | `3.7.0`, `features = ["wayland-data-control"]` | Registry cache (`arboard-3.7.0`) | `W3-CLI` |
| `clap` | `4.6.10`, `features = ["derive"]` | Root `Cargo.toml` & cache | `W3-CLI`, `W3-MCP` |
| `clap_complete` | `4.6.12` | `docs.rs` (2026-12-30) | `W3-CLI` |
| `inquire` | `0.9.5` | `crates.io` / `docs.rs` (`0.9` series) | `W3-CLI` |
| `owo-colors` | `4.4.0` (cached; `4.4.2` latest on `docs.rs` — semver compatible) | Registry cache + `docs.rs` | `W3-CLI` |
| `dirs` | `7.0.0` | `privatebase@e8e67b90` & cache | `W3-CLI`, `W3-DESKTOP` |
| `wasm-bindgen` | `=0.2.130` | Root `Cargo.toml` & cache | `W3-WASM` |
| `wasm-bindgen-futures` | `0.4.80` | `privatebase@e8e67b90` & cache | `W3-WASM` |
| `js-sys` | `0.3.107` | `privatebase@e8e67b90` & cache | `W3-WASM` |
| `serde-wasm-bindgen` | `0.6.5` | `privatebase@e8e67b90` & cache | `W3-WASM` |
| `wasm-bindgen-test` | `0.3.80` (dev-dep, `cfg(target_arch = "wasm32")`) | `docs.rs` & cache (`wasm-bindgen-test-shared-0.2.130`) | `W3-WASM` |
| `hex` | `0.4.3` | `privatebase@e8e67b90` & `basepass-store` | `W3-SHARE`, `W3-CLI`, `W3-WASM`, `W3-MCP` |
| `tempfile` | `3.27.0` (dev-dep) | Workspace dev-deps | All lanes |

---

## 9. Named Headless Rune Scenes (Mandatory for `W3-VIEWS`, `W3-DESKTOP` & Integrator)

All 8 Wave 2 scenes remain untouched (`lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `workspace-10k`, `workspace-seats`, `workspace-audit`). Wave 3 adds **10 deterministic headless scenes** (zero filesystem, zero network, zero background threads, zero animating frames at rest, 0 layout overflows, `strict_keys(true)`):

### 9.1 `W3-VIEWS` Scenes (`pub const VIEWS_SCENES: &[SceneEntry]` in `crates/basepass-app/src/views_state.rs`)
1. **`views-totp`** — Unlocked dark workspace with a Login item containing an active TOTP secret selected, showing the Hero TOTP well (`ProgressCircle` + `Live<f32>` at rest, `<5s` urgency badge state also testable in unit tests).
2. **`views-generator`** — Unlocked dark workspace with the Password/Passphrase/PIN generator popover open, syntax-colored preview, and `zxcvbn` strength meter visible.
3. **`views-attachments`** — Unlocked dark workspace with an item carrying sealed `BlobRef` attachments and the attachment preview panel visible.
4. **`views-sends`** — Unlocked dark workspace navigated to `NavSection::Sends` showing active/expired/revoked Sends list and selected Send detail card.
5. **`views-sends-qr`** — Unlocked dark workspace navigated to `NavSection::Sends` with the vector `fast_qr` QR code modal open over a newly created Send.
6. **`views-requests`** — Unlocked dark workspace navigated to `NavSection::Requests` showing open/fulfilled Data Requests and the submission inbox inspector.

### 9.2 `W3-DESKTOP` Scenes (`pub const DESKTOP_SCENES: &[SceneEntry]` in `crates/basepass-app/src/desktop_state.rs`)
7. **`desktop-quick-access`** — Unlocked dark workspace with the floating Quick Access overlay open, populated with filtered search results and highlighted keyboard selection.
8. **`desktop-security`** — Unlocked dark workspace with the Desktop Security & Shortcuts modal open (auto-lock idle timer, capture-protection toggle + honest platform status, `ShortcutRecorder` bindings, and active concealed clipboard countdown toast).
9. **`desktop-ctap-prompt`** — Locked Faience Eclipse screen with the FIDO2 CTAP2 hardware security key prompt modal open (`CtapPromptKind::EnterPin` / touch instruction state).
10. **`desktop-ipc-approval`** — Unlocked dark workspace with an incoming X-Wing IPC pairing / secret-access approval dialog showing client label, requested action, and 6-digit SAS verification code.

Integrator verification command for every scene (all 18 scenes):
```bash
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo run -p basepass-app --features tooling -- \
  --scene <name> --tree /tmp/basepass-w3-<name>.json --snap /tmp/basepass-w3-<name>.png
```

---

## 10. Mandatory Lane Report Template (`lane-reports/W3-<LANE>.md`)

Every writer lane MUST finish by writing `lane-reports/W3-<LANE>.md` with these exact sections:

1. **Summary & Owned Files Written** (exact file paths created/modified/deleted)
2. **Public API Exposed & Frozen Seam Compliance** (confirming every signature in Section 6)
3. **Dependency Asks (for Integrator)** (exact crate names, versions, features, and target `Cargo.toml`s — especially any changes needed in root `Cargo.toml`, `crates/basepass-store/Cargo.toml`, or `crates/basepass-app/Cargo.toml`)
4. **Glue / Cross-File Requests (for Integrator)** (exact lines needed in integrator-owned files, if any)
5. **Crate APIs Verified vs Assumed** (listing which upstream `privatebase@e8e67b90`, `rune@9f5126a`, `rmcp@3.17.0`, and registry crate APIs were read from source)
6. **Tests Written** (unit/integration/headless test names and what invariants they assert)
7. **Post-Quantum** (mandatory: list all PQ/hybrid primitives used AND a "Still Classical" table listing every classical primitive touched and the external standard/hardware reason)
8. **Open Questions / Risks**

---

## 11. Integrator Gate (Mandatory Before Commit & Push)

All Cargo commands MUST use `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, run strictly **one build at a time** (never parallel cargo builds, never whole-workspace `--release`), and never wait on `/tmp/theuth-build.lock`.

1. **Re-pin check:** Pin all Private Base crates in root `Cargo.toml` to `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0` (or the newer upstream Counter-merge fix SHA if the root desk provides one). Never weaken or `#[ignore]` `basepass-store --test store_sync_history`.
2. **Glue wiring:** Wire `crates/basepass-app/src/{lib.rs,main.rs,state.rs,worker.rs,views/{mod,sidebar,workspace}.rs}`, `crates/basepass-app/Cargo.toml`, `crates/basepass-store/Cargo.toml`, and root `Cargo.toml` per Sections 5–8.
3. **Workspace check:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   ```
4. **Workspace tests:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test --workspace --no-fail-fast
   ```
   (Also run `cargo test -p basepass-watchtower --no-default-features`.)
5. **Clippy (zero warnings):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   ```
6. **Formatting:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
7. **WASM32 check:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown
   ```
8. **iOS FFI check:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios
   ```
   (Verify `cargo tree -p basepass-ffi` contains zero matches for `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `rmcp`, `basepass-agent`, `basepass-import`, `basepass-watchtower`.)
9. **Headless Rune scenes (all 18 scenes):** Run `basepass-app --features tooling -- --scene <name> --tree <json> --snap <png>` for all 8 Wave 2 scenes + all 10 Wave 3 scenes (Section 9). Verify exit code `0`, 0 duplicate-sibling-key warnings, 0 layout overflows, 0 animating frames at rest, and visually inspect the rendered PNGs.
10. **Android & `cargo-deny` (if installed):**
    - If Android NDK (`aarch64-linux-android-clang`) is installed: `cargo check -p basepass-ffi --target aarch64-linux-android`.
    - If `cargo-deny` is installed: `cargo deny check`.
    - If either tool is unavailable on Machine `333`, record it honestly in `lane-reports/W3-INTEGRATION.md`.
11. **Static hygiene audit:** Verify 0 `.unwrap()`/`.expect()` outside tests, 0 `todo!()`/`unimplemented!()`/`#[ignore]`, 0 `orchidb`, and verify `W3-INTEGRATION.md` includes a consolidated Post-Quantum inventory.
12. **Commit crate by crate and push `main`:** Commit workspace/lockfile + each crate cleanly in logical crate-by-crate commits (e.g., `chore(deps): pin privatebase e8e67b90`, `refactor(import,store,native-host,ffi): wave 3 polish`, `feat(store): shared vaults, RBAC, tenant hooks & evidence`, `feat(cli): bp CLI core and concealed clipboard`, `feat(wasm): browser crypto, passkeys, IPC and link viewers`, `feat(mcp): BasePass MCP server on rmcp and agent-seat`, `feat(app): TOTP, generator, attachments, Sends, Requests & desktop shell`, `docs(wave-3): add integration report`), then push `main`.

---

## 12. Unresolved Questions / Open Decisions

1. **Counter-merge upstream fix rev:** Will the root desk push the upstream `privatebase` fix for the `ColumnMergeRule::Counter` + `RelayedAuthorProof` bug before Wave 3 integration so `store_sync_history` turns green (`310+/310+`), or does Wave 3 ship on `e8e67b90` with that single upstream-blocked test still documented honestly?
2. **`basepass-wasm` `standalone-sync` default vs opt-in:** This contract places `privatebase-wasm` behind the opt-in `standalone-sync` feature so default `basepass-wasm` (MV3 Paired Mode + Send/Request viewers) stays well under the `<1.5 MiB` gzipped budget. Confirm whether the browser extension lane in Wave 4 wants `standalone-sync` compiled as a separate bundle or merged into the default build.
3. **`bp` CLI `BP_SESSION` persistence vs OS keyring:** In `--no-ipc` / headless SSH mode, confirm whether `bp unlock` should export an ephemeral `BP_SESSION` token (like `op signin --raw`) or persist a short-lived local session file (`0600`) under `$XDG_RUNTIME_DIR` / temp dir with automatic TTL expiry.
4. **`basepass-app` `fido2` feature default on Linux/macOS:** `basepass-platform/fido2` depends on `ctap-hid-fido2` (which requires `libudev` headers on Linux). Confirm whether `basepass-app` should keep `fido2` opt-in on Linux and enabled by default on macOS, or opt-in on all desktop platforms until packaging sets up `libudev` in CI.
5. **MCP `basepass_request_secret` default approval policy when desktop GUI is not running:** This contract defaults `basepass-mcp` to **fail-closed** (`DenyAllApprover`) when `basepass-app`'s IPC server is unreachable, requiring explicit desktop approval (or a test-only `CallbackApprover`). Confirm whether an opt-in `--auto-approve-scoped-readonly` flag is desired for unattended CI seats or should remain forbidden.
