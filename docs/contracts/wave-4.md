<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# BasePass Wave 4 Contract

Status: **frozen for wave 4 (2026-12-30)**.
Base commit: `a2a78da` on `main` of `https://github.com/BaseDatum/basepass` (Wave 3 integrated and verified; 420/420 tests passing, including `basepass-store --test store_sync_history` on `privatebase@7cb9c50d`, and 18/18 headless Rune scenes verified).
Board tasks covered: **T17** (`W4-CLI`), **T18** (`W4-SSH`), **T22** (`W4-APP-VIEWS`), **T23** (`W4-APP-RESPONSIVE`), **T31** (`W4-EXTENSION`), **T39** + **T40** (`W4-STORE-SEC`), plus Wave 3 deferred hardening **S1**, **S3**, **S6** (`W4-HARDEN`).
Explicitly out of scope: distribution, code signing, notarization, and store submission (**T28**, **T37**, **T38**).

---

## 1. How Wave 4 Works (Swarm Rules)

1. **Seven writer lanes** write code simultaneously in `/Users/sky/Develop/skymoore/basepass`. **Writers never compile, never run `cargo`, `rustc`, tests, `npm`/`pnpm`/`bun` builds, or any mutating `git` command** (no `add`, `commit`, `stash`, `checkout`, `reset`, `push`).
2. **Read-only upstream checkout:** `/Users/sky/Develop/BaseDatum/privatebase` is strictly **READ-ONLY**. Never modify files or run `cargo` there. Inspect files at the pinned revision via `git -C /Users/sky/Develop/BaseDatum/privatebase show 7cb9c50d:<path>`.
3. **Disjoint file ownership:** Each lane writes **only** the files and directories listed in Section 5. If a lane needs a change outside its owned paths (including root `Cargo.toml`, `Cargo.lock`, or glue files owned by the integrator), it records the exact request in its lane report.
4. **Lane reports:** Every lane finishes by writing `lane-reports/W4-<LANE>.md` using the mandatory template in Section 10 (including **Dependency Asks** and **Post-Quantum** sections).
5. **Root `Cargo.toml` and `Cargo.lock` belong exclusively to the integrator.** Lanes that own a crate's `Cargo.toml` may reference existing workspace deps (`<crate>.workspace = true`), newly added workspace deps (`basepass-import.workspace = true`, `basepass-ssh.workspace = true` — listed in Dependency Asks for the integrator), or exact verified versions from Section 8; lanes that do not own their crate's `Cargo.toml` list every dependency ask in their lane report.
6. **Single integrator:** Wires root `Cargo.toml` (keeping all 11 Private Base crates pinned to `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`, adding `basepass-import` and `basepass-ssh` to `[workspace.dependencies]`), wires the frozen `basepass-app` / `basepass-platform` glue, runs the full Integrator Gate (Section 11), commits **crate by crate**, and pushes `main`.

---

## 2. Global Rules (Binding on Every Lane)

Every owner rule below is binding on every writer lane and the integrator without exception:

1. **Post-quantum wherever possible; never downgrade a PQ or hybrid primitive:** Every protocol controlled by BasePass (local IPC, shared vaults, Emergency Access guardian envelopes & signatures, Travel Mode audit manifests, Watchtower TLS, website passkeys when RP supports ML-DSA) MUST use hybrid post-quantum primitives (Section 3). Never replace X-Wing with bare X25519 or ML-DSA-65 + Ed25519 with bare Ed25519.
2. **Zero server component:** BasePass is 100% client-side over Private Base client SDK crates. Never add a backend server, custom relay, hosted API, control-plane admin call, secret key, or server deployment. `basepass-mcp` remains local `stdio` / loopback HTTP only; `basepass-ssh` is strictly a local Unix socket / Windows named pipe OpenSSH agent.
3. **Every platform (Linux, macOS, Windows, iOS, Android, plus `wasm32`):** Gate every OS-specific API and dependency behind `#[cfg(...)]` and `[target.'cfg(...)'.dependencies]`. Mobile FFI (`basepass-ffi`) MUST pull **zero** desktop crates (`rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`).
4. **Memory safety (`forbid(unsafe_code)` except explicitly allowed FFI):**
   - `#![forbid(unsafe_code)]` is mandatory on all pure-Rust crates: `basepass-core`, `basepass-crypto`, `basepass-store`, `basepass-ipc`, `basepass-theme`, `basepass-agent`, `basepass-mcp`, `basepass-app`, `basepass-cli`, `basepass-native-host`, `basepass-wasm`, `basepass-import`, `basepass-watchtower`, and new **`basepass-ssh`**.
   - Only OS/FFI boundary crates (`basepass-platform`, `basepass-ffi`, `basepass-win-plugin`) may use `#![deny(unsafe_code)]` with locally scoped `#[allow(unsafe_code)]` and `// SAFETY:` comments (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`).
5. **No panics, no silent stubs:** Rust `edition = "2024"`, `resolver = "3"`, `rust-version = "1.94"`. Zero `.unwrap()` or `.expect()` outside `#[cfg(test)]`. Zero `todo!()`, `unimplemented!()`, or fake crypto/storage/auth stubs.
6. **Reuse libraries and never hand-roll crypto:** Reuse `basepass-crypto`, `basepass-core`, `basepass-store`, `basepass-ipc`, `basepass-platform`, `basepass-import`, `basepass-watchtower`, `basepass-agent`, Private Base crates, and verified third-party crates in Section 8 (`ssh-agent-lib`, `ssh-key`, `passkey-authenticator`, etc.). Never hand-roll ciphers, KDFs, MACs, Shamir GF(256) math, CBOR/COSE/WebAuthn encoders, or SSH wire/signature encoders.
7. **Agent seats always need explicit owner approval:** `basepass-mcp` and `desktop/ipc_server.rs` remain fail-closed (`IpcRequest::ApproveAgentDisclosure` with cloud-model warning banner, single-field extraction, `DenyAllApprover` when desktop IPC is unreachable). There is no auto-approve flag.
8. **Bitwarden import keeps working:** All five Bitwarden import formats (unencrypted JSON, password-protected encrypted JSON PBKDF2/Argon2id, account-restricted JSON detection, personal/org CSV, attachments ZIP) and all `basepass-import` tests MUST continue passing with zero regressions, and MUST be wired cleanly into `bp import` (`W4-CLI`) and the Import/Export UI (`W4-APP-VIEWS`).
9. **Never weaken or ignore tests:** Zero `#[ignore]` committed, zero assertions removed or relaxed across all 420 existing tests (including `store_schema.rs`, `store_sync_history.rs`, `app_headless.rs`, `views_headless.rs`, `desktop_headless.rs`, `cli_core.rs`, `mcp_server.rs`, `native_host_integration.rs`).
10. **Secret hygiene:** All secret material lives in `basepass_crypto::secret::{SecretString, SecretBytes, SecretBox}` or `zeroize::Zeroizing<T>` with redacted `Debug`/`Display`. Never log secrets, never pass plaintext secrets on subprocess argv (`ps`-visible), never write decrypted vault exports to disk without explicit user-invoked `bp export` / UI export (`0600` on Unix), and never cache secrets in browser extension content scripts.
11. **Isolate Rune:** `rune`, `rune-kit-core`, and `rune-headless` remain strictly confined to `crates/basepass-app` and `crates/basepass-theme`. Every other crate (including new `crates/basepass-ssh`) MUST remain 100% Rune-free.
12. **Brand palette & license header:** Start every new `.rs`, `.ts`, `.mjs`, `.css`, `.swift` file with:
    ```text
    SPDX-FileCopyrightText: 2026 BaseDatum
    SPDX-License-Identifier: Apache-2.0 OR MIT
    ```
    Never write `orchidb` anywhere (the platform is **Private Base**). In Rune UI code, use only canonical tokens from `basepass-theme` (Faience turquoise `#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`), zero raw hex literals, zero Carnelian accents, zero Unicode UI emojis (use `basepass_theme::icons`), and pair every status indicator with icon + text (WCAG 1.4.1). In the browser extension (`W4-EXTENSION`), import `extension/tokens/basepass.css` CSS variables directly (do not edit `extension/tokens/basepass.css`, which is generated by `xtask`).
13. **Mandatory `rune` skill for Rune UI lanes (`W4-APP-VIEWS`, `W4-APP-RESPONSIVE`, and `W4-HARDEN`):** Before writing any code in `crates/basepass-app/src/`, these lanes MUST read `/Users/sky/Develop/skymoore/basepass/.agents/skills/rune/SKILL.md` and verify every `rune` / `rune-kit-core` API against the pinned Rune checkout (`anomalyco/rune` `rev = "9f5126a8ce8e92dda7b061b36487900e30b3219a"` at `~/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/docs/{api-index,kit-api-index}.md`):
    - Layout/centering: `.items_center()` vs `.justify_center()` axis flip between `row()` and `col()`, `.min_h(0.0)` on every intermediate flex column between a bounded ancestor and `.scroll(..)`, `.truncate().grow(1.0).min_w(0.0)` on flexible row text, `.max_w_full()` on `.self_start()`/`.w_fit()` children, `.window_drag()` only on empty spacers.
    - Modals & overlays: push all overlays into `layer: &mut Vec<El>` passed to `rune_kit_core::root(body, layer)`; set `.content_key(...)`, `.body_padded(true)`, `.body_scrollable(true)`, and `.fit()` (avoiding fixed-height vertical clipping) on every `Dialog`.
    - Key routing & zero-idle-CPU: `.press_on_return(true)` on buttons, `.return_inserts_newline(true)` on multi-line `TextArea`, `Tx::copy_secret` for all copied secrets, zero file/SQLite/crypto/network I/O in `view()` or `poll()`, return `false` from `poll()` at rest, zero hover-state booleans in state (use `.hover_fill(..)`/`.press_fill(..)`), scoped `.key(..)` everywhere under `App::strict_keys(true)`.

### 2.1 Decided Wave 3 Rulings (Binding in Wave 4)

The five open questions from Wave 3 are formally decided and binding across Wave 4 (the owner may override later):

1. **Counter-merge (`store_sync_history`):** Resolved upstream in `BaseDatum/privatebase@7cb9c50df873b018cdfe46c2f99a5d2838f62b18`; `cargo test -p basepass-store --test store_sync_history` passes (`1/1`) and remains a mandatory regression gate.
2. **`basepass-wasm` `standalone-sync`:** Ships as a separate opt-in bundle (`--features standalone-sync`). The default browser extension bundle (`W4-EXTENSION`) stays **Paired Mode only** (default `basepass-wasm` features, strictly under the `< 1.5 MiB` gzipped budget).
3. **`bp` in `--no-ipc` mode:** Exports an ephemeral `BP_SESSION` environment token (like `op signin --raw`). Nothing is persisted to disk for vault sessions (only X-Wing local IPC pairing credentials use `PairedCredentialFile` when pairing with desktop).
4. **`fido2` feature defaults:** Opt-in on **Linux** (links `libudev` via `ctap-hid-fido2`) and **ON by default on macOS and Windows** (`crates/basepass-app/Cargo.toml` and `crates/basepass-platform/Cargo.toml` enable `fido2` under `[target.'cfg(any(target_os = "macos", target_os = "windows"))'.dependencies]` while keeping `[features] fido2 = [...]` opt-in on Linux; `basepass-ffi` never enables `fido2`).
5. **MCP fail-closed policy:** `basepass-mcp` stays strictly fail-closed (`DenyAllApprover`) when `basepass-app`'s local IPC server is unreachable. There is **no** auto-approve flag.

---

## 3. Post-Quantum Mandate (Binding on Every Lane)

BasePass is post-quantum wherever it controls the protocol. Reuse `basepass-crypto`, `basepass-ipc`, and Private Base's `sealed-envelope` primitives; add no new PQ crates and roll no custom crypto.

- **Key exchange & recipient wrapping** (local IPC pairing & forward-secret sessions, persistent desktop IPC server identity `S1`, shared vault key wrapping, **T40 Emergency Access guardian envelopes**): **X-Wing (`X25519 + ML-KEM-768`)** via `basepass_crypto::recipient` (`RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`, `wrap_for_recipient`, `unwrap_from_recipient`) or `basepass-ipc` (`KEM_ALG_XWING_V1 = 0x01`, `XWingKeypair`). **Never bare X25519.**
- **BasePass-authored signatures** (**T40 Emergency Access** guardian grant manifests, recovery requests, owner rejections/revocations, and envelope attestations; **T39 Travel Mode** purge/restore manifests; shared vault key rotations; agent audit receipts): **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures via `basepass_crypto::signature` (`SignatureAlgorithm::MlDsa65Ed25519 = 0x01`, `sign_tagged`, `verify_tagged`). **Never Ed25519 alone.**
- **Symmetric / hashing / KDF (Grover-safe 256-bit):** `XChaCha20-Poly1305` (including `S1` `desktop-ipc-store.enc` sealing under OS keystore key), `AES-256-GCM-SIV` (inside Private Base), `BLAKE3` (with `zeroize`), `Argon2id` (64 MiB desktop / 19 MiB mobile).
- **Website passkeys (`S6` `PasskeyCreate`/`PasskeyGet`, `T22` Passkeys UI, `T31` extension):** Keep `basepass-core`'s default `pq-passkeys` feature active (`ML_DSA_65 (-49)` and `ML_DSA_44 (-48)` preferred when advertised by the Relying Party; classical fallback only when the RP does not offer ML-DSA).
- **Watchtower HIBP TLS (`T17` `bp health --hibp`, `T22` Watchtower UI):** Reuses `basepass-watchtower::hibp::HibpClient` (`rustls` + `aws_lc_rs` + `prefer-post-quantum` prioritizing `X25519MLKEM768`).
- **Approved Classical Exceptions (must be documented in each lane's "Post-Quantum" report section):**
  - **OpenSSH & Git commit signing (`T18` `W4-SSH`, `S6` `SshSign`):** External SSH servers and Git hosts mandate OpenSSH key/signature algorithms (`ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-256/512`). Private keys remain encrypted at rest under BasePass's PQ/256-bit vault hierarchy and never leave RAM unzeroized.
  - **External WebAuthn RPs (`S6`, `T22`, `T31`):** Classical `ES256 (-7)` / `EdDSA (-8)` / `Ed25519 (-19)` / `RS256 (-257)` fallback when an external website does not offer ML-DSA.
  - **External import/export & HIBP/TOTP specs (`T17`, `T22`):** Bitwarden EncString v2 (`AES-256-CBC`+`HMAC-SHA256`), KeePass KDBX, Proton Pass PGP, HIBP v3 Range API (`SHA-1` 5-char prefix confined strictly inside `basepass-watchtower::hibp`), RFC 6238/4226 TOTP (`HMAC-SHA1` legacy fallback).
  - **OS hardware keystores (`S1` `W4-HARDEN`):** macOS Keychain / Secure Enclave, Windows DPAPI, Linux Secret Service wrapping the 256-bit `XChaCha20-Poly1305` IPC store wrapping key as defense-in-depth.

---

## 4. Private Base Pin (`7cb9c50d`) & Upstream Asks

Verified `HEAD` and `origin/main` at `/Users/sky/Develop/BaseDatum/privatebase` is **`7cb9c50df873b018cdfe46c2f99a5d2838f62b18`**. Keep all 11 Private Base entries in root `[workspace.dependencies]` pinned to this single exact revision:

```toml
# Root Cargo.toml (Integrator only — single exact rev across all 11 Private Base crates)
privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
privatebase-native = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
encrypted-sqlite = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18", default-features = false }
evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
privatebase-wasm = { git = "https://github.com/BaseDatum/privatebase.git", rev = "7cb9c50df873b018cdfe46c2f99a5d2838f62b18" }
```

### 4.1 Verified Existing `privatebase@7cb9c50d` APIs Used in Wave 4

- `encrypted_sqlite::{Keystore, OsKeystore, InMemoryKeystore, LocalDbKey, KeystoreBackendKind}` (`crates/encrypted-sqlite/src/{types,keystore}.rs`): used by `W4-HARDEN` (`S1`) to wrap/derive a device-bound non-migrating 256-bit key (`Keystore::get_or_create_device_bound_secret`) for sealing `desktop-ipc-store.enc` via `XChaCha20Poly1305` (readable even while `BasePassVault` is locked so `bp status` / `bp unlock` work!).
- `privatebase::{PrivateBase, Options, LockConfig, LockGroup, Recover}` (`crates/privatebase/src/{lib,recovery}.rs`): used by `W4-STORE-SEC` (`T39` local purge & re-sync without CRDT tombstones; `T40` synced `emergency_access_grants` table + secret column).
- `privatebase::shares::{AcceptShareDestination, ShareInfo, ShareOptions}` & `privatebase::evidence::Period`: already wrapped by `basepass-store::shared::SharedVaultManager`, consumed by `W4-APP-VIEWS` (`T22`).
- `privatebase_native::ctap::CtapUserInteraction`: already enabled via `fido2` feature (now default on macOS and Windows, opt-in on Linux per Ruling #4).

### 4.2 Upstream Private Base Asks (Never Invent Missing Upstream APIs)

Do **not** invent Private Base APIs that do not exist at `7cb9c50d`. All four items below are tracked as upstream asks for `BaseDatum/privatebase`, with self-contained Wave 4 client-side implementations specified in Section 6:

1. **`agent-seat` cross-process seat persistence (`AgentSeat::open` / `open_or_create`):** Carried forward from `W3-INTEGRATION` (at `7cb9c50d`, `crates/agent-seat` only exposes `AgentSeat::create`).
2. **Non-tombstoning local database detach/re-attach primitive for Travel Mode (`T39`):** e.g., `PrivateBase::purge_local_replica_without_tombstone(path)` that clears local SQLite/WAL/sidecar/blob cache and device-bound keystore slot while leaving remote VD/peer replicas untouched. In Wave 4, `W4-STORE-SEC` implements this cleanly by closing the `BasePassVault` handle, wiping local `.db`/`-wal`/`-shm`/`-journal`/sidecar files without issuing SQL `DELETE` statements, and re-opening/re-syncing via `PrivateBase::open_with` / `PrivateBase::recover_with` / `accept_shared_vault_invite`.
3. **Virtual Device timed dead-man's-switch / waiting-period release gate for Emergency Access (`T40`):** A VD-enforced timed escrow release would allow a guardian to retrieve a sealed X-Wing envelope even if every one of the owner's devices is permanently offline during the waiting period. At `7cb9c50d`, no VD timed-escrow endpoint exists; Wave 4 implements `T40` 100% client-side with PQ X-Wing guardian envelopes + ML-DSA-65/Ed25519 signed state transitions (`Invited -> Confirmed -> RecoveryRequested -> Approved/Rejected/Revoked/Completed`) enforced deterministically over synced `emergency_access_grants` and exportable signed guardian handoff bundles.
4. **Optional `privatebase` feature gating `agent-seat` / `rmcp` on mobile targets:** Carried forward from `W3-INTEGRATION` Deviation #6 (`privatebase` currently depends unconditionally on `agent-seat` -> `rmcp = "=3.17.0"`, pulling `rmcp` transitively into `basepass-ffi`).

---

## 5. Strict File & `Cargo.toml` Ownership Table (Zero Overlap)

Every file path below belongs to **exactly one** lane or the integrator.

| Lane | Tasks | Rune UI? | Exclusive Owned Paths | Owns `Cargo.toml`? |
|---|---|---|---|---|
| **W4-HARDEN** | **S1, S3, S6** | **Yes** *(must read `rune` skill for `desktop/ipc_server.rs` approval modal)* | `crates/basepass-platform/src/ipc/mod.rs`, `crates/basepass-platform/src/ipc/credentials.rs`, `crates/basepass-platform/src/ipc/server_store.rs`, `crates/basepass-platform/tests/ipc_credentials.rs`, `crates/basepass-native-host/src/bridge.rs`, `crates/basepass-mcp/src/approval.rs`, `crates/basepass-app/src/desktop/ipc_server.rs`, `crates/basepass-app/tests/ipc_hardening.rs` | No *(list `basepass-platform/Cargo.toml` & `basepass-app/Cargo.toml` asks in lane report)* |
| **W4-CLI** | **T17** + **S3** *(CLI adoption)* | **No** | `crates/basepass-cli/**` (`Cargo.toml`, `src/lib.rs`, `src/session.rs`, `src/commands/mod.rs`, `src/commands/secret_ref.rs`, `src/commands/inject.rs`, `src/commands/run_cmd.rs`, `src/commands/health.rs`, `src/commands/portability.rs`, `tests/cli_wave4.rs`; preserve `cli_core.rs` green) | `crates/basepass-cli/Cargo.toml` |
| **W4-SSH** | **T18** | **No** *(desktop adapter emits `DesktopEvent` / `IpcApprovalPrompt` only; zero Rune widget code)* | `crates/basepass-ssh/**` (`Cargo.toml`, `src/{lib.rs,error.rs,keys.rs,agent.rs,git.rs,transport.rs}`, `tests/ssh_agent_integration.rs`), `crates/basepass-app/src/desktop/ssh_agent.rs` | `crates/basepass-ssh/Cargo.toml` |
| **W4-STORE-SEC** | **T39, T40** | **No** | `crates/basepass-store/src/lib.rs`, `crates/basepass-store/src/activity.rs`, `crates/basepass-store/src/travel/**` (`mod.rs`, `policy.rs`, `purge.rs`), `crates/basepass-store/src/emergency/**` (`mod.rs`, `schema.rs`, `grant.rs`, `crypto.rs`), `crates/basepass-store/tests/travel_mode.rs`, `crates/basepass-store/tests/emergency_access.rs` | No *(zero new crates needed; uses existing `basepass-store` deps)* |
| **W4-APP-VIEWS** | **T22** | **Yes** *(mandatory `rune` skill)* | `crates/basepass-app/src/w4_views_state.rs`, `crates/basepass-app/src/w4_views_worker.rs`, `crates/basepass-app/src/views/watchtower.rs`, `crates/basepass-app/src/views/shared_vaults.rs`, `crates/basepass-app/src/views/import_export.rs`, `crates/basepass-app/src/views/passkeys.rs`, `crates/basepass-app/tests/w4_views_headless.rs` | No *(list `basepass-import` ask for `basepass-app/Cargo.toml`)* |
| **W4-APP-RESPONSIVE** | **T23** | **Yes** *(mandatory `rune` skill)* | `crates/basepass-app/src/responsive_state.rs`, `crates/basepass-app/src/views/responsive.rs`, `crates/basepass-app/tests/responsive_headless.rs` | No |
| **W4-EXTENSION** | **T31** | **No** | `extension/**` **EXCEPT** `extension/tokens/basepass.css` (read-only generated file owned by `xtask`): `extension/package.json`, `extension/tsconfig.json`, `extension/scripts/build.mjs`, `extension/manifests/**`, `extension/src/**`, `extension/tests/**`, `extension/safari/**`, `extension/README.md` | `extension/package.json` |
| **Integrator** | Integration & Ruling #4 | **Yes** | Root `Cargo.toml`, `Cargo.lock`, `crates/basepass-platform/Cargo.toml`, `crates/basepass-app/Cargo.toml`, `crates/basepass-app/src/{lib.rs,main.rs,state.rs,worker.rs,desktop_state.rs}`, `crates/basepass-app/src/desktop/mod.rs`, `crates/basepass-app/src/views/{mod.rs,sidebar.rs,workspace.rs,lock_screen.rs}`, `deny.toml` | Root `Cargo.toml`, `basepass-platform/Cargo.toml`, `basepass-app/Cargo.toml` |

> **Zero-overlap guarantee in `basepass-app`:**
> - `W4-HARDEN` owns `desktop/ipc_server.rs` + `tests/ipc_hardening.rs`.
> - `W4-SSH` owns `desktop/ssh_agent.rs`.
> - `W4-APP-VIEWS` owns `w4_views_state.rs`, `w4_views_worker.rs`, `views/{watchtower,shared_vaults,import_export,passkeys}.rs`, `tests/w4_views_headless.rs`.
> - `W4-APP-RESPONSIVE` owns `responsive_state.rs`, `views/responsive.rs`, `tests/responsive_headless.rs`.
> - `Integrator` wires the exact frozen glue into `lib.rs`, `main.rs`, `state.rs`, `worker.rs`, `desktop_state.rs`, `desktop/mod.rs`, `views/{mod,sidebar,workspace,lock_screen}.rs`, and `Cargo.toml`.
>
> **Zero-overlap guarantee in `basepass-store`:** `W4-STORE-SEC` is the sole writer inside `crates/basepass-store/src/` and **MUST NOT** alter `schema::SYNCED_TABLES` (14 core tables) so `tests/store_schema.rs` passes 100% unmodified.
>
> **Zero-overlap guarantee in `basepass-platform` & `basepass-cli`:** `W4-HARDEN` creates `basepass_platform::ipc::{credentials, server_store}` and migrates `basepass-native-host` + `basepass-mcp`. `W4-CLI` owns `crates/basepass-cli/**` and migrates `crates/basepass-cli/src/session.rs` onto the frozen `PairedCredentialFile` seam (Section 6.1).

---

## 6. Frozen Cross-Lane Seams & Exact Rust Signatures

All types, constants, and signatures below are frozen and verified against the current repository at `a2a78da`. Lanes may add private helpers or additional public items, but MUST NOT rename, remove, or alter any frozen signature or literal.

---

### Seam W4-S1 — `S1` Persistent Desktop IPC Store, `S3` Unified `PairedCredentialFile`, & `S6` Desktop IPC Policy Handlers (Owner: `W4-HARDEN`)

#### 6.1.1 Unified `PairedCredentialFile` (`crates/basepass-platform/src/ipc/credentials.rs`, re-exported from `basepass_platform::ipc`)

Replaces duplicated JSON load/save/ACL logic in `basepass-cli/src/session.rs`, `basepass-native-host/src/bridge.rs`, and `basepass-mcp/src/approval.rs`.

```rust
use std::path::{Path, PathBuf};
use basepass_ipc::ClientCredentials;
use crate::ipc::IpcTransportError;

/// Subdirectory under the user config directory storing BasePass IPC pairing files.
pub const PAIRING_CREDENTIALS_DIR_NAME: &str = "basepass";

/// Canonical per-client pairing credential filenames.
pub const CLI_PAIRING_FILENAME: &str = "cli-ipc-pairing.json";
pub const NATIVE_HOST_PAIRING_FILENAME: &str = "native-host-pairing.json";
pub const MCP_PAIRING_FILENAME: &str = "mcp-ipc-pairing.json";
pub const SSH_AGENT_PAIRING_FILENAME: &str = "ssh-agent-ipc-pairing.json";

/// Resolve the OS default config path `<config_dir>/basepass/<filename>`.
pub fn default_client_credentials_path(filename: &str) -> Result<PathBuf, IpcTransportError>;

/// Unified, atomic, owner-only persisted client pairing credentials file (`S3`).
///
/// On-disk JSON schema (canonical v1, compatible with `native-host` and `mcp`):
/// `{"v": 1, "kem_alg_id": 1, "client_id": "<uuid>", "label": "...",
///   "pairing_key_b64": "<STANDARD_NO_PAD>", "server_ek_fingerprint_b64": "<STANDARD_NO_PAD>"}`
///
/// Security invariants enforced on every caller (CLI, native-host, MCP, SSH bridge):
/// - Unix: parent dir created/enforced `0o700` (not symlink); atomic temp file created with
///   `O_CREAT | O_EXCL` + `mode(0o600)`, `sync_all()`, atomic `rename`, post-rename `0o600`.
///   On `load()`, rejects symlinks, non-regular files, and any `(mode & 0o077) != 0`.
/// - Windows: atomic sibling temp file + `icacls.exe /inheritance:r /grant:r "<principal>:(F)"`
///   via `format_windows_acl_principal(USERDOMAIN, USERNAME)`, failing closed on error (zero `unsafe`).
/// - All serialized JSON and decoded key buffers live in `Zeroizing<...>` and wipe on drop.
#[derive(Debug, Clone)]
pub struct PairedCredentialFile {
    path: PathBuf,
}

impl PairedCredentialFile {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self;
    pub fn default_for(filename: &str) -> Result<Self, IpcTransportError>;
    #[must_use]
    pub fn path(&self) -> &Path;
    pub fn load(&self) -> Result<Option<ClientCredentials>, IpcTransportError>;
    pub fn save(&self, creds: &ClientCredentials) -> Result<(), IpcTransportError>;
    pub fn delete(&self) -> Result<(), IpcTransportError>;
}

/// Cross-platform pure helper formatting Windows `icacls.exe` principal (`"{domain}\\{user}"` or `"{user}"`).
#[must_use]
pub fn format_windows_acl_principal(domain: Option<&str>, username: Option<&str>) -> Option<String>;
```

> **Error variant addition on `basepass_platform::ipc::IpcTransportError`:** Add `Credentials(String)` (`#[error("invalid IPC credentials store: {0}")]`).
> **Migration scope:**
> - `W4-HARDEN` updates `crates/basepass-native-host/src/bridge.rs` (`save_pairing_credentials`, `load_pairing_credentials`, `delete_pairing_credentials` delegate to `PairedCredentialFile`, keeping `BridgeError` and all existing public function signatures intact so `native_host_integration.rs` stays 100% green!) and `crates/basepass-mcp/src/approval.rs` (`load_ipc_credentials` delegates to `PairedCredentialFile::new(path).load()`, keeping its exact `Result<ClientCredentials, McpError>` signature!).
> - `W4-CLI` updates `crates/basepass-cli/src/session.rs` (`load_cli_ipc_credentials`, `save_cli_ipc_credentials`) to delegate to `PairedCredentialFile::default_for(CLI_PAIRING_FILENAME)`.

#### 6.1.2 Persistent Desktop IPC Server Store (`crates/basepass-platform/src/ipc/server_store.rs`, re-exported from `basepass_platform::ipc`)

Solves **S1** so the desktop IPC server's **X-Wing identity keypair** (`XWingKeypair`) and **paired-client records** (`PairedClientRecord`) survive desktop restarts **and** remain available while `BasePassVault` is locked (allowing `bp status` and `bp unlock` before unlock).

```rust
use std::path::{Path, PathBuf};
use std::sync::Arc;
use basepass_ipc::{PairedClientRecord, PairedClientStore, XWingKeypair};
use encrypted_sqlite::Keystore;
use uuid::Uuid;
use crate::ipc::IpcTransportError;

/// Default encrypted desktop IPC state filename under `<config_dir>/basepass/`.
pub const DEFAULT_IPC_SERVER_STORE_FILENAME: &str = "desktop-ipc-store.enc";

/// OS keystore service name for the desktop IPC server wrapping key.
pub const DESKTOP_IPC_STORE_KEYSTORE_SERVICE: &str = "io.basepass.ipc";

/// OS keystore device-bound slot name (`Keystore::get_or_create_device_bound_secret`, M12).
pub const DESKTOP_IPC_STORE_KEYSTORE_SLOT: &str = "desktop-ipc-server-wrap-key-v1";

/// AEAD associated data domain binding `desktop-ipc-store.enc` ciphertext.
pub const DESKTOP_IPC_STORE_AAD: &[u8] = b"BasePass 2026 desktop-ipc-store v1";

/// Non-secret summary of a paired local IPC client (for Settings UI and audit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedClientSummary {
    pub client_id: Uuid,
    pub label: String,
    pub paired_at_unix_secs: u64,
}

/// Encrypted, OS-keystore-protected store holding the desktop IPC server's persistent
/// X-Wing identity keypair (32-byte seed) and all paired local client records (`S1`).
///
/// Ciphertext layout on disk (`0o600` atomic write inside `0o700` dir):
/// `version (u16 BE = 1) || nonce (24 B) || XChaCha20-Poly1305(json_state, AAD = DESKTOP_IPC_STORE_AAD)`
/// sealed under a 256-bit key obtained from `Keystore::get_or_create_device_bound_secret`.
/// On headless Linux without Secret Service, degrades cleanly with a `0o600` local wrap-key
/// file (`desktop-ipc-wrap.key`) in the `0o700` config dir so CI/headless desktops never crash.
pub struct PersistentIpcServerStore { /* ... */ }

impl PersistentIpcServerStore {
    /// Load or initialize the store at the default OS config path backed by `OsKeystore`
    /// (with clean headless Linux fallback).
    pub fn load_or_create_default() -> Result<Self, IpcTransportError>;

    /// Load or initialize the store at an explicit `path` backed by a caller-supplied
    /// `Keystore` (e.g., `Arc::new(encrypted_sqlite::InMemoryKeystore::new())` in tests).
    pub fn load_or_create_with_keystore(
        path: impl Into<PathBuf>,
        keystore: Arc<dyn Keystore>,
    ) -> Result<Self, IpcTransportError>;

    #[must_use]
    pub fn path(&self) -> &Path;

    /// Derive and return the persistent desktop server [`XWingKeypair`].
    #[must_use]
    pub fn server_identity(&self) -> XWingKeypair;

    /// Insert or update a [`PairedClientRecord`] and atomically persist the encrypted store.
    pub fn insert_and_persist(&mut self, record: PairedClientRecord) -> Result<(), IpcTransportError>;

    /// Revoke a paired client by ID and atomically persist the encrypted store.
    pub fn revoke_and_persist(&mut self, client_id: Uuid) -> Result<bool, IpcTransportError>;

    /// List non-secret metadata for all currently paired clients.
    #[must_use]
    pub fn list_clients(&self) -> Vec<PairedClientSummary>;

    /// Clone a read-only in-memory snapshot for lock-free handshake verification across `.await`.
    #[must_use]
    pub fn snapshot(&self) -> basepass_ipc::InMemoryPairedClientStore;
}

impl PairedClientStore for PersistentIpcServerStore {
    fn get_paired_client(&self, client_id: Uuid) -> Option<PairedClientRecord>;
}
```

#### 6.1.3 Desktop IPC Server Persistence (`S1`) & Policy-Gated Handlers (`S6`) (`crates/basepass-app/src/desktop/ipc_server.rs`)

1. **Preserve existing `IpcServerHandle::start` & `start_with_store`** signatures for Wave 3 tests, AND add:
   ```rust
   impl IpcServerHandle {
       /// Start the local IPC server using a persistent OS-keystore-backed [`PersistentIpcServerStore`]
       /// so paired CLI/browser/MCP clients survive desktop restarts (`S1`).
       pub fn start_persistent(
           endpoint: Option<IpcEndpoint>,
           vault: Arc<RwLock<Option<Arc<BasePassVault>>>>,
           inbox: WorkerInbox,
           approvals: Arc<IpcApprovalBridge>,
           store: Arc<RwLock<basepass_platform::ipc::PersistentIpcServerStore>>,
       ) -> Result<Self, IpcTransportError>;
   }
   ```
   *(Integrator updates `worker.rs` `DesktopCommand::StartIpcServer` to call `start_persistent` with `PersistentIpcServerStore::load_or_create_default()`, falling back cleanly to `start` only if OS config dir is unavailable.)*
2. **Implement all four `S6` handlers in `dispatch_rpc_request` (replacing the Wave 3 `PermissionDenied` stub at `ipc_server.rs:893-899`):**
   - **`IpcRequest::ClipboardCopy { value, concealed, clear_after_secs }`:**
     - Clamps `clear_after_secs` to `1..=300` (default `30`).
     - Requests explicit owner approval via `request_owner_approval(client_label, format!("Copy secret to concealed clipboard (auto-clear in {secs}s)"), inbox, approvals)`.
     - On approval, emits `WorkerEvent::Desktop(DesktopEvent::IpcClipboardCopy { label: format!("{client_label} secret"), value, concealed, clear_after_secs: secs })` (Integrator wires `desktop/mod.rs` to call `copy_secret_with_countdown` using Rune's `Tx::copy_secret`), and returns `IpcResponse::ClipboardCopied { clear_after_secs: Some(secs) }`.
     - On denial/timeout, drops and zeroizes `value` and returns `IpcErrorCode::UserDenied`.
   - **`IpcRequest::PasskeyCreate { origin, rp_id, rp_name, user_id_b64, user_name, user_display_name, challenge_b64, pub_key_cred_params, exclude_credential_ids_b64, user_verification, discoverable, prf_eval_first_b64 }`:**
     - Fails closed with `VaultLocked` if vault is not open/unlocked.
     - Parses `origin` as `url::Url` and validates `basepass_core::passkey::validate_rp_id(&rp_id, &origin_url)` **before** prompting the owner (returning `IpcErrorCode::InvalidRequest` on mismatch).
     - Prompts owner via `request_owner_approval(client_label, format!("Create passkey for \"{rp_id}\" ({user_name}) on {origin}"), inbox, approvals)`.
     - Re-checks vault unlocked after approval; builds canonical WebAuthn `clientDataJSON` (`{"type":"webauthn.create","challenge":"...","origin":"..."}`), hashes with `passkey_crypto::rust_crypto::RustCryptoSha2::sha256`, executes `PasskeyAuthenticator::make_credential` over `VaultPasskeyStorage::new(Arc::clone(&vault))` (with `set_now_ms` + `set_origin`), persists the passkey into the vault, and returns `IpcResponse::PasskeyCreated { ... }` (base64url no-pad fields, `transports: vec!["internal".into(), "hybrid".into()]`).
   - **`IpcRequest::PasskeyGet { origin, rp_id, challenge_b64, allow_credential_ids_b64, user_verification, prf_eval_first_b64, prf_eval_second_b64 }`:**
     - Fails closed with `VaultLocked` if locked; validates `origin` + `validate_rp_id(&rp_id, &origin_url)`; verifies at least one matching passkey exists in `vault.list_passkeys_for_rp(&rp_id).await` before prompting (`IpcErrorCode::NotFound` if none).
     - Prompts owner via `request_owner_approval(client_label, format!("Sign in with passkey for \"{rp_id}\" on {origin}"), inbox, approvals)`.
     - Re-checks vault unlocked; executes `PasskeyAuthenticator::get_assertion` over `VaultPasskeyStorage` (updating monotone `sign_count` in the vault), and returns `IpcResponse::PasskeyAssertion { ... }`.
   - **`IpcRequest::SshSign { vault_id: _, item_id, key_fingerprint, data_b64, flags, reason }`:**
     - Fails closed with `VaultLocked` if locked; loads `ItemId::from_uuid(item_id)` (`NotFound` if deleted/missing or not `ItemContent::SshKey(ssh)`); verifies `ssh.fingerprint` matches `key_fingerprint` (`InvalidRequest` on mismatch); decodes `data_b64`.
     - Detects purpose via `basepass_ssh::classify_ssh_sign_payload(&data_bytes)` (Git commit/tag signing vs SSH auth) and prompts owner via `request_owner_approval` naming `item.metadata.title`, `key_fingerprint`, purpose, and `reason`.
     - Re-checks vault unlocked; calls `basepass_ssh::sign_ssh_payload(&ssh, &data_bytes, flags)` (Seam W4-S3); returns `IpcResponse::SshSigned { algorithm, signature_b64 }`. Never returns private key material.

> **Integrator glue for `W4-HARDEN`:**
> - `crates/basepass-platform/Cargo.toml`: under `[dependencies]`, add optional `base64 = { workspace = true, optional = true }`, `encrypted-sqlite = { workspace = true, optional = true }`, `serde = { workspace = true, optional = true }`, `serde_json = { workspace = true, optional = true }`; update `ipc` feature to `["dep:basepass-ipc", "dep:interprocess", "dep:nix", "dep:base64", "dep:encrypted-sqlite", "dep:serde", "dep:serde_json"]`; widen `dirs = "7.0.0"` target cfg to `any(windows, all(unix, not(target_os = "ios"), not(target_os = "android")))`; add macOS/Windows default `fido2` target dependency per Ruling #4.
> - `crates/basepass-app/Cargo.toml`: add `base64.workspace = true`, `basepass-ssh.workspace = true`, `passkey-crypto = { version = "0.1.2", default-features = false, features = ["rust-crypto"] }`, `passkey-types = "0.6.1"`, `serde_json.workspace = true`, `url = "2.5.9"`.
> - `crates/basepass-app/src/desktop_state.rs`: add `DesktopEvent::IpcClipboardCopy { label: String, value: SecretString, concealed: bool, clear_after_secs: u64 }` (redacted in `Debug`!).
> - `crates/basepass-app/src/desktop/mod.rs`: handle `DesktopEvent::IpcClipboardCopy` via `security::copy_secret_with_countdown(state, &label, value.expose_secret(), clear_after_secs, tx)`.

---

### Seam W4-S2 — `basepass-cli` (`bp`) `read`, `inject`, `run`, `health`, Full `import`/`export` & `S3` Migration (Owner: `W4-CLI`, T17 + S3)

All existing Wave 3 `bp` subcommands (`unlock`, `lock`, `status`, `list`, `get`, `add`, `edit`, `sends`, `requests`, `seats`/`agent`, `browser`, `completions`, `__clipboard-clear`) and `tests/cli_core.rs` MUST remain 100% intact.

#### 6.2.1 `bp://` Secret Reference Grammar (`crates/basepass-cli/src/commands/secret_ref.rs`)

```rust
use basepass_core::item::VaultItem;
use basepass_crypto::SecretString;
use basepass_store::BasePassVault;
use crate::exit::CliError;

/// Canonical BasePass secret reference URI scheme (`op://`-style):
/// `bp://<vault>/<item>/<field>` or `bp://<vault>/<item>/<section>/<field>`.
/// Optional query parameter `?attribute=otp` computes a live TOTP code.
pub const SECRET_REF_SCHEME: &str = "bp://";

/// Parsed `bp://` secret reference (strictly non-secret locator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretReference {
    pub vault: String,
    pub item: String,
    pub section: Option<String>,
    pub field: String,
    pub totp_attribute: bool,
}

/// Parse a `bp://<vault>/<item>/<field>` (or 4-segment `section/field`) reference URI.
/// Rejects empty segments, path traversal (`..`), and unknown schemes with `CliExitCode::UsageOrValidation`.
pub fn parse_secret_reference(raw: &str) -> Result<SecretReference, CliError>;

/// Resolve a field from a decrypted [`VaultItem`] (supports `username`, `password`, `totp`/`otp`,
/// `notes`, `api_secret`/`secret`, `key_id`, `ssh_public_key`, `ssh_private_key`, card fields,
/// identity fields, and case-insensitive custom field labels).
pub fn resolve_field_on_item(
    item: &VaultItem,
    reference: &SecretReference,
    now_unix_secs: u64,
) -> Result<SecretString, CliError>;

/// Resolve a [`SecretReference`] against an open [`BasePassVault`] (verifying vault name/ID match
/// when `reference.vault != "*"` and resolving `reference.item` via `commands::resolve_item_id`).
pub async fn resolve_secret_reference(
    vault: &BasePassVault,
    reference: &SecretReference,
    now_unix_secs: u64,
) -> Result<SecretString, CliError>;
```

#### 6.2.2 Mandatory Wave 4 CLI Subcommands (added to `Command` in `crates/basepass-cli/src/lib.rs`)

1. **`bp read <REFERENCE> [--vault <PATH>] [--no-newline] [--out-file <PATH>] [--file-mode <OCTAL>]`:**
   - Parses `<REFERENCE>` as `bp://<vault>/<item>/<field>` and outputs the resolved secret directly (or writes to `--out-file` atomically with `0600` default mode on Unix).
   - Zero secret bytes written to stderr or logs.
2. **`bp inject [--in-file <PATH>] [--out-file <PATH>] [--vault <PATH>] [--file-mode <OCTAL>]` (`crates/basepass-cli/src/commands/inject.rs`):**
   - Reads template from `--in-file` or `stdin`, scans `{{ bp://... }}` placeholders (tolerating optional inner whitespace), resolves every distinct reference once, and writes rendered output to `--out-file` (`0600` default on Unix) or `stdout`.
   - Fails closed with `CliExitCode::NotFound` / `UsageOrValidation` on any unresolved placeholder (writes zero partial output to `--out-file` on error!).
3. **`bp run [--env-file <PATH>...] [--vault <PATH>] [--no-masking] -- <COMMAND> [ARGS...]` (`crates/basepass-cli/src/commands/run_cmd.rs`):**
   - Scans current process environment variables and optional `--env-file` (`KEY=bp://...` dotenv lines, ignoring `#` comments and blanks) for values starting with `bp://` (and supports `bp://` inside `${...}` or bare value).
   - Injects resolved secrets **exclusively via child process environment variables** (`Command::env`) — **NEVER** on child argv (`ps`-visible).
   - By default (unless `--no-masking` is explicitly passed), pipes child `stdout` and `stderr` through a streaming secret masker replacing any resolved secret string (`len >= 4`) with `<concealed by BasePass>` before forwarding to parent stdout/stderr!
   - Propagates the child process's exit code cleanly and zeroizes all resolved secret buffers in RAM on completion.
4. **`bp health [--vault <PATH>] [--hibp] [--aged-days <DAYS>] [--json]` (`crates/basepass-cli/src/commands/health.rs`):**
   - Loads active items from vault and runs `basepass_watchtower::WatchtowerEngine::new().audit_offline(&items, now_ms, &config)` (zero network calls by default).
   - When `--hibp` is explicitly passed, runs `HibpClient::new(HibpConfig::default())?.audit_items(&items).await` (5-char SHA-1 prefix + `Add-Padding: true` over PQ TLS) and merges findings via `report.merge_findings(...)`.
   - Prints Watchtower health score (`0..=100`), counts by category, and actionable metadata-only findings (zero plaintext passwords printed!).
5. **`bp import <FILE> [--format <FORMAT>] [--vault <PATH>] [--password-stdin] [--keyfile <PATH>] [--folders-as-tags] [--dry-run] [--yes] [--json]` (`crates/basepass-cli/src/commands/portability.rs`):**
   - Supports **every** `basepass-import` format: `auto`, `bitwarden-json`, `bitwarden-encrypted-json`, `bitwarden-csv`, `bitwarden-zip`, `kdbx`, `1pux`, `proton-zip`, `dashlane-json`, `dashlane-csv`, `chrome-csv`, `safari-csv`, `firefox-csv`, `edge-csv`, `csv`, `cxf`, `privatebase-backup`.
   - Always computes `bundle.preview()` (`ImportPreview`: item counts by type, folders, collections, attachments, passkeys, skipped items, warnings) **before** committing:
     - `--dry-run` prints preview and exits `0` without mutating the vault.
     - On interactive TTY without `--yes`, prompts confirmation via `inquire::Confirm`; in non-interactive mode without `--yes` (and without `--dry-run`), prints preview and requires `--yes` (or fails with `UsageOrValidation`).
     - Account-restricted Bitwarden JSON surfaces `BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE` cleanly!
     - Reads source bytes strictly into RAM; never writes decrypted export data to disk.
6. **`bp export --format <kdbx|cxf|privatebase-backup> --out <PATH> [--vault <PATH>] [--password-stdin] [--yes]` (`crates/basepass-cli/src/commands/portability.rs`):**
   - `kdbx`: calls `basepass_import::keepass::export_kdbx(&items, &attachments, &export_password, now_ms)` (password via `--password-stdin` or interactive masked prompt, never argv!).
   - `cxf`: calls `basepass_import::cxf::export_cxf_json(&items, "BasePass CLI", now_ms)` (requires `--yes` or interactive confirmation because CXF JSON is unencrypted!).
   - `privatebase-backup`: calls `basepass_import::backup::export_privatebase_backup_with_warnings(vault.privatebase(), &out_path)` and prints the mandatory v1 attachment-exclusion warning to stderr.
   - Writes output files with `0600` owner-only permissions on Unix.
7. **`S3` Migration (`crates/basepass-cli/src/session.rs`):**
   - Replace hand-rolled `PersistedIpcCreds` with `basepass_platform::ipc::PairedCredentialFile::default_for(CLI_PAIRING_FILENAME)`.
   - Keep Ruling #3 intact: `--no-ipc` vault unlock still uses ephemeral `BP_SESSION` tokens only and writes zero session files to disk.

---

### Seam W4-S3 — `basepass-ssh` Desktop OpenSSH Agent & Git Commit Signing (Owner: `W4-SSH`, T18)

New workspace crate: `crates/basepass-ssh` (`#![forbid(unsafe_code)]`, 100% Rune-free, NEVER depended upon by `basepass-ffi` or `basepass-wasm`).

#### 6.3.1 Frozen Core Types & Pure Signing API (`crates/basepass-ssh/src/lib.rs`, `keys.rs`, `agent.rs`, `git.rs`, `transport.rs`)

```rust
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use basepass_core::ids::ItemId;
use basepass_core::item::SshKeyItem;
use basepass_store::BasePassVault;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default OpenSSH agent socket filename inside BasePass runtime / App Group dir (Unix).
pub const DEFAULT_SSH_AGENT_SOCKET_FILENAME: &str = "ssh-agent.sock";

/// OpenSSH `SSHSIG` 6-byte magic preamble used by Git commit/tag signing (`git config gpg.format ssh`).
pub const SSHSIG_MAGIC_PREAMBLE: &[u8; 6] = b"SSHSIG";

/// Default Git SSH signing namespace (`"git"`).
pub const GIT_SSHSIG_NAMESPACE: &str = "git";

/// Errors raised by BasePass SSH key parsing, agent protocol handling, or Git signing.
/// Error messages never include private key bytes or passphrases.
#[derive(Debug, Error)]
pub enum SshAgentError {
    #[error("vault is locked")]
    VaultLocked,
    #[error("SSH key not found in unlocked vault")]
    KeyNotFound,
    #[error("SSH signing request denied by vault owner")]
    UserDenied,
    #[error("invalid or unsupported SSH key material: {0}")]
    InvalidKey(String),
    #[error("SSH key requires a passphrase to decrypt")]
    PassphraseRequired,
    #[error("SSH signing failed: {0}")]
    SigningFailed(String),
    #[error("SSH agent transport error: {0}")]
    Transport(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Detected purpose of an incoming OpenSSH `SSH_AGENTC_SIGN_REQUEST` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshSignPurpose {
    /// OpenSSH `SSHSIG` payload with namespace `"git"` (Git commit or tag signature).
    GitSigning,
    /// OpenSSH `SSHSIG` payload with a non-git namespace.
    SshSig { namespace: String },
    /// Standard OpenSSH public-key userauth session signature.
    SshAuthentication,
    /// Unclassified raw signing payload (still presented honestly to the owner).
    Unknown,
}

/// Public-only descriptor of a vault SSH key exposed via `SSH_AGENTC_REQUEST_IDENTITIES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshPublicKeyEntry {
    pub item_id: ItemId,
    pub title: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_openssh: String,
    pub comment: String,
    /// Raw RFC 4253 public key wire blob (matches `SignRequest.pubkey` in `ssh-agent-lib`).
    pub key_blob: Vec<u8>,
}

/// Output of signing a payload with a vault SSH key (consumed by both `BasePassSshAgent` and
/// `W4-HARDEN`'s S6 `IpcRequest::SshSign`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignedBlob {
    /// OpenSSH algorithm name (e.g. `"ssh-ed25519"`, `"rsa-sha2-512"`, `"ecdsa-sha2-nistp256"`).
    pub algorithm: String,
    /// Raw signature bytes (as returned by `ssh_key::Signature::as_bytes()`).
    pub signature_bytes: Vec<u8>,
    /// Full RFC 4253 wire-encoded SSH signature (`ssh_key::Signature` encoded bytes).
    pub wire_signature: Vec<u8>,
}

/// Metadata-only per-use approval prompt presented to the vault owner before EVERY SSH signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignApprovalRequest {
    pub item_id: ItemId,
    pub key_title: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub purpose: SshSignPurpose,
    pub peer_pid: Option<u32>,
    pub data_sha256_hex: String,
}

/// Fail-closed per-use owner approval gate invoked before every SSH signature.
#[async_trait::async_trait]
pub trait SshApprovalGate: Send + Sync {
    async fn request_sign_approval(&self, req: &SshSignApprovalRequest) -> bool;
}

/// Inspect `data` to classify whether an agent sign request is Git `SSHSIG`, generic `SSHSIG`,
/// or OpenSSH userauth (pure, allocation-minimal parser).
#[must_use]
pub fn classify_ssh_sign_payload(data: &[u8]) -> SshSignPurpose;

/// Parse and validate the public key + SHA-256 fingerprint of a vault [`SshKeyItem`] using `ssh-key 0.6.7`.
pub fn parse_vault_ssh_public_key(
    item_id: ItemId,
    title: &str,
    item: &SshKeyItem,
) -> Result<SshPublicKeyEntry, SshAgentError>;

/// Compute the canonical OpenSSH `SHA256:...` fingerprint of an OpenSSH public key line.
pub fn compute_ssh_fingerprint(public_key_openssh: &str) -> Result<String, SshAgentError>;

/// Sign `data` using `item`'s stored OpenSSH private key (decrypting with `item.passphrase` if
/// encrypted, respecting RFC 8332 `SSH_AGENT_RSA_SHA2_256 (0x02)` / `SSH_AGENT_RSA_SHA2_512 (0x04)`
/// flags, and zeroizing decoded private key material immediately on return).
///
/// Consumed directly by BOTH `BasePassSshAgent` (`W4-SSH`) AND `IpcRequest::SshSign` (`W4-HARDEN`).
pub fn sign_ssh_payload(
    item: &SshKeyItem,
    data: &[u8],
    flags: u32,
) -> Result<SshSignedBlob, SshAgentError>;

/// OpenSSH agent endpoint (`UnixPath` on Linux/macOS with `0700` dir + `0600` socket;
/// Windows Named Pipe `\\.\pipe\basepass-ssh-agent-<SID>` with user-only DACL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAgentEndpoint {
    UnixPath(PathBuf),
    NamedPipe(String),
}

pub fn default_ssh_agent_endpoint() -> Result<SshAgentEndpoint, SshAgentError>;

/// `ssh_agent_lib::agent::Session` implementation backed by `Arc<RwLock<Option<Arc<BasePassVault>>>>`
/// and a mandatory per-use [`SshApprovalGate`].
///
/// Security invariants:
/// - Vault locked -> `request_identities()` returns `Ok(vec![])` (zero error spam, zero keys)
///   and `sign()` fails closed with `AgentError::Failure`.
/// - Private keys are NEVER cached in RAM between requests; each approved `sign()` decrypts the
///   single matching `SshKeyItem` transiently from the unlocked vault, signs, and drops/zeroizes.
/// - `add_identity` / `remove_identity` / `remove_all_identities` return `AgentError::Failure`
///   (keys are managed strictly inside BasePass vaults).
#[derive(Clone)]
pub struct BasePassSshAgent { /* vault_slot, approval_gate, peer_pid */ }

impl BasePassSshAgent {
    #[must_use]
    pub fn new(
        vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        approval_gate: Arc<dyn SshApprovalGate>,
    ) -> Self;
    #[must_use]
    pub fn with_peer_pid(self, peer_pid: Option<u32>) -> Self;
}

/// Bind and serve `BasePassSshAgent` over Unix socket (`0700` dir / `0600` sock + OS peer UID check)
/// or Windows named pipe (`D:P(A;;GA;;;<USER_SID>)` + client SID check) until shutdown signal.
pub struct SshAgentServerHandle { /* ... */ }

impl SshAgentServerHandle {
    pub fn start(
        endpoint: Option<SshAgentEndpoint>,
        vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        approval_gate: Arc<dyn SshApprovalGate>,
    ) -> Result<Self, SshAgentError>;
    #[must_use]
    pub fn endpoint(&self) -> &SshAgentEndpoint;
    pub fn stop(&mut self);
}

/// Git commit signing integration helpers (`crates/basepass-ssh/src/git.rs`).
pub fn render_git_ssh_signing_config(
    public_key_openssh: &str,
    allowed_signers_path: &std::path::Path,
    ssh_auth_sock: Option<&str>,
) -> String;

/// Render an OpenSSH `allowed_signers` file mapping `email` + `namespaces="git"` to `public_key_openssh`.
pub fn render_allowed_signers(principal_email: &str, public_key_openssh: &str) -> Result<String, SshAgentError>;

/// Sign arbitrary Git commit/tag payload bytes into an armored `-----BEGIN SSH SIGNATURE-----`
/// `SSHSIG` block using `ssh_key::SshSig::sign` (`namespace = "git"`).
pub fn sign_git_sshsig(item: &SshKeyItem, payload: &[u8]) -> Result<String, SshAgentError>;

/// Verify an armored `SSHSIG` block against `public_key_openssh`, `"git"` namespace, and `payload`.
pub fn verify_git_sshsig(
    public_key_openssh: &str,
    sshsig_pem: &str,
    payload: &[u8],
) -> Result<(), SshAgentError>;
```

#### 6.3.2 Desktop App SSH Agent Adapter (`crates/basepass-app/src/desktop/ssh_agent.rs`, Owner: `W4-SSH`)

Pure Rust adapter (zero Rune widgets!) bridging `basepass_ssh::SshAgentServerHandle` onto `basepass-app`'s existing `IpcApprovalBridge` and `WorkerInbox`:

```rust
pub struct DesktopSshAgentHandle { /* wraps basepass_ssh::SshAgentServerHandle */ }

impl DesktopSshAgentHandle {
    pub fn start(
        endpoint: Option<basepass_ssh::SshAgentEndpoint>,
        vault_slot: Arc<RwLock<Option<Arc<BasePassVault>>>>,
        inbox: WorkerInbox,
        approvals: Arc<crate::desktop::ipc_server::IpcApprovalBridge>,
    ) -> Result<Self, basepass_ssh::SshAgentError>;
    #[must_use]
    pub fn endpoint(&self) -> &basepass_ssh::SshAgentEndpoint;
    pub fn stop(&mut self, inbox: &WorkerInbox);
}
```

> **Integrator glue for `W4-SSH`:**
> - Add `pub mod ssh_agent;` to `crates/basepass-app/src/desktop/mod.rs`.
> - Add `DesktopCommand::{StartSshAgent, StopSshAgent}`, `DesktopEvent::SshAgentStatus { listening: bool, endpoint_display: Option<String>, detail: Option<String> }`, and `DesktopState::{ssh_agent_listening: bool, ssh_agent_endpoint: Option<String>}` in `desktop_state.rs` + `worker.rs` + `desktop/mod.rs`.
> - In `main.rs` (live mode only, never headless), dispatch `WorkerCommand::Desktop(DesktopCommand::StartSshAgent)` alongside `StartIpcServer`.

---

### Seam W4-S4 — `basepass-store` Travel Mode (`T39`) & Post-Quantum Emergency Access (`T40`) (Owner: `W4-STORE-SEC`)

`W4-STORE-SEC` exclusively owns `crates/basepass-store/src/lib.rs`, `activity.rs`, `travel/**`, `emergency/**`, and `tests/{travel_mode,emergency_access}.rs`.
**CRITICAL SCHEMA INVARIANT:** Do **NOT** modify `schema::SYNCED_TABLES` (14 core tables) or `tests/store_schema.rs`. Both `travel` and `emergency` initialize their own CRDT-compliant tables via idempotent `ensure_schema(vault)` methods (each validated with `sqlite_change_capture::validate_table_for_sync` in `tests/travel_mode.rs` and `tests/emergency_access.rs`).

#### 6.4.1 New `ActivityAction` Variants (`crates/basepass-store/src/activity.rs`)

Add five metadata-only `snake_case` variants to `ActivityAction` (preserving all 9 existing variants verbatim):
- `TravelModeEnabled` (`"travel_mode_enabled"`)
- `TravelModeDisabled` (`"travel_mode_disabled"`)
- `EmergencyAccessRequested` (`"emergency_access_requested"`)
- `EmergencyAccessResolved` (`"emergency_access_resolved"`)
- `EmergencyAccessCompleted` (`"emergency_access_completed"`)

#### 6.4.2 Travel Mode Seam (`crates/basepass-store/src/travel/**`, re-exported at `basepass_store` root)

```rust
use std::path::{Path, PathBuf};
use basepass_core::ids::VaultId;
use serde::{Deserialize, Serialize};
use crate::{BasePassVault, StoreError};

/// Synced CRDT table storing per-vault Travel Mode safe-for-travel flags.
pub const TRAVEL_MODE_TABLE: &str = "travel_mode_policies";

/// Per-vault travel safety policy stored in `travel_mode_policies`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTravelPolicy {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub share_id: Option<String>,
    pub safe_for_travel: bool,
    pub updated_at_ms: u64,
}

/// Strictly non-secret local record of a vault purged from this device during Travel Mode.
/// Never stores passwords, vault keys, or item contents — only the coordinates needed to
/// re-sync the vault from Private Base when Travel Mode is turned off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgedVaultRecord {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    pub purged_at_ms: u64,
}

/// Persisted device-local Travel Mode state manifest (strictly secret-free JSON, `0o600` on Unix).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelModeState {
    pub active: bool,
    pub activated_at_ms: Option<u64>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
}

/// Descriptor passed to [`TravelModeManager::enable_travel_mode`] for one local vault replica.
pub struct ManagedLocalVault {
    pub vault_id: VaultId,
    pub vault_name: String,
    pub db_path: PathBuf,
    pub share_id: Option<String>,
    pub resync_peers: Vec<String>,
    pub virtual_device_endpoint: Option<String>,
    /// Open vault handle to close cleanly before deleting local files (when not safe for travel).
    pub handle: Option<BasePassVault>,
}

/// Summary report returned after enabling Travel Mode and purging non-travel vaults locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelPurgeReport {
    pub kept_vault_ids: Vec<VaultId>,
    pub purged_vaults: Vec<PurgedVaultRecord>,
    pub files_removed: usize,
}

/// Summary report returned after disabling Travel Mode and re-syncing purged vaults.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TravelRestoreReport {
    pub restored_vault_ids: Vec<VaultId>,
    pub pending_resync_vault_ids: Vec<VaultId>,
}

/// Selective local vault purge and re-sync manager for Travel Mode (`T39`).
///
/// Safety invariants:
/// - **Zero CRDT delete tombstones:** Enabling Travel Mode closes non-travel `BasePassVault`
///   handles and removes local SQLite files (`.db`, `-wal`, `-shm`, `-journal`, `.privatebase*`
///   sidecars) WITHOUT issuing SQL `DELETE` statements, so remote Private Base replicas and
///   other synced devices retain 100% of items untouched.
/// - **Refuses purging the last remaining safe vault** unless at least one vault stays local
///   (or caller explicitly passes `allow_purge_all: true`).
/// - **Re-sync:** Disabling Travel Mode re-opens each purged vault with `PrivateBase::open_with`
///   (using stored `resync_peers` / `virtual_device_endpoint` / caller-supplied `Options` builder)
///   and verifies restored state cleanly.
pub struct TravelModeManager<'a> {
    personal_vault: &'a BasePassVault,
    state_file_path: PathBuf,
}

impl<'a> TravelModeManager<'a> {
    #[must_use]
    pub fn new(personal_vault: &'a BasePassVault, state_file_path: impl Into<PathBuf>) -> Self;
    pub fn ensure_schema(&self) -> Result<(), StoreError>;
    pub fn set_vault_safe_for_travel(
        &self,
        vault_id: VaultId,
        vault_name: &str,
        share_id: Option<&str>,
        safe_for_travel: bool,
        now_ms: u64,
    ) -> Result<VaultTravelPolicy, StoreError>;
    pub fn list_policies(&self) -> Result<Vec<VaultTravelPolicy>, StoreError>;
    pub fn load_state(&self) -> Result<TravelModeState, StoreError>;
    pub async fn enable_travel_mode(
        &self,
        managed_vaults: Vec<ManagedLocalVault>,
        now_ms: u64,
    ) -> Result<TravelPurgeReport, StoreError>;
    pub async fn disable_travel_mode<F>(
        &self,
        purged_vaults: &[PurgedVaultRecord],
        now_ms: u64,
        mut open_for_resync: F,
    ) -> Result<TravelRestoreReport, StoreError>
    where
        F: FnMut(&PurgedVaultRecord) -> crate::VaultOpenOptions;
}
```

#### 6.4.3 Post-Quantum Emergency Access & Guardian Recovery Seam (`crates/basepass-store/src/emergency/**`, re-exported at `basepass_store` root)

100% post-quantum (`X-Wing` recipient wrapping + `ML-DSA-65 + Ed25519` composite signatures; zero custom crypto; zero server component).

```rust
use basepass_core::ids::VaultId;
use basepass_crypto::recipient::{RecipientPublicKey, RecipientSecretKey, RecipientWrappedKey};
use basepass_crypto::signature::{VaultSignature, VaultSigningKey, VaultVerifyingKey};
use basepass_crypto::SecurityLevel;
use basepass_crypto::{SecretBytes, SecretString, VaultItemKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::{BasePassVault, StoreError};

/// Synced CRDT table storing Emergency Access guardian grants and waiting-period state.
pub const EMERGENCY_ACCESS_TABLE: &str = "emergency_access_grants";

/// Minimum configurable waiting period before an unanswered request auto-approves (1 hour).
pub const MIN_EMERGENCY_WAIT_SECS: u64 = 3_600;

/// Default waiting period (7 days).
pub const DEFAULT_EMERGENCY_WAIT_SECS: u64 = 604_800;

/// Maximum configurable waiting period (30 days).
pub const MAX_EMERGENCY_WAIT_SECS: u64 = 2_592_000;

/// Algorithm ID byte for X-Wing guardian key wrapping (`Standard`, `RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305`).
pub const EMERGENCY_WRAP_ALG_XWING_V1: u8 = 0x01;

/// Algorithm ID byte for pure FIPS 203 ML-KEM-1024 guardian key wrapping (`CNSA 2.0`, `RecipientWrapAlgorithm::HpkeMlKem1024Aes256Gcm`).
pub const EMERGENCY_WRAP_ALG_MLKEM1024_V2: u8 = 0x02;

/// Domain context for level-bound signatures (`ML-DSA-87` on CNSA 2.0, `ML-DSA-65 + Ed25519` on Standard)
/// on Emergency Access manifests & transitions.
pub const EMERGENCY_SIG_CONTEXT: &str = "Arxiph 2026 emergency-access v2";

/// Access level granted to an emergency guardian upon approval or wait-period expiry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyAccessLevel {
    /// Guardian may inspect/export vault contents read-only.
    ViewOnly,
    /// Guardian receives full vault recovery takeover material (VaultItemKey + recovery secret).
    Takeover,
}

/// Strict monotone lifecycle state for an Emergency Access guardian grant.
/// Configured with Private Base `ColumnMergeRule::Ranked` in `ensure_schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyGrantStatus {
    Invited,
    Confirmed,
    RecoveryRequested,
    Approved,
    Completed,
    Rejected,
    Revoked,
}

/// Secret payload sealed inside a guardian's X-Wing envelope (redacted in `Debug`, zeroized on drop).
#[derive(Clone)]
pub struct EmergencyRecoverySecret {
    pub vault_id: VaultId,
    pub access_level: EmergencyAccessLevel,
    pub vault_item_key: VaultItemKey,
    /// Optional 24-word Recovery Kit or takeover secret (populated only for `Takeover`).
    pub recovery_kit_words: Option<SecretString>,
    /// Optional encrypted vault backup hint / share invite URI.
    pub vault_share_hint: Option<SecretString>,
}

/// Level-polymorphic post-quantum sealed & signed Emergency Access bundle delivered to a confirmed guardian.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqEmergencyEnvelope {
    pub alg_id: u8,           // 0x02 (ML-KEM-1024) on CNSA 2.0 or 0x01 (X-Wing) on Standard
    pub signature_alg_id: u8, // 0x12 (ML-DSA-87) on CNSA 2.0 or 0x01 (ML-DSA-65+Ed25519) on Standard
    pub security_level: SecurityLevel,
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: String,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub issued_at_ms: u64,
    pub wrapped_payload: RecipientWrappedKey,
    pub grantor_verifying_key: VaultVerifyingKey,
    pub manifest_signature: VaultSignature,
}

/// Non-secret metadata view of an Emergency Access guardian grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyGrantRecord {
    pub grant_id: Uuid,
    pub vault_id: VaultId,
    pub guardian_id: String,
    pub guardian_label: String,
    pub access_level: EmergencyAccessLevel,
    pub wait_period_secs: u64,
    pub status: EmergencyGrantStatus,
    pub created_at_ms: u64,
    pub confirmed_at_ms: Option<u64>,
    pub requested_at_ms: Option<u64>,
    pub request_expires_at_ms: Option<u64>,
    pub resolved_at_ms: Option<u64>,
    pub has_sealed_envelope: bool,
}

/// Signed request/decision receipt verified under the vault's level-bound suite
/// (`ML-DSA-87` on CNSA 2.0, `ML-DSA-65 + Ed25519` on Standard).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEmergencyTransition {
    pub security_level: SecurityLevel,
    pub grant_id: Uuid,
    pub action: String, // "request" | "approve" | "reject" | "revoke"
    pub actor_id: String,
    pub occurred_at_ms: u64,
    pub signer_verifying_key: VaultVerifyingKey,
    pub signature: VaultSignature,
}

/// Manager for post-quantum Emergency Access & guardian recovery (`T40`).
pub struct EmergencyAccessManager<'a> {
    vault: &'a BasePassVault,
}

impl<'a> EmergencyAccessManager<'a> {
    #[must_use]
    pub fn new(vault: &'a BasePassVault) -> Self;

    /// Idempotently create and register `emergency_access_grants` (9-rule CRDT compliant,
    /// `ColumnMergeRule::Ranked` on `status`, `sealed_envelope_secret` declared as secret column).
    pub fn ensure_schema(&self) -> Result<(), StoreError>;

    /// Invite a guardian (`status = Invited`), validating wait period bounds (`1h..=30d`).
    pub fn invite_guardian(
        &self,
        guardian_id: &str,
        guardian_label: &str,
        access_level: EmergencyAccessLevel,
        wait_period_secs: u64,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Confirm an invited guardian once their PQ [`RecipientPublicKey`] and level-bound
    /// [`VaultVerifyingKey`] are verified, pinning `guardian_vk` (its suite must meet the vault's
    /// `SecurityLevel`), sealing [`EmergencyRecoverySecret`] and signing the manifest with
    /// `grantor_signing_key` (`ML-KEM-1024 + ML-DSA-87` on CNSA 2.0, `X-Wing + ML-DSA-65/Ed25519`
    /// on Standard).
    pub fn confirm_guardian_and_seal(
        &self,
        grant_id: Uuid,
        guardian_pk: &RecipientPublicKey,
        guardian_vk: &VaultVerifyingKey,
        recovery_secret: &EmergencyRecoverySecret,
        grantor_signing_key: &VaultSigningKey,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Pin or rotate a guardian's level-bound verifying key; later requests must be signed by it.
    pub fn pin_guardian_verifying_key(
        &self,
        grant_id: Uuid,
        guardian_vk: &VaultVerifyingKey,
    ) -> Result<(), StoreError>;

    /// List all Emergency Access grants for this vault (strictly metadata-only).
    pub fn list_grants(&self) -> Result<Vec<EmergencyGrantRecord>, StoreError>;

    /// Record a signed guardian emergency access request (`Confirmed -> RecoveryRequested`),
    /// requiring a pinned guardian verifying key, verifying `transition` under the vault's suite,
    /// and starting `wait_period_secs` from the owner's local receipt time `now_ms`.
    pub fn submit_recovery_request(
        &self,
        transition: &SignedEmergencyTransition,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Owner rejects an active recovery request (`RecoveryRequested -> Rejected`) and wipes the
    /// stored sealed envelope.
    pub fn reject_recovery_request(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Owner approves a pending request immediately (`RecoveryRequested -> Approved`), bypassing
    /// the remaining waiting period.
    pub fn approve_recovery_request_early(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Owner permanently revokes a guardian grant (`* -> Revoked`) and wipes its sealed envelope.
    pub fn revoke_grant(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<EmergencyGrantRecord, StoreError>;

    /// Evaluate wait-period expiration at `now_ms`: transitions `RecoveryRequested -> Approved`
    /// ONLY when `now_ms >= request_expires_at_ms` (never approves `Rejected` or `Revoked`!).
    pub fn evaluate_wait_periods(&self, now_ms: u64) -> Result<Vec<EmergencyGrantRecord>, StoreError>;

    /// Release the PQ sealed [`PqEmergencyEnvelope`] ONLY if `status == Approved` (or wait period
    /// has elapsed at `now_ms`), refusing early release, `Rejected`, or `Revoked` grants.
    pub fn release_envelope(
        &self,
        grant_id: Uuid,
        now_ms: u64,
    ) -> Result<PqEmergencyEnvelope, StoreError>;

    /// Offline guardian-side verification & decryption:
    /// 1. Enforces `envelope.security_level.meets(expected_min_level)`.
    /// 2. Verifies the level-bound signature against the pinned `expected_grantor_vk`.
    /// 3. Unwraps the HPKE envelope with `guardian_sk` checking domain AAD.
    /// 4. Zeroizes intermediate buffers on drop.
    pub fn open_emergency_envelope(
        envelope: &PqEmergencyEnvelope,
        guardian_sk: &RecipientSecretKey,
        expected_grantor_vk: &VaultVerifyingKey,
        expected_min_level: SecurityLevel,
    ) -> Result<EmergencyRecoverySecret, StoreError>;
}

/// Helper for guardians/owners to create a level-bound [`SignedEmergencyTransition`].
pub fn sign_emergency_transition(
    security_level: SecurityLevel,
    grant_id: Uuid,
    action: &str,
    actor_id: &str,
    occurred_at_ms: u64,
    signing_key: &VaultSigningKey,
) -> Result<SignedEmergencyTransition, StoreError>;
```

---

### Seam W4-S5 — `basepass-app` Watchtower, Shared Vaults, Import/Export & Passkeys UI (Owner: `W4-APP-VIEWS`, T22; Glue: Integrator)

**Mandatory:** Read `.agents/skills/rune/SKILL.md` before writing code!

The integrator wires these **exact** additions into `crates/basepass-app/src/{lib.rs,state.rs,worker.rs,views/{mod.rs,sidebar.rs,workspace.rs}}`:

```rust
// In crates/basepass-app/src/state.rs (Integrator glue):
// 1. Add four variants to `pub enum NavSection`:
//    NavSection::Watchtower    -> slug() = "watchtower",    label() = "Watchtower"
//    NavSection::SharedVaults  -> slug() = "shared-vaults", label() = "Shared Vaults"
//    NavSection::ImportExport  -> slug() = "import-export", label() = "Import & Export"
//    NavSection::Passkeys      -> slug() = "passkeys",      label() = "Passkeys"
//    (In `recompute_filtered()`: return `false` for Watchtower | SharedVaults | ImportExport | Passkeys.)
// 2. Add field on `ZeroizingVaultState`:
//    pub w4_views: crate::w4_views_state::W4ViewsState,
//    (ZeroizingVaultState::drop calls `self.w4_views.clear_and_zeroize();`)
// 3. In `AppState::apply_worker_event`:
//    WorkerEvent::W4Views(ev) => crate::w4_views_state::apply_w4_views_event(self, ev, now, tx),
// 4. In `SCENES`: append `crate::w4_views_state::W4_VIEWS_SCENES` (Section 9.1).

// In crates/basepass-app/src/worker.rs (Integrator glue):
// 1. Add `WorkerCommand::W4Views(crate::w4_views_state::W4ViewsCommand)`
// 2. Add `WorkerEvent::W4Views(crate::w4_views_state::W4ViewsEvent)`
// 3. Forward `WorkerCommand::W4Views(cmd)` to `crate::w4_views_worker::handle_w4_views_command(...)`.
```

#### Frozen types owned by `W4-APP-VIEWS` (`crates/basepass-app/src/w4_views_state.rs`)

```rust
use std::path::PathBuf;
use basepass_core::ids::ItemId;
use basepass_core::passkey::StoredPasskey;
use basepass_crypto::secret::{SecretBytes, SecretString};
use basepass_import::{
    ExportFormat, ImportFormat, ImportPreview, ImportReport, ImportWarning,
};
use basepass_store::{
    EvictionRotationReport, EvidenceExportReport, SharedMemberInfo, SharedVaultSummary, VaultRole,
};
use basepass_watchtower::{IssueSeverity, WatchtowerFinding, WatchtowerReport};
use rune::TextEdit;

/// Category filter tabs on the Watchtower security dashboard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WatchtowerFilter {
    #[default]
    All,
    Weak,
    Reused,
    Aged,
    InsecureUri,
    ExpiringCard,
    Missing2fa,
    Breached,
}

/// Watchtower dashboard state (offline audit + explicit opt-in padded HIBP scan).
pub struct WatchtowerViewState {
    pub report: Option<WatchtowerReport>,
    pub filter: WatchtowerFilter,
    pub selected_finding_index: Option<usize>,
    pub hibp_opt_in: bool,
    pub hibp_scanning: bool,
    pub last_hibp_error: Option<String>,
}

/// Shared Vaults / Collections RBAC, member invite, eviction rotation, & `.pbevidence` state.
pub struct SharedVaultsViewState {
    pub vaults: Vec<SharedVaultSummary>,
    pub selected_share_id: Option<String>,
    pub members: Vec<SharedMemberInfo>,
    pub invite_modal_open: bool,
    pub invite_label_edit: TextEdit,
    pub invite_role: VaultRole,
    pub last_invite_uri: Option<SecretString>,
    pub last_rotation_report: Option<EvictionRotationReport>,
    pub last_evidence_report: Option<EvidenceExportReport>,
    pub error_message: Option<String>,
}

/// Step machine for the Preview-Before-Write Import/Export wizard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImportWizardStep {
    #[default]
    ChooseFormat,
    Configure,
    Preview,
    Complete,
}

/// Import & Export UI state (Bitwarden first-class, KDBX, 1PUX, Proton, Dashlane, CSV, CXF, `.privatebase-backup`).
pub struct ImportExportViewState {
    pub step: ImportWizardStep,
    pub selected_import_format: ImportFormat,
    pub selected_export_format: ExportFormat,
    pub source_file_name: Option<String>,
    pub source_bytes: Option<SecretBytes>,
    pub import_password_edit: TextEdit, // TextEdit::new("").secure()
    pub export_password_edit: TextEdit, // TextEdit::new("").secure()
    pub folders_as_tags: bool,
    pub preview: Option<ImportPreview>,
    pub last_import_report: Option<ImportReport>,
    pub last_export_warnings: Vec<ImportWarning>,
    pub busy: bool,
    pub error_message: Option<String>,
}

/// Passkey inventory row combining `ItemId`, owning item title, and non-secret `StoredPasskey` metadata.
#[derive(Debug, Clone)]
pub struct PasskeyInventoryEntry {
    pub item_id: ItemId,
    pub item_title: String,
    pub passkey: StoredPasskey,
}

/// Passkeys management view state (standalone & login-attached passkeys, PQ ML-DSA vs classical badges).
pub struct PasskeysViewState {
    pub entries: Vec<PasskeyInventoryEntry>,
    pub selected_credential_id_hex: Option<String>,
    pub rp_filter_edit: TextEdit,
    pub pq_only_filter: bool,
}

/// Aggregated Wave 4 feature-views state embedded on `ZeroizingVaultState`.
#[derive(Default, Debug)]
pub struct W4ViewsState {
    pub watchtower: WatchtowerViewState,
    pub shared_vaults: SharedVaultsViewState,
    pub import_export: ImportExportViewState,
    pub passkeys: PasskeysViewState,
}

impl W4ViewsState {
    /// Zeroize every password input, raw import bytes, invite URI, and sensitive preview on vault lock.
    pub fn clear_and_zeroize(&mut self);
}

/// Dismiss any open Wave 4 modal (`shared-vaults/invite-modal`, etc.) on Escape.
pub fn dismiss_open_overlay(unlocked: &mut crate::state::ZeroizingVaultState) -> bool;

/// Off-UI-thread commands for T22 views.
pub enum W4ViewsCommand {
    RunOfflineWatchtower,
    RunOptInHibpScan,
    RefreshSharedVaults,
    InviteSharedMember { share_id: String, role: VaultRole, label: Option<String> },
    ExportComplianceEvidence { share_id: String },
    PreviewImport { format: ImportFormat, bytes: SecretBytes, password: Option<SecretString> },
    CommitPendingImport { format: ImportFormat, bytes: SecretBytes, password: Option<SecretString>, folders_as_tags: bool },
    ExportVault { format: ExportFormat, dest_path: PathBuf, password: Option<SecretString> },
    RefreshPasskeys,
}

/// Off-UI-thread events delivered back to `AppState` for T22 views.
pub enum W4ViewsEvent {
    WatchtowerUpdated(Box<WatchtowerReport>),
    HibpScanFailed { message: String },
    SharedVaultsLoaded { vaults: Vec<SharedVaultSummary>, members: Vec<SharedMemberInfo> },
    SharedInviteCreated { invite_uri: SecretString },
    EvidenceExported(Box<EvidenceExportReport>),
    ImportPreviewReady(Box<ImportPreview>),
    ImportCommitted(Box<ImportReport>),
    VaultExported { format: ExportFormat, warnings: Vec<ImportWarning> },
    PasskeysLoaded(Vec<PasskeyInventoryEntry>),
    Error { message: String },
}
```

#### Frozen view entrypoints (`W4-APP-VIEWS`)
- `views::watchtower::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` and `inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` — health score hero gauge, severity counts (icon + text), category filter pills, opt-in HIBP privacy callout + trigger button, finding rows linking directly to the affected vault item.
- `views::shared_vaults::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` — shared vaults list, member RBAC table (`Owner`/`Admin`/`Editor`/`Viewer`/`Custom`), Invite Member `Dialog` (`.content_key`, `.body_padded(true)`, `.fit()`), key-version & PQ X-Wing rotation badge, `.pbevidence` export card, explicit `"Personal vault is never tenant-escrowed"` notice.
- `views::import_export::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El` and `inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` — Bitwarden featured prominently (JSON, Encrypted JSON, CSV, ZIP + clear account-restricted re-export callout), preview table with counts/skipped/warnings before commit, KDBX4 / CXF / `.privatebase-backup` export panel with v1 attachment-exclusion callout.
- `views::passkeys::main_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` and `inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El` — RP-grouped passkey list, PQ `ML-DSA-65` / `ML-DSA-44` vs classical `ES256`/`EdDSA` badges (icon + text), `sign_count`, backup flags (`BE`/`BS`), PRF enabled indicator, and linked item jump button.

> **Icon hygiene:** Use ONLY icons already bundled in `basepass_theme::icons::raw` (`SHIELD_CHECK`, `SHIELD_ALERT`, `TRIANGLE_ALERT`, `OCTAGON_ALERT`, `USERS`, `UPLOAD`, `DOWNLOAD`, `KEY_ROUND`, `FINGERPRINT_PATTERN`, `GLOBE`, `FILE_TEXT`, `CHECK`, `CIRCLE_CHECK`, `CIRCLE_X`, `LOCK`, `SEARCH`, `REFRESH_CW`, `PLUS`, `X`, `COPY`, `SEND`, `INBOX`, `BOT`, `CLOCK`, `STAR`, `TRASH`, `FOLDER`, `TAG`, `SETTINGS`). Never invent unbundled icon names!

---

### Seam W4-S6 — `basepass-app` Responsive Mobile & Tablet Layouts (Owner: `W4-APP-RESPONSIVE`, T23; Glue: Integrator)

**Mandatory:** Read `.agents/skills/rune/SKILL.md` before writing code!
Verified Rune `9f5126a` APIs: `Cx::window_width() -> f32`, `Cx::window_size() -> (f32, f32)`, `Cx::safe_area() -> [f32; 4]` (`[top, right, bottom, left]`), `rune_kit_core::{Drawer, DrawerState, Sheet, SheetState, SwipeRow, SwipeAction, SwipeActions, SwipeState, SplitView}`.

#### Frozen breakpoints, state & view entrypoints (`crates/basepass-app/src/responsive_state.rs`, `views/responsive.rs`)

```rust
use std::rc::Rc;
use basepass_core::ids::ItemId;
use basepass_theme::{BasePassExt, Kit};
use rune::{Cx, El};
use rune_kit_core::{DrawerState, SheetState, SwipeState};
use crate::state::{AppState, NavSection, SceneEntry, ZeroizingVaultState};

/// Viewport breakpoint thresholds (logical points).
pub const COMPACT_MAX_WIDTH: f32 = 640.0;
pub const MEDIUM_MAX_WIDTH: f32 = 1024.0;

/// Minimum touch target size on Compact / Medium viewports (WCAG / Apple HIG / Material).
pub const MOBILE_TOUCH_TARGET_PT: f32 = 44.0;

/// Canonical phone and tablet headless verification viewport sizes (`--size WxH`).
pub const PHONE_VIEWPORT_SIZE: (f32, f32) = (390.0, 844.0);
pub const TABLET_VIEWPORT_SIZE: (f32, f32) = (820.0, 1180.0);

/// Responsive layout tier derived from `Cx::window_width()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutClass {
    /// Phone (`< 640 pt`): single-pane stack (`List` <-> `Detail`), bottom tab bar, slide-over `Drawer`, `SwipeRow` actions.
    Compact,
    /// Tablet (`640..1024 pt`): 2-pane split (main + inspector) with slide-over `Drawer` for sidebar navigation.
    Medium,
    /// Desktop (`>= 1024 pt`): existing 3-pane `SplitView` (sidebar + list + detail).
    Expanded,
}

/// Active push-stack pane in [`LayoutClass::Compact`] (phone) mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MobilePane {
    #[default]
    List,
    Detail,
}

/// Primary bottom-bar tab buckets in [`LayoutClass::Compact`] (phone) mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MobileTab {
    #[default]
    Vault,
    Watchtower,
    Sharing,
    Security,
}

/// Owned responsive shell state embedded on `AppState` (`pub responsive: ResponsiveState`).
#[derive(Default)]
pub struct ResponsiveState {
    pub nav_drawer: DrawerState,
    pub actions_sheet: SheetState,
    pub swipe_state: SwipeState<ItemId>,
    pub mobile_pane: MobilePane,
    pub mobile_tab: MobileTab,
    pub mobile_search_open: bool,
    /// Optional explicit override for unit tests; live & CLI `--size` scenes use `None` (driven by `cx.window_width()`).
    pub forced_class: Option<LayoutClass>,
}

impl ResponsiveState {
    pub fn open_nav_drawer(&mut self);
    pub fn close_nav_drawer(&mut self);
    pub fn open_detail(&mut self);
    pub fn back_to_list(&mut self);
    pub fn dismiss_overlays(&mut self) -> bool;
    pub fn reset_on_lock(&mut self);
}

/// Classify a viewport width into [`LayoutClass`].
#[must_use]
pub fn layout_class(window_width: f32) -> LayoutClass;

/// Resolve effective [`LayoutClass`] honoring `forced` if set, else `layout_class(window_width)`.
#[must_use]
pub fn effective_layout_class(window_width: f32, forced: Option<LayoutClass>) -> LayoutClass;

/// Compute safe lock-screen card width so `lock_screen::view` never overflows on 390 pt phones.
#[must_use]
pub fn adapt_lock_screen_width(window_width: f32, safe_area: [f32; 4]) -> f32;

/// Render the responsive unlocked workspace for `Compact` (phone) and `Medium` (tablet) viewports;
/// returns `None` when `effective_layout_class == LayoutClass::Expanded` so desktop `workspace::view`
/// renders the existing 3-pane `SplitView` byte-for-byte identically!
#[must_use]
pub fn workspace_shell(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    cx: &mut Cx<AppState>,
    k: &Rc<Kit>,
    ext: &BasePassExt,
    sidebar_el: El,
    main_pane: El,
    detail_el: El,
    layer: &mut Vec<El>,
) -> Option<El>;

/// Wrap a compact mobile item row with `rune_kit_core::SwipeRow` quick actions (Copy secret / Favorite / Trash).
#[must_use]
pub fn wrap_mobile_swipe_row(
    state: &AppState,
    item_id: ItemId,
    is_favorite: bool,
    row_el: El,
    cx: &Cx<AppState>,
    k: &Kit,
) -> El;

/// Named Wave 4 responsive scenes appended to `state::SCENES` (Section 9.2).
pub const RESPONSIVE_SCENES: &[SceneEntry];
```

> **Integrator glue for `W4-APP-RESPONSIVE`:**
> - Lower `MIN_WINDOW_SIZE` in `crates/basepass-app/src/lib.rs` from `(720.0, 480.0)` to `(320.0, 480.0)`.
> - Add `pub responsive: crate::responsive_state::ResponsiveState` to `AppState` (call `self.responsive.reset_on_lock()` in `AppState::lock`, and `self.responsive.open_detail()` inside `AppState::select_item` when `layout_class` is `Compact` or via click handler).
> - In `views/workspace.rs`: check `if let Some(el) = crate::views::responsive::workspace_shell(state, unlocked, cx, k, ext, sidebar_el, main_pane, detail_el, layer) { return el; }` before returning the desktop 3-pane `SplitView` (preserving 100% of existing desktop scenes untouched!).
> - In `views/lock_screen.rs`: use `crate::views::responsive::adapt_lock_screen_width(cx.window_width(), cx.safe_area())` for the lock card width so phone lock screens never clip horizontally.
> - In `lib.rs` `on_key_capture`: call `state.responsive.dismiss_overlays()` on `Escape` before falling through.
> - Append `RESPONSIVE_SCENES` to `state::SCENES`. *(Note: every responsive scene MUST render with 0 overflows at BOTH its target `--size` (`390x844` / `820x1180`) AND `DEFAULT_WINDOW_SIZE` (`1180x740`) so existing `app_headless::all_scenes_render_cleanly_in_light_dark_and_increased_contrast` passes unmodified!)*

---

### Seam W4-S7 — MV3 Cross-Browser Extension & Safari Web Extension Skeleton (Owner: `W4-EXTENSION`, T31)

Directory root: `extension/` (**NEVER edit `extension/tokens/basepass.css`** — import it read-only).

#### 6.7.1 Decided TypeScript & Build Tooling
- **Language:** TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `target: "ES2022"`, `module: "ESNext"`, `moduleResolution: "bundler"`).
- **Package manager & build:** `extension/package.json` (`"private": true`, `"type": "module"`) declaring `typescript` (`^5.8.3`) and `esbuild` (`^0.25.2`) as `devDependencies`, driven by `extension/scripts/build.mjs` which produces four ready-to-load MV3 bundles:
  - `extension/dist/chrome/`
  - `extension/dist/firefox/`
  - `extension/dist/edge/`
  - `extension/dist/safari/`
  *(Zero React/Vue/heavy UI framework bloat — vanilla strict TypeScript + Web Components / Closed Shadow DOM + `extension/tokens/basepass.css` so the entire extension bundle stays fast and well under the `< 1.5 MiB` gzipped Paired Mode budget per Ruling #2!)*
- **Unit tests:** Standard Node built-in test runner (`node:test` + `node:assert/strict`) in `extension/tests/*.test.ts` (runnable via `bun test` OR `node --experimental-strip-types --test`, zero extra test-framework downloads required on Machine 333!).
- **WASM integration:** `extension/src/wasm/loader.ts` loads the Paired Mode `basepass-wasm` artifact (`basepass_wasm.js` + `basepass_wasm_bg.wasm`, built with default features — NO `standalone-sync`) strictly inside the **background service worker** (`extension/src/background/`), with a typed `WasmCryptoBridge` interface and pure-TS test double so offline tests verify URI matching, RP ID checks, generator, and envelope validation even before `wasm-pack` runs.

#### 6.7.2 Mandatory Security & Protocol Boundaries (`T31` + `W3-SEAM-REVIEW` S2)
1. **Zero secrets in content scripts (`extension/src/content/**`):**
   - Content scripts MUST NEVER store, log, or cache passwords, TOTP codes, notes, pairing keys, or `ItemPayload` objects in variables across events, DOM attributes, `localStorage`, `sessionStorage`, or `chrome.storage`.
   - Content scripts ONLY:
     - Detect username/password/OTP `<input>` fields and render an isolated **Closed Shadow DOM** (`attachShadow({ mode: "closed" })`) inline autofill menu styled with `extension/tokens/basepass.css`.
     - Send metadata-only origin/frame messages (`QUERY_MATCHES`, `REQUEST_FILL`, `PASSKEY_CREATE_REQUEST`, `PASSKEY_GET_REQUEST`) to the background service worker.
     - Receive single-use fill instructions strictly in response to an explicit user click/gesture, populate the target `<input>` element via native value setter + `input`/`change` events, and immediately discard the local reference.
     - Never auto-fill hidden fields, cross-origin iframes without explicit user click, or `http://` pages without warning.
2. **Native Messaging Bridge Protocol (`extension/src/background/native_host.ts`):**
   - Connects to `"io.basepass.native_host"` (`NATIVE_HOST_NAME` in `crates/basepass-native-host/src/lib.rs`) using the exact `NativeRequestEnvelope` / `NativeResponseEnvelope` schema from `crates/basepass-native-host/src/bridge.rs`:
     - Control ops: `host_info`, `pair_start`, `pair_finish`, `pair`, `unpair`.
     - Vault IPC ops: `ping`, `status`, `unlock`, `lock`, `item_query`, `item_get`, `totp_code`, `passkey_create`, `passkey_get`, `clipboard_copy`.
   - **S2 topology compliance:** Never double-wrap `WasmIpcClient` inside `NativeHostBridge`! Use `NativeRequestEnvelope` when connected through `basepass-native-host`; expose `WasmIpcClient` behind a clearly separated `DirectTunnelTransport` interface for future raw-passthrough mode.
3. **Browser Manifests (`extension/manifests/`):**
   - `chrome.manifest.json`: MV3, `background.service_worker`, permissions `["nativeMessaging", "activeTab", "scripting", "storage", "alarms"]`, `content_security_policy` allowing `wasm-unsafe-eval` for WASM instantiation in extension pages only.
   - `firefox.manifest.json`: MV3, `background.scripts` + `browser_specific_settings.gecko.id = "basepass@basepass.app"` (matching `DEFAULT_FIREFOX_EXTENSION_ID` in `crates/basepass-native-host/src/manifest.rs`!), `strict_min_version: "128.0"`.
   - `edge.manifest.json`: MV3 Chromium manifest aligned with Edge native messaging host registration.
   - `safari.manifest.json`: MV3 Safari Web Extension manifest (`background.service_worker`, `persistent: false`).
4. **Safari Web Extension Project Skeleton (`extension/safari/`):**
   - `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift` (`NSObject`, `NSExtensionRequestHandling`, translating Safari `beginRequest(with:)` native messages to BasePass desktop IPC / App Group `group.io.basepass.vault` with fail-closed error handling, zero secrets logged).
   - `extension/safari/Shared (Extension)/Info.plist` (`NSExtensionPointIdentifier = com.apple.Safari.web-extension`).
   - `extension/safari/Shared (Extension)/BasePassSafariExtension.entitlements` (App Sandbox, App Group `group.io.basepass.vault`, Keychain Sharing `$(AppIdentifierPrefix)io.basepass.shared`).
   - `extension/safari/BasePassSafariExtension.xcodeproj/project.pbxproj` (minimal valid Xcode project skeleton referencing the extension target and shared web resources) + `extension/safari/README.md`.

---

## 7. Acyclic Crate Dependency DAG (Wave 4 Additions)

- `basepass-platform` -> adds optional (`ipc` feature only) `encrypted-sqlite`, `base64`, `serde`, `serde_json`, plus `dirs` on Windows; enables `fido2` by default on macOS/Windows (opt-in on Linux). Remains 100% Rune-free.
- `basepass-ssh` *(new)* -> `basepass-core`, `basepass-crypto`, `basepass-platform`, `basepass-store`, `ssh-agent-lib`, `ssh-key`, `async-trait`, `base64`, `hex`, `serde`, `sha2`, `thiserror`, `tokio`, `zeroize` (strictly `#![forbid(unsafe_code)]`, 100% Rune-free).
- `basepass-store` -> **unchanged dependency graph** (`travel` & `emergency` use existing `basepass-crypto`, `basepass-core`, `privatebase`, `sqlite-change-capture`, `serde`, `serde_json`, `uuid`, `zeroize`). Remains 100% Rune-free.
- `basepass-cli` -> adds `basepass-import.workspace = true`, `basepass-watchtower.workspace = true` (strictly Rune-free).
- `basepass-native-host` & `basepass-mcp` -> reuse `basepass-platform::ipc::PairedCredentialFile` (zero new dependencies; strictly Rune-free).
- `basepass-app` -> adds `basepass-import.workspace = true`, `basepass-ssh.workspace = true`, `base64.workspace = true`, `serde_json.workspace = true`, `passkey-crypto`, `passkey-types`, `url`; enables `fido2` by default on macOS/Windows (opt-in on Linux). Remains the ONLY app crate depending on `rune` / `rune-kit-core`.
- `basepass-ffi` -> **unchanged dependency graph** (remains 100% free of `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`).
- `basepass-wasm` -> **unchanged dependency graph** (Paired Mode default stays `< 1.5 MiB` gzipped; `standalone-sync` remains opt-in).

---

## 8. Verified Third-Party Crate & Tooling Versions

All versions below were verified against `~/.cargo/registry/src/index.crates.io-*`, `privatebase@7cb9c50d`, or `docs.rs` (2026-12-30). Use these exact versions — never invent alternatives:

| Crate / Tool | Exact Version / Features | Verified Source | Consuming Lane(s) |
|---|---|---|---|
| `ssh-agent-lib` | `0.6.0` *(uses `ssh-key 0.6.x` in its public `Session`/`Identity`/`SignRequest` API — do NOT pair with `ssh-key 0.7`!)* | `docs.rs` (`ssh-agent-lib 0.6.0`, 2026-12-30) | `W4-SSH` |
| `ssh-key` | `0.6.7`, `features = ["std", "encryption", "ed25519", "ecdsa", "p256", "p384", "p521", "rsa", "rand_core"]` *(Note: `0.7.0` is in cache for `ed25519-dalek 3.0`, but `ssh-agent-lib 0.6.0` requires `0.6.x`; verify during Integrator Gate!)* | `docs.rs` / `crates.io` (`0.6.7`, 2026-12-30) | `W4-SSH` |
| `sha2` | `0.10.9` *(for `data_sha256_hex` digest in `SshSignApprovalRequest` — already in `Cargo.lock`)* | `Cargo.lock` & registry cache | `W4-SSH` |
| `passkey-types` | `0.6.1` | `crates/basepass-core/Cargo.toml` | `W4-HARDEN` (`basepass-app`) |
| `passkey-crypto` | `0.1.2`, `default-features = false, features = ["rust-crypto"]` | `crates/basepass-core/Cargo.toml` | `W4-HARDEN` (`basepass-app`) |
| `url` | `2.5.9` | `crates/basepass-core/Cargo.toml` | `W4-HARDEN` (`basepass-app`) |
| `async-trait` | `0.1.92` | `crates/basepass-store/Cargo.toml` | `W4-SSH` |
| `dirs` | `7.0.0` | `crates/basepass-platform/Cargo.toml` | `W4-HARDEN`, `W4-SSH` |
| `hex` | `0.4.3` | `crates/basepass-store/Cargo.toml` | `W4-SSH`, `W4-HARDEN`, `W4-APP-VIEWS` |
| `inquire` | `0.9.5` | `crates/basepass-cli/Cargo.toml` | `W4-CLI` |
| `tempfile` | `3.27.0` (dev-dep) | Workspace dev-deps | All Rust lanes |
| `typescript` *(npm)* | `^5.8.3` *(host has global `tsc 7.0.2` / `bun 1.4.2` / `node v26.13.1` / `pnpm 11.25.0`)* | Host toolchain check (2026-12-30) | `W4-EXTENSION` |
| `esbuild` *(npm)* | `^0.25.2` *(unverified on offline registry; `build.mjs` supports `esbuild` when installed and `bun build` fallback)* | Declared devDependency | `W4-EXTENSION` |

---

## 9. Named Headless Rune Scenes (Mandatory for `W4-APP-VIEWS`, `W4-APP-RESPONSIVE` & Integrator)

All 18 existing Wave 2 + Wave 3 scenes remain untouched. Wave 4 adds **8 deterministic headless scenes** (26 total; zero filesystem, zero network, zero background threads, zero animating frames at rest, 0 layout overflows, `App::strict_keys(true)`):

### 9.1 `W4-APP-VIEWS` Scenes (`pub const W4_VIEWS_SCENES: &[SceneEntry]` in `crates/basepass-app/src/w4_views_state.rs`)
1. **`views-watchtower`** — Unlocked dark workspace on `NavSection::Watchtower` showing overall health score gauge, category counts (weak, reused, aged, insecure HTTP, expiring card, missing 2FA), opt-in HIBP privacy notice, and selected finding inspector.
2. **`views-shared-vaults`** — Unlocked dark workspace on `NavSection::SharedVaults` showing shared vaults list, member RBAC roles (`Owner`/`Admin`/`Editor`/`Viewer`), PQ X-Wing key rotation status, `.pbevidence` export card, and personal-vault isolation notice.
3. **`views-import-export`** — Unlocked dark workspace on `NavSection::ImportExport` showing the Import/Export wizard at `ImportWizardStep::Preview` with Bitwarden import preview counts (logins, cards, notes, SSH keys, passkeys, folders, collections, skipped items, warnings) and Export options.
4. **`views-passkeys`** — Unlocked dark workspace on `NavSection::Passkeys` showing stored passkeys across Relying Parties with both a post-quantum `ML-DSA-65` passkey badge and a classical `ES256` passkey badge, `sign_count`, backup flags (`BE`/`BS`), and PRF status.

### 9.2 `W4-APP-RESPONSIVE` Scenes (`pub const RESPONSIVE_SCENES: &[SceneEntry]` in `crates/basepass-app/src/responsive_state.rs`)
5. **`responsive-phone-list`** — Unlocked dark workspace in phone `Compact` layout showing the mobile top bar, `SwipeRow`-enabled item list, and bottom navigation tab bar (verified at `--size 390x844` AND clean at `1180x740`).
6. **`responsive-phone-detail`** — Unlocked dark workspace in phone `Compact` layout pushed to `MobilePane::Detail` showing the Back header bar and Resend-style Secret Wells without horizontal overflow (verified at `--size 390x844` AND clean at `1180x740`).
7. **`responsive-phone-drawer`** — Unlocked dark workspace in phone `Compact` layout with the slide-over navigation `Drawer` open over the vault list (verified at `--size 390x844` AND clean at `1180x740`).
8. **`responsive-tablet-split`** — Unlocked dark workspace in tablet `Medium` 2-pane split layout (main list + detail inspector, sidebar collapsed into `Drawer` trigger) (verified at `--size 820x1180` AND clean at `1180x740`).

Integrator verification commands:
```bash
# Desktop scenes (all 22 desktop + W4-APP-VIEWS scenes at default 1180x740):
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo run -p basepass-app --features tooling -- \
  --scene <name> --tree /tmp/basepass-w4-<name>.json --snap /tmp/basepass-w4-<name>.png

# Phone responsive scenes (390x844):
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo run -p basepass-app --features tooling -- \
  --size 390x844 --scene <phone-scene> \
  --tree /tmp/basepass-w4-<phone-scene>.json --snap /tmp/basepass-w4-<phone-scene>.png

# Tablet responsive scene (820x1180):
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target \
  cargo run -p basepass-app --features tooling -- \
  --size 820x1180 --scene responsive-tablet-split \
  --tree /tmp/basepass-w4-responsive-tablet-split.json --snap /tmp/basepass-w4-responsive-tablet-split.png
```

---

## 10. Mandatory Lane Report Template (`lane-reports/W4-<LANE>.md`)

Every writer lane MUST finish by writing `lane-reports/W4-<LANE>.md` with these exact 8 sections:

1. **Summary & Owned Files Written** (exact file paths created/modified/deleted)
2. **Public API Exposed & Frozen Seam Compliance** (confirming every signature in Section 6)
3. **Dependency Asks (for Integrator)** (exact crate names, versions, features, and target `Cargo.toml`s — especially root `Cargo.toml`, `crates/basepass-platform/Cargo.toml`, and `crates/basepass-app/Cargo.toml`)
4. **Glue / Cross-File Requests (for Integrator)** (exact lines needed in integrator-owned files, if any)
5. **Crate APIs Verified vs Assumed** (listing which upstream `privatebase@7cb9c50d`, `rune@9f5126a`, `ssh-agent-lib@0.6.0`, `ssh-key@0.6.7`, and workspace crate APIs were verified from source vs docs)
6. **Tests Written** (unit/integration/headless/TS test names and exact invariants asserted)
7. **Post-Quantum** (mandatory: list all PQ/hybrid primitives used AND a "Still Classical" table listing every classical primitive touched and the external standard/hardware reason)
8. **Open Questions / Risks**

---

## 11. Integrator Gate (Mandatory Before Commit & Push)

All Cargo commands MUST use `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, run strictly **one build at a time** (never parallel cargo builds, never whole-workspace `--release`), and never wait on `/tmp/theuth-build.lock`.

1. **Pin & manifest wiring:** Keep all 11 Private Base crates in root `Cargo.toml` pinned to `7cb9c50df873b018cdfe46c2f99a5d2838f62b18`. Add `basepass-import` and `basepass-ssh` to root `[workspace.dependencies]`. Wire `basepass-platform/Cargo.toml` (`ipc` feature optional deps + Ruling #4 macOS/Windows default `fido2`) and `basepass-app/Cargo.toml` (`basepass-import`, `basepass-ssh`, `passkey-crypto`, `passkey-types`, `url`, `base64`, `serde_json`, Ruling #4 macOS/Windows default `fido2`).
2. **App glue wiring:** Wire `W4-HARDEN`, `W4-SSH`, `W4-APP-VIEWS`, and `W4-APP-RESPONSIVE` into `crates/basepass-app/src/{lib.rs,main.rs,state.rs,worker.rs,desktop_state.rs,desktop/mod.rs,views/{mod.rs,sidebar.rs,workspace.rs,lock_screen.rs}}` per Section 6.
3. **Workspace check:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   ```
4. **Workspace tests (including mandatory regressions):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-store --test store_schema --test store_sync_history --test travel_mode --test emergency_access
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test --workspace --no-fail-fast
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-watchtower --no-default-features
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo test -p basepass-wasm --features standalone-sync
   ```
5. **Clippy (zero warnings):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   ```
6. **Formatting:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
7. **WASM32 check & clippy (default Paired Mode + opt-in `standalone-sync`):**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-crypto -p basepass-core -p basepass-ipc -p basepass-wasm --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-watchtower --no-default-features --target wasm32-unknown-unknown
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --target wasm32-unknown-unknown -p basepass-wasm --lib --no-deps -- -D warnings
   ```
8. **iOS FFI check & desktop-crate isolation:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p basepass-ffi --target aarch64-apple-ios
   ```
   Verify `cargo tree -p basepass-ffi` contains **zero** matches for `rune`, `interprocess`, `nix`, `basepass-ipc`, `arboard`, `inquire`, `basepass-agent`, `basepass-import`, `basepass-watchtower`, `basepass-mcp`, `basepass-ssh`, `ssh-agent-lib`, `ssh-key`, `ctap-hid-fido2`.
9. **Headless Rune scenes (all 26 scenes):** Run `basepass-app --features tooling -- --scene <name> --tree <json> --snap <png>` for all 18 Wave 2+3 scenes, all 4 `W4-APP-VIEWS` scenes (`1180x740`), all 3 phone scenes (`--size 390x844`), and `responsive-tablet-split` (`--size 820x1180`). Verify exit code `0`, 0 duplicate-sibling-key warnings, 0 layout overflows, 0 animating frames at rest, and visually inspect the 8 new Wave 4 PNGs.
10. **Browser extension verification (`W4-EXTENSION`):**
    - Type-check `extension/` (`tsc --noEmit -p extension/tsconfig.json`).
    - Run `extension/` unit tests (`bun test extension/tests` or `node --experimental-strip-types --test extension/tests/*.test.ts`).
    - Validate all 4 MV3 manifests (`chrome`, `firefox`, `edge`, `safari`) as valid JSON and verify zero secret-storage or `WasmIpcClient` references inside `extension/src/content/**`.
    - Run `extension/scripts/build.mjs` (if `esbuild` or `bun` available) and verify output bundle size stays well under `1.5 MiB` gzipped.
11. **Android & `cargo-deny` (if installed):** If Android NDK or `cargo-deny` is unavailable on Machine `333`, record it honestly in `lane-reports/W4-INTEGRATION.md` (and manually verify licenses of `ssh-agent-lib` and `ssh-key` against `deny.toml`).
12. **Static hygiene audit:** Verify 0 `.unwrap()`/`.expect()` outside tests, 0 `todo!()`/`unimplemented!()`/`#[ignore]`, 0 `orchidb`, and write `lane-reports/W4-INTEGRATION.md` including a consolidated Post-Quantum inventory.
13. **Commit crate by crate and push `main`:** Commit workspace/lockfile + each logical unit cleanly (e.g., `feat(platform,native-host,mcp): unified PairedCredentialFile and persistent desktop IPC store`, `feat(ssh): desktop OpenSSH agent and Git commit signing`, `feat(store): Travel Mode and post-quantum Emergency Access`, `feat(cli): bp read, inject, run, health and full import/export`, `feat(app): Watchtower, Shared Vaults, Import/Export, Passkeys and responsive layouts`, `feat(extension): MV3 cross-browser extension and Safari skeleton`, `docs(wave-4): add integration report`), then push `main`.

---

## 12. Unresolved Questions / Open Decisions (With Recommended Answers)

1. **`ssh-agent-lib` (`0.6.0`) + `ssh-key` (`0.6.7`) vs workspace `ed25519-dalek 3.0` (`ssh-key 0.7`):**
   - `ssh-agent-lib 0.6.0` exposes `ssh-key 0.6.x` types (`ssh-key 0.6.7`), which pulls a second minor copy of `ed25519-dalek 2.x` alongside `privatebase`'s `ed25519-dalek 3.0` (isolated strictly inside `basepass-ssh` and desktop `basepass-app`, never in `basepass-ffi` or `basepass-wasm`).
   - **Recommendation:** Accept the isolated `ssh-key 0.6.7` dependency inside `basepass-ssh` for Wave 4 so we strictly reuse audited `ssh-agent-lib 0.6.0` without hand-rolling SSH agent framing, and upgrade to `ssh-agent-lib 0.7+` once upstream adopts `ssh-key 0.7`.
2. **Windows OpenSSH agent named pipe name (`\\.\pipe\openssh-ssh-agent` vs BasePass-namespaced pipe):**
   - OpenSSH on Windows defaults to `\\.\pipe\openssh-ssh-agent` (which conflicts if Microsoft's Windows `ssh-agent` service is already running), whereas a user-SID pipe (`\\.\pipe\basepass-ssh-agent-<SID>`) never collides and allows explicit `SSH_AUTH_SOCK` opt-in.
   - **Recommendation:** Default to `\\.\pipe\basepass-ssh-agent-<SID>` (matching BasePass's IPC pipe convention and avoiding clashes with the Windows OpenSSH service), with an optional explicit endpoint override so users who disable Windows's built-in service can bind `\\.\pipe\openssh-ssh-agent`.
3. **Emergency Access (`T40`) — Independent 1-of-N guardian grants vs k-of-n Shamir threshold recovery:**
   - Wave 4 specifies independent per-guardian PQ X-Wing grants with individually configurable waiting periods (`1h..=30d`) and ML-DSA-65 + Ed25519 signed state transitions, requiring zero custom GF(256) secret-sharing math.
   - **Recommendation:** Ship independent per-guardian grants in Wave 4 (matching standard password manager Emergency Access UX and keeping zero hand-rolled crypto); defer k-of-n threshold guardian recovery to a later wave only if an audited Shamir crate or upstream Private Base threshold primitive is added.
4. **Browser extension (`T31`) build bundler (`esbuild` vs `bun build`):**
   - Machine `333` has `bun 1.4.2`, `node v26.13.1`, `pnpm 11.25.0`, and `tsc 7.0.2` preinstalled, while `esbuild` requires `pnpm install`.
   - **Recommendation:** Keep `esbuild` declared in `extension/package.json` for standard CI portability (`pnpm build`), with `extension/scripts/build.mjs` transparently using `bun build` if `node_modules/esbuild` is not installed, and `node:test` for zero-dependency unit tests.
5. **Travel Mode (`T39`) personal vault default:**
   - Marking `personal.db` as `safe_for_travel = false` would leave the device with zero local vaults (requiring full account recovery upon return).
   - **Recommendation:** Default `personal.db` to `safe_for_travel = true` and default secondary/shared vaults to `safe_for_travel = false` (user-configurable per vault), refusing to purge every vault on the device unless explicitly opted in.
