<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Wave 10 — Gap Audit Verification & Private Base SDK Alignment (`W10-GAP-VERIFY`)

- **Review Mode:** Read-only audit (no edits, builds, tests, or git commands run)
- **CiphArx Worktree Audited:** `/Users/sky/Develop/skymoore/cipharx-w9` (branch `w9` @ `c9aa12c`)
- **Gap & Queue Sources Audited:** `/Users/sky/Develop/skymoore/basepass/lane-reports/W10-GAPS.md` and `/Users/sky/Develop/skymoore/basepass/lane-reports/W10-QUEUE.md`
- **Pinned Private Base Source (Ground Truth):** `/Users/sky/.cargo/git/checkouts/privatebase-5366520cf014c848/54a8e17` (`54a8e1760a6bbf5fcc82262ca3133fd2395bd165`, `WIRE_PROTOCOL_VERSION_CURRENT = 10`)
- **Public Docs Checked:** `https://docs.privatebase.io` (reachable; sitemap, all 9 `/docs/api/rust/*` reference pages, 24 guides, 15 concepts, and security/threat-model pages inspected)

> **Notation for file citations:** Relative `crates/...`, `platforms/...`, `extension/...`, `web/...`, `.github/...`, `e2e/...` paths refer to `/Users/sky/Develop/skymoore/cipharx-w9`. Paths prefixed with `pb/` refer to `/Users/sky/.cargo/git/checkouts/privatebase-5366520cf014c848/54a8e17/`.

---

## 1. Summary Table

**New Size taxonomy:**
- **`wire up existing SDK API`** — Private Base `54a8e17` already implements the capability; CiphArx only needs to call/expose it.
- **`small glue`** — Thin CiphArx adapter/UI/CLI/packaging wiring on top of already-built `cipharx-*` or Private Base primitives.
- **`CiphArx-specific (S/M/L)`** — Password-manager-specific UI, OS autofill/passkey plugin, browser extension, or CI logic that belongs in CiphArx (not Private Base).
- **`genuinely missing in Private Base`** — Cross-app SDK capability missing in `54a8e17` (belongs upstream in `BaseDatum/privatebase`).

| Gap ID | Verdict | SDK API to Use | New Size |
| :--- | :--- | :--- | :--- |
| **`G01`** | **overstated** *(rescoped by owner ruling; hosted auth & custom sync engine rejected)* | `QuickstartOptions::{relay, virtual_device, lan_discovery, relay_presence_discovery}`, `PrivateBase::{invite, join_with, status, inspect_sync, is_sync_running, start_sync, stop_sync}` | **wire up existing SDK API (S)** *(was L)* |
| **`G02`** | **real** | None (password-manager item schema & Rune UI) | **CiphArx-specific (L)** |
| **`G03`** | **real / false (Win FIDO2)** *(Win CTAP2 PRF is blocked in `privatebase-native`, not a `cipharx-app` bug)* | `PrivateBase::{configure_master_password_with, change_master_password_with, configure_biometric_unlock, remove_biometric_unlock, enroll_key_gate, remove_key_gate, list_key_gates, unlock_status}` | **wire up existing SDK API (M)**; Win FIDO2 PRF = **genuinely missing in Private Base** |
| **`G04`** | **real** *(stale file path `commands/seats.rs` → `agent.rs`)* | `agent_seat::mcp::*` (already used); cross-process seat persistence needs upstream `AgentSeat::open` | **small glue (S)** for IPC pairing + CLI name; cross-process seat reload = **genuinely missing in Private Base** |
| **`G05`** | **real** | Store already uses `PrivateBase::{share, accept_share, invite_to_share, members, can, set_role, set_permissions, remove_member, shares, evidence, tenant}`; add `share_with_id`, `leave_share`, `pending_shares`, `on_share_offered` | **small glue (L)** *(GUI wiring over finished store)*; VD escrow & non-tombstone purge = **genuinely missing in Private Base** |
| **`G06`** | **real / reimplements SDK** *(hand-rolled foreign adapter traits duplicate `ffi-bindings`)* | `PrivateBase::{invite, join_with, status, sync_for_at_most, sync_for_at_most_with, wake_status, set_wake, set_wake_device_channel, handle_wake, park_status, set_park_config}`; `ffi_bindings::{recovery_platform::FfiPlatformKeyStore, host_adapters::*_from_foreign}` | **wire up existing SDK API + small glue (M)** *(was L)* |
| **`G07`** | **real** *(stale Apple `BasePass.*` artifacts exist only in `basepass/`, NOT `cipharx-w9/`)* | Consume `G06` FFI exports (`PrivateBase` sync/device-link/biometric/PRF) | **CiphArx-specific (L)** |
| **`G08`** | **real** | None (Android Autofill / Credential Manager / `BiometricPrompt` Activity context) | **CiphArx-specific (M)** |
| **`G09`** | **real (`.wasm` build) / overstated & reimplements SDK (web Send viewer)** | `link_core::{LinkClient::read_entry, CollectClient}` + `link_web::WebLinkFetch` (or stock `link-viewer` `ViewerSession`/`CollectSession` for production) | **wire up existing SDK API + small glue (S)** *(was M)* |
| **`G10`** | **real** | None (Safari native-messaging bridge + WebAuthn conditional mediation guard) | **CiphArx-specific (M)** |
| **`G11`** | **real** *(minor line drift in `shortcuts.rs`/`lib.rs`)* | `PrivateBase::{set_lock_config, notify_platform_signal}`, `PlatformSignalDispatcher` | **small glue + CiphArx-specific (M)** |
| **`G12`** | **real** | `PrivateBase::watch()` (already wired) + non-secret SQL metadata (`has_totp`, `item_passkeys` join) | **small glue (S)** *(was M)* |
| **`G13`** | **real** *(100% UI gap; backend already wraps PB)* | Already wrapped: `PrivateBase::{open_blob, purge_column_history, list_column_history, restore_column_history}` (note: use `vault.read_attachment`, NOT `export_blob`, because of inner item AEAD) | **small glue (M)** |
| **`G14`** | **real** *(100% UI + 1-line wrapper gap; backend already wraps PB)* | `PrivateBase::recovery().{status, subscribe, kit, confirm_kit, replace_kit, devices, factors, remove_device, object_to_removal, export_backup, approve}`, `PrivateBase::{recover, recover_request}` | **wire up existing SDK API (M)** |
| **`G15`** | **real** *(100% UI gap; backend already wraps PB)* | Already wrapped: `PrivateBase::{share_link_with, create_request_link, agents}`; add `agents().on_event()` | **small glue (M)** |
| **`G16`** | **real** | None (Rune responsive layouts + replacing hardcoded `cipharx-ios-sim` stub) | **CiphArx-specific (L)** |
| **`G17`** | **real** *(drop `auth` subcommand per G01 ruling)* | `PrivateBase::{invite, join_with, status, inspect_sync, recovery, share_link_with, create_request_link}` (PB has no cross-process CLI session cache for `CX_SESSION`) | **small glue + CiphArx-specific (L)** |
| **`G18`** | **real** | None (browser-extension IPC request allowlist + Chrome ID config) | **small glue (S)** |
| **`G19`** | **real** | None (`privatebase-native` is client-side `webauthn.dll` only, not Win11 24H2 `IPluginAuthenticator` COM server) | **CiphArx-specific (M)** |
| **`G20`** | **overstated** *(Win `PlatformKeyStore=None` & Linux `UnsupportedBiometricProvider` are intentional PB design; `migration.rs` deleted → moved to `lib.rs`)* | `encrypted_sqlite::OsKeystore` (already provides Win DPAPI/CredMgr & Linux Secret Service); `privatebase_native::{default_biometric_provider, default_platform_key_store}` (already wired) | **small glue (S)** *(was M)*; Linux `fprintd` = **genuinely missing in Private Base** (if desired) |
| **`G21`** | **real** | None (Watchtower passkey-adoption analysis) | **CiphArx-specific (S)** |
| **`G22`** | **real (popup CRUD/gen & standalone wiring) / overstated (`direct_tunnel.ts`) / reimplements SDK (web relay)** | `privatebase_wasm::{BrowserDatabase, BrowserBlobs, secrets_lock_exports, share_links, recovery_center}` + `link_web::WebLinkFetch` | **wire up existing SDK API + small glue (M)** *(was L)* |
| **`G23`** | **real** *(slightly overstated on Win registry installer — already in `cx browser install`)* | None (Linux packaging `bp`→`cx` & Windows MSIX binary staging) | **small glue (S)** |
| **`G24`** | **real** *(minor nuance: `wave8_visual_gate` already runs in `cargo test --workspace`)* | None (GitHub Actions workflows, lockfiles, `wasm-pack`, IPv6 test fix) | **small glue (M)** |
| **`G25`** | **real** | None (Rune UI-REVIEW micro-polish, keyboard nav, a11y) | **CiphArx-specific (M)** |
| **`G26`** | **real** | `PrivateBase::recovery().export_backup()` (already wired); `account().export_data()` dumps raw sealed SQLite rows so cannot replace Bitwarden/CSV export | **CiphArx-specific (M)** |
| **`G27`** | **real** | None (Android browser allowlist, macOS `x86_64` XCFramework slice, Win plugin dark logo) | **small glue (S)** |
| **`G28`** | **real** | Delete unused `auth_issuer` / `jwks_url` constants per G01 ruling | **small glue (S)** |
| **`W10-LABELS`** | **real** *(27 prod labels across 11 crates; 3 crates omitted from `W10-QUEUE.md`)* | None (CiphArx domain-separation strings) | **small glue (S)** |
| **`W10-PBPIN`** | **real** *(must also bump `fuzz/Cargo.toml#L26` + `fuzz/Cargo.lock`)* | Re-pin 11 PB crates + `fuzz/Cargo.toml` to `1f9d74ce` (`WIRE_PROTOCOL_VERSION_CURRENT = 11`) | **small glue (S)** |

---

## 2. Per-Gap Detail with Citations

### Blockers (`G01`–`G10`)

#### `G01` — Sync Lifecycle, Device Linking & Hardcoded `"Synced"` Status
- **Verdict:** **overstated** *(rescoped by owner ruling in `W10-QUEUE.md#L15-L18`)* — **Flagged: original gap proposed building hosted auth & a sync engine the SDK does not want/already provides.**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-store/src/schema.rs#L358-L362` already registers all 14 tables via `SyncedDatabase::sync_table_with_rules`.
  - `crates/cipharx-store/src/vault.rs#L240,L271-L274,L313-L330,L505` already forwards `options.privatebase_options` into `PrivateBase::open_with` (which starts background sync automatically when `network_enabled: true`) and calls `shared.stop_sync().await` on close.
  - `crates/cipharx-app/src/worker.rs#L949-L1063` (`#L962-L965`) passes `privatebase::Options::default()` without explicit `relay`/`virtual_device` overrides, never exposes device linking (`invite`/`join_with`), and never queries `pb.status()`.
  - `crates/cipharx-app/src/views/sidebar.rs#L776-L792` (`#L785`) and `#L842-L858` (`#L851`) unconditionally render a green dot + `"Synced · Private Base · E2EE"`.
  - `crates/cipharx-cli/src/session.rs#L466-L470` *(shifted from `#L485-L488`)* and `crates/cipharx-cli/src/commands/vault.rs#L96-L99` open vaults with bare `privatebase::Options::new()`.
  - `crates/cipharx-core/src/project.rs#L29-L33,L62-L66` defines `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` (zero runtime readers anywhere).
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/quickstart/`, `https://docs.privatebase.io/docs/concepts/devices-and-virtual-device`, `https://docs.privatebase.io/docs/guides/offline-and-browser`, `https://docs.privatebase.io/docs/api/rust/core`.
  - Source: `pb/crates/privatebase/src/lib.rs#L297-L350,L400-L402,L566-L586` (`open_with`, `join`, `join_with`, `invite`, `local_peer_addr`, `virtual_device_endpoint`, `flush_virtual_device`, `catch_up_from_virtual_device`), `pb/crates/sync-engine/src/quickstart.rs#L87-L338` (`QuickstartOptions::{relay, virtual_device, lan_discovery, relay_presence_discovery, invite}`), `pb/crates/privatebase/src/diagnostics.rs#L79-L117,L177-L194` (`start_sync`, `stop_sync`, `is_sync_running`, `status`, `inspect_sync`).
- **Re-sized fix:** **wire up existing SDK API (S)**. Do **not** add hosted auth or a custom sync engine. Only: (1) wire `"Link a device"` via `PrivateBase::invite()` / `PrivateBase::join_with()` in desktop, CLI, and FFI; (2) forward `relay_endpoint` and `virtual_device` via `QuickstartOptions`; (3) bind sidebar sync badge to `pb.is_sync_running()` + `pb.status()` (and optionally `pb.inspect_sync()` in Settings); (4) remove unused `auth_issuer` / `jwks_url` constants.

#### `G02` — Desktop Item Create & Edit Broken for 4 of 7 Item Types + Silent `ApiCredential` Data Loss
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/views/workspace.rs#L684-L705` creates only `SecureNote`/`Card`/`Identity`/`Login` based on `unlocked.nav` (cannot create `SshKey`, `ApiCredential`, or `Passkey`; `+` in `All`/Folder/Tag/SharedVault always creates `Login`).
  - `crates/cipharx-app/src/state.rs#L527-L530` (`DetailDraft::load_from_item`) and `#L1751-L1754` (`save_detail_draft`) have empty match arms for `Card | Identity | SshKey | Passkey`.
  - `crates/cipharx-app/src/state.rs#L523-L525` vs `#L1741-L1750` confirms silent data loss: `api.endpoint` loads into `uri_edit` but is never written back.
  - `crates/cipharx-app/src/views/detail.rs#L769-L868` and `crates/cipharx-app/src/views/responsive.rs#L1391-L1523` omit TOTP secret, multi-URI + `MatchMode`, folder picker, tag editor, custom fields, and `ApiCredential` fields.
- **Private Base already provides:** N/A (password-manager item schema & Rune UI).
- **Re-sized fix:** **CiphArx-specific (L)**.

#### `G03` — First-Run Password Setup, Silent Demo Fallback, Unlocked Enrollment UI & Windows FIDO2 Exclusion
- **Verdict:** **real (first-run, demo fallback, enrollment UI) / false (Windows FIDO2 exclusion)**
- **Actual CiphArx code (`cipharx-w9`):**
  - **Real:** `crates/cipharx-app/src/main.rs#L42-L54`, `crates/cipharx-app/src/state.rs#L1344-L1400`, `crates/cipharx-app/src/worker.rs#L1110-L1122` open new vaults on single-field unlock with `configure_if_unset: true` and fall back to fake `demo_vault_state` whenever `self.worker.is_none()`.
  - **Real:** `crates/cipharx-platform/src/unlock/controller.rs#L41-L221` implements biometric/passkey-PRF enrollment, key-gate removal, and M22 self-test, but `crates/cipharx-app/src/views/settings.rs` exposes none of them (nor change master password).
  - **False (Windows FIDO2 claim):** `crates/cipharx-app/src/desktop/ctap_prompt.rs#L272,L341` excludes `target_os = "windows"` **because `privatebase-native` itself excludes Windows**. `pb/crates/privatebase-native/src/lib.rs#L13-L14` gates `pub mod ctap` to `#[cfg(all(feature = "fido2", any(target_os = "linux", target_os = "macos")))]`, and `pb/crates/privatebase-native/src/windows/webauthn.rs#L23-L27,L57-L62` explicitly returns `PrfSupport::NotSupported`. Enabling `ctap_prompt.rs` on Windows will not compile against `54a8e17`.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/app-lock-and-unlock`, `https://docs.privatebase.io/docs/api/rust/vault-and-recovery`.
  - Source: `pb/crates/privatebase/src/secrets_lock.rs#L198-L316` (`unlock_status`, `list_key_gates`, `enroll_key_gate`, `remove_key_gate`, `configure_master_password`, `change_master_password`, `configure_biometric_unlock`, `remove_biometric_unlock`) and `pb/crates/privatebase/src/kdf_profile.rs#L21-L60` (`configure_master_password_with`, `change_master_password_with`).
- **Re-sized fix:** **wire up existing SDK API (M)** for first-run confirm + removing demo fallback + unlocked Settings Security enrollment (adding thin `change_master_password_with` & `remove_biometric_unlock` wrappers in `UnlockController`). Windows CTAP2/WebAuthn PRF = **genuinely missing in Private Base** (`privatebase-native`).

#### `G04` — `cipharx-mcp` Cannot Approve Agent Secret Requests Out of the Box
- **Verdict:** **real** *(note stale path: `crates/cipharx-cli/src/commands/seats.rs` does not exist; actual file is `crates/cipharx-cli/src/agent.rs`)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-mcp/src/cli.rs#L42,L300-L312` looks only for `cli.seat_dir.join("ipc-pairing.json")`, never calling `default_client_credentials_path(MCP_PAIRING_FILENAME)` (`crates/cipharx-platform/src/ipc/credentials.rs#L29,L42-L60` → `<config_dir>/cipharx/mcp-ipc-pairing.json`).
  - `crates/cipharx-mcp/src/cli.rs#L56` declares `#[command(name = "cipharx", ...)]` instead of `"cipharx-mcp"`.
  - Neither `crates/cipharx-mcp/src/cli.rs#L60-L102` nor `crates/cipharx-cli/src/agent.rs#L36-L151` exposes an IPC pairing ceremony, leaving `DenyAllApprover` (`crates/cipharx-mcp/src/handler.rs#L120`, `approval.rs#L108-L148`) active.
  - Compounding issue: `crates/cipharx-mcp/src/cli.rs#L186` calls `CipharxAgentRuntime::create(options)` every invocation, so separate `--print-public-key` → `--claim` → `--accept-welcome` → `--transport` invocations lose seat identity/grant until upstream `agent-seat` adds persistence.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/agent-seats`, `https://docs.privatebase.io/docs/api/rust/agents`.
  - Source: `crates/cipharx-agent` and `crates/cipharx-mcp` **already reuse** `pb/crates/privatebase/src/agents.rs#L178-L323`, `pb/crates/privatebase/src/agents/seat.rs#L8-L95`, and `pb/crates/agent-seat/src/mcp/*` (not reimplementing the SDK). However, `pb/crates/agent-seat/src/seat/handle.rs#L10-L41` (`AgentSeat::create`) unconditionally generates a fresh keypair; no `AgentSeat::open` / `open_or_create` exists in `54a8e17`.
- **Re-sized fix:** **small glue (S)** for canonical pairing path, `--pair-ipc` / `cx seats pair-mcp`, and binary name; cross-process `AgentSeat::open` = **genuinely missing in Private Base** (W10-GAPS §4 #1 confirmed).

#### `G05` — Shared Vaults, Travel Mode & Emergency Access Unreachable in Rune GUI
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - Shared Vaults: `crates/cipharx-app/src/views/sidebar.rs#L136-L166` has zero navigation to `NavSection::SharedVaults` (only demo scene `w4_views_state.rs#L1502`); `worker.rs#L1300-L1352` never loads shared vaults on unlock; `w4_views_worker.rs#L186-L219` loads members only for `summaries.first()`; `views/shared_vaults.rs#L802-L806` never reloads members on vault switch; `.pbevidence` export (`views/shared_vaults.rs#L1153-L1172`, `w4_views_worker.rs#L336-L350`) keeps bytes in RAM without saving to disk; Create Shared Vault, Accept Invite URI, Evict Member, and Change Role UI are absent.
  - Travel Mode: `crates/cipharx-store/src/travel/{mod,policy,purge}.rs` built; 0% wired in `cipharx-app` (only strings at `state.rs#L2203-L2204`).
  - Emergency Access: `crates/cipharx-store/src/emergency/{mod,grant,crypto,schema}.rs` built; 0% wired in `cipharx-app` (only strings at `state.rs#L2205-L2207`).
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/concepts/sharing`, `https://docs.privatebase.io/docs/guides/roles-and-permissions`, `https://docs.privatebase.io/docs/guides/audit-controls`, `https://docs.privatebase.io/docs/api/rust/sharing-and-roles`.
  - Source: `cipharx-store/src/shared/{rbac,rotation,evidence,tenant}.rs` already properly wraps `pb/crates/privatebase/src/shares.rs`, `roles.rs`, `evidence.rs`, and `tenant.rs` (does not reimplement PB). Additional useful PB methods not yet wrapped: `share_with_id` (`diagnostics.rs#L140-L164`), `leave_share` (`roles.rs#L65-L69`), `pending_shares` / `on_share_offered` (`shares.rs#L148-L169`), `evidence().set_time_attestor` / `anchor_now` (`evidence.rs#L60-L104`).
  - Neither VD timed dead-man's-switch escrow nor non-tombstoning per-DB local replica purge exists in `54a8e17` (confirmed in `pb/crates/virtual-device-protocol/src` and `pb/crates/sync-engine/src/account_erase.rs#L83-L159`).
- **Re-sized fix:** **small glue (L)** (GUI + worker wiring over finished `cipharx-store` APIs); VD escrow & non-tombstoning purge = **genuinely missing in Private Base** (W10-GAPS §4 #4 confirmed).

#### `G06` — `cipharx-ffi` Missing Item CRUD, Enumeration, Sync, Generator & Persistent KeyStore Labels
- **Verdict:** **real / reimplements SDK** — **Flagged: `cipharx-ffi` hand-rolled narrower copies of `FfiPlatformKeyStore` / foreign adapters already in `ffi-bindings`, and omits PB's mobile sync/wake/park APIs.**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-ffi/src/vault.rs#L194-L241` (`#L214-L229`) hardcodes `network_enabled: false`, `lan_discovery: false`, `relay_presence_discovery: false`, `wake: Wake::Off` (intentional for `<25 MiB` AutoFill extensions, so main-app sync needs a separate sync-capable open/constructor or bounded sync window).
  - `crates/cipharx-ffi/src/vault.rs#L186-L688` exports only lock/unlock, `lookup_for_uri`, `reveal_credential`, `generate_totp`, passkey ops, and `close` — no `list_items`, `search_items`, item CRUD, generator, watchtower, recovery, send, or sync/device-link exports.
  - `crates/cipharx-ffi/src/callbacks.rs#L15-L63` and `crates/cipharx-ffi/src/adapters.rs#L220-L311` define a custom stripped-down `FfiPlatformKeyStore` lacking `list_labels` and `os_backup_eligible` (using an ephemeral in-RAM `BTreeSet` at `#L222,L290-L296` and hardcoding `os_backup_eligible() -> false` at `#L308-L310`).
  - `crates/cipharx-ffi/src/config.rs#L112-L140` omits `#[uniffi::export]` on `resolve_client_config`.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/background-wake`, `https://docs.privatebase.io/docs/guides/park-while-locked`, `https://docs.privatebase.io/docs/guides/account-recovery`, `https://docs.privatebase.io/docs/api/rust/core`.
  - Source:
    - Bounded mobile sync: `pb/crates/privatebase/src/bounded_sync.rs#L24-L55` (`sync_for_at_most`, `sync_for_at_most_with`) and `pb/crates/ffi-bindings/src/bounded_sync.rs#L27-L162`.
    - Push wake: `pb/crates/privatebase/src/push_wake.rs#L227-L385` and `pb/crates/ffi-bindings/src/push_wake.rs#L42-L334`.
    - Park-while-locked: `pb/crates/privatebase/src/park_while_locked.rs#L23-L53` (`park_status`, `set_park_config`, `subscribe_park_status`).
    - Device linking & status: `PrivateBase::{invite, join_with, status, start_sync, stop_sync}` (`pb/crates/privatebase/src/lib.rs#L344,L400`, `diagnostics.rs#L79-L179`).
    - Foreign recovery/biometric adapters: `pb/crates/ffi-bindings/src/recovery_platform.rs#L44-L60` (full `FfiPlatformKeyStore` with `list_labels`, `os_backup_eligible`, `FfiPlatformKeyAvailability`) and `pb/crates/ffi-bindings/src/host_adapters.rs#L20-L44` (`*_from_foreign` converters).
- **Re-sized fix:** **wire up existing SDK API + small glue (M)** *(was L)*. Note: per G01 owner ruling, omit hosted auth exports from `cipharx-ffi`.

#### `G07` — iOS & Android Main Apps Are Lookup-Only Native Shells with Stubbed `RuneHostBridge`
- **Verdict:** **real** *(stale Apple artifacts absent in `cipharx-w9`)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `platforms/apple/CipharxApp/RuneHostBridge.swift#L16-L42` hardcodes `isRuneSurfaceAvailable = false` and always renders SwiftUI fallback.
  - `platforms/apple/CipharxApp/AppSessionModel.swift#L42,L64-L66,L272-L283` is lookup/reveal-only; `configureBiometricMobile` (`CipharxShared/VaultCoordinator.swift#L68,L297`) is never called; `passkeyAuthenticator` is only checked for capability; `syncAutoFillIdentities` syncs only displayed search candidates.
  - **Stale Apple artifacts nuance:** `cipharx-w9/platforms/apple/` is **clean** (`project.yml#L53,L69` targets `CipharxFFI.xcframework` / `CipharxFFI.swift`). Untracked `BasePass.xcodeproj/` and `BasePassFFI.xcframework` exist **only** in `/Users/sky/Develop/skymoore/basepass/platforms/apple/`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/RuneHostBridge.kt#L28-L32` returns `false`/`null`; `MainActivity.kt#L138-L551` is a lookup/diagnostic shell with no reveal/copy, TOTP, full list/CRUD, enrollment, or sync.
- **Private Base already provides:** Sync/device-link/recovery/wake exposed via `G06`; UI shell is app-specific.
- **Re-sized fix:** **CiphArx-specific (L)** (consumes `G06` SDK bindings).

#### `G08` — Android Autofill Save & CredMan Password Creation Stubs + `BiometricPrompt` `Application` Context
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/autofill/CipharxAutofillService.kt#L128-L147` (`#L144-L146`) unconditionally fails `onSaveRequest`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/credman/CipharxCredentialProviderService.kt#L153-L168` advertises `CreateEntry`, while `CredentialProviderActivity.kt#L248-L252` fails `ACTION_CREATE_PASSWORD` with `CreateCredentialUnknownException`.
  - `MainActivity.kt#L480`, `autofill/AutofillAuthActivity.kt#L175`, `credman/CredentialProviderActivity.kt#L168`, and `adapters/CipharxAndroidBiometricProvider.kt#L45,L248-L254,L293` pass `applicationContext` (and `#L45` explicitly strips Activity contexts via `context.applicationContext ?: context`) into `BiometricPrompt.Builder`.
- **Private Base already provides:** N/A (Android OS service & UI context bug).
- **Re-sized fix:** **CiphArx-specific (M)** (depends on `G06` `put_item` export).

#### `G09` — Real `.wasm` Binaries Never Built/Bundled & Send Viewer Cannot Decrypt File Attachments
- **Verdict:** **real (missing `.wasm` build pipeline) / overstated & reimplements SDK (web Send viewer & File Send decryption)** — **Flagged: `crates/cipharx-wasm/src/viewer.rs` reimplements low-level `link-core` chunk opening instead of using `LinkClient` + `link-web::WebLinkFetch` / stock `link-viewer`.**
- **Actual CiphArx code (`cipharx-w9`):**
  - **Real (missing `.wasm` bundling):** `extension/package.json#L8-L17`, `extension/scripts/build.mjs#L198-L209`, `web/package.json#L8-L15`, `web/scripts/build.mjs#L258-L268` have no `wasm-pack` pipeline, and neither `extension/wasm/` nor `web/wasm/` exists. Consequently `extension/src/background/index.ts#L67-L73` always falls back to `createPureTsWasmTestDouble()` (`extension/src/wasm/loader.ts#L138-L300,L749-L772`: 46-entry PSL, 64-word list, throwing `totpCodeFromUri`, `null` `createDirectIpcClient`).
  - **Overstated & reimplements SDK (File Send decryption in local web harness):** `crates/cipharx-wasm/src/viewer.rs#L296-L300,L354-L359` manually calls `open_link_manifest`/`open_link_chunk`, rejects `chunk_ids.len() != 1`, and exports no file-attachment chunk decryptor; `web/send/portal.ts#L270-L276,L310-L314` hardcodes `rowsChunkId = "rows"` and `web/send/index.ts#L129-L138` renders attachments as plain text. However, as `web/README.md#L8-L24` documents, **production** `https://link.cipharx.com/s/` is served by Private Base's stock audited `link-viewer` styled via CiphArx's data-only `web/branded-viewer/theme.json` (`ViewerReleaseKind::Theme`), which **already decrypts multi-chunk attachments**!
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/share-links`, `https://docs.privatebase.io/docs/guides/branded-link-viewer`.
  - Source:
    - `pb/crates/link-core/src/client.rs#L38-L251` — `LinkClient<F>` with `open`, `refresh`, `read_chunk`, **`read_entry(path)`** (`#L183-L236` — reassembles multi-chunk files, checks BLAKE3 `content_hash` + exact size), and `rows()`.
    - `pb/crates/link-core/src/collect_client.rs#L37-L319` — `CollectClient<F>` (`open`, `submit`).
    - `pb/crates/link-web/src/{lib.rs,http.rs,relay.rs,intake.rs}` — `WebLinkFetch` implementing `LinkFetch + LinkIntakePost` for `wasm32` (LAN, Relay WebSocket v4, Store, CountedStore, Intake).
    - `pb/crates/link-viewer/src/{lib.rs,collect.rs}` + `pb/crates/link-viewer-assets/generated/viewer/` — prebuilt WASM `ViewerSession` (`open`, `readEntry`, `entryChunkIds`, `readChunk`, `rowsJson`), `CollectSession`, and streaming-download Service Worker (`sw.js`).
- **Re-sized fix:** **wire up existing SDK API + small glue (S)** *(was M)*. Add `wasm-pack` build scripts for `extension/` and `web/`, pin `link-web` in root `Cargo.toml`, and replace manual chunk decoding in `cipharx-wasm/src/viewer.rs` with `LinkClient<WebLinkFetch>::read_entry` / `CollectClient<WebLinkFetch>` (or keep production on Private Base's stock `link-viewer`).

#### `G10` — Safari Web Extension Native Messaging Stub & WebAuthn Conditional Mediation Breakage
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift#L92-L132` only handles `op == "host_info"` (hardcoding `"paired": false`) and rejects all other ops with `code: "pairing_required"`.
  - `extension/src/content/passkey_hook.ts#L595-L611` intercepts `navigator.credentials.get({ publicKey })` without bypassing `options.mediation === "conditional"`; `extension/src/content/index.ts#L56-L64,L119,L157-L164` passes `userGesture = false` on page load; `extension/src/background/service.ts#L588-L597` returns `fallbackToBrowser: false`; `passkey_hook.ts#L607-L610` throws `NotAllowedError`.
- **Private Base already provides:** N/A (Safari native messaging & browser WebAuthn hook).
- **Re-sized fix:** **CiphArx-specific (M)**.

---

### Must-Haves (`G11`–`G24`)

#### `G11` — Desktop Settings Unpersisted / No-Op & System Tray Permanently Disabled
- **Verdict:** **real** *(minor line drift: `lib.rs#L211-L220`, `desktop/shortcuts.rs#L75-L94`)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/main.rs#L34,L55-L63` and `crates/cipharx-app/src/desktop/tray.rs#L147-L153` drop `_tray` and never call `sync_menu()`.
  - `crates/cipharx-app/src/desktop_state.rs#L85-L110,L178-L197` and `w4_views_state.rs#L159` hold settings in RAM only; `views/settings.rs#L368-L390,L498-L550`, `lib.rs#L211-L220`, `desktop/shortcuts.rs#L75-L94`, `desktop/mod.rs#L39-L43,L229-L237` fix `exclude_from_capture`, shortcuts, and 30s clipboard timeout (`state.rs#L43`) at startup.
  - `desktop/security.rs#L45,L164-L483` is an orphaned modal; `views/settings.rs#L277` reads stale `reduced_motion`.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/app-lock-and-unlock`.
  - Source: `pb/crates/privatebase/src/secrets_lock.rs#L159-L187` (`set_lock_config`, `touch_activity`, `extend_lock_deadline`, `notify_platform_signal`, `global_platform_signal_dispatcher` / `notify_platform_signal_all` — currently **unused** in `cipharx-w9`! Wiring OS sleep/screen-lock events to `notify_platform_signal` makes auto-lock settings real at the SDK level).
- **Re-sized fix:** **small glue + CiphArx-specific (M)**.

#### `G12` — Uncached Vault Items Break Quick Access Copy, List Badges & Mobile Favorite Persistence
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/worker.rs#L1300-L1352` loads metadata only (`item_cache` empty on unlock).
  - `crates/cipharx-app/src/desktop/quick_access.rs#L152-L204,L281,L364-L376` hides Copy when uncached; `views/workspace.rs#L631-L663` checks `item_cache` for `TOTP`/`PK` badges; `views/responsive.rs#L2593-L2629` drops favorite toggles for uncached items.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/live-queries`, `https://docs.privatebase.io/docs/guides/secret-columns`.
  - Source: `pb/crates/privatebase/src/watch.rs#L43-L97` (`pb.watch()`, already wired in `cipharx-store/src/watch.rs#L103-L143`). Because `vault_items.totp_secret` is a PB secret column (`crates/cipharx-store/src/schema.rs#L57`, blocked from raw SQL by `E1000`), add a non-secret `has_totp` metadata column updated in `put_item`, join non-secret `item_passkeys.item_id` (`schema.rs#L154-L172`) in `load_all_metadata`, and add lightweight `SetItemFavorite` / `CopyPrimarySecret` worker commands.
- **Re-sized fix:** **small glue (S)** *(was M)*.

#### `G13` — Missing Core Vault Data Actions in GUI (Attachments, Trash, History, Folders/Tags, Favorites)
- **Verdict:** **real** *(100% UI gap; store & PB already complete)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/views/attachments.rs#L166-L288` has no Download button (`cipharx-store/src/attachments.rs#L121-L180` `read_attachment` already exists).
  - `crates/cipharx-app/src/worker.rs#L110,L750-L761`, `views/detail.rs#L252-L268`, `state.rs#L1778-L1800` leave `PurgeItem` and `cipharx_store::trash::purge_expired_trash` (`trash.rs#L116-L178`) uncalled.
  - `crates/cipharx-app/src/views/detail.rs#L1184-L1204` never calls `cipharx_store::history::{list_password_history, restore_password_history}` (`history.rs#L36-L140`).
  - `crates/cipharx-store/src/{folders.rs#L16-L127, tags.rs#L33-L162}` are read-only in `views/sidebar.rs#L593-L679` (note: add `delete_tag` in `tags.rs` if tag deletion is needed).
  - `NavSection::Favorites` (`state.rs#L162,L898`) has no entry in `views/sidebar.rs` or `views/responsive.rs#L46-L52`.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/files-and-blobs`, `https://docs.privatebase.io/docs/guides/column-history`.
  - Source: Already wrapped by `cipharx-store`: `pb/crates/privatebase/src/blobs.rs#L80-L88` (`open_blob`), `pb/crates/privatebase/src/secrets_lock.rs#L351-L446` (`list_column_history`, `restore_column_history`, `purge_column_history`). *(Do NOT call `pb.export_blob` directly for attachment download — CiphArx double-seals attachment bytes with per-attachment AEAD, so UI must use `vault.read_attachment` + `Tx::save_file`.)*
- **Re-sized fix:** **small glue (M)**.

#### `G14` — Recovery Kit UI Missing Unlocked Settings Access, PDF/QR, Devices & `.privatebase-backup` Restore
- **Verdict:** **real** *(100% UI + 1-line wrapper gap; PB + `RecoveryService` already complete)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/views/lock_screen.rs#L370-L601` (`#L460-L503`) is Lock-Screen-only and renders raw text (no PDF save/print, no QR canvas despite `views/totp_well.rs#L31-L68::qr_canvas`).
  - `crates/cipharx-app/src/w4_views_state.rs#L773` references Lock Screen `.privatebase-backup` restore, but `cipharx_import::backup::recover_privatebase_backup` (`crates/cipharx-import/src/backup/mod.rs#L70-L113`) has zero callers in `cipharx-app`.
  - `crates/cipharx-platform/src/recovery/mod.rs#L21-L35,L65-L134` already exposes `prepare_kit` (with `pdf_bytes` and `qr_text`), `remove_device_delayed`, and `object_to_device_removal`, but lacks a 5-line `list_devices` wrapper and any `cipharx-app` UI.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/account-recovery`, `https://docs.privatebase.io/docs/api/rust/vault-and-recovery`.
  - Source: `pb/crates/privatebase/src/recovery.rs#L52-L274` (`Recover::{kit, platform_key, passkey_prf, backup, peer, on_progress}`, `PrivateBase::{recover, recover_with, recover_request}`), `pb/crates/privatebase/src/recovery/approval.rs#L172-L307` (`RecoveryCenter::{status, subscribe, kit, confirm_kit, replace_kit, approve, add_passkey, export_backup, devices, factors, remove_device, object_to_removal, reset_lock_with_kit}`), `pb/crates/sync-engine/src/account_recovery/kit_render.rs#L85` (`kit.pdf()`).
- **Re-sized fix:** **wire up existing SDK API (M)** — wire `recovery().{status, kit, confirm_kit, replace_kit, devices, remove_device, object_to_removal, export_backup}`, `PrivateBase::recover`, and optionally device-to-device QR `recover_request()` / `recovery().approve()`.

#### `G15` — Desktop Secondary Feature View Limitations
- **Verdict:** **real** *(100% UI gap; store + PB already complete)*
- **Actual CiphArx code (`cipharx-w9`):**
  - Sends: `crates/cipharx-app/src/views_state.rs#L1104-L1149`, `views/sends.rs#L809-L1004` hardcode `SendKind::Text`, `source_item_id: None`, `file_bytes: None`, `hide_sender: false`.
  - Requests: `crates/cipharx-app/src/views_state.rs#L1152-L1201`, `views/requests.rs#L956-L1119` hardcode 1 `Secret` field, `max_submissions: 1`, default expiry/no password/no folder, and no Download button for `SubmittedAnswerValue::File` (`#L956-L990`).
  - Agent Seats: `crates/cipharx-app/src/views/seats.rs#L856-L1099` (`#L986,L1073`) truncates scope picker via `.take(6)` and omits TTL selector.
  - Watchtower: `crates/cipharx-app/src/views/watchtower.rs#L932-L955` (`#L944`) renders `docs_url` as non-clickable `text(url)`.
  - Passkeys: `crates/cipharx-app/src/views/passkeys.rs` is read-only.
  - Settings SSH/MCP/IPC: `crates/cipharx-app/src/views/settings.rs#L613-L756` lacks Git `SSHSIG` / `allowed_signers` copy, `cipharx-mcp` status/start, and paired IPC client revocation.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/share-links`, `https://docs.privatebase.io/docs/guides/request-links`, `https://docs.privatebase.io/docs/guides/agent-seats`.
  - Source: `pb/crates/privatebase/src/share_links.rs#L45-L51`, `request_links.rs#L28-L33`, `agents.rs#L178-L323` (all already wrapped in `cipharx-store` / `cipharx-agent`; additionally wire `db.agents().on_event(...)` at `pb/crates/privatebase/src/agents.rs#L290-L299` for live proposal notifications).
- **Re-sized fix:** **small glue (M)**.

#### `G16` — Mobile/Responsive UI Parity Gaps & Hardcoded `cipharx-ios-sim`
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-app/src/responsive_state.rs#L69-L80` and `crates/cipharx-app/src/bin/cipharx-ios-sim.rs#L56-L65` ship 4 bottom tabs (missing `Watchtower`).
  - `crates/cipharx-app/src/views/workspace.rs#L424-L434`, `views/responsive.rs#L184-L265,L1957-L2060` omit `+` on Compact & Medium.
  - `views/responsive.rs#L46-L52,L228-L233,L762-L844,L1038-L1781` omit `SSH` chip, inline search, Attachments (tablet-only at `#L2264`), TOTP ring/QR, Open & Fill, passkeys, and inline generator.
  - `crates/cipharx-app/src/bin/cipharx-ios-sim.rs#L120,L441-L499,L594-L600,L887-L972,L1024-L1028` is a 100% hardcoded demo stub.
- **Private Base already provides:** N/A (Rune responsive UI).
- **Re-sized fix:** **CiphArx-specific (L)**.

#### `G17` — CLI `cx` Missing Subcommands, IPC Bypass, Custom Send/Request Password & Plaintext `CX_SESSION`
- **Verdict:** **real** *(drop `auth` subcommand per `W10-QUEUE.md` G01 owner ruling)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-cli/src/lib.rs#L51-L93` lists 18 commands; missing `delete`/`trash`/`restore`/`purge`, standalone `generate` (`commands/items.rs#L364-L367,L505-L508` hardcode defaults), `ssh`, `travel`, `shared`/`vaults`, `emergency`, `recovery`, `sync`/device-link, `folders`/`tags`/`attachments`/`history`, `passkey`.
  - `crates/cipharx-cli/src/commands/vault.rs#L72-L86,L155-L164,L189` only route `unlock`/`lock`/`status` over desktop IPC; data commands call `open_and_unlock_vault` (`crates/cipharx-cli/src/session.rs#L455-L497`, `#L466-L469`) directly against SQLite.
  - `crates/cipharx-cli/src/commands/sends.rs#L161-L165` and `requests.rs#L189-L193` lack `--password-stdin`.
  - `crates/cipharx-cli/src/session.rs#L155-L242` stores the plaintext master password inside unencrypted base64url `CX_SESSION`.
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/account-recovery`, `https://docs.privatebase.io/docs/guides/share-links`, `https://docs.privatebase.io/docs/guides/app-lock-and-unlock`.
  - Source: `PrivateBase::{invite, join_with, status, inspect_sync, recovery, share_link_with, create_request_link}`. Note: `pb/crates/privatebase/src/secrets_lock.rs#L37-L316` and `pb/crates/sync-engine/src/app_lock/controller.rs#L188-L580` are strictly **in-process** — PB has no cross-process CLI session token API, so fixing `CX_SESSION` requires desktop X-Wing IPC routing or sealing the session payload with an ephemeral OS-keystore key.
- **Re-sized fix:** **small glue + CiphArx-specific (L)**.

#### `G18` — `cipharx-native-host` Unrestricted IPC Forwarding & Placeholder Extension ID
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-native-host/src/bridge.rs#L602-L604` forwards every `IpcRequest` variant unconditionally (including `SshSign` and `ApproveAgentDisclosure`, `crates/cipharx-ipc/src/messages.rs#L246-L268`).
  - `crates/cipharx-native-host/src/manifest.rs#L27-L31,L170-L176` defaults to `"bapebapebapebapebapebapebapebape"`.
- **Private Base already provides:** N/A (browser native-messaging security boundary).
- **Re-sized fix:** **small glue (S)**.

#### `G19` — Windows 11 Passkey Plugin (`cipharx-win-plugin`) Skips `pbRequestSignature` & Leaves CredUI/UV Helpers Unused
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - `crates/cipharx-win-plugin/src/main.rs#L96` and `handler.rs#L151-L157,L248-L257` leave `signature_verifier: None`.
  - `crates/cipharx-win-plugin/src/handler.rs#L98-L124` (`RequireNonEmptySignatureVerifier`) only checks non-empty slices (no Windows CNG ECDSA P-256 verification against `pbOpSigningPubKey`).
  - `crates/cipharx-win-plugin/src/main.rs#L39-L46` discards `pbOpSigningPubKey` after `--register`.
  - `crates/cipharx-win-plugin/src/webauthn_dll.rs#L425-L518` (`add_credentials`, `remove_credentials`, `remove_all_credentials`, `perform_user_verification`) has zero callers.
- **Private Base already provides:** N/A (`pb/crates/privatebase-native/src/windows/webauthn.rs` wraps client-side `webauthn.dll`, not the Windows 11 24H2 `IPluginAuthenticator` COM provider).
- **Re-sized fix:** **CiphArx-specific (M)**.

#### `G20` — OS Platform Unlock, Keystore, Clipboard & Sandbox Gaps
- **Verdict:** **overstated** *(2 of 5 sub-issues misunderstand Private Base's architecture; 1 file path is stale)* — **Flagged: do NOT reimplement Windows DPAPI/CredMgr as a `PlatformKeyStore`.**
- **Actual CiphArx code (`cipharx-w9`) & Private Base `54a8e17` comparison:**
  1. **Windows `PlatformKeyStore == None` — OVERSTATED:** `crates/cipharx-platform/src/unlock/adapters.rs#L91-L92,L122,L363-L370` delegates directly to `privatebase_native::default_platform_key_store` (`pb/crates/privatebase-native/src/lib.rs#L89-L101`), which **intentionally** returns `None` on Windows/Linux (`https://docs.privatebase.io/docs/guides/account-recovery`: `PlatformKeyStore` is strictly for cloud-synced E2EE recovery stores like iCloud Keychain / Google Block Store). Local Windows Credential Manager / DPAPI at-rest key wrapping is **already provided** by `pb/crates/encrypted-sqlite/src/keystore.rs#L64-L73,L224-L226` (`OsKeystore`), and Windows Hello TPM unlock is already provided by `WindowsHelloBiometricProvider` (`pb/crates/privatebase-native/src/windows/hello.rs#L36-L192`).
  2. **Linux `UnsupportedBiometricProvider` — OVERSTATED vs SDK:** `adapters.rs#L93-L95,L121,L371-L378` delegates directly to `privatebase_native::default_biometric_provider` (`pb/crates/privatebase-native/src/lib.rs#L77-L81`; `https://docs.privatebase.io/docs/guides/app-lock-and-unlock` explicitly documents Linux as `UnsupportedPlatform` / `E7204`). Adding `fprintd`/polkit belongs upstream in `privatebase-native` if desired.
  3. **Linux Secret Service raw-socket probe — REAL:** `crates/cipharx-platform/src/unlock/adapters.rs#L192-L197,L212-L248` only tests `UnixStream::connect` without checking `org.freedesktop.secrets` registration/lock state.
  4. **macOS Apple-host clipboard 30s auto-clear — REAL:** `platforms/apple/CipharxApp/AppSessionModel.swift#L260-L269` and `platforms/apple/CipharxCredentialProvider/CredentialProviderViewController.swift#L609-L617` claim `"expires in 30s"` without scheduling a pasteboard clear timer.
  5. **Headless Linux IPC wrap key — REAL:** `crates/cipharx-platform/src/ipc/server_store.rs#L130-L150,L409-L437` falls back to plaintext `0600` `desktop-ipc-wrap.key` beside `desktop-ipc-store.enc`.
  6. **Mobile `cfg` leak — REAL (stale path):** `crates/cipharx-platform/src/migration.rs` was **deleted** in `cipharx-w9`, **but the bug moved verbatim to `crates/cipharx-platform/src/lib.rs#L58-L76`**, where `#[cfg(all(unix, not(target_os = "macos")))]` matches `ios`/`android` and falls back to relative `personal.db`.
- **Re-sized fix:** **small glue (S)** *(was M)* for the 4 real items; Linux `fprintd` biometric = **genuinely missing in Private Base** (optional).

#### `G21` — Watchtower Ignores Standalone Passkey Items & Lacks Passkey-Capable Domain Check
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):** `crates/cipharx-watchtower/src/offline/mod.rs#L48-L75` omits a passkey-adoption issue kind; `#L218-L223` skips `ItemContent::Passkey(_)`; `#L399` checks only `login.passkeys.is_empty()`, causing false-positive `MissingTwoFactor` findings.
- **Private Base already provides:** N/A (Watchtower domain logic).
- **Re-sized fix:** **CiphArx-specific (S)**.

#### `G22` — Browser Extension Standalone WASM, Missing Autosave/Create-Edit & Web Relay + Viewer Key
- **Verdict:** **real (standalone wiring, popup CRUD/gen, viewer key) / overstated (`direct_tunnel.ts`) / reimplements SDK (web relay)** — **Flagged: do NOT build a custom browser DB/sync engine or custom web relay client; `privatebase-wasm` and `link-web` already implement both.**
- **Actual CiphArx code (`cipharx-w9`):**
  - **Real (thin wrapper, unwired):** `crates/cipharx-wasm/Cargo.toml#L20-L23` and `crates/cipharx-wasm/src/standalone.rs#L1-L92` keep `standalone-sync` off by default, only re-exporting `BrowserDatabase` + 2 validators, unwired in `extension/src/` (`lane-reports/W7-INTEGRATION.md#L105`).
  - **Overstated (`direct_tunnel.ts`):** `extension/src/background/direct_tunnel.ts#L5-L15` explicitly documents leaving `WasmDirectTunnelClient` unwired as **intentional S2 compliance** so `NativeHostBridge` does not double-wrap X-Wing IPC.
  - **Real (read-only popup & hardcoded generator):** `extension/src/popup/index.ts#L164-L282,L369-L375` has no Add/Edit Login UI, no autosave capture in `extension/src/content/index.ts`, and hardcoded generator parameters (`20` chars / `6` words / `6` digits).
  - **Reimplements SDK / Overstated (web relay `E7802`):** `web/send/portal.ts#L279-L285` and `web/request/portal.ts#L317-L326` reject relay/LAN-only links, whereas production links run on Private Base's stock `link-viewer` (which uses `link-web::WebLinkFetch` for LAN + Relay WebSocket v4 + Store + CountedStore).
  - **Real (ops step):** `crates/cipharx-store/src/viewer_branding.rs#L47-L54,L77-L82` awaits live `pb viewer keys create` + `pb viewer publish` (`web/branded-viewer/scripts/publish-viewer.sh#L1-L111`).
- **Private Base already provides:**
  - Docs: `https://docs.privatebase.io/docs/guides/offline-and-browser`, `https://docs.privatebase.io/docs/api/typescript-web/core`.
  - Source: `pb/crates/privatebase-wasm/src/engine.rs#L1393-L2586` (`init_opfs_pool`, `create_new_account`, `create_enrolment_invite`, `join_account_with_invite`, `BrowserDatabase`), `secrets_lock_exports.rs#L145-L708`, `blob_api.rs#L376-L827` (`BrowserBlobs`), `share_links.rs#L1461-L1704`, `sdk_surface2.rs#L308-L314` (`connect_virtual_device`), `pb/crates/link-web/src/{lib.rs,http.rs,relay.rs,intake.rs}` (`WebLinkFetch`).
- **Re-sized fix:** **wire up existing SDK API + small glue (M)** *(was L)*.

#### `G23` — Broken Linux Packaging Scripts (`bp`→`cx`) & Incomplete Windows Packaging
- **Verdict:** **real** *(slightly overstated on Windows registry installer)*
- **Actual CiphArx code (`cipharx-w9`):**
  - **Real:** `crates/cipharx-cli/Cargo.toml#L18-L24` builds `cx` and `cipharx` (no `bp`), yet `platforms/linux/deb/build-deb.sh#L29,L116`, `deb/control.in#L17`, `rpm/build-rpm.sh#L29,L122`, `rpm/cipharx.spec.in#L28,L46,L110`, `appimage/build-appimage.sh#L29,L118`, `appimage/AppRun#L6,L20` still package/dispatch `bp`. Placeholder Chrome ID appears in `install-native-messaging.sh#L22`, `build-deb.sh#L18`, `build-rpm.sh#L18`.
  - **Real:** `platforms/windows/scripts/build-dev-msix.ps1#L299-L303,L320-L326,L338-L339` bundles only `cipharx-app.exe` and `cipharx-win-plugin.exe` (missing `cx.exe`, `cipharx.exe`, `cipharx-native-host.exe`, `cipharx-mcp.exe`).
  - **Slightly overstated:** Windows HKCU `NativeMessagingHosts` registration via `reg.exe` / `.reg` generation is **already implemented** in `crates/cipharx-native-host/src/manifest.rs#L79-L97,L383-L386,L441-L490` and wired into `cx browser install` (`crates/cipharx-cli/src/browser.rs#L13,L93,L106`).
- **Private Base already provides:** N/A (OS packaging).
- **Re-sized fix:** **small glue (S)**.

#### `G24` — CI Workflow Coverage & Determinism Gaps Across All 5 Workflows
- **Verdict:** **real** *(minor nuance: `wave8_visual_gate.rs#L23` already runs inside `cargo test --workspace` at `.github/workflows/ci.yml#L94`; only missing from the explicit list at `#L97-L103`)*
- **Actual CiphArx code (`cipharx-w9`):**
  - `.github/workflows/ci.yml#L83-L117` never sets `RUNE_STRICT_KEYS=1`, never runs `xtask tokens --check` / `brand --check`, never runs `.deb`/`.rpm`/`AppImage` build scripts, and omits `cargo doc --workspace --no-deps`.
  - `.github/workflows/apple.yml#L52-L124` skips macOS `cargo test`/`clippy`, restricts Xcode to `-only-testing:CipharxUnitTests` (`#L95`), and skips `extension/safari/`.
  - `.github/workflows/security-and-web.yml#L134-L174` uses unlocked `npm install` (0 `package-lock.json` files in `extension/`, `web/`, `e2e/web/`), skips `wasm-pack`, and `e2e/web/fixtures/portal_server.ts#L265` binds `127.0.0.1` while Playwright specs (`extension_chromium.spec.ts#L230-L231`, `extension_firefox.spec.ts#L385-L386`) visit `localhost`.
  - `.github/workflows/android.yml#L40-L90` runs only `assembleDebug` and skips Android `cargo clippy`.
  - `.github/workflows/windows.yml#L37-L55` runs `clippy` only on `cipharx-win-plugin` and omits `arm64`.
- **Private Base already provides:** N/A (CI workflows).
- **Re-sized fix:** **small glue (M)**.

---

### Nice-to-Haves (`G25`–`G28`) & Queue Items (`W10-LABELS`, `W10-PBPIN`)

#### `G25` — Remaining `UI-REVIEW.md` Mockup, Keyboard Navigation & A11y Micro-Polish
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):** Every citation confirmed: `views/workspace.rs#L285-L299,L486-L503`, `lib.rs#L93-L103,L149-L158`, `desktop/shortcuts.rs#L136-L183`, `desktop/quick_access.rs#L290-L378,L420`, `views/lock_screen.rs#L31,L69-L74,L257-L258`, `views/components/avatar.rs#L17,L198-L248`, `views/components/titlebar.rs#L57-L130`, `views/totp_well.rs#L138,L245`, `views/detail.rs#L402-L404`, `crates/cipharx-theme/src/lib.rs#L50,L147,L469`, `state.rs#L367-L384,L1993`.
- **Private Base already provides:** N/A.
- **Re-sized fix:** **CiphArx-specific (M)**.

#### `G26` — Additional Export Formats, Username Generator, SSH Keygen & Passkey Doc Fix
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):** `crates/cipharx-cli/src/commands/portability.rs#L124-L135,L475-L606` (`kdbx`/`cxf`/`privatebase-backup` only), `crates/cipharx-core/src/generator/mod.rs#L67-L76` (`Password`/`Passphrase`/`Pin` only), `crates/cipharx-ssh/src/keys.rs#L189-L418` (no keygen; rejects `sk-*` at `#L382-L386`), `crates/cipharx-core/src/passkey/mod.rs#L20-L22` & `authenticator.rs#L229-L230` contradict `default = ["pq-passkeys"]` (`crates/cipharx-core/Cargo.toml#L17-L20`).
- **Private Base already provides:** `pb.recovery().export_backup()` (`pb/crates/privatebase/src/recovery/approval.rs#L263-L265`) is already wired in `crates/cipharx-import/src/backup/mod.rs#L46-L60`. `pb.account().export_data()` (`pb/crates/privatebase/src/account.rs#L250-L298`) exports raw SQLite rows (ciphertext payloads), so it cannot replace decrypted Bitwarden/CSV exports.
- **Re-sized fix:** **CiphArx-specific (M)**.

#### `G27` — Android Privileged Browser Allowlist, macOS `x86_64` Universal XCFramework & Windows Plugin Dark Logo
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):** `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/credman/CipharxCredentialProviderService.kt#L217-L221`, `platforms/apple/Scripts/build-xcframework.sh#L24-L26,L219-L223,L324-L358`, `crates/cipharx-win-plugin/src/handler.rs#L46-L47`.
- **Private Base already provides:** N/A.
- **Re-sized fix:** **small glue (S)**.

#### `G28` — Legacy `bp-*` DOM/CSS Cleanup, Metainfo URLs, `ssh-agent-lib` Pin & Auth-Issuer Constant Cleanup
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):**
  - Legacy `bp-*` spans **10 files**: `extension/src/popup/{index.ts,popup.html,popup.css}`, `extension/src/content/overlay.ts`, `web/send/{index.html,index.ts,send.css}`, `web/request/{index.html,index.ts,request.css}`.
  - `platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml#L36-L37` (and root `Cargo.toml#L17`) still point at `https://github.com/BaseDatum/basepass`.
  - `crates/cipharx-ssh/Cargo.toml#L29` pins `ssh-agent-lib = "0.7.0-rc.0"`.
  - `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` (`crates/cipharx-core/src/project.rs#L29-L33,L62-L66`) have **zero runtime callers** (only test assertions) — safe to delete per G01 ruling.
- **Private Base already provides:** N/A.
- **Re-sized fix:** **small glue (S)**.

#### `W10-LABELS` (`W10-QUEUE.md#L3-L8`) — Unify Domain-Separation Labels to `"CiphArx v1 <purpose>"`
- **Verdict:** **real** *(3 extra crates not named in `W10-QUEUE.md` also need updates)*
- **Actual CiphArx code (`cipharx-w9`):** Wave 9 removed all `BasePass 20*` strings (0 remain). **27 distinct production constants/literals** (66 matches across 20 files, 11 crates) still carry `2026`:
  - `CiphArx 2026` (5): `crates/cipharx-crypto/src/{item.rs#L72-L83, recipient.rs#L40}`
  - `Cipharx 2026` (22): `crates/cipharx-ipc/src/{crypto.rs#L27-L29, pairing.rs#L39-L43, session.rs#L30-L36}` (+ `PROTOCOL.md`), `crates/cipharx-agent/src/disclosure.rs#L16`, `crates/cipharx-cli/src/clipboard.rs#L33`, `crates/cipharx-import/src/util.rs#L29,L45`, `crates/cipharx-platform/src/ipc/server_store.rs#L48`, **plus 3 unlisted crates:** `crates/cipharx-store/src/{emergency/crypto.rs#L38, shared/mod.rs#L42, travel/purge.rs#L30}`, `crates/cipharx-wasm/src/standalone.rs#L23`, `crates/cipharx-watchtower/src/offline/mod.rs#L30`.
- **Re-sized fix:** **small glue (S)** (owned by `W10-INT`).

#### `W10-PBPIN` (`W10-QUEUE.md#L10-L13`) — Re-pin Private Base `54a8e176` → `1f9d74ce`
- **Verdict:** **real**
- **Actual CiphArx code (`cipharx-w9`):** Currently pinned to `54a8e1760a6bbf5fcc82262ca3133fd2395bd165` in `Cargo.toml#L44-L54` (11 crates), `Cargo.lock` (33 lines), **and** `fuzz/Cargo.toml#L26` + `fuzz/Cargo.lock` (31 lines — omitted from `W10-QUEUE.md`, must be updated in lockstep).
- **Re-sized fix:** **small glue (S)** (owned by `W10-INT`).

#### Verification of `W10-GAPS.md §4` Upstream Private Base Asks (`#L329-L334`)
All 5 upstream asks are confirmed **genuinely missing in Private Base `54a8e17`**:
1. `agent-seat` cross-process persistence (`AgentSeat::open`/`open_or_create`): `pb/crates/agent-seat/src/seat/handle.rs#L10-L41` and `pb/crates/privatebase/src/agents/seat.rs#L10-L14` only expose `create`.
2. Custom-domain `ViewerReleaseKind::Bundle` & `/.well-known/{apple-app-site-association,assetlinks.json}` on share-link viewer domains (`link.cipharx.com`): `pb/crates/link-core/src/viewer_release.rs#L41-L46,L220,L301` rejects `Bundle` with `E7825`, and `pb/crates/link-web/src` has no `/.well-known/` routes (custom-domain `/.well-known/` in `docs/guides/custom-domains` covers hosted-auth `rp_id` domains only).
3. `.privatebase-backup` v2 with sealed blobs: `pb/crates/sync-engine/src/account_recovery/backup_file.rs#L13,L36` implements only v1 (`"Blobs are not included in v1 (contract D18)"`).
4. VD timed dead-man's-switch escrow & per-DB non-tombstoning local replica purge helper: absent in `pb/crates/virtual-device-protocol/src` and `pb/crates/sync-engine/src/account_erase.rs#L83,L159`.
5. `postcard` / `heapless` (`0.7.17` → `0.8+`) upgrade: `pb/Cargo.lock#L2707-L2709,L5384-L5386` still resolves `postcard 1.2.0` + `heapless 0.7.17`.
6. *(New #6 discovered in `G03`)* Windows FIDO2 `hmac-secret`/PRF unlock in `privatebase-native`: `pb/crates/privatebase-native/src/lib.rs#L13-L14` restricts `ctap` to Linux/macOS and `windows/webauthn.rs#L23-L27,L57-L62` returns `PrfSupport::NotSupported`.

---

## 3. Unused Private Base Capabilities (Reverse Check)

Every capability documented on `https://docs.privatebase.io` and implemented in pinned `54a8e17`, checked against `/Users/sky/Develop/skymoore/cipharx-w9`:

| Private Base Capability | Docs URL & `54a8e17` Source | Used in `cipharx-w9` Today? | Showcase Priority & What Wiring It Takes |
| :--- | :--- | :--- | :--- |
| **Device Linking & Invites** (`invite`, `join_with`, `local_peer_addr`) | `docs/concepts/devices-and-virtual-device` · `pb/crates/privatebase/src/lib.rs#L323-L350,L400-L402,L566-L568` | **Test-only** (`cipharx-store/tests/e2e_desktop_vault.rs#L281-L283`, `store_lock_park.rs#L218-L220`). Zero prod callers. | **P0 Showcase (core multi-device flow).** Add "Link a Device" QR/token modal in desktop Settings + `cx sync invite/join` + FFI `invite`/`join_with`. |
| **Offline / LAN Pairing** (`create_pairing_payload`, `pending_pairing_requests`, `confirm_pairing`, `accept_pairing_payload`, `accept_pairing_enrol`, `known_peers`) | `docs/guides/offline-pairing` · `pb/crates/privatebase/src/lan_pairing.rs#L27-L97` | **Unused (0%)** | **P0 Showcase (zero-cloud local pairing).** Add "Pair on Same Wi-Fi (Offline QR)" tab alongside `invite()` in Device Linking UI & mobile scanner; display `known_peers()` in Devices list. |
| **Sync Status, Sync Inspector & Relay Balance** (`status`, `inspect_sync`, `diagnose_error`, `is_sync_running`, `flush_virtual_device`, `catch_up_from_virtual_device`, `relay_balance`) | `docs/guides/offline-and-browser`, `docs/guides/free-relay-balance` · `pb/crates/privatebase/src/diagnostics.rs#L41-L195`, `lib.rs#L572-L605`, `relay_balance.rs#L14-L66` | **Partial:** only `error_code`/`error_codes` used in prod (`worker.rs#L1081`, `sends/mod.rs#L352`); `pb.status()` is **test-only** (`store_sync_history.rs#L218`). | **P0 Showcase (replaces fake `"Synced"` badge).** Bind sidebar pill to `pb.is_sync_running()` + `pb.status()`; add Settings → Sync Diagnostics panel rendering `pb.inspect_sync()`, manual Sync Now (`flush_virtual_device` / `catch_up_from_virtual_device`), `relay_balance()`, and `diagnose_error()` fix hints. |
| **Account Recovery Center & Device-to-Device Approval** (`recovery().{status, subscribe, replace_kit, devices, factors, add_passkey, approve}`, `recover_request`, `Recover::{platform_key, passkey_prf, peer}`) | `docs/guides/account-recovery` · `pb/crates/privatebase/src/recovery.rs#L52-L274`, `recovery/approval.rs#L35-L307` | **Partial:** uses `kit`, `confirm_kit`, `reset_lock_with_kit`, `remove_device`, `object_to_removal`, `export_backup`, `Recover::kit().backup()` (`cipharx-platform/src/recovery/mod.rs#L65-L133`, `cipharx-import/src/backup/mod.rs#L57-L102`). **Unused:** `status`, `subscribe`, `replace_kit`, `devices`, `factors`, `add_passkey`, `recover_request` + `approve`. | **P0 Showcase.** Wire `recovery().status()` health badge + `devices()` + `factors()` + `replace_kit()` into Settings → Security; wire QR `PrivateBase::recover_request()` + `existing_db.recovery().approve(&code)` with 4-word comparison on new-device setup. |
| **Secrets Lock Extras & Platform Signals** (`change_master_password_with`, `remove_biometric_unlock`, `unlock_status`, `lock_status`, `touch_activity`, `extend_lock_deadline`, `notify_platform_signal`, `PlatformSignalDispatcher`) | `docs/guides/app-lock-and-unlock` · `pb/crates/privatebase/src/secrets_lock.rs#L148-L316`, `kdf_profile.rs#L40-L60` | **Partial:** `declare_secret_column`, `get/set_secret`, `lock`, `unlock_with_*`, `LockGroup`, `column_history` heavily used (`cipharx-store/src/schema.rs#L366-L372`, `vault.rs#L362-L743`, `cipharx-platform/src/unlock/controller.rs#L43-L220`). **Unused:** `change_master_password*`, `remove_biometric_unlock`, `unlock_status`, `lock_status`, `touch_activity`, `notify_platform_signal`. | **P0 Showcase.** Wire OS sleep/screen-lock/background events to `notify_platform_signal`, UI interaction to `touch_activity()`, Settings password change to `change_master_password_with()`, biometric toggle off to `remove_biometric_unlock()`, and lock countdown to `lock_status().time_until_lock`. |
| **Park-While-Locked (`ReceiveAndPark`)** (`park_status`, `subscribe_park_status`, `set_park_config`, `clear_park_store`) | `docs/guides/park-while-locked` · `pb/crates/privatebase/src/park_while_locked.rs#L26-L52` | **Config-only in prod:** `LockedSyncMode::receive_and_park_default()` enabled (`vault.rs#L239`, `ffi/vault.rs#L212`); `park_status()` is **test-only** (`e2e_desktop_vault.rs#L357`). | **P1 Showcase (zero-RAM-key background sync).** Surface `park_status()` badge on Lock Screen ("3 encrypted updates parked while locked") and drain progress on unlock via `subscribe_park_status()`. |
| **Bounded Mobile Sync** (`sync_for_at_most`, `sync_for_at_most_with`) | `docs/guides/offline-and-browser` · `pb/crates/privatebase/src/bounded_sync.rs#L24-L55` | **Unused (0%)** | **P1 Showcase (iOS/Android background refresh).** Export `sync_for_at_most` in `cipharx-ffi` and invoke from iOS `BGAppRefreshTask` and Android `WorkManager` / app foreground. |
| **Push Wake** (`Wake::{Auto, Signer}`, `set_wake_device_channel`, `wake_status`, `wake_flush`, `handle_wake`, `privatebase::wake::*`) | `docs/guides/background-wake` · `pb/crates/privatebase/src/push_wake.rs#L227-L385` | **Unused (explicitly `Wake::Off` in `cipharx-ffi/src/vault.rs#L219`)** | **P1 Showcase (silent E2EE push sync on mobile).** Export `set_wake_device_channel` & `handle_wake` in `cipharx-ffi`, register APNs/FCM token in Apple/Android main apps, and call `wake_flush()` after desktop/mobile writes. |
| **Blobs Extras & PathSync** (`blob_status`, `database_blob_status`, `subscribe_blobs`, `pin_blob`/`unpin_blob`, `put_blob_stream`, `PrivateBase::sync`) | `docs/guides/files-and-blobs` · `pb/crates/privatebase/src/blobs.rs#L34-L210`, `lib.rs#L534-L545` | **Partial (Blobs):** uses `put_blob`, `open_blob`, `set_blob_policy` (`attachments.rs#L66,L157`, `schema.rs#L379`). **Unused:** `blob_status`, `database_blob_status`, `subscribe_blobs` (note `ItemChangeEvent::BlobArrived` in `watch.rs#L56` is unwired!), `pin_blob`, `put_blob_stream`, and 100% of `PathSync`. | **P1 Showcase.** Wire `subscribe_blobs()` into `ItemChangeEvent::BlobArrived`, show attachment sync progress via `blob_status()`, and add "Keep Offline" (`pin_blob`/`unpin_blob`) toggle on attachments. (`PathSync` is not needed for a password manager.) |
| **Share Links & Request Links Extras** (`join_link`, `LinkTarget::{Path, Blob}`, `open_request_link`, `delete_request_submission`) | `docs/guides/share-links`, `docs/guides/request-links` · `pb/crates/privatebase/src/share_links.rs#L98-L102`, `request_links.rs#L80-L92` | **Heavily used** (`sends/backend.rs#L104-L143`, `requests/mod.rs#L298-L460`). **Unused:** `join_link`, `open_request_link`, `delete_request_submission`. | **P1 Showcase.** Wire `open_request_link()` so CiphArx users can answer someone else's Request Link natively inside Desktop/CLI (not just browser), and wire `delete_request_submission()` in Request details UI. |
| **Multi-User Shares & RBAC Extras** (`share_with_id`, `share_plan`, `pending_shares`, `on_share_offered`, `leave_share`, `retract_share`, `rotate_shares_after_device_removal`, `rejected_writes`, `set_my_label`) | `docs/guides/roles-and-permissions` · `pb/crates/privatebase/src/shares.rs#L22-L204`, `roles.rs#L23-L116` | **Heavily used in store** (`shared/rbac.rs#L132-L281`, `rotation.rs#L347`), unwired in GUI (`G05`). **Unused:** `share_plan`, `pending_shares`, `on_share_offered`, `leave_share`, `rotate_shares_after_device_removal`, `rejected_writes`, `set_my_label`. | **P1 Showcase.** Wire `leave_share` ("Leave Shared Vault"), `on_share_offered`/`pending_shares` (incoming share inbox), `rejected_writes` (security alert), and `rotate_shares_after_device_removal` (paired with lost-device eviction). |
| **Agent Seats Live Events** (`agents().on_event`, `unsubscribe`) | `docs/guides/agent-seats` · `pb/crates/privatebase/src/agents.rs#L290-L307` | **Heavily used** (`cipharx-agent/src/{manager.rs#L189-L478, runtime.rs#L43-L168}`, `cipharx-mcp/src/server.rs`). Only `on_event` is unused. | **P1 Showcase.** Wire `db.agents().on_event()` in `worker.rs` so incoming agent proposals pop live toast/badge notifications without manual refresh. |
| **Audit Controls & Trusted-Time Evidence Anchoring** (`db.controls()`, `db.evidence().{set_time_attestor, anchor_now}`) | `docs/guides/audit-controls` · `pb/crates/privatebase/src/controls.rs#L28-L132`, `evidence.rs#L28-L104` | **Partial (Evidence only):** `evidence().export()` + `evidence_verify` used in `shared/evidence.rs#L32-L89`. **Unused:** 100% of `controls()`, plus `set_time_attestor` / `anchor_now`. | **P2 Showcase (high-value differentiator).** Use `controls().declare` for 2-person approval on sensitive Shared Vault actions (e.g. evicting an admin or exporting credentials) and `evidence().anchor_now()` for timestamped `.pbevidence` packs. |
| **GDPR Account Export & Verified Erasure** (`db.account().{storage_id_hex, export_data, erase, erasure_status, verify_erasure_receipt, server_report}`) | `docs/guides/gdpr-for-your-app`, `docs/security/erasure-receipts` · `pb/crates/privatebase/src/account.rs#L33-L298` | **Unused (0%)** | **P2 Showcase.** Add Settings → Privacy & Data "Delete Cloud Account & Download Signed Erasure Receipt" (`account().erase()` + `verify_erasure_receipt()`) and server-metadata inspection (`server_report()`). |
| **Webhook Inbox** (`db.inbox()`, `inbox_targeting`) | `docs/inbox/` · `pb/crates/privatebase/src/inbox.rs#L59-L178`, `inbox_targeting.rs#L12-L57` | **Unused (0%)** | **P2 Showcase (optional).** Great showcase for server-free breach/expiry alerts or admin notifications pushed E2EE into a synced `inbox_alerts` table via `db.inbox().open()` + `on_applied()`, without adding any CiphArx backend. |
| **Blind Insights** (`Options::insights`, `db.insights()`) | `docs/insights/` · `pb/crates/privatebase/src/insights.rs#L30-L155` | **Unused (0%)** | **P2 Showcase (optional).** Opt-in privacy-preserving telemetry card in Settings showing local DP budget (`insights().budget()`, `history()`, `set_participation()`) for aggregate Watchtower hygiene stats. |
| **Collaborative Streams, Live Channels & Presence** (`db.collab()`, `Stream`, `LiveChannel`, `Presence`) | `docs/guides/collaborative-documents`, `docs/guides/live-channels-and-presence` · `pb/crates/privatebase/src/collab.rs#L58-L474` | **Unused (0%)** | **P3 Showcase (optional).** Could power real-time "who is viewing this Shared Vault" (`presence`) or CRDT collaborative Secure Notes (`open_row_stream`), though not essential for v1 password manager core. |
| **Apple Keychain Sharing** (`configure_apple_keychain_sharing`, `AppleKeychainSharing`) | `docs/guides/apple-keychain-sharing` · `pb/crates/encrypted-sqlite/src/keychain_sharing.rs#L86,L116` | **Used** (`cipharx-platform/src/keychain/mod.rs#L9-L56`, `cipharx-ffi/src/keychain.rs#L89-L116`). | Already wired — verify main app (`Owner`) and AutoFill extension (`Reader`) invoke it before `open_mobile` in `platforms/apple/`. |
| **Enterprise & Tenants** (`db.enterprise()`, `db.tenant()`) | `docs/guides/enterprise-tenants` · `pb/crates/privatebase/src/enterprise.rs`, `tenant.rs` | **Partial:** `tenant().{create, propose, approve, commit, anchor_share, status}` used in `shared/tenant.rs#L79-L173`; `enterprise()` unused. | **P3 / Post-v1** (org legal hold, retention, residency, member recovery `tenant().recover_member()`). |
| **Database Adoption** (`PrivateBase::adopt`, `adoption_plan`) | `docs/concepts/adopting-existing-data` · `pb/crates/privatebase/src/lib.rs#L356-L397` | **Unused (0%)** | **Skip** — CiphArx creates its own encrypted vault schema from scratch (not migrating an existing plain SQLite app DB). |
| **Hosted Auth** (`db.auth()`) | `docs/guides/hosted-auth` · `pb/crates/privatebase/src/auth.rs#L81-L367` | **Unused (0%)** | **Intentionally excluded** per owner ruling (`W10-QUEUE.md#L16`). |

---

## 4. Docs vs Source Disagreements (`docs.privatebase.io` vs Pinned `54a8e17`)

All **505** public Rust API symbols across the 9 `https://docs.privatebase.io/docs/api/rust/*` reference pages exist in pinned `54a8e17` (`0` missing symbols). However, **6 concrete disagreements** exist between the public guides/security docs and pinned `54a8e17` source (pinned source wins):

1. **`db.sync_status()` vs `PrivateBase::status()`:**
   - **Docs:** `https://docs.privatebase.io/docs/guides/offline-and-browser` shows `let status = db.sync_status().expect("sync status");`.
   - **Pinned `54a8e17`:** `sync_status()` exists only on lower-level `SyncedDatabase` (`pb/crates/sync-engine/src/api.rs#L1086`). On the `PrivateBase` facade, the method is `PrivateBase::status(&self)` (`pb/crates/privatebase/src/diagnostics.rs#L177-L179`). *(The Rust API reference at `docs/api/rust/core` correctly lists `PrivateBase::status`.)*
2. **Wire Protocol Version (`v8` vs `v10` / `v11`):**
   - **Docs:** `https://docs.privatebase.io/docs/security/threat-model` still labels `v8 (Sharing, current)` as the current wire version and omits v9 and v10.
   - **Pinned `54a8e17`:** `pb/crates/sync-engine/src/types.rs#L118-L122` defines `WIRE_PROTOCOL_VERSION_CURRENT: u16 = 10` (adding v9 collab/roles and v10 `"agent-seat-v1"`). Per `W10-QUEUE.md#L11`, `BaseDatum/privatebase` `main` (`1f9d74ce`) has since bumped it to `11`.
3. **`WindowsHelloBiometricProvider` Underlying Mechanism:**
   - **Docs:** `https://docs.privatebase.io/docs/guides/app-lock-and-unlock` states `Windows (WindowsHelloBiometricProvider): UserConsentVerifier + CNG/DPAPI`.
   - **Pinned `54a8e17`:** `pb/crates/privatebase-native/src/windows/hello.rs#L4,L28-L35,L75-L86` actually implements TPM-backed `KeyCredentialManager` (deterministic RSASSA-PKCS1-v1_5 signature → HKDF-SHA256 → XChaCha20-Poly1305 110-byte `PBWH` blob); `UserConsentVerifier` is only used as a fallback availability check (`#L78,L84`), not CNG/DPAPI.
4. **Windows FIDO2 / Passkey PRF Support Gap Not Flagged in Guide:**
   - **Docs:** `https://docs.privatebase.io/docs/guides/app-lock-and-unlock` and `https://docs.privatebase.io/docs/security/threat-model` present `PasskeyPrfKeyGate` / FIDO2 `hmac-secret` as a native unlock gate without calling out Windows exclusion.
   - **Pinned `54a8e17`:** `pb/crates/privatebase-native/src/lib.rs#L13-L14` restricts `pub mod ctap` to `linux` and `macos` only, and `pb/crates/privatebase-native/src/windows/webauthn.rs#L23-L27,L57-L62` explicitly returns `PrfSupport::NotSupported` on Windows.
5. **Custom Domains `/.well-known/` Scope:**
   - **Docs:** `https://docs.privatebase.io/docs/guides/custom-domains` ("Passkeys and Association Files") states Private Base serves `/.well-known/apple-app-site-association` (`webcredentials.apps`) and `/.well-known/assetlinks.json` (`get_login_creds`), which applies to hosted-auth `rp_id` domains.
   - **Pinned `54a8e17`:** `pb/crates/link-web/src` and share-link viewer domains (`--share-links`, e.g., `link.cipharx.com`) do not serve Universal Links (`applinks:`) or `assetlinks.json`.
6. **Stale Pre-Rename Example Strings in Public Docs (harmless):**
   - `https://docs.privatebase.io/docs/guides/apple-keychain-sharing` uses `"ABCDE12345.com.basepass.vault"` and `https://docs.privatebase.io/docs/guides/branded-link-viewer` uses `"links.basepass.app"` in Rust examples.

---

## 5. Corrected Wave 10 Queue Proposal

Built on top of wave-9's `cipharx-w9` commit (`c9aa12c`), enforcing **strictly disjoint file ownership**, removing false/reimplementation work, honoring the `G01` owner ruling, and wiring high-impact Private Base showcase SDK APIs.

### Parallel Writer Lanes (6 Disjoint Lanes)

| Lane | Exclusive File Ownership | Gaps & Showcase Items | Exact Private Base SDK Calls to Wire Up |
| :--- | :--- | :--- | :--- |
| **`W10-A`** *(Store Sync/Linking, Recovery, Metadata, Watchtower, Core, Import, SSH)* | `crates/cipharx-store/**`, `crates/cipharx-watchtower/**`, `crates/cipharx-core/**`, `crates/cipharx-import/**`, `crates/cipharx-ssh/**` | `G01` (store, **no hosted auth**), `G12` (store metadata), `G13` (`delete_tag`), `G21`, `G26` (libs), `G28` (`auth_issuer`/`jwks_url` removal, `ssh-agent-lib`) + Showcase: LAN pairing, Sync Inspector, `subscribe_blobs`, `agents().on_event()`, `leave_share`/`on_share_offered` | - `QuickstartOptions::{relay, virtual_device, lan_discovery, relay_presence_discovery}`<br>- `PrivateBase::{invite, join_with, local_peer_addr, status, inspect_sync, is_sync_running, start_sync, stop_sync, flush_virtual_device, catch_up_from_virtual_device, relay_balance}`<br>- `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_payload, accept_pairing_enrol, known_peers}`<br>- `PrivateBase::{subscribe_blobs, blob_status, database_blob_status, pin_blob, unpin_blob}`<br>- `PrivateBase::{share_with_id, leave_share, pending_shares, on_share_offered, rejected_writes, rotate_shares_after_device_removal}`<br>- `PrivateBase::agents().on_event()`, `PrivateBase::{open_request_link, delete_request_submission}`<br>- `PrivateBase::diagnose_error()` |
| **`W10-B`** *(Desktop Core Shell, All-Type Editor, First-Run, Settings, Recovery Center, Tray & Polish)* | `tokens/cipharx.tokens.json`, `crates/cipharx-theme/**` *(excl. `icons.rs`)*, `crates/cipharx-app/src/main.rs`, `crates/cipharx-app/src/views/{detail.rs,totp_well.rs,attachments.rs,lock_screen.rs,settings.rs,workspace.rs,sidebar.rs}`, `crates/cipharx-app/src/views/components/**`, `crates/cipharx-app/src/desktop/{tray.rs,security.rs,quick_access.rs,ctap_prompt.rs,shortcuts.rs,mod.rs}` | `G01` (sidebar real status + Link Device UI), `G02`, `G03` *(drop Win CTAP2 PRF)*, `G11`, `G12` (desktop), `G13`, `G14`, `G15` (`settings.rs`), `G25` + Showcase: Sync Diagnostics, Park-while-locked Lock Screen badge, QR device recovery approval, GDPR erase receipt | - `PrivateBase::{status, inspect_sync, is_sync_running, invite, join_with, relay_balance, flush_virtual_device}` (via worker)<br>- `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, known_peers}`<br>- `PrivateBase::recovery().{status, subscribe, kit, confirm_kit, replace_kit, devices, factors, remove_device, object_to_removal, export_backup, approve}` + `PrivateBase::{recover, recover_request}`<br>- `PrivateBase::{change_master_password_with, configure_biometric_unlock, remove_biometric_unlock, enroll_key_gate, remove_key_gate, list_key_gates, unlock_status, lock_status, touch_activity, notify_platform_signal}`<br>- `PrivateBase::{park_status, subscribe_park_status}`<br>- `PrivateBase::account().{erase, server_report, verify_erasure_receipt}` |
| **`W10-C`** *(Desktop Secondary Views & Mobile/Responsive Parity)* | `crates/cipharx-app/src/views/{shared_vaults.rs,sends.rs,requests.rs,seats.rs,watchtower.rs,passkeys.rs,import_export.rs,responsive.rs,travel_mode.rs,emergency_access.rs}`, `crates/cipharx-app/src/{responsive_state.rs,views_state.rs,w4_views_state.rs,w4_views_worker.rs}`, `crates/cipharx-app/src/bin/cipharx-ios-sim.rs` | `G05`, `G12` (`responsive.rs`), `G15` (views), `G16` + Showcase: native Request responder UI, live Agent proposal events, Shared Vault leave/pending offers | - `PrivateBase::{share_with_id, accept_share, invite_to_share, members, set_role, remove_member, leave_share, pending_shares, evidence}` (via `SharedVaultManager`)<br>- `PrivateBase::{share_link_with, create_request_link, open_request_link, delete_request_submission}` (via store)<br>- `PrivateBase::agents().{plan, grant, confirm, extend, revoke, proposals, merge, reject, on_event}` (via `cipharx-agent`) |
| **`W10-D`** *(CLI `cx`, Local `cipharx-mcp` & `cipharx-native-host`)* | `crates/cipharx-cli/**` *(note: seats live in `src/agent.rs`)*, `crates/cipharx-mcp/**`, `crates/cipharx-native-host/**` | `G01` (CLI sync/invite/join), `G04`, `G17` *(drop `auth` subcommand)*, `G18`, `G26` (CLI export/gen/ssh flags) | - `QuickstartOptions::{relay, virtual_device}`<br>- `PrivateBase::{invite, join_with, status, inspect_sync, create_pairing_payload, accept_pairing_enrol}`<br>- `PrivateBase::recovery().{status, kit, devices, remove_device, export_backup}` + `PrivateBase::recover`<br>- `PrivateBase::{share_link_with, create_request_link, open_request_link}` with `LinkPassword::Custom`<br>- `agent_seat::mcp::*` (keep existing reuse) |
| **`W10-E`** *(Mobile FFI, Apple, Android, `cipharx-platform`, `cipharx-win-plugin`)* | `crates/cipharx-ffi/**`, `crates/cipharx-platform/**` *(note: mobile `cfg` bug is in `src/lib.rs#L58-L76`)*, `crates/cipharx-win-plugin/**`, `platforms/apple/**` *(excl. `CipharxTokens/**`)*, `platforms/android/**` *(excl. `tokens/**`)* | `G06` *(replace hand-rolled foreign adapters)*, `G07`, `G08`, `G19`, `G20` *(drop Win `PlatformKeyStore` & Linux `fprintd`)*, `G27` + Showcase: bounded mobile sync, Push Wake, Apple Keychain Sharing wiring | - Replace `cipharx-ffi/src/adapters.rs` hand-rolled traits with `ffi_bindings::{recovery_platform::FfiPlatformKeyStore, host_adapters::*_from_foreign}`<br>- `PrivateBase::{invite, join_with, status, sync_for_at_most, sync_for_at_most_with}`<br>- `PrivateBase::{set_wake, set_wake_device_channel, wake_status, wake_flush, handle_wake}` + `privatebase::wake::*`<br>- `PrivateBase::{park_status, set_park_config}`<br>- `PrivateBase::{change_master_password_with, remove_biometric_unlock}` + `RecoveryCenter::devices()` in `cipharx-platform`<br>- `configure_apple_keychain_sharing` (`Owner` in Apple main app, `Reader` in AutoFill extension) |
| **`W10-F`** *(WASM, Browser Extension, Web Portals, Packaging & CI)* | `crates/cipharx-wasm/**`, `extension/**` *(excl. `tokens/**`)*, `web/**` *(excl. `tokens/**`)*, `e2e/web/**`, `platforms/linux/**`, `platforms/windows/**`, `.github/workflows/**` | `G09` *(use `LinkClient` + `WebLinkFetch`)*, `G10`, `G22` *(drop `direct_tunnel.ts` wiring)*, `G23`, `G24`, `G28` (`bp-*` across 10 files, metainfo URL) | - `link_core::{LinkClient::read_entry, CollectClient}` + `link_web::WebLinkFetch` in `cipharx-wasm/src/viewer.rs`<br>- `privatebase_wasm::{init_opfs_pool, BrowserDatabase, BrowserBlobs, secrets_lock_exports, share_links, recovery_center, create_enrolment_invite, join_account_with_invite}` in `cipharx-wasm/src/standalone.rs` + extension standalone mode |

### Integrator Lane (`W10-INT`) — Shared Glue, Pin Bump, Label Unification & Verification

- **`W10-PBPIN`:** Re-pin all 11 Private Base crates in `Cargo.toml#L44-L54`, add `link-web` + `ffi-bindings` (if `W10-E`/`W10-F` consume them), and bump `fuzz/Cargo.toml#L26` + both `Cargo.lock` and `fuzz/Cargo.lock` from `54a8e176` → `1f9d74ce`. Fix any API breaks and report regressions to the Private Base launch desk.
- **`W10-LABELS`:** Rename all **27** remaining `CiphArx 2026` / `Cipharx 2026` labels across all **11** crates (including `cipharx-store`, `cipharx-wasm`, `cipharx-watchtower`) to `"CiphArx v1 <purpose>"` and add the regex + uniqueness conformance test.
- **`cipharx-app` shared seams:** Wire `lib.rs`, `state.rs`, `worker.rs`, `desktop_state.rs`, `views/mod.rs`, `PlatformSignalDispatcher` / `notify_platform_signal`, and `tests/**` (`RUNE_STRICT_KEYS=1` + W10 visual snaps).
- **Generated assets & repo cleanup:** Run `xtask tokens` / `brand`, fix `Cargo.toml#L17` repo URL, and clean untracked `basepass/platforms/apple/BasePass.*` when merging back to `basepass`.

### Tracked Upstream Private Base Asks (Do Not Work Around in CiphArx)

Send to the Private Base launch desk:
1. `agent-seat`: cross-process `AgentSeat::open` / `open_or_create` persistence (`G04` / §4 #1).
2. `privatebase-native`: Windows FIDO2 `hmac-secret` / WebAuthn PRF unlock support (`G03`, currently `PrfSupport::NotSupported`).
3. `link-core` / `link-web`: `ViewerReleaseKind::Bundle` and `/.well-known/{apple-app-site-association,assetlinks.json}` on share-link viewer custom domains (`§4 #2`).
4. `sync-engine`: `.privatebase-backup` v2 including sealed `.blobs` (`§4 #3`), non-tombstoning per-DB local replica purge helper (`§4 #4`), and VD timed dead-man's-switch escrow (`§4 #4`).
5. Dependency hygiene: `postcard` / `heapless` `0.8+` upgrade (`§4 #5`).
