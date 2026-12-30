<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Wave 10 — Final Pre-v1 Feature-Completeness Gap Audit (`W10-GAPS`)

- **Auditor Role:** Final-Gap Auditor (Read-Only)
- **Baseline:** `/Users/sky/Develop/skymoore/basepass` (`main` @ `93af3e7`)
- **Pinned Upstreams:** `BaseDatum/privatebase` @ `54a8e1760a6bbf5fcc82262ca3133fd2395bd165` · `anomalyco/rune` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a`
- **Architecture Invariant:** CiphArx ships **zero server component**. All sync, storage, auth, sharing, Send/Request hosting (`https://link.cipharx.com`), and agent seats run strictly on Private Base client SDK crates (`cipharx-mcp` runs locally over `stdio` or loopback-only HTTP).
- **Scope:** Everything still missing before CiphArx v1 is feature-complete for development across all v1 features (SSH agent, passkeys/FIDO2, Bitwarden export import, Send/Request links via `https://link.cipharx.com`, agent seats + built-in `rmcp` MCP server, travel mode, watchtower, generator, shared vaults, recovery kit, emergency access, browser extension + native host, CLI `cx`, and all 5 platforms including mobile autofill). Distribution and app-store signing/notarization (`T37`/`T38`) are out of scope.
- **Excluded (Owned by Parallel Worktree):**
  1. Legacy v1 crypto domain-separation strings (`BasePass 2026 ...` in `cipharx-crypto`).
  2. Intermittent `e2e_desktop_vault` CRDT sync test race.
  3. CLI `prompt_confirm` stdin/PTY hang.
  4. iOS AutoFill 30 MiB peak RSS / `phys_footprint` budget.

---

## 1. Executive Summary

The cryptographic core, local encrypted SQLite/CRDT store, importer parsers, Watchtower engine, SSH agent, PQ passkey authenticator, `cipharx-agent`/`cipharx-mcp` runtime, and Wave 8/8.5 Rune visual redesign are genuinely built (zero `todo!()`/`unimplemented!()`/`#[ignore]` across workspace crates). However, **28 concrete gaps** remain before v1 is feature-complete end-to-end across all five platforms and workflows:

| Severity | Count | Summary |
| :--- | :---: | :--- |
| **`blocker`** | **10** | Cloud sync/auth unwired; Desktop create/edit broken for 4/7 item types; first-run password confirmation & unlocked enrollment missing; `cipharx-mcp` pairing mismatch blocks agent secret requests; Shared Vaults / Travel Mode / Emergency Access unreachable in GUI; `cipharx-ffi` missing item CRUD/sync; iOS & Android main apps are stubbed lookup shells; Android Autofill/CredMan save stubs; missing `.wasm` bundles + broken File Send decryption; Safari extension stub + broken WebAuthn conditional mediation. |
| **`must`** | **14** | Unpersisted/no-op Settings & permanently disabled Tray; uncached items break Quick Access / list badges / Mobile Favorite persistence; missing Attachment download, Trash purge, Password History UI, Folders/Tags CRUD & Favorites filter; Recovery Kit PDF/QR/unlocked access/backup restore; Sends/Requests/Seats/Watchtower/SSH/MCP desktop UI limits; Phone/Tablet parity & hardcoded `cipharx-ios-sim`; missing `cx` CLI subcommands, IPC bypass & plaintext `CX_SESSION`; `cipharx-native-host` unrestricted IPC forwarding; Windows 11 plugin `pbRequestSignature` verification unwired; OS platform unlock/keystore/clipboard gaps; Watchtower standalone passkey gap; Extension standalone WASM & autosave + web relay/viewer key; broken Linux `.deb`/`.rpm`/`AppImage` (`bp`->`cx`) & Windows packaging; CI coverage gaps. |
| **`nice`** | **4** | Remaining `UI-REVIEW.md` mockup/a11y/keyboard micro-polish; Bitwarden/CSV export, username generator & SSH keygen helper; Android browser allowlist / macOS `x86_64` slice / Win plugin dark logo; legacy `bp-*` DOM/CSS cleanup & `ssh-agent-lib` rc pin. |
| **Total** | **28** | Grouped into **6 non-overlapping Wave 10 lanes** (`W10-A`..`W10-F`) plus **1 Integrator lane** (`W10-INT`). |

---

## 2. Complete Gap Register

### 2.1 Blockers (`blocker` — 10 Gaps)

#### `G01` — No Private Base Hosted Auth, Virtual Device Provisioning, or Cloud Sync Lifecycle (Fake `"Synced"` Status)
- **Severity:** `blocker` | **Size:** `L` | **Lane:** `W10-A` (+ `W10-INT` worker wiring)
- **Evidence:**
  - `crates/cipharx-store/src/vault.rs#L71-L191`, `#L313-L330` — `CipharxVault::open` forwards `Options::default()` and exposes zero hosted-auth flows (sign-up/sign-in/passkey/OAuth/token refresh), zero Virtual Device provisioning, and zero sync lifecycle methods (`start_sync`, `stop_sync`, `sync_status`).
  - `crates/cipharx-app/src/worker.rs#L949-L1063` — Opens a local-only SQLite `CipharxVault` and never starts or monitors Private Base remote sync.
  - `crates/cipharx-app/src/views/sidebar.rs#L785`, `#L851` — Unconditionally renders a green dot + `"Synced · Private Base · E2EE"` regardless of actual auth/network/sync state.
  - `crates/cipharx-cli/src/session.rs#L485-L488`, `crates/cipharx-cli/src/commands/vault.rs#L96-L99` — Opens vaults with bare `privatebase::Options::new()`, with no auth or sync commands.
- **Files to touch:** `crates/cipharx-store/src/{vault.rs,auth.rs,sync.rs,lib.rs}`, `crates/cipharx-app/src/{worker.rs,state.rs,views/sidebar.rs,views/settings.rs}`, `crates/cipharx-cli/src/{session.rs,commands/vault.rs}`.

#### `G02` — Desktop Item Create & Edit Broken for 4 of 7 Item Types + Missing Fields + Silent `ApiCredential` Data Loss
- **Severity:** `blocker` | **Size:** `L` | **Lane:** `W10-B` (+ `W10-INT` `state.rs`)
- **Evidence:**
  - `crates/cipharx-app/src/views/workspace.rs#L684-L705` — `+` button guesses `ItemType` solely from `unlocked.nav` (`SecureNote`/`Card`/`Identity`/else `Login`); users **cannot create** `SshKey`, `ApiCredential`, or `Passkey` items, and `+` in `All`/Folder/Tag/SharedVault always creates `Login`.
  - `crates/cipharx-app/src/state.rs#L527-L530` (`DetailDraft::load_from_item`) & `#L1751-L1754` (`save_detail_draft`) — Empty match arms for `Card | Identity | SshKey | Passkey`: none of their fields load or save (only `title` and `notes`).
  - `crates/cipharx-app/src/state.rs#L523-L525` vs `#L1741-L1750` — **Silent data-loss bug:** `api.endpoint` loads into `uri_edit`, but `save_detail_draft` never writes `uri_edit` back to `api.endpoint`.
  - `crates/cipharx-app/src/views/detail.rs#L769-L868`, `crates/cipharx-app/src/views/responsive.rs#L1391-L1523` — Generic 5-field editor lacks TOTP secret entry, multi-URI + `MatchMode`, folder picker, tag editor, custom fields, and `ApiCredential` service/secondary_secret/scopes.
- **Files to touch:** `crates/cipharx-app/src/state.rs`, `crates/cipharx-app/src/views/{workspace.rs,detail.rs,responsive.rs}`.

#### `G03` — Unsafe First-Run Password Setup, Silent Fallback to Fake Demo Mode, Missing Unlock Enrollment UI & Windows FIDO2 Exclusion
- **Severity:** `blocker` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-INT` `state.rs`/`worker.rs`)
- **Evidence:**
  - `crates/cipharx-app/src/main.rs#L43-L55`, `crates/cipharx-app/src/state.rs#L1347-L1360` — Brand-new vault opens on single-field Lock Screen with `configure_if_unset: true` (a single typo silently sets the master password with no confirm field or Recovery Kit onboarding). If `VaultWorkerHandle::spawn` fails (`state.worker == None`), `state.rs#L1349-L1360` silently falls back to fake demo unlock accepting any password `!= "wrong"`.
  - `crates/cipharx-platform/src/unlock/controller.rs#L41-L221` — `configure_biometric`, `enroll_passkey_prf`, `remove_key_gate`, `run_passkey_self_test`, and `configure_master_password` exist in the platform layer, but **zero unlocked Settings UI** exists to enroll Touch ID / Windows Hello / Security Key, run 90-day M22 self-test, or change master password.
  - `crates/cipharx-app/src/desktop/ctap_prompt.rs#L272`, `#L341` — Live CTAP2 unlock is gated on `#[cfg(any(target_os = "macos", all(feature = "fido2", target_os = "linux")))]`, excluding `target_os = "windows"` even though `crates/cipharx-app/Cargo.toml#L76-L78` enables `fido2` on Windows.
- **Files to touch:** `crates/cipharx-app/src/{main.rs,state.rs,worker.rs}`, `crates/cipharx-app/src/views/{lock_screen.rs,settings.rs}`, `crates/cipharx-app/src/desktop/ctap_prompt.rs`.

#### `G04` — `cipharx-mcp` Cannot Approve Agent Secret Requests Out of the Box (Pairing Path Mismatch, Missing Ceremony, Wrong Binary Name)
- **Severity:** `blocker` | **Size:** `M` | **Lane:** `W10-D`
- **Evidence:**
  - `crates/cipharx-mcp/src/cli.rs#L42`, `#L300-L312` vs `crates/cipharx-platform/src/ipc/credentials.rs#L29` — `cipharx-platform` defines canonical `MCP_PAIRING_FILENAME = "mcp-ipc-pairing.json"` under `<config_dir>/cipharx/`, whereas `cipharx-mcp` only looks for `cli.seat_dir.join("ipc-pairing.json")` and never resolves `default_client_credentials_path(MCP_PAIRING_FILENAME)`.
  - Neither `cipharx-mcp` nor `cx` implements an IPC pairing command (`--pair-ipc` / `cx seats pair-mcp`), so out of the box `cipharx-mcp` silently falls back to `DenyAllApprover` and `cipharx_request_secret` always rejects.
  - `crates/cipharx-mcp/src/cli.rs#L56` — Declares `#[command(name = "cipharx", ...)]` instead of `"cipharx-mcp"`.
- **Files to touch:** `crates/cipharx-mcp/src/cli.rs`, `crates/cipharx-cli/src/commands/seats.rs`, `crates/cipharx-mcp/tests/*`.

#### `G05` — Shared Vaults Management, Travel Mode & Emergency Access Are Completely Unreachable in the Rune GUI
- **Severity:** `blocker` | **Size:** `L` | **Lane:** `W10-C` (+ `W10-INT` `state.rs`/`worker.rs`/`views/mod.rs`)
- **Evidence:**
  - **Shared Vaults (`NavSection::SharedVaults`):** `crates/cipharx-app/src/views/sidebar.rs#L136-L166` only routes individual shared vaults to `NavSection::SharedVault(id)` (item filter); **zero desktop or mobile controls navigate to `NavSection::SharedVaults`** (only reachable in demo scene `w4_views_state.rs#L1502`). `worker.rs#L1300-L1352` never loads shared vaults on unlock (so sidebar shared vaults stay empty on real vaults). `w4_views_worker.rs#L186-L220` only loads members for `summaries.first()` and switching vaults (`views/shared_vaults.rs#L802-L806`) never reloads members. `.pbevidence` export (`views/shared_vaults.rs#L1153-L1172`, `w4_views_worker.rs#L336-L350`) never saves to disk. Missing Create Shared Vault, Accept Invite URI, Evict Member (PQ key rotation), and Change Role UI.
  - **Travel Mode:** Fully implemented in `crates/cipharx-store/src/travel/{mod,policy,purge}.rs`, but **0% wired in `cipharx-app`** (only audit-event formatting strings at `crates/cipharx-app/src/state.rs#L2203-L2204`).
  - **Emergency Access:** Fully implemented in `crates/cipharx-store/src/emergency/{mod,grant,crypto}.rs`, but **0% wired in `cipharx-app`** (only audit-event formatting strings at `crates/cipharx-app/src/state.rs#L2205-L2207`).
- **Files to touch:** `crates/cipharx-app/src/views/{shared_vaults.rs,travel_mode.rs,emergency_access.rs,sidebar.rs,responsive.rs,mod.rs}`, `crates/cipharx-app/src/{w4_views_state.rs,w4_views_worker.rs,state.rs,worker.rs}`.

#### `G06` — `cipharx-ffi` Missing Vault Item CRUD, Enumeration, Sync/Auth, Generator & Persistent KeyStore Labels
- **Severity:** `blocker` | **Size:** `L` | **Lane:** `W10-E`
- **Evidence:**
  - `crates/cipharx-ffi/src/vault.rs#L214-L229` — `open_mobile` hardcodes `network_enabled: false`, `lan_discovery: false`, `relay_presence_discovery: false`, `wake: Wake::Off`, with no sync-enabled constructor, sync trigger/status, or account auth API.
  - `crates/cipharx-ffi/src/vault.rs` — Exposes only `lookup_for_uri`, `reveal_credential`, `generate_totp`, and passkey operations; **no** `list_items` / `list_all_credentials`, `search_items`, `create_item` / `put_item`, `update_item`, `delete_item`, password generator, or watchtower/recovery/send APIs. Directly blocks full iOS/Android vault apps, `ASCredentialIdentityStore` full-vault sync, Android `AutofillService.onSaveRequest`, and CredMan `ACTION_CREATE_PASSWORD`.
  - `crates/cipharx-ffi/src/adapters.rs#L222`, `#L290-L296`, `#L308-L310` — `ForeignPlatformKeyStore::list_labels` is ephemeral in-RAM only (lost on restart) and `os_backup_eligible()` is hardcoded `false`.
  - `crates/cipharx-ffi/src/config.rs#L112-L113` — `resolve_client_config` is missing `#[uniffi::export]`.
- **Files to touch:** `crates/cipharx-ffi/src/{vault.rs,adapters.rs,config.rs,lib.rs}`, `crates/cipharx-ffi/tests/*`.

#### `G07` — iOS & Android Main Apps Are Minimal Lookup-Only Native Shells with Stubbed `RuneHostBridge` (+ Stale Apple Artifacts)
- **Severity:** `blocker` | **Size:** `L` | **Lane:** `W10-E`
- **Evidence:**
  - `platforms/apple/CipharxApp/RuneHostBridge.swift#L16-L42` — Hardcodes `isRuneSurfaceAvailable = false` and unconditionally renders SwiftUI `VaultHostView` fallback.
  - `platforms/apple/CipharxApp/AppSessionModel.swift#L42`, `#L64`, `#L272-L283` — Lookup/reveal shell only: no full vault list/CRUD, no cloud sync, no biometric enrollment (`configureBiometricMobile` unused), `passkeyAuthenticator` field is unused, and `ASCredentialIdentityStore` syncs only displayed search results.
  - Untracked stale `platforms/apple/BasePass.xcodeproj/` and `platforms/apple/Generated/BasePassFFI.xcframework/Info.plist#L9,L25,L43` (`libbasepass_ffi.a`) / `Generated/Swift/BasePassFFI.swift` remain on disk while `platforms/apple/project.yml#L69` expects `CipharxFFI.xcframework` and `CipharxFFI.swift`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/RuneHostBridge.kt#L28-L32` — `DefaultRuneHostBridge` returns `false` / `null`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/MainActivity.kt#L138-L551` — Minimal diagnostic/lookup shell only: cannot reveal/copy passwords, show TOTP, browse/create/edit/delete items, enroll biometrics/passkey PRF, or sync.
- **Files to touch:** `platforms/apple/CipharxApp/**`, `platforms/apple/CipharxShared/**`, `platforms/apple/project.yml`, `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/{MainActivity.kt,RuneHostBridge.kt,vault/*}`.

#### `G08` — Android Autofill Save & CredMan Password Creation Are Failing Stubs + `BiometricPrompt` Uses `Application` Context
- **Severity:** `blocker` | **Size:** `M` | **Lane:** `W10-E`
- **Evidence:**
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/autofill/CipharxAutofillService.kt#L144-L146` — `onSaveRequest` unconditionally calls `callback.onFailure("Save new logins inside CiphArx (direct Autofill write seam pending)")`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/credman/CredentialProviderActivity.kt#L248-L252` vs `CipharxCredentialProviderService.kt#L153-L168` — Service advertises `CreateEntry` for `BeginCreatePasswordCredentialRequest`, yet `ACTION_CREATE_PASSWORD` unconditionally fails with `CreateCredentialUnknownException`.
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/MainActivity.kt#L480`, `autofill/AutofillAuthActivity.kt#L175`, `credman/CredentialProviderActivity.kt#L168`, `adapters/CipharxAndroidBiometricProvider.kt#L293` — Passes `applicationContext` into `BiometricPrompt.Builder(...)` instead of an `Activity` context, which fails on Android OEMs/versions requiring an Activity window token.
- **Files to touch:** `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/{MainActivity.kt,autofill/CipharxAutofillService.kt,autofill/AutofillAuthActivity.kt,credman/CredentialProviderActivity.kt,adapters/CipharxAndroidBiometricProvider.kt,vault/FfiVaultGateway.kt}`.

#### `G09` — Real `.wasm` Binaries Never Built/Bundled in `extension/` or `web/`, and Send Viewer Cannot Decrypt File Attachments
- **Severity:** `blocker` | **Size:** `M` | **Lane:** `W10-F`
- **Evidence:**
  - `extension/src/background/index.ts#L69-L73`, `extension/src/wasm/loader.ts#L176-L300`, `#L763-L770` — `extension/wasm/` does not exist, so the built extension always falls back to `createPureTsWasmTestDouble()` (truncated 46-entry PSL, 64-word passphrase list, throws on `totpCodeFromUri`, returns `null` from `createDirectIpcClient()`).
  - `web/send/index.ts#L34-L47`, `#L314-L316`, `web/request/index.ts#L36-L51`, `#L357-L359`, `web/scripts/build.mjs#L258-L268` — Both portals dynamically import `./wasm/cipharx_wasm.js`, but `web/wasm/` does not exist and `web/package.json` has no `wasm-pack` build pipeline (portals fail on load without manual staging or test doubles).
  - `crates/cipharx-wasm/src/viewer.rs#L296-L300`, `#L354-L359`, `web/send/portal.ts#L272`, `#L310-L314`, `web/send/index.ts#L129-L138` — `cipharx-wasm` rejects `rows.json` with `chunk_ids.len() != 1` and exports **no function to decrypt file attachment chunks** (`open_link_chunk` only runs on `rows.json`); `HttpSendBundleFetcher` hardcodes `rowsChunkId = "rows"` and `web/send/index.ts` renders attachment metadata as non-downloadable plain text.
- **Files to touch:** `crates/cipharx-wasm/src/viewer.rs`, `extension/{package.json,scripts/build.mjs,src/background/index.ts,src/wasm/loader.ts}`, `web/{package.json,scripts/build.mjs,send/portal.ts,send/index.ts,request/index.ts}`.

#### `G10` — Safari Web Extension Native Messaging Handler Is a Stub & WebAuthn Conditional Mediation Breaks Page-Load Passkey Autofill
- **Severity:** `blocker` | **Size:** `M` | **Lane:** `W10-F`
- **Evidence:**
  - `extension/safari/Shared (Extension)/SafariWebExtensionHandler.swift#L92-L132` — Only answers `op == "host_info"` (hardcoding `"paired": false`) and rejects every other operation with `code: "pairing_required"` because no Rust X-Wing IPC XCFramework is linked into the Safari extension target.
  - `extension/src/content/passkey_hook.ts#L595-L611`, `extension/src/content/index.ts#L56-L64`, `#L119`, `extension/src/background/service.ts#L591-L597` — Intercepts all `navigator.credentials.get({ publicKey })` calls without checking `options.mediation === "conditional"`. Because conditional UI runs on page load without a user gesture, `BackgroundService` returns `fallbackToBrowser: false` and `passkey_hook.ts#L610` throws `DOMException(..., "NotAllowedError")`, breaking browser conditional passkey autofill.
- **Files to touch:** `extension/safari/**`, `extension/src/content/{passkey_hook.ts,index.ts}`, `extension/src/background/service.ts`, `extension/tests/*`.

---

### 2.2 Must-Haves (`must` — 14 Gaps)

#### `G11` — Desktop Settings Are Unpersisted / No-Op Controls & System Tray Menu Is Permanently Disabled When Unlocked
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-INT` `state.rs`/`desktop_state.rs`/`lib.rs`)
- **Evidence:**
  - `crates/cipharx-app/src/main.rs#L35`, `#L56-L64`, `crates/cipharx-app/src/desktop/tray.rs#L147-L153` — `DesktopTrayHandle::spawn(..., false, ...)` is stored in an unused local `_tray`; `sync_menu()` is dead code, so Tray `Quick Access` and `Lock Vault` remain permanently disabled even after unlock.
  - `crates/cipharx-app/src/state.rs`, `desktop_state.rs` — `ThemePreference`, auto-lock settings, `exclude_from_capture`, `hibp_opt_in`, and custom shortcuts live only in RAM and reset on every launch.
  - `crates/cipharx-app/src/views/settings.rs#L498-L550`, `crates/cipharx-app/src/lib.rs#L204-L216`, `desktop/shortcuts.rs#L121-L163`, `desktop/mod.rs#L229-L237` — Toggling `exclude_from_capture` or rebinding global shortcuts only mutates state strings; `App::exclude_from_capture(true)` and `App::global_shortcut_named` are fixed at startup.
  - `crates/cipharx-app/src/state.rs#L43`, `views/settings.rs#L368-L390` — Clipboard auto-clear timeout is hardcoded to 30s (static pill, not editable).
  - `crates/cipharx-app/src/desktop/security.rs#L45`, `#L164-L483` — Orphaned duplicate settings modal only used by a headless scene; `views/settings.rs#L277` reads a stale desktop `reduced_motion` flag.
- **Files to touch:** `crates/cipharx-app/src/{main.rs,lib.rs,state.rs,desktop_state.rs}`, `crates/cipharx-app/src/desktop/{tray.rs,security.rs,shortcuts.rs,mod.rs}`, `crates/cipharx-app/src/views/settings.rs`.

#### `G12` — Uncached Vault Items Break Quick Access Secret Copy, List Badges (`TOTP`/`PK`) & Mobile Favorite Persistence
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-C` `responsive.rs`, `W10-INT` `worker.rs`/`state.rs`)
- **Evidence:**
  - `crates/cipharx-app/src/worker.rs#L1300-L1352` — Unlock snapshot loads metadata only (`unlocked.item_cache` starts empty until items are individually clicked).
  - `crates/cipharx-app/src/desktop/quick_access.rs#L152-L204`, `#L281` — Hides the Copy button and cannot copy primary secrets for any item not yet opened in `item_cache`.
  - `crates/cipharx-app/src/views/workspace.rs#L631-L663` — `TOTP` and login-attached `PK` list badges read `item_cache`, so they are missing until each item is clicked.
  - `crates/cipharx-app/src/views/responsive.rs#L2603-L2628` — `toggle_item_favorite` only dispatches `WorkerCommand::SaveItem` when the item is in `item_cache`; favoriting an uncached item silently loses the change on lock/restart.
- **Files to touch:** `crates/cipharx-app/src/{worker.rs,state.rs}`, `crates/cipharx-app/src/desktop/quick_access.rs`, `crates/cipharx-app/src/views/{workspace.rs,responsive.rs}`.

#### `G13` — Missing Core Vault Data Actions in GUI: Attachment Download, Trash Purge/Empty, Password History Restore, Folders/Tags CRUD & Favorites Filter
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-INT` `state.rs`/`worker.rs`)
- **Evidence:**
  - **Attachments:** `crates/cipharx-app/src/views/attachments.rs#L166-L288` — Allows uploading up to 64 MiB and inline preview up to 2 MiB, with **no Download / Save-to-Disk button** (attachments > 2 MiB are uploaded and permanently unretrievable via UI).
  - **Trash:** `crates/cipharx-app/src/worker.rs#L110`, `#L750-L761`, `views/detail.rs#L252-L268`, `state.rs#L1778-L1800` — `PurgeItem` and `cipharx_store::trash::purge_expired_trash` have zero UI buttons/callers; users cannot permanently delete or Empty Trash.
  - **Password History:** `crates/cipharx-app/src/views/detail.rs#L1185` — Only displays count; never queries `cipharx_store::history::{list_password_history, restore_password_history}`.
  - **Folders & Tags CRUD:** `cipharx-store/src/{folders.rs,tags.rs}` CRUD APIs are read-only filters in GUI; no create/rename/delete/assign UI.
  - **Favorites Filter:** `NavSection::Favorites` (`state.rs#L162`, `#L898`) has no entry in `views/sidebar.rs` or mobile chips.
- **Files to touch:** `crates/cipharx-app/src/views/{attachments.rs,detail.rs,sidebar.rs,workspace.rs}`, `crates/cipharx-app/src/{state.rs,worker.rs}`.

#### `G14` — Recovery Kit UI Missing Unlocked Settings Access, PDF Save/Print, QR Code Display, 72h Device Removal & `.privatebase-backup` Restore
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-INT` `state.rs`/`worker.rs`)
- **Evidence:**
  - `crates/cipharx-app/src/views/lock_screen.rs#L370-L601` — Recovery Kit modal is only reachable on the Lock Screen (no Settings -> Security entry while unlocked). `RecoveryKitArtifact` (`crates/cipharx-platform/src/recovery/mod.rs#L21-L35`) produces `pdf_bytes` and `qr_text`, yet `build_recovery_dialog` (`#L460-L503`) renders only raw text (no Save PDF / Print button, no QR vector).
  - `crates/cipharx-app/src/w4_views_state.rs#L773` — Tells users `.privatebase-backup` archives restore via the Lock Screen Recovery Kit dialog, but no file picker or `recover_privatebase_backup` call exists anywhere in `cipharx-app`.
  - `crates/cipharx-platform/src/recovery/mod.rs` (`remove_device_delayed`, `object_to_device_removal`) — Zero Devices list or 72-hour delayed removal/objection UI.
- **Files to touch:** `crates/cipharx-app/src/views/{lock_screen.rs,settings.rs}`, `crates/cipharx-app/src/{state.rs,worker.rs}`.

#### `G15` — Desktop Secondary Feature View Limitations (Sends, Requests, Agent Seats, Watchtower, Passkeys, SSH & MCP Controls)
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-C` (+ `W10-B` `settings.rs` for SSH/MCP/IPC)
- **Evidence:**
  - **Sends:** `crates/cipharx-app/src/views_state.rs#L1104-L1149`, `views/sends.rs#L809-L1004` — Hardcode `SendKind::Text`, `source_item_id: None`, `file_bytes: None`, `hide_sender: false` (cannot create File Sends or Credential Sends from vault items).
  - **Requests:** `crates/cipharx-app/src/views_state.rs#L1152-L1201`, `views/requests.rs#L956-L1119` — Hardcode 1 `Secret` field, `max_submissions: 1`, no password/expiry/folder selector; submitted `SubmittedAnswerValue::File` attachments (`#L956-L990`) have no Download/Save button.
  - **Agent Seats:** `crates/cipharx-app/src/views/seats.rs#L856-L1099` — Scope item picker hardcodes `.take(6)` (items #7+ cannot be scoped to a seat!) and omits a TTL selector.
  - **Watchtower:** `crates/cipharx-app/src/views/watchtower.rs#L932-L955` — 2FA guide `docs_url` is plain non-clickable `text(url)` instead of invoking `tx.open_url`.
  - **Passkeys:** `crates/cipharx-app/src/views/passkeys.rs` — Strictly read-only (no delete/export).
  - **SSH / MCP / Paired IPC Clients:** `views/settings.rs` toggles OpenSSH Agent only; zero UI for Git `SSHSIG` config / `allowed_signers` copy (`cipharx-ssh/src/git.rs`), local `cipharx-mcp` server start/status, or revoking paired IPC clients (`PersistentIpcServerStore`).
- **Files to touch:** `crates/cipharx-app/src/views/{sends.rs,requests.rs,seats.rs,watchtower.rs,passkeys.rs,settings.rs}`, `crates/cipharx-app/src/{views_state.rs,w4_views_state.rs,w4_views_worker.rs}`.

#### `G16` — Mobile/Responsive UI Parity Gaps (4 vs 5 Tabs, Missing `+`, Missing Phone Detail Sections) & Hardcoded `cipharx-ios-sim`
- **Severity:** `must` | **Size:** `L` | **Lane:** `W10-C`
- **Evidence:**
  - `crates/cipharx-app/src/responsive_state.rs#L69-L80`, `crates/cipharx-app/src/bin/cipharx-ios-sim.rs#L56-L65` — Ship **4 bottom tabs** (`Vault | Generator | Sends | Settings`) instead of the mockup's **5 tabs** (`Vault | Generator | Sends | Watchtower | Settings`, `lane-reports/UI-REVIEW.md#L48,L207`).
  - `crates/cipharx-app/src/views/workspace.rs#L424-L434`, `views/responsive.rs#L172-L260`, `#L1957-L2060` — Neither Compact phone nor Medium tablet provides a `+` New Item button.
  - `crates/cipharx-app/src/views/responsive.rs#L46-L52`, `#L228-L233`, `#L762-L844`, `#L1038-L1781` — Phone chips omit `SSH`; search is hidden behind toggle; phone detail lacks Attachments, TOTP `ProgressCircle` ring & QR export, Open & Fill, Login-attached passkeys, inline Generator popover, and metadata footer.
  - `crates/cipharx-app/src/bin/cipharx-ios-sim.rs#L449-L515`, `#L859-L1025` — 100% hardcoded demo stub (`DEMO_ITEMS`, `"Demo-Faience-Placeholder-2026"`, one-tap passwordless unlock, About-only Settings, no real `VaultWorkerHandle`).
- **Files to touch:** `crates/cipharx-app/src/{responsive_state.rs,views/responsive.rs,bin/cipharx-ios-sim.rs}`.

#### `G17` — CLI `cx` Missing Major v1 Subcommands, Bypasses Desktop IPC, Lacks Custom Send/Request Password & Plaintext `CX_SESSION`
- **Severity:** `must` | **Size:** `L` | **Lane:** `W10-D`
- **Evidence:**
  - `crates/cipharx-cli/src/lib.rs#L51-L93` — Missing CLI subcommands for implemented store/platform features: `delete`/`trash`/`restore`/`purge`, standalone `generate` (`commands/items.rs#L364-L367` hardcodes `PasswordConfig::default()`), `ssh` (`ssh-agent`/status/`allowed_signers`/git-config per `research/00-plan.md#L177`), `travel`, `shared`/`vaults`, `emergency`, `recovery`, `auth`/`sync`, `folders`/`tags`/`attachments`/`history`, and `passkey`.
  - `crates/cipharx-cli/src/commands/vault.rs#L72-L86`, `#L155-L164`, `#L189` — Only `unlock`/`lock`/`status` use Desktop IPC; all data commands bypass IPC and open SQLite directly.
  - `crates/cipharx-cli/src/commands/sends.rs#L161-L165`, `commands/requests.rs#L189-L193` — Missing `--password-stdin` (`LinkPassword::Custom`).
  - `crates/cipharx-cli/src/session.rs#L187-L221` — `CX_SESSION=cx_sess_v1.<b64>` stores the **plaintext master password** in unencrypted, unauthenticated base64url JSON inside an environment variable.
- **Files to touch:** `crates/cipharx-cli/src/{lib.rs,session.rs}`, `crates/cipharx-cli/src/commands/**`, `crates/cipharx-cli/tests/*`.

#### `G18` — `cipharx-native-host` Unrestricted IPC Forwarding & Development Placeholder Extension ID
- **Severity:** `must` | **Size:** `S` | **Lane:** `W10-D`
- **Evidence:**
  - `crates/cipharx-native-host/src/bridge.rs#L602-L604` — Forwards every `IpcRequest` variant unconditionally (including `SshSign` and `ApproveAgentDisclosure`) instead of allowlisting browser-extension operations at the native-host boundary.
  - `crates/cipharx-native-host/src/manifest.rs#L27-L31` — Hardcodes development placeholder `DEFAULT_CHROME_EXTENSION_ID = "bapebapebapebapebapebapebapebape"`.
- **Files to touch:** `crates/cipharx-native-host/src/{bridge.rs,manifest.rs}`.

#### `G19` — Windows 11 Passkey Plugin (`cipharx-win-plugin`) Skips `pbRequestSignature` Verification & Leaves CredUI/UV Helpers Unused
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-E`
- **Evidence:**
  - `crates/cipharx-win-plugin/src/main.rs#L96`, `handler.rs#L151-L157` — Constructs `PluginAuthenticatorHandler::new(...)` without `.with_signature_verifier(...)` (`signature_verifier: None`), so incoming COM `MakeCredential`/`GetAssertion` requests never check `pbRequestSignature`.
  - `crates/cipharx-win-plugin/src/handler.rs#L98-L124` — `RequireNonEmptySignatureVerifier` only checks non-empty slices; lacks real Windows CNG ECDSA P-256 verification against `pbOpSigningPubKey`.
  - `crates/cipharx-win-plugin/src/main.rs#L39-L46` — `--register` prints `pubkey.len()` and discards `pbOpSigningPubKey` instead of persisting it securely.
  - `crates/cipharx-win-plugin/src/webauthn_dll.rs#L425-L518` — `add_credentials`, `remove_credentials`, `remove_all_credentials`, and `perform_user_verification` are never called.
- **Files to touch:** `crates/cipharx-win-plugin/src/{main.rs,handler.rs,com_server.rs,webauthn_dll.rs}`.

#### `G20` — OS Platform Unlock, Keystore, Clipboard & Sandbox Gaps (Linux, Windows, macOS, Mobile `cfg`)
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-E`
- **Evidence:**
  - **Linux Secret Service & Biometrics:** `crates/cipharx-platform/src/unlock/adapters.rs#L212-L248` only tests raw D-Bus socket connect without querying `org.freedesktop.secrets` registration/lock state; `#L93-L95`, `#L371-L378` hardcode `UnsupportedBiometricProvider` (no polkit/`fprintd` path).
  - **Windows `PlatformKeyStore`:** `crates/cipharx-platform/src/unlock/adapters.rs#L91-L92`, `#L363-L370` returns `None` (no Windows Credential Manager / DPAPI `PlatformKeyStore`).
  - **macOS Apple-host clipboard 30s auto-clear:** `platforms/apple/CipharxApp/AppSessionModel.swift#L260-L269`, `CipharxCredentialProvider/CredentialProviderViewController.swift#L609-L617` claim `"expires in 30s"` on macOS without scheduling a pasteboard clear timer.
  - **Headless Linux IPC wrap key:** `crates/cipharx-platform/src/ipc/server_store.rs#L130-L150`, `#L409-L437` falls back to plaintext `desktop-ipc-wrap.key` (`0600`) in the same directory as `desktop-ipc-store.enc`.
  - **Mobile `cfg` leak:** `crates/cipharx-platform/src/migration.rs#L78-L101` matches `ios`/`android` under `#[cfg(all(unix, not(target_os = "macos")))]` and falls back to relative `personal.db`.
- **Files to touch:** `crates/cipharx-platform/src/{unlock/adapters.rs,ipc/server_store.rs,migration.rs}`, `platforms/apple/CipharxApp/AppSessionModel.swift`, `platforms/apple/CipharxCredentialProvider/CredentialProviderViewController.swift`.

#### `G21` — Watchtower Ignores Standalone Passkey Items & Lacks Passkey-Capable Domain Check
- **Severity:** `must` | **Size:** `S` | **Lane:** `W10-A`
- **Evidence:**
  - `crates/cipharx-watchtower/src/offline/mod.rs#L48-L75` — `WatchtowerIssueKind` omits a passkey-adoption / passkey-capable domain check.
  - `crates/cipharx-watchtower/src/offline/mod.rs#L222`, `#L399` — Ignores standalone `ItemContent::Passkey(_)` items and checks only `login.passkeys.is_empty()`, producing false-positive `MissingTwoFactor` findings when the user has a standalone passkey for that domain.
- **Files to touch:** `crates/cipharx-watchtower/src/offline/mod.rs`, `crates/cipharx-watchtower/tests/*`.

#### `G22` — Browser Extension Standalone WASM Mode Stubbed/Unwired, Missing Autosave/Create-Edit & Web Relay Transport + Viewer Key Publish
- **Severity:** `must` | **Size:** `L` | **Lane:** `W10-F`
- **Evidence:**
  - `crates/cipharx-wasm/src/standalone.rs#L1-L92` — `standalone-sync` feature is off by default and only re-exports `privatebase_wasm::BrowserDatabase` + 2 config validators (no schema init, item CRUD, sealing/opening, or sync API), and is unwired in `extension/src/` (`W7-INTEGRATION.md#L105`).
  - `extension/src/background/direct_tunnel.ts` — Exported/tested but never wired into `background/index.ts` or `service.ts`.
  - `extension/src/popup/index.ts#L370-L375` — Read-only extension (no login autosave capture or popup Add/Edit Login); generator config hardcoded (20 chars / 6 words / 6 digits, no controls).
  - `web/send/portal.ts#L279-L285`, `web/request/portal.ts#L318-L325` — Fail with `E7802` on `relay`/`lan`-only links (`store`/`counted_store` only). Production `BrandedViewerConfig` `key_id` still unprovisioned (`W5-INTEGRATION.md#L171`).
- **Files to touch:** `crates/cipharx-wasm/{Cargo.toml,src/standalone.rs}`, `extension/src/**`, `web/{send/portal.ts,request/portal.ts,branded-viewer/**}`.

#### `G23` — Broken Linux Packaging Scripts (Stale `bp` Binary Name) & Incomplete Windows Packaging / Native Messaging Installer
- **Severity:** `must` | **Size:** `S` | **Lane:** `W10-F`
- **Evidence:**
  - `platforms/linux/deb/build-deb.sh#L29,L116`, `deb/control.in#L17`, `rpm/build-rpm.sh#L29,L122`, `rpm/cipharx.spec.in#L28,L46,L110`, `appimage/build-appimage.sh#L29,L118`, `appimage/AppRun#L6,L20` — Still expect/package/dispatch `bp` instead of `cx` (breaking `.deb`, `.rpm`, and `AppImage` builds and CLI dispatch). Also placeholder `CHROME_EXT_ID="bapebapebapebapebapebapebapebape"` in `install-native-messaging.sh#L22`, `build-deb.sh#L18`, `build-rpm.sh#L18`.
  - `platforms/windows/scripts/build-dev-msix.ps1#L300-L303,L338-L339` — Only bundles `cipharx-app.exe` + `cipharx-win-plugin.exe`, omitting `cx.exe`, `cipharx.exe`, and `cipharx-native-host.exe`; no Windows `NativeMessagingHosts` registry installer script.
- **Files to touch:** `platforms/linux/{deb/*,rpm/*,appimage/*,native-messaging/*}`, `platforms/windows/**`.

#### `G24` — CI Workflow Coverage & Determinism Gaps Across All 5 Workflows
- **Severity:** `must` | **Size:** `M` | **Lane:** `W10-F` (+ `W10-INT` lockfile/verify)
- **Evidence:**
  - `.github/workflows/ci.yml#L87-L116` — Never sets `RUNE_STRICT_KEYS=1`, never runs `cargo run -p xtask -- tokens --check` / `brand --check`, omits `wave8_visual_gate` from explicit headless runs, never tests Linux `.deb`/`.rpm`/`AppImage` build scripts (which let the `bp`->`cx` breakage slip through), and omits `cargo doc --workspace --no-deps`.
  - `.github/workflows/apple.yml#L52-L124` — Never runs macOS `cargo test --workspace` or `cargo clippy --workspace` (macOS Keychain/Touch ID/`LOCAL_PEERPID`/`cx`/`cipharx-ssh` untested in CI), restricts Xcode tests to `-only-testing:CipharxUnitTests` (skipping `CipharxMobileUITests`/`CipharxRuneLaunchUITests`), and never builds `extension/safari/`.
  - `.github/workflows/security-and-web.yml#L134-L174` — Runs unlocked `npm install --no-audit --no-fund` (no `package-lock.json` committed in `extension/`, `web/`, `e2e/web/`), tests extension/web without real `wasm-pack` `.wasm`, and `e2e/web/fixtures/portal_server.ts` binds `127.0.0.1` while Playwright visits `localhost` (IPv6 flake; `W7-INTEGRATION.md#L139`).
  - `.github/workflows/android.yml#L88-L90` — Only builds `assembleDebug` (never tests `assembleRelease` R8/ProGuard rules) and omits `cargo clippy` on Android targets.
  - `.github/workflows/windows.yml#L43-L52` — Only runs `clippy` on `cipharx-win-plugin` (not `--workspace`), omits `arm64`, and skips desktop headless Rune tests.
  - All 5 workflows await live GitHub Actions green-up with `PRIVATEBASE_GIT_TOKEN` provisioned (`W7-INTEGRATION.md#L135`).
- **Files to touch:** `.github/workflows/{ci.yml,apple.yml,android.yml,windows.yml,security-and-web.yml}`, `e2e/web/fixtures/portal_server.ts`, `{extension,web,e2e/web}/package-lock.json`.

---

### 2.3 Nice-to-Haves (`nice` — 4 Gaps)

#### `G25` — Remaining `UI-REVIEW.md` Mockup, Keyboard Navigation & A11y Micro-Polish
- **Severity:** `nice` | **Size:** `M` | **Lane:** `W10-B` (+ `W10-INT` `lib.rs` + `xtask tokens`)
- **Evidence:**
  - `crates/cipharx-app/src/views/workspace.rs#L486-L503`, `crates/cipharx-app/src/lib.rs#L93-L103,L149-L158` — No `Key::Up`/`Key::Down` list selection navigation in the main vault list; `Cmd/Ctrl+K`/`Cmd/Ctrl+F` silently no-op when not on an item-list view; no `Vault -> Appearance` desktop menu item (`UI-REVIEW.md#L642`).
  - `crates/cipharx-app/src/desktop/quick_access.rs#L290-L378`, `#L420` — Nested clickable `IconButton` inside clickable `.role("option")` row (WCAG 4.1.2); still uses Lucide icon boxes and `.border_gradient(...)`.
  - `crates/cipharx-app/src/views/workspace.rs#L285-L299`, `views/lock_screen.rs#L31,L69-L74`, `views/components/avatar.rs#L17,L198-L248`, `views/components/titlebar.rs#L57-L100`, `views/totp_well.rs#L138,L245`, `views/detail.rs#L402-L404`, `crates/cipharx-theme/src/lib.rs#L50,L147,L469` — Transparent per-column drag strips vs unified 38 pt `--surf` titlebar with centered title; 56 pt lock mark + `"CiphArx"` vs 76 pt + `"Unlock CiphArx"`; 5-tint 32 pt avatars vs 8 curated 30 pt service tokens; TOTP in separate card (`32 pt` ring, `1.9` tracking) vs inline Card 1 row (`26 pt` ring, `0.06em` tracking); `kit.legible_text()` post-custom call; unused `titlebar_row`; manual lock-shake stepping (`R13`).
- **Files to touch:** `tokens/cipharx.tokens.json`, `crates/cipharx-theme/src/lib.rs`, `crates/cipharx-app/src/lib.rs`, `crates/cipharx-app/src/views/{workspace.rs,lock_screen.rs,detail.rs,totp_well.rs,components/*}`, `crates/cipharx-app/src/desktop/{quick_access.rs,shortcuts.rs}`.

#### `G26` — Additional Export Formats (Bitwarden JSON/CSV, Generic CSV), Username/Alias Generator, SSH Keypair Gen & Passkey Doc Fix
- **Severity:** `nice` | **Size:** `M` | **Lane:** `W10-A` (+ `W10-D` CLI flag wiring)
- **Evidence:**
  - `crates/cipharx-cli/src/commands/portability.rs#L124-L135`, `#L475-L606` — Export supports only `kdbx`, `cxf`, and `privatebase-backup` (no Bitwarden JSON/CSV or generic CSV export).
  - `crates/cipharx-core/src/generator/mod.rs#L67-L76` — Implements `Password`, `Passphrase`, and `Pin` only; no username or email/alias generator.
  - `crates/cipharx-ssh/src/keys.rs` — Signs existing stored keys only; no SSH keypair generation helper or `sk-*` FIDO2 SSH key support.
  - `crates/cipharx-core/src/passkey/mod.rs#L20-L22` — Module doc claims classical-only default despite `default = ["pq-passkeys"]` in `crates/cipharx-core/Cargo.toml#L17-L20`.
- **Files to touch:** `crates/cipharx-import/src/export/*`, `crates/cipharx-core/src/{generator/*,passkey/mod.rs}`, `crates/cipharx-ssh/src/keys.rs`, `crates/cipharx-cli/src/commands/portability.rs`.

#### `G27` — Expand Android Privileged Browser Allowlist, macOS `x86_64` Universal XCFramework & Windows Light/Dark Plugin Logos
- **Severity:** `nice` | **Size:** `S` | **Lane:** `W10-E`
- **Evidence:**
  - `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/credman/CipharxCredentialProviderService.kt#L217-L221` — Only pins `com.android.chrome` and `org.mozilla.firefox` certs (missing Edge, Brave, Samsung Internet, Vanadium, Vivaldi).
  - `platforms/apple/Scripts/build-xcframework.sh` — Builds `aarch64-apple-darwin` only (no Intel `x86_64-apple-darwin` lipo slice; `W5-INTEGRATION.md#L173`).
  - `crates/cipharx-win-plugin/src/handler.rs#L46-L47` — Sets identical `"Assets\\Square44x44Logo.png"` for both light and dark logos.
- **Files to touch:** `platforms/android/app/src/main/kotlin/com/basedatum/cipharx/credman/CipharxCredentialProviderService.kt`, `platforms/apple/Scripts/build-xcframework.sh`, `crates/cipharx-win-plugin/src/handler.rs`.

#### `G28` — Legacy `bp-*` DOM/CSS Cleanup, Metainfo Repo URLs, `ssh-agent-lib` Pin & Optional Auth-Issuer Constant Cleanup
- **Severity:** `nice` | **Size:** `S` | **Lane:** `W10-F` (+ `W10-A` `cipharx-ssh/Cargo.toml`, `W10-INT` `project.rs`)
- **Evidence:**
  - `extension/src/popup/index.ts`, `extension/src/content/overlay.ts`, `web/{send,request}/index.html` — Retain legacy `bp-*` DOM IDs and CSS classes.
  - `platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml#L36-L37` — Still points `vcs-browser`/`bugtracker` at `https://github.com/BaseDatum/basepass`.
  - `crates/cipharx-ssh/Cargo.toml` — Pinned to prerelease `ssh-agent-lib = "0.7.0-rc.0"` (bump when `0.7.0` final publishes; `W7-INTEGRATION.md#L138`).
  - `crates/cipharx-core/src/project.rs` — `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` optional deprecation/cleanup (`W7-INTEGRATION.md#L54-L63,L137`).
- **Files to touch:** `extension/src/{popup/*,content/overlay.ts}`, `web/{send,request}/*`, `platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml`, `crates/cipharx-ssh/Cargo.toml`.

---

## 3. Proposed Wave 10 Parallel Lanes (6 Non-Overlapping Lanes + Integrator)

Every writer lane below owns a **strictly disjoint** set of files so all 6 lanes can develop in parallel worktrees against frozen seams and merge cleanly via `W10-INT`.

| Lane | Focus | Gaps Covered | Exclusive File Ownership |
| :--- | :--- | :--- | :--- |
| **`W10-A`** | **Store Sync/Auth, Watchtower, Core, Import & SSH Engine** | `G01` (store), `G21`, `G26` (libs), `G28` (`ssh-agent-lib`) | `crates/cipharx-store/**`, `crates/cipharx-watchtower/**`, `crates/cipharx-core/**`, `crates/cipharx-import/**`, `crates/cipharx-ssh/**` |
| **`W10-B`** | **Desktop Rune Core Shell, All-Type Editor, First-Run, Settings, Tray & Polish** | `G02`, `G03`, `G11`, `G12` (desktop), `G13`, `G14`, `G15` (`settings.rs`), `G25` | `tokens/cipharx.tokens.json`, `crates/cipharx-theme/**` *(excl. generated `src/icons.rs`)*, `crates/cipharx-app/src/main.rs`, `crates/cipharx-app/src/views/{detail.rs,totp_well.rs,attachments.rs,lock_screen.rs,settings.rs,workspace.rs,sidebar.rs}`, `crates/cipharx-app/src/views/components/**`, `crates/cipharx-app/src/desktop/{tray.rs,security.rs,quick_access.rs,ctap_prompt.rs,shortcuts.rs,mod.rs}` |
| **`W10-C`** | **Desktop Secondary Views (Shared Vaults, Travel Mode, Emergency Access, Sends/Requests/Seats) & Mobile/Responsive Parity** | `G05`, `G12` (`responsive.rs`), `G15` (views), `G16` | `crates/cipharx-app/src/views/{shared_vaults.rs,sends.rs,requests.rs,seats.rs,watchtower.rs,passkeys.rs,import_export.rs,responsive.rs,travel_mode.rs,emergency_access.rs}`, `crates/cipharx-app/src/{responsive_state.rs,views_state.rs,w4_views_state.rs,w4_views_worker.rs}`, `crates/cipharx-app/src/bin/cipharx-ios-sim.rs` |
| **`W10-D`** | **CLI `cx`, Local `cipharx-mcp` & `cipharx-native-host`** | `G04`, `G17`, `G18`, `G26` (CLI flags) | `crates/cipharx-cli/**`, `crates/cipharx-mcp/**`, `crates/cipharx-native-host/**` |
| **`W10-E`** | **Mobile (`cipharx-ffi`, Apple, Android), `cipharx-platform` & `cipharx-win-plugin`** | `G06`, `G07`, `G08`, `G19`, `G20`, `G27` | `crates/cipharx-ffi/**`, `crates/cipharx-platform/**`, `crates/cipharx-win-plugin/**`, `platforms/apple/**` *(excl. `CipharxTokens/**`)*, `platforms/android/**` *(excl. `tokens/**`)* |
| **`W10-F`** | **WASM, Browser Extension, Web Portals, Linux/Windows Packaging & CI** | `G09`, `G10`, `G22`, `G23`, `G24`, `G28` (`web`/`ext`/linux) | `crates/cipharx-wasm/**`, `extension/**` *(excl. `tokens/**`)*, `web/**` *(excl. `tokens/**`)*, `e2e/web/**`, `platforms/linux/**`, `platforms/windows/**`, `.github/workflows/**` |

### Integrator (`W10-INT`) — Shared Files & Verification Gate

`W10-INT` is the **sole owner** of all shared glue, workspace manifests, generated token/brand artifacts, and cross-lane integration test suites:

- **Workspace manifests & lockfiles:** `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `deny.toml`, `crates/cipharx-app/Cargo.toml`.
- **`cipharx-app` shared state/worker/root glue:**
  - `crates/cipharx-app/src/lib.rs` (capture-phase shortcuts, global shortcut re-registration, `exclude_from_capture` dynamic toggle, re-exports)
  - `crates/cipharx-app/src/state.rs` (all-type `DetailDraft`, first-run state, persisted settings struct, sync status state, `NavSection::{Favorites, SharedVaults, TravelMode, EmergencyAccess}`, `AppState` methods shared by `W10-B` and `W10-C`)
  - `crates/cipharx-app/src/worker.rs` (wiring `W10-A` cloud auth/sync + `W10-B` recovery/history/folders/tags/purge/unlock-enrollment + `W10-C` shared vaults/travel/emergency snapshot loading)
  - `crates/cipharx-app/src/desktop_state.rs` (persisted desktop config, tray sync hook)
  - `crates/cipharx-app/src/views/mod.rs` (exporting `travel_mode` & `emergency_access`)
- **Cross-lane integration tests & visual gate:** `crates/cipharx-app/tests/**` (updating headless contract suites & `wave8_visual_gate.rs`, capturing W10 headless snaps under `RUNE_STRICT_KEYS=1`).
- **Auto-generated token & icon outputs (`cargo xtask tokens` & `cargo xtask brand`):**
  - `crates/cipharx-theme/src/icons.rs`
  - `extension/tokens/cipharx.css`
  - `web/tokens/cipharx.css`
  - `platforms/apple/CipharxTokens/CipharxTokens.swift`
  - `platforms/android/tokens/CipharxTokens.kt`
- **Cleanup of untracked/stale pre-rename Apple build outputs:** Removing stale `platforms/apple/BasePass.xcodeproj/` and regenerating `CipharxFFI.xcframework` / `CipharxFFI.swift` via `build-xcframework.sh` + `xcodegen`.

---

## 4. Upstream Private Base & External Dependencies (Non-Local / Out-of-Scope Notes)

Tracked separately so Wave 10 lanes do not block on external upstream work or out-of-scope release signing:

1. **Upstream `BaseDatum/privatebase` asks:**
   - `agent-seat` cross-process seat persistence (`AgentSeat::open` / `open_or_create`) (`W3-INTEGRATION.md#L120`, `docs/contracts/wave-5.md#L132`).
   - Custom-domain `ViewerReleaseKind::Bundle` (v1.1) and `/.well-known/{apple-app-site-association,assetlinks.json}` hosting on `link.cipharx.com` (`docs/contracts/wave-5.md#L129-L130`, `docs/threat-model.md#L156`).
   - `.privatebase-backup` v2 including sealed `.blobs` attachments (`docs/contracts/wave-5.md#L135`).
   - Virtual Device timed dead-man's-switch escrow for Emergency Access (`docs/contracts/wave-4.md#L113`) and non-tombstoning local replica purge helper for Travel Mode (`docs/contracts/wave-4.md#L112`).
   - `postcard` / `heapless` (`0.7.17` -> `0.8+`) upgrade to clear the 15 allowed `cargo audit` transitive warnings (`W7-INTEGRATION.md#L147`, `W85-INTEGRATION.md#L161`).
2. **Other third-party crate asks:** `passkey-types` trailing-byte strictness (`FUZZ-13`, `docs/threat-model.md#L339`); `keepass` public streaming GZip / pre-KDF caps (`W7-INTEGRATION.md#L148`).
3. **Out of scope for v1 development (Distribution / Signing `T37`–`T38`):** Apple Team ID / Associated Domains / notarization / App Store / TestFlight, Android Play App Signing + production `assetlinks.json`, Windows Authenticode / EV MSIX signing, Linux GPG / Flathub / PPA / COPR publishing, browser store submissions, and scheduled nightly `cargo +nightly fuzz run` campaigns.
