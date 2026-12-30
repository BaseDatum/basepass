<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# CiphArx Wave 10 — Pre-v1 Feature-Completeness & Private Base Showcase Contract (`W10-CONTRACT`)

- **Contract Version:** `W10-v1.0` (2026-12-30)
- **Baseline Worktree / Commit:** `/Users/sky/Develop/skymoore/cipharx-w9` @ `c9aa12c` (branch `w9`; all Wave 10 writer lanes fork from Wave 9's pushed commit)
- **Pinned Private Base Source Audited:** `/Users/sky/.cargo/git/checkouts/privatebase-5366520cf014c848/54a8e17` (`54a8e1760a6bbf5fcc82262ca3133fd2395bd165`, wire `10`; cross-checked against `1f9d74c` on disk)
- **Wave 10 Target Private Base Pin:** `f7cdcd1a` (`WIRE_PROTOCOL_VERSION_CURRENT = 11`; owned by `W10-INT`, see `§7`)
- **Pinned Rune Source Audited:** `/Users/sky/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a` (`9f5126a8ce8e92dda7b061b36487900e30b3219a`) · Rune Docs: `/Users/sky/Develop/misc/rune`
- **Public SDK Docs:** `https://docs.privatebase.io` (intro: `/docs/intro`)
- **Precedence Order:**
  1. Owner rulings (`lane-reports/UI-REVIEW-RULINGS.md` + owner rules in `§1.1`)
  2. `lane-reports/W10-GAP-VERIFY.md` (supersedes `W10-GAPS.md` wherever they disagree)
  3. `lane-reports/W10-GAPS.md` & `lane-reports/W10-QUEUE.md`
  4. `lane-reports/UI-REVIEW.md`, `design/ui-mock/basepass-ui-mock.html`, and `assets/brand/`

> **Citation Notation:**
> - `crates/...`, `platforms/...`, `extension/...`, `web/...`, `e2e/...`, `.github/...`, `tokens/...` refer to `/Users/sky/Develop/skymoore/cipharx-w9`.
> - `pb/...` refers to `/Users/sky/.cargo/git/checkouts/privatebase-5366520cf014c848/54a8e17/`.
> - **Pin-bump note (`54a8e17` vs `f7cdcd1a`):** `f7cdcd1a` is not checked out locally in `/Users/sky/.cargo/git/checkouts/privatebase-5366520cf014c848/` yet (`54a8e17` and `1f9d74c` are on disk). Across `54a8e17` → `1f9d74c`, `crates/privatebase/src/`, `crates/link-web/src/`, and `crates/ffi-bindings/src/{recovery_platform,host_adapters}.rs` have **zero diffs**, and `cipharx-w9` has **zero** references to the removed `WalFrameAadVersion` / `decrypt_wal_frame_with_version` symbols. Any breaking delta in `f7cdcd1a` is verified and fixed by `W10-INT` during `§7.1` (and reported upstream to the Private Base launch desk if unexpected).

---

## §1 Scope, Owner Invariants & Out-of-Scope Upstream List

### §1.1 Hard Owner Invariants (Non-Negotiable Across All Lanes)

1. **Zero Server Component:** CiphArx ships **no server, backend crate, custom relay, or hosted API**. All sync, storage, sharing, Send/Request hosting (`https://link.cipharx.com`), recovery, and agent seats run strictly on Private Base client SDK crates. `cipharx-mcp` runs strictly locally (`stdio` or loopback HTTP only).
2. **Showcase Private Base — Never Reimplement the SDK:** Always call the existing Private Base SDK API. Do **not** build a custom sync engine, custom hosted auth, custom foreign adapter traits duplicating `ffi-bindings`, or manual `link-core` chunk decoding where `LinkClient<WebLinkFetch>` / `CollectClient<WebLinkFetch>` already exist.
3. **Zero Migration / Zero Legacy / Zero Backward-Compat Code:** No existing vaults exist and nothing else uses CiphArx yet. **Never** write migration code, legacy-format fallbacks, old-vault upgrade paths, deprecated aliases, or backward-compatibility tests anywhere. On the `f7cdcd1a` wire-11 bump, delete and recreate dev/test databases.
4. **No Hosted Auth:** CiphArx users do **not** sign in on Private Base. Do **not** add sign-up, sign-in, OAuth, passkey login, JWKS, or token refresh flows (`db.auth()`). Delete unused `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` constants and env vars.
5. **Link Origin:** All Sends and Requests resolve through `https://link.cipharx.com` (`DEFAULT_LINK_HOST = "link.cipharx.com"`, `DEFAULT_LINK_BASE_URL = "https://link.cipharx.com/s/"`).
6. **Brand & Palette:** Brand is **`CiphArx`** with **`Arx` (`ArX`)** in Faience accent colour (`cipharx_theme::brand::{wordmark, wordmark_sm, lockup}`). Use canonical tokens from `cipharx-theme` (Faience `#44c4c0` dark / `#0b5d63` light, Dark Ink `#12100e`, Obsidian Ink `#1a1612`, Bone `#e8dcc8`); **zero raw hex literals** in UI Rust source; zero Carnelian brand accents.
7. **Post-Quantum Wherever Possible:** X-Wing (`X25519 + ML-KEM-768`), FIPS 204 `ML-DSA-65` + Ed25519 composite signatures, XChaCha20-Poly1305, BLAKE3, Argon2id (`KdfProfile::Standard` desktop / `KdfProfile::MobileLowMemory` mobile).
8. **All Five Platforms:** Linux, macOS, Windows, iOS, Android — plus Chromium/Firefox/Edge/Safari extension and static web Send/Request portals.
9. **Owner UI Rulings (`UI-REVIEW-RULINGS.md`):**
   - **Ruling 1 (Sidebar):** Keep `VAULTS` / `KINDS` / `SECURITY`. `Agent seats` and `Audit trail` go under `SECURITY`. `Requests` goes right below `Sends`. `Import & Export` goes inside `Settings`. Hide `Folders` and `Tags` when empty (or render as quiet filter chips). Place a `Settings` gear icon in the footer beside the real sync status line (replacing the hardcoded `"Synced · Private Base · E2EE"`).
   - **Ruling 2 (Vaults Group):** `Personal`, then each shared vault (e.g. `Family`, `BaseDatum ops`), then `Trash` (plus `Favorites` filter accessible cleanly).
   - **Ruling 3 (Desktop `Open & fill`):** Open the login's primary `https://` URL in the default browser **AND** copy the password to the auto-clearing concealed clipboard, with a polite toast.
   - **Ruling 4 (Lock-Screen PQ Badge):** **KEEP** a subtle lock-screen PQ badge (`lock/pq-badge`): small, quiet, muted tokens, placed under the account/vault line. Put the full PQ architecture summary in `Settings → About`.
   - **Ruling 5 (Theme):** Follow OS appearance (`ThemePreference::System`) by default, with a `System / Dark / Light` segmented switch in `Settings → Appearance`.
10. **Safety & Hygiene:** `#![forbid(unsafe_code)]` on all pure-Rust crates; `unsafe_op_in_unsafe_fn = "deny"` + `clippy::undocumented_unsafe_blocks = "deny"` on OS/FFI crates (`cipharx-platform`, `cipharx-ffi`, `cipharx-win-plugin`); zero `todo!()` / `unimplemented!()` / silent stubs; no secrets in `Debug`, logs, or SQL non-secret columns.

---

- **Owner invariant (added 14:40): throwaway keychain only — never the owner's real keychain.** No agent, test, snapshot run, visual gate or app launch may read, write or prompt for the owner's login keychain, iCloud Keychain, Secure Enclave items, Windows Credential Manager, or Linux Secret Service.
  - Every agent exports these before **any** `cargo test`, `cargo run`, app/CLI launch or screenshot run: `PRIVATEBASE_QUICKSTART_KEYSTORE=in-memory-test`, `CIPHARX_KEYSTORE=memory`, `CIPHARX_DATA_DIR=$(mktemp -d)`.
  - `W10-E` (owns `cipharx-platform`) adds the switch: when `CIPHARX_KEYSTORE=memory`, the desktop adapter bundle uses `privatebase::InMemoryKeystore`, no biometric adapter, no `ApplePlatformKeyStore`, and reports `KeystoreBackendStatus::HeadlessPasswordOnly`. When `CIPHARX_KEYSTORE=throwaway:<path>` is set on macOS, it uses a file keychain opened by that path; the test harness creates it with `security create-keychain -p cx-test <path>` under `$TMPDIR` and deletes it afterwards with `security delete-keychain <path>`. Tests that exercise the real Keychain adapter must use `throwaway:` and must be `#[ignore]` unless `CIPHARX_KEYSTORE` starts with `throwaway:`.
  - `W10-INT` wires the switch through `cipharx-app`, `cx` and `cipharx-mcp` startup, sets the three variables in every test/visual-gate command and in CI, and adds a test that fails if the desktop bundle reaches a native keystore while `CIPHARX_KEYSTORE=memory`.
  - Forbidden on this machine: `security default-keychain`, `security list-keychains -s`, `security unlock-keychain` on `login.keychain-db`, `security add-/find-/delete-generic-password` without an explicit throwaway keychain path, and answering any Keychain prompt. If a Keychain prompt appears, stop and report it.

- **Share page kit (added 14:45, owner via Private Base root): CiphArx's Send and Request share pages are styled with a signed Private Base kit release. CiphArx ships no viewer JavaScript, HTML or CSS of its own.** This replaces any "app-supplied share viewer bundle" work.
  - **Source of truth:** `/Users/sky/Develop/BaseDatum/privatebase-wt-share-page-kit/docs/contracts/share-page-kit.md` (decisions §2, schema and components §4–§6, errors table, CLI in the lane 5 section). It builds on `docs/contracts/branded-link-viewer.md`: same pin, paths (`/s/b/<app>/<key>/`, `/s/r/<app>/<key>/release`), signing and resolution as theme releases. The release kind is `ViewerReleaseKind::Kit` (discriminant 1). File roles: `KitJson=4`, `KitImage=5`, `KitFont=6`.
  - **Limits:** `kit.json` is at most 65,536 bytes. Up to 12 PNG/WebP images of at most 256 KiB each, and up to 4 WOFF2 fonts of at most 160 KiB each. The kit allows no JS, no HTML, no CSS text, and no URLs other than plain `https://` outbound links. The word `privatebase` is refused in kit strings and in theme `app_name`. Errors are E7829 `VIEWER_KIT_INVALID` and E7830 `VIEWER_KIT_ASSET_INVALID`.
  - **`W10-F` owns `share-kit/**`** (new directory at the repo root). It contains `theme.json` (CiphArx brand: Egyptian palette, Faience turquoise accent, "Ciph" plus "ArX" in the accent colour, eclipse logo), `kit.json` for the Send page and the Request page built only from the contract's closed component, layout, colour and type options, `images/` rendered from `assets/brand/` (each within the limits), and `fonts/` (WOFF2, only if the licence allows). Add a `README.md` with the planned validate and publish commands. Outbound links go to `https://cipharx.com`. Share host: `link.cipharx.com`.
  - **No app-side viewer code.** Anything the kit cannot express stays "not available yet" in the app. If the kit lacks a component or style that any app would need, list it in `lane-reports/W10-KIT-ASKS.md` and the desk forwards it to Private Base. CiphArx-specific needs stay in CiphArx.
  - **Gates:** writers write against the contract only. `W10-INT` runs `privatebase-cli` viewer validation (`crates/privatebase-cli/src/cli/viewer_cmd/`) only after Private Base announces `share-page-kit` merged to main, and pins that sha. Do not publish to production: the platform server for kit releases is not built yet. Field names may shift slightly during engine integration (e.g. whether `_` is allowed in palette or font names; names that would put `url` into a CSS value are refused), so the integrator re-checks against main.

### §1.2 In-Scope Matrix (All 28 Gaps + 2 Queue Items + P0/P1 Private Base Showcases)

| ID | Summary (Re-Sized per `W10-GAP-VERIFY`) | Owning Lane(s) |
| :--- | :--- | :--- |
| **`G01`** | Wire SDK device linking (`invite` / `join_with`), `QuickstartOptions::{relay, virtual_device, lan_discovery, relay_presence_discovery}`, real sync status replacing fake `"Synced"` badge; **no** hosted auth, **no** custom sync engine | `W10-A` (store), `W10-B` (desktop UI), `W10-D` (CLI), `W10-E` (FFI), `W10-INT` (worker/state) |
| **`G02`** | Desktop item create/edit for all 7 item types (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`, `ApiCredential`, `Passkey`), full fields (TOTP, multi-URI + `MatchMode`, folder, tags, custom fields), fix silent `ApiCredential.endpoint` loss | `W10-B` (views), `W10-C` (compact editor), `W10-INT` (`DetailDraft` in `state.rs`) |
| **`G03`** | First-run master-password confirmation + Recovery Kit onboarding, remove silent demo-mode fallback when worker fails, unlocked Settings Security enrollment (biometric, passkey PRF, 90-day M22 self-test, change master password); **Win FIDO2 PRF out of scope** (upstream) | `W10-B` (lock/settings UI), `W10-E` (`UnlockController` wrappers), `W10-INT` (`state.rs`/`worker.rs`) |
| **`G04`** | `cipharx-mcp` canonical pairing path (`default_client_credentials_path(MCP_PAIRING_FILENAME)`), `--pair-ipc` / `cx seats pair-mcp` ceremony, fix binary name `"cipharx"` → `"cipharx-mcp"`; cross-process `AgentSeat::open` out of scope (upstream) | `W10-D` (`cipharx-mcp`, `cipharx-cli/src/agent.rs`) |
| **`G05`** | Wire Shared Vaults management (sidebar entry, unlock load, member reload on switch, Create/Accept/Evict/Change Role/Leave/Pending Offers, save `.pbevidence` to disk), Travel Mode UI, Emergency Access UI; VD escrow & non-tombstone purge out of scope (upstream) | `W10-A` (store RBAC extras), `W10-C` (views + `w4_views_*`), `W10-INT` (`state.rs`/`worker.rs`/`views/mod.rs`) |
| **`G06`** | `cipharx-ffi` item list/search/CRUD, generator, sync/device-link/bounded-sync/push-wake/park-status, `#[uniffi::export]` on `resolve_client_config`, replace hand-rolled foreign adapters with `ffi_bindings::recovery_platform::FfiPlatformKeyStore` + `ffi_bindings::host_adapters::*_from_foreign` | `W10-E` (`cipharx-ffi`), `W10-INT` (`Cargo.toml` + `lib.rs`) |
| **`G07`** | Full iOS & Android main apps consuming `G06` exports (list/CRUD, reveal/copy, TOTP, biometric/passkey enrollment, sync/device-link, full `ASCredentialIdentityStore` sync, honest `RuneHostBridge`, Apple Keychain Sharing `Owner`/`Reader`) | `W10-E` (`platforms/apple`, `platforms/android`), `W10-INT` (clean stale `basepass/platforms/apple/BasePass.*`) |
| **`G08`** | Android `AutofillService.onSaveRequest`, CredMan `ACTION_CREATE_PASSWORD`, Activity-scoped `BiometricPrompt` (stop stripping Activity via `applicationContext`) | `W10-E` (`platforms/android`) |
| **`G09`** | Real `wasm-pack` build pipeline in `extension/` & `web/`; replace manual chunk decoding in `cipharx-wasm/src/viewer.rs` with `LinkClient<WebLinkFetch>::read_entry` & `CollectClient<WebLinkFetch>` (multi-chunk attachment decryption + download) | `W10-F` (`cipharx-wasm`, `extension`, `web`), `W10-INT` (`Cargo.toml` `link-web`) |
| **`G10`** | Safari Web Extension native messaging IPC bridge (link X-Wing IPC into `SafariWebExtensionHandler.swift`) + WebAuthn `options.mediation === "conditional"` bypass | `W10-F` (`extension/safari`, `extension/src/{content,background}`) |
| **`G11`** | Persist desktop Settings on disk (`settings_store.rs`), wire live `DesktopTrayHandle::sync_menu()`, dynamic `exclude_from_capture` / global shortcuts / configurable clipboard timeout, unify orphaned `desktop/security.rs` modal, wire `PrivateBase::{set_lock_config, notify_platform_signal}` + `PlatformSignalDispatcher` | `W10-B` (settings/tray/shortcuts/security), `W10-INT` (`lib.rs`/`desktop_state.rs`/`worker.rs`) |
| **`G12`** | Non-secret `has_totp` metadata column + `item_passkeys` join in `load_all_metadata`, lightweight `SetItemFavorite` & `CopyPrimarySecret` commands fixing Quick Access copy, `TOTP`/`PK` list badges, and mobile favorite persistence on uncached items | `W10-A` (store schema/items), `W10-B` (`quick_access.rs`/`workspace.rs`), `W10-C` (`responsive.rs`), `W10-INT` (`state.rs`/`worker.rs`) |
| **`G13`** | Desktop Attachment Download (`vault.read_attachment` + `Tx::save_file`, NOT `export_blob`), Trash Permanent Purge & Empty Trash (`purge_expired_trash`), Password History list & restore UI, Folders & Tags CRUD (`delete_tag`), Favorites nav entry | `W10-A` (`tags.rs`), `W10-B` (`attachments.rs`/`detail.rs`/`sidebar.rs`/`workspace.rs`), `W10-INT` (`state.rs`/`worker.rs`) |
| **`G14`** | Unlocked Settings → Security Recovery Center (status health badge, PDF save/print, QR canvas, `replace_kit`, `devices`, `factors`, 72h delayed removal & objection, QR device approval `recover_request`/`approve`, `.privatebase-backup` restore via file picker) | `W10-B` (`lock_screen.rs`/`settings.rs`/`recovery_center.rs`), `W10-E` (`cipharx-platform/src/recovery/center.rs`), `W10-INT` (`state.rs`/`worker.rs`) |
| **`G15`** | Sends File & Credential creation + `hide_sender`, Requests multi-field/max_submissions/expiry/password/folder + file download + native responder, Agent Seats unlimited scope picker + TTL + live `agents().on_event()` notifications, Watchtower clickable `docs_url`, Passkeys delete/export, Settings Git `SSHSIG`/`allowed_signers` + local `cipharx-mcp` status + paired IPC client revocation | `W10-A` (`requests/responder.rs`), `W10-B` (`settings.rs`), `W10-C` (`sends.rs`/`requests.rs`/`seats.rs`/`watchtower.rs`/`passkeys.rs`/`views_state.rs`/`w4_views_*`), `W10-INT` (`worker.rs`) |
| **`G16`** | Mobile/Responsive 5-tab bar (`Vault \| Generator \| Sends \| Watchtower \| Settings`), Compact & Medium `+` New Item button, phone `SSH` chip / inline search / Attachments / TOTP ring+QR / Open & Fill / passkeys / inline generator, replace hardcoded `cipharx-ios-sim.rs` with real `AppState`/`VaultWorkerHandle` | `W10-C` (`responsive_state.rs`, `views/responsive.rs`, `bin/cipharx-ios-sim.rs`) |
| **`G17`** | CLI `cx` missing subcommands (`delete`/`trash`/`restore`/`purge`, `generate`, `ssh`, `travel`, `shared`, `emergency`, `recovery`, `sync`, `folders`, `tags`, `attachments`, `history`, `passkey` — **no `auth`**), route data commands over Desktop IPC when reachable, `--password-stdin` on sends/requests, seal `CX_SESSION` via ephemeral OS-keystore key (never plaintext password in base64url) | `W10-D` (`crates/cipharx-cli/**`), `W10-INT` (`lib.rs`/`commands/mod.rs`) |
| **`G18`** | `cipharx-native-host` strict browser IPC allowlist (block `SshSign` & `ApproveAgentDisclosure`) + configurable Chrome extension ID (remove hardcoded `"bapebapebapebapebapebapebapebape"` default) | `W10-D` (`crates/cipharx-native-host/**`) |
| **`G19`** | `cipharx-win-plugin` CNG ECDSA P-256 `pbRequestSignature` verification against persisted `pbOpSigningPubKey`, wire `add_credentials` / `remove_credentials` / `remove_all_credentials` / `perform_user_verification` | `W10-E` (`crates/cipharx-win-plugin/**`) |
| **`G20`** | Linux Secret Service D-Bus `org.freedesktop.secrets` registration/lock probe, macOS Apple-host 30s clipboard clear timer, headless Linux IPC wrap key hardening, mobile `cfg` leak fix (`cipharx-platform/src/paths.rs`); **drop** Win `PlatformKeyStore` & Linux `fprintd` | `W10-E` (`cipharx-platform`, `platforms/apple`), `W10-INT` (`cipharx-platform/src/lib.rs`) |
| **`G21`** | Watchtower standalone `ItemContent::Passkey(_)` awareness (stop false-positive `MissingTwoFactor`) + `WatchtowerIssueKind::PasskeyAvailable` passkey-capable domain check | `W10-A` (`cipharx-watchtower/src/offline/passkeys.rs`), `W10-C` (`watchtower.rs`), `W10-INT` (`offline/mod.rs`) |
| **`G22`** | Extension Standalone WASM wiring over `privatebase-wasm` (`BrowserDatabase`, `BrowserBlobs`, `BrowserLiveConnection`, `secrets_lock_exports`, `recovery_center`), popup Add/Edit Login + configurable generator + login autosave capture, web relay transport via `WebLinkFetch`; **do NOT wire `direct_tunnel.ts`** (intentional S2 compliance) | `W10-F` (`cipharx-wasm`, `extension`, `web`), `W10-INT` (`Cargo.toml`) |
| **`G23`** | Linux `.deb`/`.rpm`/`AppImage` `bp`→`cx` + configurable Chrome ID; Windows MSIX stage `cx.exe`, `cipharx.exe`, `cipharx-native-host.exe`, `cipharx-mcp.exe` | `W10-F` (`platforms/linux/**`, `platforms/windows/**`) |
| **`G24`** | CI workflow coverage & determinism across all 5 `.github/workflows/*.yml` (`RUNE_STRICT_KEYS=1`, `xtask tokens/brand --check`, Linux package smoke, `cargo doc`, macOS `cargo test/clippy` + Safari build, Android `assembleRelease` + `clippy`, Windows workspace `clippy` + `arm64`, committed `package-lock.json`, `wasm-pack`, IPv6 `localhost`/`127.0.0.1` fix in `e2e/web/fixtures/portal_server.ts`) | `W10-INT` (`.github/workflows/**`, `e2e/web/**`, lockfiles) |
| **`G25`** | Remaining `UI-REVIEW.md` mockup, keyboard nav (`Key::Up`/`Down` list selection, `Cmd/Ctrl+K`/`F` global focus, `Vault → Appearance` menu), WCAG 4.1.2 nested-button fixes (`quick_access.rs`, `watchtower.rs`, `import_export.rs`, `passkeys.rs`), unified 38 pt `--surf` titlebar, 76 pt lock mark + `"Unlock CiphArx"`, 8 curated 30 pt avatar tokens, inline Card 1 TOTP (`26 pt` ring, `0.06em`), `legible_text()` order fix | `W10-B` (`tokens`, `cipharx-theme`, desktop core views), `W10-C` (secondary views nested-button fixes), `W10-INT` (`lib.rs`, `xtask tokens`) |
| **`G26`** | Export formats (`BitwardenJson`, `BitwardenCsv`, `GenericCsv`), username/email-alias generator, SSH Ed25519/ECDSA keypair generation helper (reject `sk-*` clearly until FIDO2 SSH key support), fix passkey PQ default doc comments | `W10-A` (`cipharx-import`, `cipharx-core`, `cipharx-ssh`), `W10-D` (CLI flags), `W10-INT` (`mod.rs`/`passkey/mod.rs`) |
| **`G27`** | Expand Android CredMan privileged browser allowlist (Edge, Brave, Samsung Internet, Vanadium, Vivaldi), macOS `x86_64` universal XCFramework lipo slice, Windows plugin light/dark logos | `W10-E` (`platforms/android`, `platforms/apple`, `cipharx-win-plugin`) |
| **`G28`** | Legacy `bp-*` DOM/CSS cleanup across 10 extension/web files, Linux metainfo repo URL, `Cargo.toml` repo URL, `ssh-agent-lib` final check, remove unused `DEFAULT_PRIVATEBASE_AUTH_ISSUER` / `DEFAULT_PRIVATEBASE_JWKS_URL` | `W10-A` (`project.rs`), `W10-F` (`extension`, `web`, `metainfo.xml`), `W10-INT` (`Cargo.toml`, `cipharx-ssh/Cargo.toml`) |
| **`W10-LABELS`** | Unify all 27 production domain-separation strings across 11 crates to `"CiphArx v1 <purpose>"` + conformance test (regex `^CiphArx v[0-9]+ [a-z0-9 _:/-]+$` + uniqueness) | `W10-INT` |
| **`W10-PBPIN`** | Re-pin all 11 Private Base crates (+ `ffi-bindings`, `link-web`) in root `Cargo.toml`/`Cargo.lock` and `fuzz/Cargo.toml`/`fuzz/Cargo.lock` to `f7cdcd1a` (wire 11); delete/recreate dev DBs | `W10-INT` |

#### P0 / P1 Private Base Unused-Capability Showcases Included in Wave 10

- **P0 Showcases:**
  1. **Device Linking & Invites:** `PrivateBase::{invite, join_with, local_peer_addr}` (Desktop Settings, CLI `cx sync invite/join`, FFI).
  2. **Offline / LAN Pairing (Zero-Cloud QR):** `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_payload, accept_pairing_enrol, known_peers}` (Desktop Settings + CLI + FFI).
  3. **Real Sync Status, Sync Inspector & Relay Balance:** `PrivateBase::{status, inspect_sync, is_sync_running, start_sync, stop_sync, flush_virtual_device, catch_up_from_virtual_device, relay_balance}` + `privatebase::diagnose_error` (replaces hardcoded `"Synced · Private Base · E2EE"` sidebar badge + adds Settings → Sync Diagnostics).
  4. **Account Recovery Center & QR Device-to-Device Approval:** `PrivateBase::recovery().{status, subscribe, kit, confirm_kit, replace_kit, devices, factors, add_passkey, remove_device, object_to_removal, export_backup, approve}` + `PrivateBase::{recover, recover_with, recover_request, recover_request_with}`.
  5. **Secrets Lock Extras & Platform Signals:** `PrivateBase::{change_master_password_with, remove_biometric_unlock, unlock_status, lock_status, touch_activity, extend_lock_deadline, set_lock_config, notify_platform_signal}` + `global_platform_signal_dispatcher` / `notify_platform_signal_all`.
- **P1 Showcases:**
  6. **Park-While-Locked (`ReceiveAndPark`):** `PrivateBase::{park_status, set_park_config, subscribe_park_status, clear_park_store}` (Lock Screen `"N encrypted updates parked while locked"` badge + drain progress).
  7. **Bounded Mobile Sync:** `PrivateBase::{sync_for_at_most, sync_for_at_most_with}` (FFI + iOS `BGAppRefreshTask` + Android `WorkManager`).
  8. **Encrypted Push Wake:** `PrivateBase::{wake, set_wake, wake_status, set_wake_config, set_wake_device_channel, wake_flush, handle_wake}` + `privatebase::wake::*` (FFI + Apple APNs / Android FCM silent push registration).
  9. **Live Blobs & Pinning:** `PrivateBase::{subscribe_blobs, blob_status, database_blob_status, pin_blob, unpin_blob, is_blob_pinned}` (wires `ItemChangeEvent::BlobArrived` + `"Keep Offline"` attachment pin toggle).
  10. **Live Agent Seat Events:** `PrivateBase::agents().on_event()` / `unsubscribe()` (live proposal notifications without manual refresh).
  11. **Multi-User Share & Request Extras:** `PrivateBase::{share_with_id, leave_share, pending_shares, on_share_offered, rejected_writes, rotate_shares_after_device_removal}` + `PrivateBase::{open_request_link, delete_request_submission}` + Apple Keychain Sharing `Owner`/`Reader` wiring (`configure_apple_keychain_sharing`).

---

### §1.3 Out of Scope (Upstream Private Base / Non-Local Ops — Do NOT Hand-Roll Substitutes)

Where a user-facing screen touches any capability below, CiphArx MUST display an honest, calm **"Not available on this platform yet"** (or exact upstream constraint) state and **never** implement a hand-rolled cryptographic, protocol, or OS workaround:

1. **`agent-seat` cross-process seat persistence (`AgentSeat::open` / `open_or_create`):** `pb/crates/agent-seat/src/seat/handle.rs#L10-L41` only exposes `AgentSeat::create`. (`G04` ships IPC pairing + CLI fix; cross-process seat reload waits on upstream.)
2. **Windows FIDO2 `hmac-secret` / WebAuthn PRF unlock:** `pb/crates/privatebase-native/src/lib.rs#L13-L14` gates `ctap` to `linux`/`macos`, and `pb/crates/privatebase-native/src/windows/webauthn.rs#L23-L27,L57-L62` returns `PrfSupport::NotSupported`. (`G03`: show `"Hardware security key PRF unlock is not available on Windows yet"` on Windows; keep Windows Hello TPM biometric unlock active.)
3. **Linux biometric unlock (`fprintd`/polkit):** `pb/crates/privatebase-native/src/lib.rs#L77-L81` intentionally returns `UnsupportedBiometricProvider` (`E7204`). (`G20`: show `"Biometric unlock is not available on Linux yet"` cleanly.)
4. **Custom-domain `ViewerReleaseKind::Bundle` & `/.well-known/{apple-app-site-association,assetlinks.json}` on share-link viewer domains (`link.cipharx.com`):** `pb/crates/link-core/src/viewer_release.rs#L41-L46,L220,L301` rejects `Bundle` (`E7825`) and `pb/crates/link-web/src` has no `/.well-known/` routes. (Production stays on Private Base stock `link-viewer` + `ViewerReleaseKind::Theme`.)
5. **`.privatebase-backup` v2 including sealed `.blobs`:** `pb/crates/sync-engine/src/account_recovery/backup_file.rs#L13,L36` is v1 (metadata/rows only; keep existing `PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING` visible).
6. **Per-DB non-tombstoning local replica purge helper:** Absent in `pb/crates/sync-engine/src/account_erase.rs#L83,L159`; Private Base is building it (see §Owner rulings). **Virtual Device timed dead-man's-switch escrow is NOT upstream work — the owner ruled it out (2026-12-30 13:57: "No key escrow ever").** CiphArx's `EmergencyAccessManager` stays the whole implementation: the recovery secret is sealed client-side to the guardian's X-Wing key; Private Base only ever syncs ciphertext it cannot open; there is no server-side timer, release or custody.
7. **`postcard` / `heapless` (`0.7.17` → `0.8+`) upgrade:** Tracked upstream in `BaseDatum/privatebase` to clear transitive `cargo audit` warnings.
8. **Intentional Platform Non-Goals (Not Bugs):**
   - Windows `PlatformKeyStore == None` (`pb/crates/privatebase-native/src/lib.rs#L89-L101`) is intentional SDK design (`PlatformKeyStore` is for cloud-synced E2EE stores like iCloud Keychain / Android Block Store; local Windows at-rest wrapping already uses `encrypted_sqlite::OsKeystore` DPAPI/CredMgr).
   - Browser `BrowserDatabase::connect_virtual_device` returns `E1008 UNSUPPORTED_ON_PLATFORM` (`pb/crates/privatebase-wasm/src/sdk_surface2.rs#L308-L314`) — browser Standalone Mode syncs via `BrowserLiveConnection` / `sync_browser_with_relay_peer` over Relay WebSocket, never raw TCP VD.
   - Hosted Auth (`db.auth()`) is intentionally excluded by owner ruling.
   - Live ops & distribution (`T37`/`T38`): `pb viewer keys create` / `pb viewer publish`, live v11 relay deploy, live `PRIVATEBASE_GIT_TOKEN` Actions run, App Store/Play/Authenticode/Flathub signing.

---

## §2 Lane Partition (6 No-Compile Writer Lanes + 1 Integrator)

All 6 writer lanes (`W10-A`..`W10-F`) are **no-compile writer lanes** working in parallel against frozen seams (`§4`) with **zero overlapping files**. Only `W10-INT` runs `cargo`, edits `Cargo.toml`/`Cargo.lock`/registration `mod.rs`/`lib.rs`/`state.rs`/`worker.rs`/`tests/**`/CI, and runs the full verification gate.

### `W10-A` — Store Sync/Linking/Blobs/Sharing/Requests, Watchtower, Core, Import/Export & SSH Engine
- **Gaps & Showcases:** `G01` (store), `G12` (store metadata), `G13` (`delete_tag`), `G21`, `G26` (libs), `G28` (`project.rs`), plus P0/P1 store showcases (device linking, LAN pairing, sync status/inspector/relay balance, live blobs/pinning, `agents().on_event()`, `leave_share`/`pending_shares`/`on_share_offered`/`rejected_writes`/`rotate_shares_after_device_removal`, `open_request_link`/`delete_request_submission`).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (`pb/...`):**
  - `QuickstartOptions::{relay, virtual_device, lan_discovery, relay_presence_discovery}` (`pb/crates/sync-engine/src/quickstart.rs#L233-L260`)
  - `PrivateBase::{invite, join_with, local_peer_addr, virtual_device_endpoint, flush_virtual_device, catch_up_from_virtual_device, relay_balance}` (`pb/crates/privatebase/src/lib.rs#L344-L350,L400-L402,L566-L605`)
  - `PrivateBase::{start_sync, stop_sync, is_sync_running, status, inspect_sync, share_with_id}` + `privatebase::diagnose_error` (`pb/crates/privatebase/src/diagnostics.rs#L58-L60,L79-L194`)
  - `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_payload, accept_pairing_enrol, known_peers}` (`pb/crates/privatebase/src/lan_pairing.rs#L27-L97`)
  - `PrivateBase::{subscribe_blobs, blob_status, database_blob_status, pin_blob, unpin_blob, is_blob_pinned}` (`pb/crates/privatebase/src/blobs.rs#L120-L180`)
  - `PrivateBase::{pending_shares, on_share_offered, unsubscribe_share_events, rotate_shares_after_device_removal}` (`pb/crates/privatebase/src/shares.rs#L175-L203`) and `PrivateBase::{leave_share, rejected_writes}` (`pb/crates/privatebase/src/roles.rs#L61-L63,L100-L102`)
  - `PrivateBase::{open_request_link, delete_request_submission}` (`pb/crates/privatebase/src/request_links.rs#L80-L92`)
  - `PrivateBase::agents().{on_event, unsubscribe}` (`pb/crates/privatebase/src/agents.rs#L294-L305`)
- **Integrator Acceptance Checks:** `cargo test -p cipharx-core -p cipharx-store -p cipharx-watchtower -p cipharx-import -p cipharx-ssh`, zero references to `DEFAULT_PRIVATEBASE_AUTH_ISSUER`/`JWKS_URL`, `has_totp` + `has_passkey` populated without opening item AEAD, `delete_tag` + Bitwarden/CSV export + username generator + SSH keygen + passkey Watchtower unit/integration tests pass.

### `W10-B` — Desktop Core Shell, All-7-Type Editor, First-Run, Settings, Recovery Center, Sync Diagnostics, Tray & Mockup Polish
- **Gaps & Showcases:** `G01` (sidebar real sync badge + Link Device/Sync Diagnostics UI), `G02` (desktop all-7-type create/edit), `G03` (first-run confirm + no demo fallback + unlocked Settings Security enrollment), `G11` (settings persistence, live tray, dynamic shortcuts/capture/clipboard), `G12` (desktop Quick Access & list badges), `G13` (Attachment download, Trash purge/empty, Password History UI, Folders/Tags CRUD, Favorites nav), `G14` (Recovery Center in Settings + PDF/QR/Devices/72h removal/QR approval/`.privatebase-backup` restore), `G15` (Settings SSH/MCP/IPC), `G25` (UI-REVIEW mockup/keyboard/a11y polish), plus P0/P1 showcases (Sync Diagnostics, Park-while-locked Lock Screen badge, QR device recovery approval, GDPR account erasure receipt UI).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (rendered via frozen `WorkerCommand`/`WorkerEvent` seams in `§4`, backed by `pb/...`):**
  - `PrivateBase::{status, inspect_sync, is_sync_running, start_sync, stop_sync, invite, join_with, flush_virtual_device, catch_up_from_virtual_device, relay_balance}` (`pb/crates/privatebase/src/{lib.rs,diagnostics.rs}`)
  - `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_enrol, known_peers}` (`pb/crates/privatebase/src/lan_pairing.rs#L27-L97`)
  - `PrivateBase::recovery().{status, kit, confirm_kit, replace_kit, devices, factors, remove_device, object_to_removal, export_backup, approve}` + `PrivateBase::{recover, recover_request}` (`pb/crates/privatebase/src/recovery.rs#L161-L274`, `recovery/approval.rs#L195-L307`)
  - `PrivateBase::{change_master_password_with, configure_biometric_unlock, remove_biometric_unlock, enroll_key_gate, remove_key_gate, list_key_gates, unlock_status, lock_status, set_lock_config, touch_activity, notify_platform_signal}` (`pb/crates/privatebase/src/{secrets_lock.rs#L154-L316,kdf_profile.rs#L21-L60}`)
  - `PrivateBase::{park_status, subscribe_park_status}` (`pb/crates/privatebase/src/park_while_locked.rs#L36-L46`)
  - `PrivateBase::account().{erase, server_report, verify_erasure_receipt}` (`pb/crates/privatebase/src/account.rs#L95-L248`)
  - Attachment download: `vault.read_attachment(...)` + Rune `Tx::save_file` (NEVER `pb.export_blob` directly, because attachments are double-sealed with per-attachment AEAD).
- **Integrator Acceptance Checks:** `RUNE_STRICT_KEYS=1 cargo test -p cipharx-theme -p cipharx-app --features tooling`, zero raw hex in `crates/cipharx-theme/src` & `crates/cipharx-app/src`, zero overflows, `poll() == false` at rest, desktop geometry assertions (`titlebar == 38`, `sidebar == 200`, `list == 300`, `detail >= 678`, `lock/pq-badge` present and muted), visual snaps match `design/ui-mock/basepass-ui-mock.html`.

### `W10-C` — Desktop Secondary Views (Shared Vaults, Travel Mode, Emergency Access, Sends/Requests/Seats/Watchtower/Passkeys) & Mobile/Responsive Parity
- **Gaps & Showcases:** `G05`, `G12` (`responsive.rs`), `G15` (secondary views), `G16` (5-tab bar, `+`, phone detail parity, real `cipharx-ios-sim.rs`), `G25` (WCAG 4.1.2 nested-button fixes in `watchtower.rs`, `import_export.rs`, `passkeys.rs`), plus P1 showcases (native Request responder UI, live Agent proposal toast/badge, Shared Vault leave/pending offers).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (via `SharedVaultManager`, `TravelModeManager`, `EmergencyAccessManager`, `SendService`, `DataRequestService`, `CipharxAgentManager`, backed by `pb/...`):**
  - `PrivateBase::{share_with_id, accept_share, invite_to_share, members, set_role, remove_member, leave_share, pending_shares, rejected_writes}` (`pb/crates/privatebase/src/{diagnostics.rs#L140-L164,shares.rs#L96-L189,roles.rs#L23-L102}`)
  - `PrivateBase::{share_link_with, create_request_link, open_request_link, delete_request_submission}` (`pb/crates/privatebase/src/{share_links.rs#L45-L51,request_links.rs#L28-L92}`)
  - `PrivateBase::agents().{plan, grant, confirm, extend, revoke, proposals, merge, reject, on_event}` (`pb/crates/privatebase/src/agents.rs#L194-L300`)
- **Integrator Acceptance Checks:** `RUNE_STRICT_KEYS=1 cargo test -p cipharx-app --features tooling`, all responsive scenes (`390x844`, `320x568`, `820x1180`, `2.0x` text scale) have 0 overflows and `>= 44 pt` touch targets, 5 bottom tabs verified, `cipharx-ios-sim` builds with real `AppState`/`VaultWorkerHandle` (zero `DEMO_ITEMS` stub).

### `W10-D` — CLI `cx`, Local `cipharx-mcp` & `cipharx-native-host`
- **Gaps & Showcases:** `G01` (CLI sync/invite/join/lan-pair), `G04`, `G17` (all missing subcommands excluding `auth`, IPC routing, `--password-stdin`, sealed `CX_SESSION`), `G18`, `G26` (CLI export/username-gen/ssh-keygen flags).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (`pb/...`):**
  - `QuickstartOptions::{relay, virtual_device}` (`pb/crates/sync-engine/src/quickstart.rs#L233-L242`)
  - `PrivateBase::{invite, join_with, status, inspect_sync, flush_virtual_device, catch_up_from_virtual_device, relay_balance}` (`pb/crates/privatebase/src/{lib.rs#L344-L605,diagnostics.rs#L177-L194}`)
  - `PrivateBase::{create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_enrol, known_peers}` (`pb/crates/privatebase/src/lan_pairing.rs#L27-L97`)
  - `PrivateBase::recovery().{status, kit, confirm_kit, replace_kit, devices, remove_device, object_to_removal, export_backup}` + `PrivateBase::recover_with` (`pb/crates/privatebase/src/{recovery.rs#L171-L246,recovery/approval.rs#L195-L294}`)
  - `PrivateBase::{share_link_with, create_request_link, open_request_link, delete_request_submission}` with `LinkPassword::Custom` (`pb/crates/privatebase/src/{share_links.rs#L45-L51,request_links.rs#L28-L92}`)
  - `agent_seat::mcp::*` (existing reuse in `cipharx-mcp`; do NOT hand-roll JSON-RPC/HTTP MCP)
  - `encrypted_sqlite::OsKeystore` (`pb/crates/encrypted-sqlite/src/keystore.rs#L64-L73`) for sealing the ephemeral `CX_SESSION` key when Desktop IPC is unavailable.
- **Integrator Acceptance Checks:** `cargo test -p cipharx-cli -p cipharx-mcp -p cipharx-native-host`, `cx --help` lists all new subcommands and NO `auth` subcommand, `cipharx-mcp --help` reports binary name `cipharx-mcp`, `CX_SESSION` never contains plaintext master password, `cipharx-native-host` rejects `SshSign` and `ApproveAgentDisclosure` with typed error.

### `W10-E` — Mobile (`cipharx-ffi`, Apple, Android), `cipharx-platform` & `cipharx-win-plugin`
- **Gaps & Showcases:** `G06`, `G07`, `G08`, `G19`, `G20` (4 real items; drop Win `PlatformKeyStore` & Linux `fprintd`), `G27`, plus P0/P1 mobile showcases (`ffi_bindings` adapter reuse, `UnlockController::{change_master_password, remove_biometric}`, `RecoveryCenter::devices`, bounded mobile sync, Push Wake, Park status, Apple Keychain Sharing `Owner`/`Reader`).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (`pb/...`):**
  - `ffi_bindings::recovery_platform::{FfiPlatformKeyStore, FfiPlatformKeyKind, FfiPlatformKeyAvailability, set_platform_key_store}` (`pb/crates/ffi-bindings/src/recovery_platform.rs#L21-L60,L141`)
  - `ffi_bindings::host_adapters::{biometric_provider_from_foreign, key_gate_from_foreign, passkey_authenticator_from_foreign, platform_key_store_from_foreign}` (`pb/crates/ffi-bindings/src/host_adapters.rs#L21-L44`)
  - `PrivateBase::{invite, join_with, status, start_sync, stop_sync, is_sync_running}` (`pb/crates/privatebase/src/{lib.rs#L344-L402,diagnostics.rs#L79-L179}`)
  - `PrivateBase::{sync_for_at_most, sync_for_at_most_with}` (`pb/crates/privatebase/src/bounded_sync.rs#L24-L55`)
  - `PrivateBase::{wake, set_wake, wake_status, set_wake_device_channel, wake_flush, handle_wake}` + `privatebase::wake::{extract_payload, set_device_channel, clear_device_channel, handle_with_budget, sync_all}` (`pb/crates/privatebase/src/push_wake.rs#L229-L384`)
  - `PrivateBase::{park_status, set_park_config}` (`pb/crates/privatebase/src/park_while_locked.rs#L26-L38`)
  - `PrivateBase::{change_master_password_with, remove_biometric_unlock}` (`pb/crates/privatebase/src/{kdf_profile.rs#L44-L60,secrets_lock.rs#L300-L305}`)
  - `PrivateBase::recovery().{status, devices, factors, replace_kit, approve}` (`pb/crates/privatebase/src/recovery/approval.rs#L195-L275`)
  - `encrypted_sqlite::keychain_sharing::{configure_apple_keychain_sharing, AppleKeychainSharing, KeychainSharingRole::{Owner, Reader}}` (`pb/crates/encrypted-sqlite/src/keychain_sharing.rs#L77-L120`)
- **Integrator Acceptance Checks:** `cargo test -p cipharx-ffi -p cipharx-platform` (+ `cargo check -p cipharx-win-plugin`), UniFFI bindgen succeeds cleanly for Swift & Kotlin, `FfiVaultHandle::open_mobile` remains `<25 MiB` RSS for AutoFill extensions while `open_mobile_synced` enables sync/wake, Apple/Android Swift/Kotlin build checks pass, `cipharx-win-plugin` CNG P-256 verification unit tests pass.

### `W10-F` — WASM, Browser Extension, Web Portals & Linux/Windows Packaging
- **Gaps & Showcases:** `G09`, `G10`, `G22` (drop `direct_tunnel.ts` wiring per S2), `G23`, `G28` (`bp-*` across 10 files + Linux metainfo URL).
- **Exact Files Owned:** See `§3`.
- **Exact Private Base SDK Calls (`pb/...`):**
  - `link_core::client::LinkClient::{new, open, refresh, read_chunk, read_entry, rows}` (`pb/crates/link-core/src/client.rs#L70-L251`)
  - `link_core::collect_client::CollectClient::{new, open, submit}` (`pb/crates/link-core/src/collect_client.rs#L59-L319`)
  - `link_web::WebLinkFetch::new` (`pb/crates/link-web/src/lib.rs#L29-L55`)
  - `privatebase_wasm::{init_opfs_pool, BrowserDatabase, BrowserBlobs, BrowserLiveConnection, create_new_account, create_enrolment_invite, join_account_with_invite, sync_browser_with_relay_peer, secrets_lock_exports, share_links, recovery_center::{bootstrap_account, recover_account, create_recovery_request, BrowserRecoveryKit, BrowserPendingApproval}}` (`pb/crates/privatebase-wasm/src/lib.rs#L165-L240`, `live_connection.rs#L1-L80`) — **never** call `connect_virtual_device` on `wasm32` (`E1008`).
- **Integrator Acceptance Checks:** `cargo check -p cipharx-wasm --target wasm32-unknown-unknown` (both default & `--features standalone-sync`), `wasm-pack` builds real `.wasm` into `extension/wasm/` & `web/wasm/`, `extension` & `web` typecheck + unit tests pass, zero `bp-*` DOM/CSS tokens remain, Linux `.deb`/`.rpm`/`AppImage` scripts reference `cx` (zero `bp`).

### `W10-INT` — Integrator (Manifests, Pin Bump, Label Unification, Shared GUI/Registration Glue, Tests, CI & Visual Gate)
- **Gaps & Queue Items Owned:** `W10-PBPIN` (`f7cdcd1a`), `W10-LABELS` (all 27 labels across 11 crates + conformance test), `G24` (all 5 CI workflows + `e2e/web/` + npm lockfiles), `G28` (`Cargo.toml` repo URL + `cipharx-ssh/Cargo.toml`), all workspace/crate `Cargo.toml`/`Cargo.lock`, all `mod.rs`/`lib.rs` registrations, GUI shared hub (`state.rs`, `worker.rs`, `lib.rs`, `desktop_state.rs`, `views/mod.rs`, `desktop/mod.rs`), `PlatformSignalDispatcher`/`notify_platform_signal`, `xtask tokens`/`brand` regen, stale `basepass/platforms/apple/BasePass.*` cleanup, all `crates/*/tests/**`, full build/clippy/test/headless `--tree`/`--snap` gate, and push.

---

## §3 File Ownership Table (Strictly Disjoint)

**Hard Rule:** No two lanes may edit the same file. If a writer lane adds a new `.rs` module, it writes **only** the new `.rs` file and leaves `mod.rs` / `lib.rs` / `Cargo.toml` untouched for `W10-INT`.

| Lane | Exclusive File / Glob Ownership | Explicitly Forbidden (Owned by `W10-INT` or Another Lane) |
| :--- | :--- | :--- |
| **`W10-A`** | • `crates/cipharx-store/src/{vault.rs,schema.rs,items.rs,tags.rs,watch.rs,attachments.rs,sync_control.rs}`<br>• `crates/cipharx-store/src/shared/rbac.rs`<br>• `crates/cipharx-store/src/requests/responder.rs`<br>• `crates/cipharx-watchtower/src/offline/passkeys.rs`<br>• `crates/cipharx-core/src/{project.rs,generator/username.rs,passkey/authenticator.rs}`<br>• `crates/cipharx-import/src/export/{bitwarden.rs,csv.rs}`<br>• `crates/cipharx-ssh/src/keys.rs` | Any `Cargo.toml`, `lib.rs`, `**/mod.rs`, `crates/*/tests/**`, `crates/cipharx-import/src/util.rs`, `crates/cipharx-store/src/{emergency/crypto.rs,travel/purge.rs}` |
| **`W10-B`** | • `tokens/cipharx.tokens.json`<br>• `crates/cipharx-theme/src/{lib.rs,brand.rs,tokens.rs,fonts.rs}`<br>• `crates/cipharx-app/src/{main.rs,config.rs,settings_store.rs}`<br>• `crates/cipharx-app/src/views/{workspace.rs,sidebar.rs,detail.rs,totp_well.rs,generator.rs,attachments.rs,lock_screen.rs,settings.rs,recovery_center.rs,sync_diagnostics.rs}`<br>• `crates/cipharx-app/src/views/components/{avatar.rs,field_card.rs,status_pill.rs,titlebar.rs}`<br>• `crates/cipharx-app/src/desktop/{tray.rs,security.rs,quick_access.rs,ctap_prompt.rs,shortcuts.rs,ipc_server.rs,ssh_agent.rs}` | Any `Cargo.toml`, `crates/cipharx-theme/src/icons.rs`, `crates/cipharx-app/src/{lib.rs,state.rs,worker.rs,desktop_state.rs,views/mod.rs,desktop/mod.rs,views/components/mod.rs}`, `W10-C` views, `crates/*/tests/**`, `xtask/**`, `assets/**` |
| **`W10-C`** | • `crates/cipharx-app/src/views/{shared_vaults.rs,travel_mode.rs,emergency_access.rs,sends.rs,requests.rs,seats.rs,watchtower.rs,passkeys.rs,import_export.rs,audit.rs,responsive.rs}`<br>• `crates/cipharx-app/src/{responsive_state.rs,views_state.rs,w4_views_state.rs,w4_views_worker.rs}`<br>• `crates/cipharx-app/src/bin/cipharx-ios-sim.rs` | Any `Cargo.toml`, `crates/cipharx-app/src/{lib.rs,state.rs,worker.rs,desktop_state.rs,views/mod.rs}`, `W10-B` views, `crates/*/tests/**` |
| **`W10-D`** | • `crates/cipharx-cli/src/{main.rs,bin/cipharx.rs,session.rs,agent.rs,browser.rs}`<br>• `crates/cipharx-cli/src/commands/{vault.rs,items.rs,portability.rs,sends.rs,requests.rs,health.rs,generate.rs,sync.rs,recovery.rs,shared.rs,travel.rs,emergency.rs,ssh.rs,org.rs,passkey.rs}`<br>• `crates/cipharx-mcp/src/{cli.rs,handler.rs,approval.rs,server.rs,tools.rs}`<br>• `crates/cipharx-native-host/src/{bridge.rs,manifest.rs}` | Any `Cargo.toml`, `lib.rs`, `**/mod.rs`, `crates/cipharx-cli/src/clipboard.rs`, `crates/*/tests/**` |
| **`W10-E`** | • `crates/cipharx-ffi/src/{vault.rs,types.rs,callbacks.rs,adapters.rs,config.rs,keychain.rs,sync.rs}`<br>• `crates/cipharx-platform/src/{paths.rs,unlock/controller.rs,unlock/adapters.rs,recovery/center.rs,ipc/server_store.rs}`<br>• `crates/cipharx-win-plugin/src/{main.rs,handler.rs,com_server.rs,webauthn_dll.rs}`<br>• `platforms/apple/{CipharxApp/**,CipharxShared/**,CipharxCredentialProvider/**,Scripts/build-xcframework.sh,project.yml}`<br>• `platforms/android/app/src/main/**` | Any `Cargo.toml`, `lib.rs`, `**/mod.rs`, `crates/*/tests/**`, `platforms/apple/{CipharxTokens/**,BasePass.xcodeproj/**}`, `platforms/android/tokens/**` |
| **`W10-F`** | • `crates/cipharx-wasm/src/{viewer.rs,standalone.rs,tools.rs}`<br>• `extension/{package.json,scripts/**,src/**,manifests/**,safari/**}`<br>• `web/{package.json,scripts/**,send/**,request/**,branded-viewer/**}`<br>• `platforms/linux/{deb/**,rpm/**,appimage/**,native-messaging/**,desktop/**}`<br>• `platforms/windows/**` | Any `Cargo.toml`, `lib.rs`, `**/mod.rs`, `crates/*/tests/**`, `{extension,web}/tokens/**`, `{extension,web,e2e/web}/package-lock.json`, `e2e/**`, `.github/**` |
| **`W10-INT`** | • Workspace & crate manifests: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, `deny.toml`, `crates/*/Cargo.toml`<br>• All registration `lib.rs` & `**/mod.rs` files: `crates/{cipharx-core,cipharx-store,cipharx-watchtower,cipharx-import,cipharx-ssh,cipharx-cli,cipharx-mcp,cipharx-native-host,cipharx-ffi,cipharx-platform,cipharx-win-plugin,cipharx-wasm}/src/lib.rs`, `crates/*/src/**/mod.rs`<br>• GUI hub: `crates/cipharx-app/src/{lib.rs,state.rs,worker.rs,desktop_state.rs,views/mod.rs,desktop/mod.rs,views/components/mod.rs}`<br>• `W10-LABELS` sweep files: `crates/cipharx-crypto/src/{item.rs,recipient.rs}`, `crates/cipharx-ipc/src/{crypto.rs,pairing.rs,session.rs}`, `crates/cipharx-agent/src/disclosure.rs`, `crates/cipharx-cli/src/clipboard.rs`, `crates/cipharx-import/src/util.rs`, `crates/cipharx-store/src/{emergency/crypto.rs,travel/purge.rs}` (+ post-merge label sweep on any merged files)<br>• All tests & E2E: `crates/*/tests/**`, `e2e/**`<br>• All CI & JS lockfiles: `.github/workflows/**`, `{extension,web,e2e/web}/package-lock.json`<br>• Generated token/brand outputs (via `xtask`): `crates/cipharx-theme/src/icons.rs`, `{extension,web}/tokens/cipharx.css`, `platforms/apple/CipharxTokens/**`, `platforms/android/tokens/**`<br>• Stale pre-rename Apple cleanup: `basepass/platforms/apple/BasePass.*` | Never rewrite writer-lane business logic unless fixing a cross-lane seam mismatch or `f7cdcd1a` pin break |

---

## §4 Frozen Cross-Lane Seams (Exact Rust Signatures)

All 6 writer lanes code strictly against these signatures. Do **not** alter names, field types, or visibility without coordinating through `W10-INT`.

### §4.1 Seam `W10-S1` — `cipharx-core` Additions (`W10-A` → `W10-B`, `W10-C`, `W10-D`, `W10-E`)

```rust
// crates/cipharx-core/src/project.rs (G01 / G28)
// REMOVED: DEFAULT_PRIVATEBASE_AUTH_ISSUER, DEFAULT_PRIVATEBASE_JWKS_URL,
//          ENV_PRIVATEBASE_AUTH_ISSUER, ENV_PRIVATEBASE_JWKS_URL.
// KEPT:    DEFAULT_PRIVATEBASE_APP_ID, DEFAULT_PRIVATEBASE_APP_ID_BYTES,
//          DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY, DEFAULT_PRIVATEBASE_REGION,
//          DEFAULT_PRIVATEBASE_ENVIRONMENT, DEFAULT_LINK_HOST,
//          DEFAULT_LINK_ORIGIN, DEFAULT_LINK_BASE_URL, ENV_LINK_HOST,
//          ENV_PRIVATEBASE_APP_ID, ENV_PRIVATEBASE_PUBLISHABLE_KEY,
//          ENV_PRIVATEBASE_REGION, ENV_PRIVATEBASE_ENVIRONMENT.
pub const ENV_PRIVATEBASE_RELAY_URL: &str = "CIPHARX_PRIVATEBASE_RELAY_URL";
pub const ENV_PRIVATEBASE_VD_ADDR: &str = "CIPHARX_PRIVATEBASE_VD_ADDR";

// crates/cipharx-core/src/item/common.rs (G12 — additive non-secret metadata flags)
pub struct ItemMetadata {
    // ... all existing fields preserved verbatim ...
    #[serde(default)]
    pub has_totp: bool,
    #[serde(default)]
    pub has_passkey: bool,
}

// crates/cipharx-core/src/generator/username.rs (G26; registered by W10-INT in generator/mod.rs)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum UsernameStrategy {
    RandomWord { include_number: bool, capitalize: bool },
    PlusAlias { base_email: String, tag_words: usize },
    CatchAllDomain { domain: String, prefix_words: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsernameConfig {
    pub strategy: UsernameStrategy,
}

pub fn generate_username(config: &UsernameConfig) -> Result<String, GeneratorError>;
```

### §4.2 Seam `W10-S2` — `cipharx-store` Sync, Linking, LAN Pairing, Blobs, Sharing & Requests (`W10-A` → `W10-B`, `W10-C`, `W10-D`, `W10-E`, `W10-INT`)

```rust
// crates/cipharx-store/src/vault.rs (G01 — remove auth_issuer/jwks_url from PrivateBaseProjectConfig)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateBaseProjectConfig {
    pub app_id: String,
    pub publishable_key: String,
    pub region: String,
    pub environment: String,
    #[serde(default = "default_link_host_string")]
    pub link_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_device: Option<String>,
}

impl PrivateBaseProjectConfig {
    /// Apply relay_endpoint, virtual_device, lan_discovery, and relay_presence_discovery
    /// onto `privatebase::Options` (`QuickstartOptions`).
    #[must_use]
    pub fn apply_to_privatebase_options(&self, mut opts: privatebase::Options) -> privatebase::Options;
}

// crates/cipharx-store/src/sync_control.rs (G01 + P0/P1 Showcases; registered by W10-INT)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncBadgeState {
    Synced,
    Syncing,
    Offline,
    Parked { parked_count: u64 },
    Paused,
    Attention,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSyncSummary {
    pub badge: SyncBadgeState,
    pub label: String,
    pub is_sync_running: bool,
    pub fully_synced: bool,
    pub connected_peers: usize,
    pub pending_changes: u64,
    pub parked_updates: u64,
    pub local_peer_addr: Option<String>,
    pub virtual_device_endpoint: Option<String>,
    pub relay_balance_used_bytes: Option<u64>,
    pub relay_balance_limit_bytes: Option<u64>,
    pub is_stuck: bool,
    pub blocking_conditions: Vec<String>,
}

impl CipharxVault {
    pub async fn join_with_invite(
        path: impl AsRef<Path>,
        invite_token: &str,
        options: VaultOpenOptions,
    ) -> Result<Self, StoreError>;
    pub fn create_device_invite(&self) -> Result<SecretString, StoreError>;
    pub fn sync_summary(&self) -> Result<VaultSyncSummary, StoreError>;
    pub fn inspect_sync_report(&self) -> Result<privatebase::SyncInspectorReport, StoreError>;
    pub async fn start_sync(&self) -> Result<(), StoreError>;
    pub async fn stop_sync(&self) -> Result<(), StoreError>;
    pub async fn sync_now_virtual_device(&self) -> Result<VaultSyncSummary, StoreError>;
    pub fn park_status(&self) -> privatebase::ParkStatusSnapshot;
    pub fn create_lan_pairing_offer(
        &self,
        purpose: privatebase::LanPairingPurpose,
    ) -> Result<privatebase::LanPairingOffer, StoreError>;
    pub fn pending_lan_pairings(&self) -> Result<Vec<privatebase::PendingPairingConfirmation>, StoreError>;
    pub fn confirm_lan_pairing(&self, nonce: [u8; 16], approve: bool) -> Result<(), StoreError>;
    pub async fn accept_lan_pairing_enrol(
        payload: &str,
        timeout_ms: Option<u64>,
    ) -> Result<privatebase::LanPairingAcceptResult, StoreError>;
    pub fn known_peers(&self) -> Result<Vec<privatebase::KnownPeerRecord>, StoreError>;
    pub fn diagnose_store_error(err: &privatebase::SyncEngineError) -> privatebase::ActionableError;
}

// crates/cipharx-store/src/attachments.rs (P1 Blobs Showcase)
impl CipharxVault {
    pub fn attachment_blob_status(&self, key_ref: &str) -> Result<privatebase::BlobStatus, StoreError>;
    pub fn database_blob_status(&self) -> Result<privatebase::DatabaseBlobStatus, StoreError>;
    pub fn set_attachment_pinned(&self, key_ref: &str, pinned: bool) -> Result<(), StoreError>;
    pub fn is_attachment_pinned(&self, key_ref: &str) -> Result<bool, StoreError>;
    pub fn start_blob_event_bridge(&self) -> Result<privatebase::BlobSubscription, StoreError>;
}

// crates/cipharx-store/src/tags.rs (G13)
impl CipharxVault {
    pub fn delete_tag(&self, tag_id: uuid::Uuid) -> Result<(), StoreError>;
}

// crates/cipharx-store/src/items.rs (G12 — lightweight favorite toggle without full decrypt/cache)
impl CipharxVault {
    pub fn set_item_favorite(&self, id: ItemId, favorite: bool, now_ms: u64) -> Result<(), StoreError>;
}

// crates/cipharx-store/src/shared/rbac.rs (G05 + P1 Sharing Showcase; forwarded on SharedVaultManager by W10-INT)
pub async fn create_shared_vault_with_id(
    vault: &CipharxVault,
    options: privatebase::shares::ShareOptions,
) -> Result<(String, SecretString), StoreError>;
pub async fn leave_shared_vault(vault: &CipharxVault, share_id: &str) -> Result<(), StoreError>;
pub fn list_pending_share_offers(vault: &CipharxVault) -> Result<Vec<privatebase::shares::PendingShareOffer>, StoreError>;
pub fn list_rejected_writes(vault: &CipharxVault, share_id: &str) -> Result<Vec<privatebase::roles::RejectedWrite>, StoreError>;
pub async fn rotate_shares_after_device_removal(vault: &CipharxVault) -> Result<Vec<String>, StoreError>;

// crates/cipharx-store/src/requests/responder.rs (P1 Request Responder Showcase)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenedRequestPrompt {
    pub title: String,
    pub message: Option<String>,
    pub requester_label: Option<String>,
    pub fields: Vec<crate::requests::RequestFieldSpec>,
}
pub async fn inspect_external_request_link(
    vault: &CipharxVault,
    url: &str,
    password: Option<&SecretString>,
) -> Result<OpenedRequestPrompt, StoreError>;
pub async fn submit_external_request_link(
    vault: &CipharxVault,
    url: &str,
    password: Option<&SecretString>,
    answers: Vec<(String, String)>,
) -> Result<privatebase::RequestSubmitReceipt, StoreError>;
pub fn delete_request_submission_record(vault: &CipharxVault, submission_id: &str) -> Result<(), StoreError>;
```

### §4.3 Seam `W10-S3` — `cipharx-watchtower`, `cipharx-import` & `cipharx-ssh` (`W10-A` → `W10-C`, `W10-D`, `W10-INT`)

```rust
// crates/cipharx-watchtower/src/offline/passkeys.rs (G21; wired into WatchtowerIssueKind by W10-INT)
// Added variant on WatchtowerIssueKind:
//   PasskeyAvailable { domain: String, docs_url: Option<String> }
// Added field on WatchtowerSummary:
//   pub passkey_available_count: usize
pub fn collect_passkey_domains(items: &[VaultItem]) -> std::collections::HashSet<String>;
pub fn check_passkey_adoption(
    item: &VaultItem,
    login: &cipharx_core::item::LoginItem,
    passkey_domains: &std::collections::HashSet<String>,
) -> Option<WatchtowerFinding>;

// crates/cipharx-import/src/export/{bitwarden.rs,csv.rs} (G26; added variants on ExportFormat by W10-INT:
//   ExportFormat::BitwardenJson, ExportFormat::BitwardenCsv, ExportFormat::GenericCsv)
pub fn export_bitwarden_json(
    items: &[VaultItem],
    folders: &[cipharx_core::item::Folder],
) -> Result<cipharx_crypto::SecretBytes, ImportError>;
pub fn export_bitwarden_csv(
    items: &[VaultItem],
    folders: &[cipharx_core::item::Folder],
) -> Result<cipharx_crypto::SecretBytes, ImportError>;
pub fn export_generic_csv(items: &[VaultItem]) -> Result<cipharx_crypto::SecretBytes, ImportError>;

// crates/cipharx-ssh/src/keys.rs (G26)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKeygenAlgorithm { Ed25519, EcdsaP256 }
pub fn generate_ssh_keypair(
    algorithm: SshKeygenAlgorithm,
    comment: Option<&str>,
) -> Result<cipharx_core::item::SshKeyItem, SshError>;
```

### §4.4 Seam `W10-S4` — `cipharx-theme` & Shared Rune UI Components (`W10-B` → `W10-C`, `W10-INT`)

```rust
// crates/cipharx-theme/src/lib.rs (G25)
// metrics::AVATAR_SM updated to 30.0 (matching mockup 30x30 .fav tiles)
// typography::TOTP_HERO tracking updated to 1.44 (0.06em at 24pt)
// Additions on CipharxExt:
pub struct CipharxExt {
    // ... all existing fields preserved verbatim ...
    pub is_dark: bool,
    pub ui_tabular: rune::TextStyle,       // Inter 400, 12/16, 'tnum' 1
    pub avatar_palette: [rune::Color; 8],  // 8 curated WCAG-AA tokens from cipharx.tokens.json
    pub avatar_fg: rune::Color,            // Crisp Bone/White ink over avatar_palette
}

// crates/cipharx-app/src/views/components/field_card.rs (G25)
pub fn micro_action_btn<S: 'static>(
    key: impl Into<String>,
    label: &str,
    a11y_label: impl Into<String>,
    k: &Kit,
    on_press: impl Fn(&mut S, &mut rune::Tx) + 'static,
) -> rune::El;
pub fn strength_bar(score: cipharx_core::strength::StrengthScore, k: &Kit) -> rune::El;

// crates/cipharx-app/src/views/components/titlebar.rs (G25)
pub fn ambient_glow(size: f32, ext: &CipharxExt) -> rune::El;
```

### §4.5 Seam `W10-S5` — `cipharx-app` Shared State, Navigation & Worker Commands/Events (`W10-INT` owns definitions; `W10-B` & `W10-C` code strictly against these)

```rust
// crates/cipharx-app/src/state.rs (additions owned by W10-INT)
// NavSection additions:
pub enum NavSection {
    // ... existing 17 variants preserved verbatim ...
    TravelMode,
    EmergencyAccess,
}

// SettingsSection additions:
pub enum SettingsSection {
    Appearance,
    Security,
    SyncAndDevices, // NEW: Device linking, LAN pairing, Sync Diagnostics, Relay Balance
    ImportExport,
    About,
}

// Persisted desktop settings (crates/cipharx-app/src/settings_store.rs — owned by W10-B)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedAppSettings {
    pub theme: ThemePreference,
    pub auto_lock_enabled: bool,
    pub auto_lock_idle_secs: u64,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub exclude_from_capture: bool,
    pub clipboard_clear_secs: u64,
    pub hibp_opt_in: bool,
    pub quick_access_accelerator: String,
    pub lock_accelerator: String,
    pub relay_endpoint: Option<String>,
    pub virtual_device_endpoint: Option<String>,
}
pub fn load_persisted_settings(path: &std::path::Path) -> PersistedAppSettings;
pub fn save_persisted_settings(path: &std::path::Path, settings: &PersistedAppSettings) -> Result<(), String>;

// LockedState additions (G03 / G14 / P1 Park):
//   pub is_first_run: bool,
//   pub confirm_password_edit: TextEdit,      // secure()
//   pub parked_updates_count: u64,            // from pb.park_status()
//   pub backup_restore_path: Option<PathBuf>,
//   pub qr_approval_request_uri: Option<String>,
//   pub qr_approval_sas_words: Option<[String; 4]>,
//   pub worker_startup_error: Option<String>, // NEVER fall back to demo_vault_state when real launch fails

// DetailDraft additions (G02 — full 7-item-type editor):
//   pub item_type: ItemType,
//   pub folder_id: Option<FolderId>,
//   pub tags_edit: TextEdit,                  // comma-separated tags
//   pub totp_secret_edit: TextEdit,           // secure()
//   pub extra_uris: Vec<(TextEdit, MatchMode)>,
//   pub custom_fields: Vec<(TextEdit, TextEdit, bool)>, // (name, value, is_hidden)
//   // Card fields:
//   pub cardholder_edit: TextEdit,
//   pub card_brand_edit: TextEdit,
//   pub card_number_edit: TextEdit,           // secure()
//   pub card_exp_month_edit: TextEdit,
//   pub card_exp_year_edit: TextEdit,
//   pub card_cvv_edit: TextEdit,              // secure()
//   pub card_pin_edit: TextEdit,              // secure()
//   pub card_billing_edit: TextEdit,
//   // Identity fields:
//   pub id_title_edit: TextEdit,
//   pub id_first_edit: TextEdit,
//   pub id_middle_edit: TextEdit,
//   pub id_last_edit: TextEdit,
//   pub id_company_edit: TextEdit,
//   pub id_email_edit: TextEdit,
//   pub id_phone_edit: TextEdit,
//   pub id_address1_edit: TextEdit,
//   pub id_city_edit: TextEdit,
//   pub id_state_edit: TextEdit,
//   pub id_postal_edit: TextEdit,
//   pub id_country_edit: TextEdit,
//   pub id_ssn_edit: TextEdit,                // secure()
//   pub id_passport_edit: TextEdit,           // secure()
//   pub id_license_edit: TextEdit,            // secure()
//   pub id_birth_date_edit: TextEdit,
//   // SSH Key fields:
//   pub ssh_private_key_edit: TextEdit,       // secure()
//   pub ssh_public_key_edit: TextEdit,
//   pub ssh_fingerprint_edit: TextEdit,
//   pub ssh_passphrase_edit: TextEdit,        // secure()
//   pub ssh_comment_edit: TextEdit,
//   // API Credential extra fields:
//   pub api_service_edit: TextEdit,
//   pub api_secondary_secret_edit: TextEdit,  // secure()
//   pub api_scopes_edit: TextEdit,            // comma-separated scopes
//   // Passkey read/edit metadata:
//   pub passkey_rp_id: Option<String>,
//   pub passkey_user_name: Option<String>,

// ZeroizingVaultState additions (G01 / G13 / G14 / G15):
//   pub sync_summary: Option<cipharx_store::VaultSyncSummary>,
//   pub sync_inspector_text: Option<String>,
//   pub pending_device_invite: Option<SecretString>,
//   pub lan_pairing_offer: Option<privatebase::LanPairingOffer>,
//   pub pending_lan_confirmations: Vec<privatebase::PendingPairingConfirmation>,
//   pub known_peers: Vec<privatebase::KnownPeerRecord>,
//   pub recovery_status: Option<privatebase::RecoveryStatus>,
//   pub recovery_devices: Vec<privatebase::RecoveryDevice>,
//   pub recovery_factors: Vec<privatebase::RecoveryFactorInfo>,
//   pub key_gates: Vec<privatebase::KeyGateSummary>,
//   pub password_history: Vec<cipharx_store::PasswordHistorySnapshot>,
//   pub paired_ipc_clients: Vec<(uuid::Uuid, String)>,
//   pub create_item_picker_open: bool,

// crates/cipharx-app/src/worker.rs — WorkerCommand additions (owned by W10-INT):
pub enum WorkerCommand {
    // ... existing variants preserved verbatim ...
    SetItemFavorite { item_id: ItemId, favorite: bool },
    CopyPrimarySecret { item_id: ItemId },
    EmptyTrash,
    LoadPasswordHistory { item_id: ItemId },
    RestorePasswordHistory { item_id: ItemId, version_index: usize },
    CreateFolder { name: String },
    RenameFolder { folder_id: FolderId, name: String },
    DeleteFolder { folder_id: FolderId },
    CreateTag { name: String },
    DeleteTag { tag_id: uuid::Uuid },
    DownloadAttachment { item_id: ItemId, attachment_id: cipharx_core::ids::AttachmentId, dest_path: PathBuf },
    SetAttachmentPinned { key_ref: String, pinned: bool },
    // Sync, Device Linking & LAN Pairing (G01 + P0):
    RefreshSyncStatus,
    InspectSync,
    SetSyncRunning { running: bool },
    SyncNowVirtualDevice,
    CreateDeviceInvite,
    JoinVaultWithInvite { path: PathBuf, invite_token: SecretString },
    CreateLanPairingOffer,
    ConfirmLanPairing { nonce: [u8; 16], approve: bool },
    // Security & Unlock Enrollment (G03 / G11):
    ApplyLockConfig { idle_secs: u64, enabled: bool, lock_on_sleep: bool, lock_on_screen_lock: bool },
    NotifyPlatformLockSignal { signal: privatebase::PlatformLockSignal },
    TouchActivity,
    ChangeMasterPassword { current: SecretString, next: SecretString },
    EnrollBiometric { current_password: SecretString },
    RemoveBiometric,
    EnrollPasskeyPrf { rp_id: String, current_password: Option<SecretString> },
    RemoveKeyGate { gate_id: String },
    RunPasskeySelfTest { rp_id: String, credential_id: Vec<u8> },
    // Recovery Center & Backup Restore (G14 + P0):
    RefreshRecoveryCenter,
    ReplaceRecoveryKit { current_kit_words: SecretString },
    ExportRecoveryBackup { dest_path: PathBuf },
    RestoreFromBackupFile { backup_path: PathBuf, kit_words: SecretString },
    RemoveRecoveryDevice { device_id_hex: String, authorizing_kit: Option<SecretString> },
    ObjectToDeviceRemoval { request_id_hex: String },
    StartQrRecoveryRequest,
    ApproveQrRecoveryRequest { request_code: String },
    ConfirmQrRecoveryApproval { approve: bool },
    // Paired IPC Clients & Account Erasure (G15 / P2):
    RevokeIpcClient { client_id: uuid::Uuid },
    FetchServerMetadataReport,
    EraseCloudAccount { dry_run: bool },
}

// crates/cipharx-app/src/worker.rs — WorkerEvent additions (owned by W10-INT):
pub enum WorkerEvent {
    // ... existing variants preserved verbatim ...
    PrimarySecretCopied { label: String, value: SecretString },
    PasswordHistoryLoaded { item_id: ItemId, snapshots: Vec<cipharx_store::PasswordHistorySnapshot> },
    AttachmentDownloaded { file_name: String, dest_path: PathBuf },
    SyncStatusUpdated(Box<cipharx_store::VaultSyncSummary>),
    SyncInspectorLoaded { report_text: String },
    DeviceInviteCreated { invite_token: SecretString },
    LanPairingOfferCreated(Box<privatebase::LanPairingOffer>),
    LanPairingConfirmationsUpdated(Vec<privatebase::PendingPairingConfirmation>),
    ParkStatusUpdated { parked_updates: u64 },
    RecoveryCenterUpdated {
        status: Box<privatebase::RecoveryStatus>,
        devices: Vec<privatebase::RecoveryDevice>,
        factors: Vec<privatebase::RecoveryFactorInfo>,
        key_gates: Vec<privatebase::KeyGateSummary>,
    },
    QrApprovalChallenge { request_code: String, sas_words: [String; 4] },
    QrRecoveryCompleted { device_id_hex: String },
    AgentProposalArrived { proposal_id: String, seat_label: String },
    PairedIpcClientsUpdated(Vec<(uuid::Uuid, String)>),
    ServerMetadataReportLoaded { summary: String },
    AccountErasureOutcome { dry_run: bool, summary: String, receipt_json: Option<String> },
}

// View entry points owned by W10-B (called by W10-B workspace / W10-C responsive):
//   views/recovery_center.rs: pub fn panel_view(state: &AppState, unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;
//   views/sync_diagnostics.rs: pub fn panel_view(state: &AppState, unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;

// View entry points owned by W10-C (called by W10-B workspace & W10-INT views/mod.rs):
//   views/travel_mode.rs:      pub fn main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;
//                              pub fn compact_main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;
//   views/emergency_access.rs: pub fn main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;
//                              pub fn compact_main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &CipharxExt, layer: &mut Vec<El>) -> El;

// W4ViewsCommand / W4ViewsEvent additions (owned by W10-C in w4_views_state.rs):
//   W4ViewsCommand::{
//       CreateSharedVault { name: String, role: VaultRole },
//       AcceptSharedVaultInvite { invite_uri: SecretString, local_name: String },
//       LoadSharedMembers { share_id: String },
//       ChangeSharedMemberRole { share_id: String, member_id_hex: String, role: VaultRole },
//       EvictSharedMember { share_id: String, member_id_hex: String },
//       LeaveSharedVault { share_id: String },
//       SaveComplianceEvidence { share_id: String, dest_path: PathBuf },
//       DeletePasskey { item_id: ItemId, credential_id_hex: String },
//       RefreshTravelMode,
//       SetVaultTravelSafe { vault_id: VaultId, vault_name: String, safe: bool },
//       ToggleTravelMode { enable: bool },
//       RefreshEmergencyAccess,
//       InviteEmergencyGuardian { guardian_id: String, label: String, level: EmergencyAccessLevel, wait_secs: u64 },
//       RevokeEmergencyGrant { grant_id: uuid::Uuid },
//       RespondRequestLink { url: String, password: Option<SecretString>, answers: Vec<(String, String)> },
//       DownloadRequestFile { submission_id: uuid::Uuid, field_name: String, dest_path: PathBuf },
//       DeleteRequestSubmission { submission_id: String },
//   }
```

### §4.6 Seam `W10-S6` — `cipharx-platform` Additions (`W10-E` → `W10-B`, `W10-D`, `W10-INT`)

```rust
// crates/cipharx-platform/src/unlock/controller.rs (G03)
impl UnlockController {
    pub fn change_master_password(
        pb: &PrivateBase,
        current_password: &SecretString,
        new_password: &SecretString,
        profile: KdfTargetProfile,
    ) -> Result<(), UnlockError>;
    pub fn remove_biometric(
        pb: &PrivateBase,
        provider: &dyn privatebase::BiometricProvider,
    ) -> Result<(), UnlockError>;
}

// crates/cipharx-platform/src/recovery/center.rs (G14; registered by W10-INT in recovery/mod.rs)
pub fn recovery_status(pb: &PrivateBase) -> Result<privatebase::RecoveryStatus, UnlockError>;
pub fn list_recovery_devices(pb: &PrivateBase) -> Result<Vec<privatebase::RecoveryDevice>, UnlockError>;
pub fn list_recovery_factors(pb: &PrivateBase) -> Result<Vec<privatebase::RecoveryFactorInfo>, UnlockError>;
pub fn replace_recovery_kit(
    pb: &PrivateBase,
    current_kit_words: &SecretString,
) -> Result<(privatebase::RecoveryKit, crate::recovery::RecoveryKitArtifact), UnlockError>;
pub fn export_recovery_backup(
    pb: &PrivateBase,
    dest_path: &std::path::Path,
) -> Result<privatebase::BackupExportReport, UnlockError>;

// crates/cipharx-platform/src/paths.rs (G20 mobile cfg fix; called from cipharx-platform/src/lib.rs by W10-INT)
pub fn resolve_default_vault_path(explicit_container: Option<&std::path::Path>) -> Result<std::path::PathBuf, String>;
// On iOS/Android: explicit_container is REQUIRED (never falls back to relative "personal.db").
```

### §4.7 Seam `W10-S7` — `cipharx-ffi` UniFFI Exports (`W10-E` → Apple Swift & Android Kotlin)

```rust
// crates/cipharx-ffi/src/config.rs (G06 — export resolve_client_config; remove auth_issuer/jwks_url)
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiClientConfig {
    pub app_id: String,
    pub publishable_key: String,
    pub region: String,
    pub environment: String,
    pub link_host: String,
    pub link_base_url: String,
    pub relay_endpoint: Option<String>,
    pub virtual_device: Option<String>,
}
#[uniffi::export]
pub fn resolve_client_config() -> FfiClientConfig;

// crates/cipharx-ffi/src/adapters.rs + callbacks.rs (G06 — reuse ffi-bindings!)
// MUST use `ffi_bindings::recovery_platform::{FfiPlatformKeyStore, FfiPlatformKeyKind, FfiPlatformKeyAvailability}`
// and `ffi_bindings::host_adapters::{biometric_provider_from_foreign, passkey_authenticator_from_foreign, platform_key_store_from_foreign}`.
// Zero hand-rolled `ForeignPlatformKeyStore` with ephemeral BTreeSet or hardcoded `os_backup_eligible() -> false`.
// Foreign Swift/Kotlin stores MUST implement `list_labels()` and `os_backup_eligible()` over real iCloud Keychain / Android Block Store.

// crates/cipharx-ffi/src/types.rs (G06 — additive UniFFI records)
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiItemSummary {
    pub item_id: String,
    pub vault_id: String,
    pub item_type: String, // "login" | "secure_note" | "card" | "identity" | "ssh_key" | "api_credential" | "passkey"
    pub title: String,
    pub subtitle: Option<String>,
    pub primary_domain: Option<String>,
    pub favorite: bool,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub trashed: bool,
    pub updated_at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, uniffi::Record)] // Custom Debug redacting secrets
pub struct FfiItemDraft {
    pub item_id: Option<String>,
    pub item_type: String,
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_uri: Option<String>,
    pub uris: Vec<String>,
    pub notes: Option<String>,
    pub favorite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncStatus {
    pub is_sync_running: bool,
    pub fully_synced: bool,
    pub connected_peers: u32,
    pub pending_changes: u64,
    pub parked_updates: u64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncWindowReport {
    pub completed: bool,
    pub records_received: u64,
    pub records_sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiWakeConfig {
    pub enabled: bool,
    pub apns_token_hex: Option<String>,
    pub apns_sandbox: bool,
    pub fcm_token: Option<String>,
}

// crates/cipharx-ffi/src/vault.rs + sync.rs (G06 + P0/P1 Mobile Showcases)
// Keep `FfiVaultHandle::open_mobile(db_path, vault_name)` lean (<25 MiB RSS, network_enabled = false) for AutoFill extensions.
// Add sync-capable main-app constructor + CRUD + sync/wake/park exports:
#[uniffi::export(async_runtime = "tokio")]
impl FfiVaultHandle {
    #[uniffi::constructor]
    pub async fn open_mobile_synced(
        db_path: String,
        vault_name: String,
        relay_endpoint: Option<String>,
        virtual_device: Option<String>,
        enable_wake: bool,
    ) -> Result<Arc<Self>, FfiError>;
    #[uniffi::constructor]
    pub async fn join_mobile(
        db_path: String,
        vault_name: String,
        invite_token: String,
        relay_endpoint: Option<String>,
        virtual_device: Option<String>,
    ) -> Result<Arc<Self>, FfiError>;
    pub async fn list_items(&self, include_trashed: bool) -> Result<Vec<FfiItemSummary>, FfiError>;
    pub async fn search_items(&self, query: String) -> Result<Vec<FfiItemSummary>, FfiError>;
    pub async fn get_item_draft(&self, item_id: String) -> Result<FfiItemDraft, FfiError>;
    pub async fn put_item_draft(&self, draft: FfiItemDraft) -> Result<FfiItemSummary, FfiError>;
    pub async fn delete_item(&self, item_id: String, permanent: bool) -> Result<(), FfiError>;
    pub fn generate_password_mobile(&self, length: u32, symbols: bool, digits: bool) -> Result<String, FfiError>;
    pub fn create_device_invite(&self) -> Result<String, FfiError>;
    pub fn sync_status(&self) -> Result<FfiSyncStatus, FfiError>;
    pub async fn start_sync(&self) -> Result<(), FfiError>;
    pub async fn stop_sync(&self) -> Result<(), FfiError>;
    pub async fn sync_for_at_most_ms(&self, max_duration_ms: u64) -> Result<FfiSyncWindowReport, FfiError>;
    pub fn configure_push_wake(&self, cfg: FfiWakeConfig) -> Result<(), FfiError>;
    pub async fn handle_push_wake_json(&self, notification_json: String) -> Result<bool, FfiError>;
    pub fn park_status_count(&self) -> Result<u64, FfiError>;
    pub fn change_master_password_mobile(&self, current: String, next: String) -> Result<(), FfiError>;
    pub fn remove_biometric_mobile(&self, provider: Box<dyn FfiBiometricProvider>) -> Result<(), FfiError>;
}
```

### §4.8 Seam `W10-S8` — CLI `cx` Subcommands (`W10-D` + `W10-INT`)

Top-level `Command` variants added to `crates/cipharx-cli/src/lib.rs` (registered by `W10-INT`, implemented by `W10-D`; **NO `Auth` variant**):
- `Delete(commands::items::DeleteArgs)` (soft-trash by default; `--permanent` purges)
- `Trash(commands::items::TrashArgs)` (`list`, `restore <id>`, `purge <id>`, `empty`)
- `Generate(commands::generate::GenerateArgs)` (`password` / `passphrase` / `pin` / `username`, full flags)
- `Sync(commands::sync::SyncArgs)` (`status`, `inspect`, `now`, `invite`, `join <token>`, `lan-offer`, `lan-join <payload>`, `peers`)
- `Recovery(commands::recovery::RecoveryArgs)` (`status`, `kit`, `confirm`, `replace`, `devices`, `remove-device`, `object-removal`, `export-backup`, `restore-backup`)
- `Shared(commands::shared::SharedArgs)` (`list`, `create`, `accept`, `invite`, `members`, `set-role`, `evict`, `leave`, `evidence`)
- `Travel(commands::travel::TravelArgs)` (`status`, `enable`, `disable`, `mark-safe`)
- `Emergency(commands::emergency::EmergencyArgs)` (`list`, `invite`, `revoke`)
- `Ssh(commands::ssh::SshArgs)` (`agent`, `status`, `keygen`, `allowed-signers`, `git-config`)
- `Folders(commands::org::FoldersArgs)` (`list`, `create`, `rename`, `delete`)
- `Tags(commands::org::TagsArgs)` (`list`, `create`, `delete`)
- `Attachments(commands::org::AttachmentsArgs)` (`list`, `upload`, `download`, `delete`, `pin`)
- `History(commands::org::HistoryArgs)` (`list <item>`, `restore <item> <version>`)
- `Passkey(commands::passkey::PasskeyArgs)` (`list`, `delete`)
- `Seats` subcommand addition (`crates/cipharx-cli/src/agent.rs`): `cx seats pair-mcp [--seat-dir <dir>]`
- `cipharx-mcp` (`crates/cipharx-mcp/src/cli.rs`): `#[command(name = "cipharx-mcp")]`, `--pair-ipc`, canonical pairing path via `cipharx_platform::ipc::default_client_credentials_path(MCP_PAIRING_FILENAME)`
- `Sends` & `Requests` additions: `--password-stdin` (`LinkPassword::Custom`), plus `cx requests respond <url>` (`open_request_link`)
- `Export` additions: `--format bitwarden-json | bitwarden-csv | generic-csv`

### §4.9 Seam `W10-S9` — `cipharx-wasm` Exports (`W10-F`)

```rust
// crates/cipharx-wasm/src/viewer.rs (G09 — built on link_core::LinkClient<WebLinkFetch> & CollectClient<WebLinkFetch>)
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn open_send_link_json(url: String, password: Option<String>, same_origin_lan: bool) -> Result<String, String>;
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn download_send_entry_bytes(url: String, password: Option<String>, entry_path: String, same_origin_lan: bool) -> Result<Vec<u8>, String>;
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn open_request_link_json(url: String, password: Option<String>, same_origin_lan: bool) -> Result<String, String>;
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub async fn submit_request_link_json(url: String, password: Option<String>, answers_json: String, same_origin_lan: bool) -> Result<String, String>;

// crates/cipharx-wasm/src/standalone.rs (G22 — behind feature = "standalone-sync")
// Re-exports privatebase_wasm::{init_opfs_pool, BrowserDatabase, BrowserBlobs, BrowserLiveConnection,
// create_new_account, create_enrolment_invite, join_account_with_invite, sync_browser_with_relay_peer,
// recovery_center::*, secrets_lock_exports::*} plus CiphArx schema DDL + item seal/open helpers.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_schema_ddl_json() -> String;
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_seal_item_json(vault_item_key_hex: &str, item_json: &str) -> Result<String, String>;
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_open_item_json(vault_item_key_hex: &str, wrapped_row_json: &str) -> Result<String, String>;
```

---

## §5 Per-Lane Briefs

### §5.A Brief for `W10-A` (Store, Watchtower, Core, Import/Export & SSH Engine)

**Mission:** Wire all remaining Private Base store/sync/pairing/blob/sharing/request capabilities, fix non-secret metadata indexing (`G12`), add `delete_tag` (`G13`), add passkey-aware Watchtower analysis (`G21`), add Bitwarden/CSV exports + username generator + SSH keygen (`G26`), and remove unused hosted-auth constants (`G28`).

**Do NOT run `cargo` or edit `Cargo.toml`, `lib.rs`, `**/mod.rs`, or `tests/**`.**

1. **`G01` & `G28` (`crates/cipharx-core/src/project.rs`, `crates/cipharx-store/src/vault.rs`, NEW `crates/cipharx-store/src/sync_control.rs`):**
   - Delete `DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_JWKS_URL`, `ENV_PRIVATEBASE_AUTH_ISSUER`, `ENV_PRIVATEBASE_JWKS_URL` from `project.rs` and `auth_issuer`/`jwks_url` fields from `PrivateBaseProjectConfig` in `vault.rs`. Add `ENV_PRIVATEBASE_RELAY_URL`, `ENV_PRIVATEBASE_VD_ADDR` and optional `relay_endpoint`, `virtual_device` fields on `PrivateBaseProjectConfig`.
   - Implement `PrivateBaseProjectConfig::apply_to_privatebase_options` forwarding `relay`, `virtual_device`, `lan_discovery`, and `relay_presence_discovery` onto `privatebase::Options` (`pb/crates/sync-engine/src/quickstart.rs#L233-L260`).
   - Implement `sync_control.rs` per `§4.2` calling `PrivateBase::{join_with, invite, status, inspect_sync, is_sync_running, start_sync, stop_sync, flush_virtual_device, catch_up_from_virtual_device, relay_balance, park_status, local_peer_addr, virtual_device_endpoint, create_pairing_payload, pending_pairing_requests, confirm_pairing, accept_pairing_enrol, known_peers}` and `privatebase::diagnose_error`. Map `SyncStatusSnapshot` + `ParkStatusSnapshot` + `is_sync_running()` honestly to `SyncBadgeState` (`Synced`, `Syncing`, `Offline`, `Parked`, `Paused`, `Attention`).
2. **`G12` (`crates/cipharx-store/src/{schema.rs, items.rs}`):**
   - Add non-secret `has_totp INTEGER NOT NULL DEFAULT 0` column to `vault_items` in `SCHEMA_DDL` (no migration code per Owner Rule 3; fresh DBs only).
   - In `items::put_item`, set `has_totp = 1` iff a `Login` item has `totp.is_some()`.
   - In `items::load_all_metadata`, read `has_totp` and `LEFT JOIN` / `EXISTS` non-secret `item_passkeys.item_id` (plus `item_type == Passkey`) to populate `ItemMetadata::{has_totp, has_passkey}` without touching any secret column.
   - Add `CipharxVault::set_item_favorite(&self, id: ItemId, favorite: bool, now_ms: u64)` updating `vault_items.favorite` + `updated_at_ms` directly and emitting `emit_items_changed()`.
3. **`G13` & P1 Blobs (`crates/cipharx-store/src/{tags.rs, attachments.rs, watch.rs}`):**
   - Add `CipharxVault::delete_tag(&self, tag_id: Uuid)` deleting `item_tags` + `tags` rows in a transaction and notifying `ItemChangeEvent::TagsChanged`.
   - Add `attachment_blob_status`, `database_blob_status`, `set_attachment_pinned`, `is_attachment_pinned`, and `start_blob_event_bridge` in `attachments.rs` wrapping `pb.{blob_status, database_blob_status, pin_blob, unpin_blob, is_blob_pinned, subscribe_blobs}` (`pb/crates/privatebase/src/blobs.rs#L120-L180`) and forwarding `BlobEvent` arrivals into `ItemChangeEvent::BlobArrived { blob_id }`.
4. **`G05` & P1 Sharing/Requests (`crates/cipharx-store/src/shared/rbac.rs`, NEW `crates/cipharx-store/src/requests/responder.rs`):**
   - Implement `create_shared_vault_with_id` (`pb.share_with_id`), `leave_shared_vault` (`pb.leave_share`), `list_pending_share_offers` (`pb.pending_shares`), `list_rejected_writes` (`pb.rejected_writes`), and `rotate_shares_after_device_removal` (`pb.rotate_shares_after_device_removal`).
   - Implement `responder.rs` wrapping `pb.open_request_link` and `pb.delete_request_submission` (`pb/crates/privatebase/src/request_links.rs#L80-L92`).
5. **`G21` (NEW `crates/cipharx-watchtower/src/offline/passkeys.rs`):**
   - Implement `collect_passkey_domains(items)` scanning both standalone `ItemContent::Passkey(pk)` (`pk.passkey.rp_id` + `pk.uris`) and `LoginItem::passkeys`.
   - Implement `check_passkey_adoption(...)` checking logins against bundled passkey-capable domains when the login lacks both an attached passkey and a matching standalone passkey domain, emitting `WatchtowerIssueKind::PasskeyAvailable { domain, docs_url }`.
6. **`G26` (`crates/cipharx-core/src/{generator/username.rs, passkey/authenticator.rs}`, `crates/cipharx-import/src/export/{bitwarden.rs, csv.rs}`, `crates/cipharx-ssh/src/keys.rs`):**
   - Implement `username.rs` using existing `cipharx_core::generator::rng` + EFF wordlists (`RandomWord`, `PlusAlias`, `CatchAllDomain`).
   - Fix `passkey/authenticator.rs#L229-L230` doc comment to reflect `default = ["pq-passkeys"]`.
   - Implement `export/bitwarden.rs` (Bitwarden JSON + CSV) and `export/csv.rs` (generic CSV with RFC 4180 escaping & CSV-injection guard) strictly in RAM returning `SecretBytes`.
   - Implement `generate_ssh_keypair` (`Ed25519` & `EcdsaP256`) in `cipharx-ssh/src/keys.rs` using audited `ssh-key` / `ed25519-dalek` / `p256` crates already in workspace, returning `SshKeyItem` with OpenSSH PEM, public key line, and `SHA256:...` fingerprint.

---

### §5.B Brief for `W10-B` (Desktop Core Shell, All-Type Editor, First-Run, Settings, Recovery Center, Sync Diagnostics, Tray & Polish)

**Mission:** Deliver 100% mockup-faithful desktop UI, full 7-item-type create/edit, safe first-run setup (zero demo fallback), persisted Settings with real SDK Sync Diagnostics + Recovery Center + Unlock Enrollment + Tray/Shortcuts/Capture/Clipboard controls, Attachment download, Trash purge, Password History, Folders/Tags CRUD, Favorites, and UI-REVIEW polish.

**Read all 5 Rune docs and obey `§6` strictly. Do NOT run `cargo` or edit `Cargo.toml`, `state.rs`, `worker.rs`, `lib.rs`, `desktop_state.rs`, `views/mod.rs`, or `tests/**`.**

1. **Theme & Shared Components (`tokens/cipharx.tokens.json`, `crates/cipharx-theme/src/{lib.rs,brand.rs,tokens.rs,fonts.rs}`, `crates/cipharx-app/src/views/components/{avatar,field_card,status_pill,titlebar}.rs`):**
   - Add 8 curated WCAG-AA (`>= 4.5:1` with `avatar_fg`) avatar palette tokens (`avatar-slate`, `avatar-teal`, `avatar-charcoal`, `avatar-crimson`, `avatar-amber`, `avatar-indigo`, `avatar-obsidian`, `avatar-bronze`) + `avatar-fg` to all 4 sections in `tokens/cipharx.tokens.json`.
   - Add `is_dark`, `ui_tabular`, `avatar_palette: [Color; 8]`, `avatar_fg` to `CipharxExt`; set `metrics::AVATAR_SM = 30.0`, `typography::TOTP_HERO` tracking `1.44`; verify `kit.legible_text()` does not drift authored `--tx`/`--sec`/`--faint`/`--pr`.
   - Update `avatar.rs` to use all 8 `ext.avatar_palette` tiles at `30×30` (list) / `44×44` (detail). Add `micro_action_btn`, `strength_bar` (4 segments `26×3 pt`), and `ambient_glow` (`320×320`) in `field_card.rs` / `titlebar.rs`.
2. **Lock Screen & First-Run (`views/lock_screen.rs`, `desktop/ctap_prompt.rs`):**
   - **First-run (`locked.is_first_run`):** Render 2 password fields (`Master password` + `Confirm master password`), refuse mismatch, and launch Recovery Kit onboarding on first unlock.
   - **No silent demo fallback:** If `locked.worker_startup_error` is `Some(err)`, display a clear fatal error banner with Retry/Quit — never unlock into a fake vault.
   - **Mockup & Ruling #4:** Unified `38 pt` `--surf` `titlebar_row` (`"CiphArx"`, `.window_drag()`), `76×76` `brand::mark_l`, `"Unlock CiphArx"`, calm vault summary line, **KEEP subtle muted `lock/pq-badge`** underneath (Ruling #4), `280×40 pt` password input, `280 pt` Faience `"Unlock"`, compact `"Touch ID"` / `"Security key"` pills (on Windows show `"Not available on Windows yet"` tooltip/muted state for FIDO2 PRF; never enable `ctap` on Windows).
   - **P1 Park Badge:** When `locked.parked_updates_count > 0`, show a quiet pill: `"{n} encrypted updates parked while locked"`.
   - **Backup & QR Recovery (`G14`):** In the lock-screen Recovery modal, add tabs for (a) **Recovery Kit** (24 words / 3-word confirm), (b) **Restore `.privatebase-backup`** (file picker via `Tx::open_file` + kit words → `WorkerCommand::RestoreFromBackupFile`), and (c) **Approve from Existing Device (QR)** (`WorkerCommand::StartQrRecoveryRequest` rendering QR via `totp_well::qr_canvas` + 4-word SAS).
3. **Desktop 3-Pane Shell, Sidebar & List (`views/workspace.rs`, `views/sidebar.rs`, `desktop/quick_access.rs`):**
   - **Unified `38 pt` `--surf` titlebar** (`titlebar_row`) centered `"CiphArx — {vault_name}"` clearing `cx.titlebar_inset()`.
   - **Sidebar (`views/sidebar.rs` — Rulings #1 & #2):** `200 pt` `--bg` with `brand::lockup` (`Ciph` + Faience `Arx`), 3 crisp sections (`VAULTS`: Personal, Favorites, each `SharedVault`, Manage Shared Vaults link, Trash; `KINDS`: Logins, Passkeys, Cards, Notes, SSH keys, API keys, Sends, **Requests right below Sends**; `SECURITY`: Watchtower with amber count, **Agent seats**, **Audit trail**, Travel Mode, Emergency Access). Hide `Folders` and `Tags` when empty (add quiet `+` / rename / delete inline actions when shown, `G13`). Footer: **real sync status dot + label from `unlocked.sync_summary`** (clicking opens `Settings → Sync & Devices`) + trailing **Settings gear icon button** (`G01`, Ruling #1).
   - **List & `+` Type Picker (`views/workspace.rs`, `G02`, `G12`, `G13`, `G25`):** `300 pt` `--surf`, top search input + `⌘K` badge, `+` button opens a 7-type popover (`Login`, `Secure Note`, `Payment Card`, `Identity`, `SSH Key`, `API Credential`, `Passkey`). Render `TOTP` and `PK` badges from non-secret `entry.metadata.{has_totp, has_passkey}` (`G12`). In `NavSection::Trash`, show an `"Empty Trash"` button (`WorkerCommand::EmptyTrash`, `G13`). Fix `quick_access.rs` (`G12` + `G25`): enable Copy for uncached items via `WorkerCommand::CopyPrimarySecret`, remove nested button inside clickable row (WCAG 4.1.2), replace Lucide boxes & `border_gradient` with `monogram_avatar` + flat borders.
4. **Detail Inspector, All-7-Type Editor, TOTP, Attachments (`views/detail.rs`, `views/totp_well.rs`, `views/attachments.rs`, `views/generator.rs`):**
   - **Ruling #3 (`Open & fill`):** Primary Faience button on Logins with `https://` URI calls `tx.open_url(&url)` **AND** copies password via `tx.copy_secret(...)` with configurable `clipboard_clear_secs` + polite toast.
   - **`G02` Full 7-Type Editor:** Render complete editable forms in `detail.rs` for `Login` (username, password + inline generator trigger, TOTP secret, multi-URI + `MatchMode`, folder picker, tags, custom fields), `SecureNote`, `Card` (cardholder, brand, number, exp month/year, CVV, PIN, billing address), `Identity` (all fields incl. SSN/passport/license/birth date), `SshKey` (private key, public key, fingerprint, passphrase, comment + Generate Keypair button), `ApiCredential` (service, endpoint, key_id, secret, secondary_secret, scopes), and `Passkey` (metadata + URIs).
   - **`G13`:** Add **Download** (`Tx::save_file` → `WorkerCommand::DownloadAttachment`) & **Keep Offline** pin toggle (`WorkerCommand::SetAttachmentPinned`) + blob status indicator in `attachments.rs`; add **Purge** button on trashed items; add expandable **Password History** list + **Restore** button (`WorkerCommand::LoadPasswordHistory` / `RestorePasswordHistory`) in `detail.rs`.
   - **`G25`:** Render `totp_well::inline_row` (`26×26` ring, `0.06em` tracking) inside Card 1 of `detail.rs`.
5. **Settings, Recovery Center & Sync Diagnostics (`settings_store.rs`, `views/settings.rs`, NEW `views/recovery_center.rs`, NEW `views/sync_diagnostics.rs`, `desktop/{tray,security,shortcuts,ipc_server,ssh_agent}.rs`, `main.rs`):**
   - Implement `settings_store.rs` persisting `PersistedAppSettings` atomically (`0o600` on Unix) under `<config_dir>/cipharx/settings.json`.
   - In `main.rs` & `desktop/tray.rs`: keep `DesktopTrayHandle` alive on app runtime (do not drop `_tray`), wire `sync_menu(unlocked)` on lock/unlock transitions (`G11`).
   - In `views/settings.rs`:
     - **Appearance:** System / Dark / Light segmented control (Ruling #5, persisted).
     - **Security:** Auto-lock idle timeout, lock on sleep/screen-lock (dispatches `WorkerCommand::ApplyLockConfig`), editable clipboard clear timeout (`10s / 30s / 60s / 120s`), dynamic `exclude_from_capture`, global shortcut recorders, **Unlock Enrollment** (`Change Master Password`, `Enroll/Remove Touch ID / Windows Hello`, `Enroll/Remove Security Key PRF` + 90-day M22 Self-Test; honest Linux biometric / Windows PRF notices), **Recovery Center** (`views/recovery_center.rs`: `RecoveryStatus` health badge, PDF save/print via `Tx::save_file`, QR canvas, 3-word confirm, `Replace Kit`, Devices list + 72h delayed removal & objection, Approve New Device QR code, Export `.privatebase-backup`), **Local Integrations** (OpenSSH agent + Git `SSHSIG` / `allowed_signers` copy buttons from `cipharx_ssh::git`, local `cipharx-mcp` status/pair helper, paired IPC clients list with Revoke button), and **Privacy & Data** (`FetchServerMetadataReport` + `EraseCloudAccount` with dry-run & receipt download).
     - **Sync & Devices (`views/sync_diagnostics.rs`):** Real `VaultSyncSummary`, **Link a Device** (`CreateDeviceInvite` QR + copyable token; `JoinVaultWithInvite`), **Pair on Same Wi-Fi (Offline LAN QR)** (`CreateLanPairingOffer` + pending confirmation approve/decline + `known_peers` list), manual **Sync Now** (`SyncNowVirtualDevice`), Pause/Resume Sync, Relay Balance bar, and expandable `inspect_sync()` diagnostics.
     - **Import & Export:** Keep embedded `views::import_export` (Ruling #1).
     - **About:** Full P2 mark, `CiphArx` wordmark, version, zero-server Private Base summary, and full PQ cryptography architecture breakdown (Ruling #4).
   - Remove duplicate logic from `desktop/security.rs` (delegate `Cmd+,` to `NavSection::Settings` / `SettingsSection::Security`, keep `desktop/clipboard-toast-overlay` tightly pinned via `.pin(...).wheel_passes_below()`).

---

### §5.C Brief for `W10-C` (Desktop Secondary Views & Mobile/Responsive Parity)

**Mission:** Make Shared Vaults, Travel Mode, and Emergency Access first-class interactive screens (`G05`), complete Sends/Requests/Agent Seats/Watchtower/Passkeys desktop limitations (`G15`, `G21`, `G25`), fix mobile uncached favorite persistence (`G12`), deliver full 5-tab Phone/Tablet parity, and replace the hardcoded `cipharx-ios-sim.rs` stub with real `AppState`/`VaultWorkerHandle` (`G16`).

**Read all 5 Rune docs and obey `§6` strictly. Do NOT run `cargo` or edit `Cargo.toml`, `state.rs`, `worker.rs`, `views/mod.rs`, or `tests/**`.**

1. **`G05` — Shared Vaults (`views/shared_vaults.rs`, `w4_views_state.rs`, `w4_views_worker.rs`):**
   - Reload members whenever `selected_share_id` changes (`W4ViewsCommand::LoadSharedMembers`).
   - Add modals/actions for **Create Shared Vault** (`CreateSharedVault`), **Accept Invite URI** (`AcceptSharedVaultInvite`), **Change Member Role** (`ChangeSharedMemberRole`), **Evict Member with PQ Key Rotation** (`EvictSharedMember`), **Leave Shared Vault** (`LeaveSharedVault`), incoming **Pending Share Offers** banner, and **Save `.pbevidence` Pack to Disk** (`Tx::save_file` → `SaveComplianceEvidence`).
2. **`G05` — Travel Mode & Emergency Access (NEW `views/travel_mode.rs`, NEW `views/emergency_access.rs`, `w4_views_state.rs`, `w4_views_worker.rs`):**
   - Build `travel_mode.rs` (`main_view` + `compact_main_view`) wiring `TravelModeManager`: per-vault `safe_for_travel` toggle switches, Enable/Disable Travel Mode with explicit zero-tombstone confirmation dialog, and purged-vault re-sync status.
   - Build `emergency_access.rs` (`main_view` + `compact_main_view`) wiring `EmergencyAccessManager`: guardians list with status/wait-period badges, Invite Guardian modal (`1h..=30d` wait period, `View` / `Takeover` level), Approve / Reject / Revoke actions, and an honest note that timed server-side dead-man's-switch escrow is an upcoming Private Base capability.
3. **`G15` & `G25` — Secondary Views (`views/{sends,requests,seats,watchtower,passkeys,import_export,audit}.rs`, `views_state.rs`):**
   - **Sends (`sends.rs`):** Support all 3 `SendKind` tabs (`Text`, `Credential` picked from vault items, `File` picked via `Tx::open_file`), `hide_sender` toggle, custom/generated password option.
   - **Requests (`requests.rs`):** Multi-field builder (add/remove fields with `Text`/`Secret`/`Multiline`/`File` kind + required flag), `max_submissions`, expiry, password, target folder selector; Download button for `SubmittedAnswerValue::File` (`Tx::save_file`); Delete submission button (`DeleteRequestSubmission`); **"Answer a Request Link"** modal calling `W4ViewsCommand::RespondRequestLink` (P1 showcase).
   - **Agent Seats (`seats.rs`):** Remove `.take(6)` truncation on scope item picker (add searchable scrollable list for all vault items), add TTL selector (`15m / 1h / 8h / 24h / 7d`), surface live proposal arrival toast/badge from `WorkerEvent::AgentProposalArrived`. Keep mandatory BP-48 Cloud Model Disclosure warning & ack gate intact.
   - **Watchtower (`watchtower.rs`):** Make 2FA guide `docs_url` clickable via `tx.open_url(&url)`, add `PasskeyAvailable` filter & metric card (`G21`), remove nested clickable button inside clickable finding row (`G25` WCAG 4.1.2).
   - **Passkeys (`passkeys.rs`) & Import/Export (`import_export.rs`):** Add Delete Passkey (with confirmation) & Export public metadata in `passkeys.rs`; add `BitwardenJson`, `BitwardenCsv`, `GenericCsv` options in `import_export.rs` export selector (`G26`); fix nested buttons inside clickable rows (`G25` WCAG 4.1.2).
4. **`G12` & `G16` — Mobile/Responsive Parity & Real `cipharx-ios-sim.rs` (`responsive_state.rs`, `views/responsive.rs`, `bin/cipharx-ios-sim.rs`):**
   - Expand `MobileTab` to **5 tabs** matching mockup: `Vault`, `Generator`, `Sends`, `Watchtower`, `Settings` (update `MobileTab::ALL`, `default_nav`, `for_nav`, and `RESPONSIVE_SCENES`).
   - Add `+` New Item button on both Compact phone and Medium tablet headers (opening the 7-type picker).
   - On phone Vault list: show inline search bar + horizontal filter chips (`All | Logins | Passkeys | SSH | Cards` + `Favorites`), keep `>= 44 pt` hit targets and `cx.titlebar_inset()` clearance.
   - On phone Detail: wire full 7-type editor, Attachments panel, TOTP ring + QR, Open & Fill, Login-attached passkeys, inline Generator popover, and metadata footer. Fix `toggle_item_favorite` to dispatch `WorkerCommand::SetItemFavorite` even when uncached (`G12`).
   - Replace `bin/cipharx-ios-sim.rs` hardcoded `DEMO_ITEMS` stub with the real `cipharx_app::views::view` + `AppState` + `VaultWorkerHandle` (respecting `SCENE` env/flag for deterministic simulator visual checks).

---

### §5.D Brief for `W10-D` (CLI `cx`, Local `cipharx-mcp` & `cipharx-native-host`)

**Mission:** Fix `cipharx-mcp` out-of-the-box pairing and naming (`G04`), lock down `cipharx-native-host` IPC forwarding & extension ID (`G18`), complete all missing `cx` CLI subcommands (`G01`, `G17`, `G26`), route CLI data commands through Desktop IPC when reachable, and eliminate plaintext master password storage in `CX_SESSION` (`G17`).

**Do NOT run `cargo` or edit `Cargo.toml`, `lib.rs`, `**/mod.rs`, `clipboard.rs`, or `tests/**`.**

1. **`G04` (`crates/cipharx-mcp/src/{cli.rs,handler.rs,approval.rs,server.rs,tools.rs}`, `crates/cipharx-cli/src/agent.rs`):**
   - Fix `crates/cipharx-mcp/src/cli.rs#L56`: `#[command(name = "cipharx-mcp", ...)]`.
   - Resolve IPC pairing credentials via `cipharx_platform::ipc::default_client_credentials_path(MCP_PAIRING_FILENAME)` (with optional `--ipc-pairing <path>` override), falling back to `DenyAllApprover` ONLY when genuinely unpaired and emitting a clear stderr hint telling the user to run `cipharx-mcp --pair-ipc` or `cx seats pair-mcp`.
   - Implement `--pair-ipc` in `cipharx-mcp` and `cx seats pair-mcp` in `crates/cipharx-cli/src/agent.rs` executing the X-Wing SAS pairing ceremony against the running desktop IPC server and persisting credentials with `0o600` perms.
   - Emit an honest CLI note on `--print-public-key`/`--claim` explaining that cross-process seat persistence (`AgentSeat::open`) is pending upstream in Private Base `agent-seat` (keep single-process claim+serve working cleanly).
2. **`G18` (`crates/cipharx-native-host/src/{bridge.rs,manifest.rs}`):**
   - Enforce an explicit browser-extension `IpcRequest` allowlist in `bridge.rs` permitting ONLY `Ping`, `Status`, `Unlock`, `Lock`, `ListVaults`, `ItemLookup`, `ItemGet`, `TotpCode`, `PasskeyCreate`, `PasskeyGet`, `ClipboardCopy`, `ItemUpsert` (if added for extension autosave) — **unconditionally rejecting `SshSign` and `ApproveAgentDisclosure`** with `IpcErrorCode::Forbidden` before forwarding.
   - Remove hardcoded placeholder `"bapebapebapebapebapebapebapebape"` as a silent production default in `manifest.rs`: require `--chrome-extension-id <id>` or `CIPHARX_CHROME_EXTENSION_ID` (keeping an explicit `--dev-extension-id` flag for local unpacked dev installs).
3. **`G01`, `G17`, `G26` (`crates/cipharx-cli/src/**`):**
   - **Never add an `auth` subcommand** (Owner Rule 4).
   - **Seal `CX_SESSION` (`session.rs`):** Replace plaintext base64url JSON master password in `CX_SESSION` with an XChaCha20-Poly1305 sealed session token (`cx_sess_v2.<b64>`) whose 32-byte ephemeral session key lives in `encrypted_sqlite::OsKeystore` under a random per-session slot ID (zeroized/deleted on `cx lock` or expiry). When Desktop IPC is reachable and paired, prefer Desktop IPC for `list`, `get`, `add`, `edit`, `delete`, `read`, `inject`, `run` so users don't need `CX_SESSION` at all.
   - **Add subcommand modules** matching `§4.8`:
     - `commands/items.rs`: `DeleteArgs` / `TrashArgs` (`delete`, `trash list|restore|purge|empty`); pass generator options instead of `PasswordConfig::default()`.
     - NEW `commands/generate.rs`: `cx generate [password|passphrase|pin|username]` with full length/charset/wordlist/alias flags (`G17`, `G26`).
     - NEW `commands/sync.rs`: `cx sync [status|inspect|now|invite|join|lan-offer|lan-join|peers]` using `CipharxVault` `§4.2` SDK wrappers (`G01`, P0).
     - NEW `commands/recovery.rs`: `cx recovery [status|kit|confirm|replace|devices|remove-device|object-removal|export-backup|restore-backup]` (`G14`, `G17`).
     - NEW `commands/shared.rs`, `commands/travel.rs`, `commands/emergency.rs`, `commands/ssh.rs` (incl. `keygen`, `allowed-signers`, `git-config`), `commands/org.rs` (`folders`, `tags`, `attachments`, `history`), `commands/passkey.rs`.
     - `commands/sends.rs` & `commands/requests.rs`: add `--password-stdin` (`LinkPassword::Custom`), plus `cx requests respond <url>` (`open_request_link`) and `cx requests delete-submission <id>`.
     - `commands/portability.rs`: wire `bitwarden-json`, `bitwarden-csv`, `generic-csv` export formats (`G26`).

---

### §5.E Brief for `W10-E` (Mobile FFI, Apple, Android, `cipharx-platform` & `cipharx-win-plugin`)

**Mission:** Upgrade `cipharx-ffi` to reuse `ffi-bindings` host adapters and export full CRUD + mobile sync/wake/park APIs (`G06`), upgrade iOS & Android main apps and autofill/CredMan/BiometricPrompt (`G07`, `G08`, `G27`), harden `cipharx-win-plugin` CNG signature verification (`G19`), and fix the 4 real `G20` platform bugs + `UnlockController` / `RecoveryCenter` wrappers (`G03`, `G14`).

**Do NOT run `cargo` or edit `Cargo.toml`, `lib.rs`, `**/mod.rs`, `tests/**`, or `CipharxTokens`/`tokens`.**

1. **`G06` & P0/P1 Mobile SDK (`crates/cipharx-ffi/src/{vault.rs,types.rs,callbacks.rs,adapters.rs,config.rs,keychain.rs,sync.rs}`):**
   - **Reuse `ffi-bindings` adapters (Mandatory):** Replace the custom stripped-down `ForeignPlatformKeyStore` (with ephemeral in-RAM `BTreeSet` and hardcoded `os_backup_eligible() -> false`) with `ffi_bindings::recovery_platform::{FfiPlatformKeyStore, FfiPlatformKeyKind, FfiPlatformKeyAvailability}` and `ffi_bindings::host_adapters::{biometric_provider_from_foreign, passkey_authenticator_from_foreign, platform_key_store_from_foreign}` (`pb/crates/ffi-bindings/src/{recovery_platform.rs#L44-L60,host_adapters.rs#L21-L44}`). Note: `FfiPlatformKeyStoreAdapter` is `pub(crate)` — always construct via `*_from_foreign`. If `cipharx-ffi` retains its single-module callback traits for `cipharx-bindgen`, extend `FfiPlatformKeyStore` with `kind()`, `availability()`, `list_labels()`, `os_backup_eligible()` and implement `ffi_bindings::recovery_platform::FfiPlatformKeyStore` as a zero-logic forwarder into `platform_key_store_from_foreign`.
   - Export `#[uniffi::export] pub fn resolve_client_config() -> FfiClientConfig` (removing `auth_issuer`/`jwks_url`, adding `relay_endpoint`/`virtual_device`).
   - Keep `FfiVaultHandle::open_mobile` lean (`network_enabled: false`, `Wake::Off`, `<25 MiB` RSS) for AutoFill extensions.
   - Implement `§4.7` (`open_mobile_synced`, `join_mobile`, `list_items`, `search_items`, `get_item_draft`, `put_item_draft`, `delete_item`, `generate_password_mobile`, `create_device_invite`, `sync_status`, `start_sync`, `stop_sync`, `sync_for_at_most_ms`, `configure_push_wake`, `handle_push_wake_json`, `park_status_count`, `change_master_password_mobile`, `remove_biometric_mobile`) delegating directly to Private Base SDK calls (`bounded_sync.rs`, `push_wake.rs`, `park_while_locked.rs`, `kdf_profile.rs`, `secrets_lock.rs`).
2. **`G03`, `G14`, `G20` (`crates/cipharx-platform/src/{paths.rs, unlock/{controller,adapters}.rs, recovery/center.rs, ipc/server_store.rs}`):**
   - `unlock/controller.rs`: add `change_master_password` (`pb.change_master_password_with`) and `remove_biometric` (`pb.remove_biometric_unlock`).
   - NEW `recovery/center.rs`: implement `§4.6` wrappers (`recovery_status`, `list_recovery_devices`, `list_recovery_factors`, `replace_recovery_kit`, `export_recovery_backup`).
   - `unlock/adapters.rs`: fix Linux Secret Service probe to query D-Bus `org.freedesktop.secrets` service ownership/lock state rather than raw `UnixStream::connect`. Do **NOT** implement a Windows `PlatformKeyStore` or Linux `fprintd` provider (per `§1.3`).
   - `ipc/server_store.rs`: remove silent fallback to plaintext `0600` `desktop-ipc-wrap.key` beside `desktop-ipc-store.enc` on headless Linux; require OS keyring or explicit `CIPHARX_IPC_WRAP_KEY_FD` / ephemeral in-RAM key (never persist raw key beside ciphertext).
   - NEW `paths.rs`: implement `resolve_default_vault_path` fixing the mobile `cfg` leak (`ios`/`android` require explicit app container path, never relative `personal.db`).
3. **`G19` & `G27` (`crates/cipharx-win-plugin/src/{main.rs,handler.rs,com_server.rs,webauthn_dll.rs}`):**
   - Persist `pbOpSigningPubKey` returned during `--register` into Windows Credential Manager / DPAPI (`encrypted_sqlite::OsKeystore` or Windows `CryptProtectData`).
   - Implement real Windows CNG (`BCryptVerifySignature` / `BCRYPT_ECDSA_P256_ALGORITHM`) `SignatureVerifier` and pass `.with_signature_verifier(...)` in `main.rs` (fail closed when verifier or key is missing).
   - Wire `webauthn_dll::{add_credentials, remove_credentials, remove_all_credentials, perform_user_verification}` into plugin lifecycle and UV ceremonies.
   - Set distinct light and dark logo asset paths in `handler.rs#L46-L47` (`G27`).
4. **`G07`, `G08`, `G20`, `G27` (`platforms/apple/**`, `platforms/android/**`):**
   - **Apple (`platforms/apple/`):**
     - Call `configure_apple_keychain_sharing` with `Owner` in `CipharxApp` and `Reader` in `CipharxCredentialProvider` before opening any vault.
     - Upgrade `AppSessionModel.swift` & SwiftUI views to consume `§4.7`: full item list/search/CRUD, reveal/copy with real **30s `NSPasteboard` auto-clear timer** on macOS (`G20` — also in `CredentialProviderViewController.swift`), TOTP live view, biometric enrollment (`configureBiometricMobile`), passkey PRF, Device Linking (`createDeviceInvite`/`joinMobile`), `BGAppRefreshTask` calling `syncForAtMostMs`, APNs silent push calling `handlePushWakeJson`, and full-vault `ASCredentialIdentityStore` sync (using `listItems`).
     - Update `CipharxShared` iCloud Keychain `FfiPlatformKeyStore` implementation to implement `listLabels()` and `osBackupEligible()`.
     - Update `Scripts/build-xcframework.sh` to lipo `aarch64-apple-darwin` + `x86_64-apple-darwin` universal macOS slice (`G27`).
     - Keep `RuneHostBridge.swift` honest (clear runtime availability check + full SwiftUI main app over `cipharx-ffi`).
   - **Android (`platforms/android/app/src/main/**`):**
     - Fix `CipharxAndroidBiometricProvider.kt`, `MainActivity.kt`, `AutofillAuthActivity.kt`, and `CredentialProviderActivity.kt` so `BiometricPrompt` ALWAYS receives a `FragmentActivity` context (never `applicationContext`, `G08`).
     - Implement `CipharxAutofillService.onSaveRequest` and `CredentialProviderActivity` `ACTION_CREATE_PASSWORD` via `FfiVaultHandle.putItemDraft` (`G08`).
     - Upgrade `MainActivity.kt` & `FfiVaultGateway.kt` to consume `§4.7`: full vault browse/search/CRUD, reveal/copy, live TOTP, biometric/passkey enrollment, Device Linking, `WorkManager` periodic `syncForAtMostMs`, FCM silent push `handlePushWakeJson`, and Block Store `listLabels()`/`osBackupEligible()`.
     - Expand privileged browser signing-cert allowlist in `CipharxCredentialProviderService.kt` (`Edge`, `Brave`, `Samsung Internet`, `Vanadium`, `Vivaldi`, `G27`).

---

### §5.F Brief for `W10-F` (WASM, Browser Extension, Web Portals & Linux/Windows Packaging)

**Mission:** Ship real `wasm-pack` `.wasm` bundles for `extension/` and `web/`, replace hand-rolled Send/Request link chunk decoding with Private Base `LinkClient<WebLinkFetch>` & `CollectClient<WebLinkFetch>` (`G09`), fix Safari native messaging & WebAuthn conditional mediation (`G10`), wire Extension Standalone Mode over `privatebase-wasm` + popup CRUD/generator + autosave (`G22`), fix Linux `bp`→`cx` & Windows MSIX packaging (`G23`), and clean up legacy `bp-*` DOM/CSS & Linux metainfo URLs (`G28`).

**Do NOT run `cargo` or edit `Cargo.toml`, `lib.rs`, `**/mod.rs`, `tests/**`, `e2e/**`, `.github/**`, or `package-lock.json`.**

1. **`G09` (`crates/cipharx-wasm/src/viewer.rs`, `extension/{package.json,scripts/build.mjs,src/wasm/loader.ts}`, `web/{package.json,scripts/build.mjs,send/**,request/**}`):**
   - Replace manual `open_link_manifest` / `open_link_chunk` calls in `cipharx-wasm/src/viewer.rs` with `link_core::client::LinkClient::new(WebLinkFetch::new(same_origin_lan), ...)` (`open`, `rows`, **`read_entry`** for multi-chunk file attachments with BLAKE3 verification) and `link_core::collect_client::CollectClient::new(WebLinkFetch::new(same_origin_lan), ...)` (`open`, `submit`), exposing `§4.9` functions. This simultaneously fixes multi-chunk File Send decryption AND relay/LAN transport in local web portals (`G09` + `G22`).
   - Add `build:wasm` (`wasm-pack build crates/cipharx-wasm --target web --out-dir ...`) into `extension/package.json` + `extension/scripts/build.mjs` (staging real `extension/wasm/cipharx_wasm*`) and `web/package.json` + `web/scripts/build.mjs` (staging real `web/wasm/cipharx_wasm*`). Production `extension/src/background/index.ts` loads the real `.wasm` module (never silently falling back to `createPureTsWasmTestDouble()` in production builds; keep the test double strictly for Node unit tests).
   - Update `web/send/{portal.ts, index.ts}` to download decrypted File Send attachments via `download_send_entry_bytes` as Blob downloads (never rendering attachments as plain non-downloadable text).
2. **`G10` (`extension/safari/**`, `extension/src/content/{passkey_hook.ts,index.ts}`, `extension/src/background/service.ts`):**
   - Wire `SafariWebExtensionHandler.swift` to the real Rust X-Wing IPC client (via the shared `CipharxFFI`/IPC bridge & App Group credentials) so `host_info` reports real pairing status and all allowed browser IPC ops forward cleanly (never hardcoding `paired: false` / `pairing_required`).
   - In `passkey_hook.ts#L595-L611`: when `options?.mediation === "conditional"`, bypass interception cleanly (delegate straight to native browser `navigator.credentials.get`) so page-load conditional passkey autofill never throws `NotAllowedError`.
3. **`G22` (`crates/cipharx-wasm/src/standalone.rs`, `extension/src/**`):**
   - Expand `standalone.rs` (under `#[cfg(feature = "standalone-sync")]`) per `§4.9`: re-export `privatebase_wasm::{init_opfs_pool, BrowserDatabase, BrowserBlobs, BrowserLiveConnection, create_new_account, create_enrolment_invite, join_account_with_invite, sync_browser_with_relay_peer, secrets_lock_exports, recovery_center}` + CiphArx schema DDL & item seal/open helpers. **Do NOT call `connect_virtual_device`** (unsupported `E1008` in browsers — use `BrowserLiveConnection` / Relay WebSocket).
   - Wire Standalone Mode in `extension/src/background/` as an opt-in vault backend when Desktop Paired Mode is not configured. **Do NOT wire `extension/src/background/direct_tunnel.ts`** (intentionally unwired for S2 compliance).
   - Add popup **Add / Edit Login** form, **configurable password/passphrase/PIN generator controls** (length, charsets, word count), and content-script **login form submission autosave prompt** in `extension/src/{popup,content}/`.
4. **`G23` & `G28` (`platforms/linux/**`, `platforms/windows/**`, `extension/src/**`, `web/**`):**
   - Replace every stale `bp` binary reference with `cx` in `platforms/linux/{deb/build-deb.sh, deb/control.in, rpm/build-rpm.sh, rpm/cipharx.spec.in, appimage/build-appimage.sh, appimage/AppRun}`. Replace hardcoded placeholder `CHROME_EXT_ID="bapebapebapebapebapebapebapebape"` with `${CIPHARX_CHROME_EXTENSION_ID:-}` + clear setup guidance.
   - Update `platforms/windows/scripts/build-dev-msix.ps1` to stage `cx.exe`, `cipharx.exe`, `cipharx-native-host.exe`, and `cipharx-mcp.exe` alongside `cipharx-app.exe` and `cipharx-win-plugin.exe`.
   - Rename all legacy `bp-*` DOM IDs and CSS classes to `cx-*` across all 10 files (`extension/src/popup/{index.ts,popup.html,popup.css}`, `extension/src/content/overlay.ts`, `web/send/{index.html,index.ts,send.css}`, `web/request/{index.html,index.ts,request.css}`).
   - Update `platforms/linux/desktop/com.basedatum.cipharx.metainfo.xml#L36-L37` URLs from `BaseDatum/basepass` to `BaseDatum/cipharx`.

---

### §5.INT Brief for `W10-INT` (Integrator — Shared Glue, Re-Pin, Labels, Tests, CI & Visual Gate)

`W10-INT` merges `W10-A`..`W10-F` sequentially, wires all shared files, executes `W10-PBPIN` + `W10-LABELS` + `G24`, and owns the final gate (`§7`).

1. **Manifests & Dependencies (`Cargo.toml`, `fuzz/Cargo.toml`, `crates/*/Cargo.toml`):**
   - Re-pin all 11 Private Base crates in root `Cargo.toml#L44-L54` and `link-core` in `fuzz/Cargo.toml#L26` to **`f7cdcd1a`**, plus add `ffi-bindings` (`rev = "f7cdcd1a"`, `default-features = false`) and `link-web` (`rev = "f7cdcd1a"`) to `[workspace.dependencies]`, wired into `crates/cipharx-ffi/Cargo.toml` and `crates/cipharx-wasm/Cargo.toml`.
   - Fix root `Cargo.toml#L17` `repository = "https://github.com/BaseDatum/cipharx"`. Check if `ssh-agent-lib` `0.7.0` final is published and bump `crates/cipharx-ssh/Cargo.toml` if so (`G28`).
2. **Module Registration (`crates/*/src/lib.rs`, `crates/*/src/**/mod.rs`):**
   - Register every new writer-lane module (`sync_control`, `requests/responder`, `offline/passkeys`, `generator/username`, `export/{bitwarden,csv}`, `views/{recovery_center,sync_diagnostics,travel_mode,emergency_access}`, `commands/{generate,sync,recovery,shared,travel,emergency,ssh,org,passkey}`, `ffi/sync`, `platform/paths`, `recovery/center`) and update re-exports (removing `DEFAULT_PRIVATEBASE_AUTH_ISSUER`/`JWKS_URL` re-exports from `cipharx-core`, `cipharx-store`, `cipharx-agent`, `cipharx-app`, `cipharx-ffi`).
   - Fix `crates/cipharx-core/src/passkey/mod.rs#L20-L22` PQ default doc comment (`G26`).
3. **GUI Hub (`crates/cipharx-app/src/{lib.rs, state.rs, worker.rs, desktop_state.rs, views/mod.rs, desktop/mod.rs}`):**
   - Implement `§4.5` state/command/event additions in `state.rs`, `worker.rs`, `desktop_state.rs`, `views/mod.rs`.
   - Wire `PowerEvent` (`WillSleep`, `ScreenLocked`, `SessionInactive`) in `lib.rs` to `WorkerCommand::NotifyPlatformLockSignal` → `pb.notify_platform_signal(...)` / `privatebase::notify_platform_signal_all(...)` (`G11`, P0).
   - Wire `pb.agents().on_event(...)` and `vault.start_blob_event_bridge()` in `worker.rs` on unlock (unsubscribing/re-subscribing cleanly across lock/unlock, P1).
   - Wire `Key::Up`/`Key::Down` list navigation, global `Cmd/Ctrl+K` & `Cmd/Ctrl+F` search focus across all views, and `Vault → Appearance` menu item in `lib.rs` (`G25`).
   - Load `SharedVaultManager` summaries on unlock so sidebar `VAULTS` lists shared vaults on real vaults (`G05`, Ruling #2).
   - Remove silent demo fallback on real worker failure (`G03`).
4. **`W10-LABELS` Sweep & Conformance Test:**
   - Rename all **27** production `CiphArx 2026` / `Cipharx 2026` strings across all **11** crates (`cipharx-crypto`, `cipharx-ipc`, `cipharx-agent`, `cipharx-cli`, `cipharx-import`, `cipharx-platform`, `cipharx-store`, `cipharx-wasm`, `cipharx-watchtower` + docs/tests) to `"CiphArx v1 <purpose>"` (exact case `CiphArx`, no year, zero backward-compat aliases).
   - Add a workspace conformance test collecting every label constant and failing if any fails `^CiphArx v[0-9]+ [a-z0-9 _:/-]+$` or duplicates another constant.
5. **`G24` CI Workflows, `e2e/web/` & Lockfiles:**
   - Update all 5 `.github/workflows/{ci,apple,android,windows,security-and-web}.yml`: add `RUNE_STRICT_KEYS=1`, `xtask tokens --check` / `brand --check`, explicit `wave8_visual_gate`, Linux package script smoke test, `cargo doc --workspace --no-deps`, macOS `cargo test/clippy` + Safari build, Android `assembleRelease` + `clippy`, Windows workspace `clippy` + `arm64`, real `wasm-pack` in `security-and-web.yml`, and commit `package-lock.json` for `extension/`, `web/`, `e2e/web/`.
   - Fix `e2e/web/fixtures/portal_server.ts` dual-stack / `127.0.0.1` consistency so Playwright specs never flake on IPv6 `localhost`.
6. **Generated Assets & Cleanup:**
   - Run `cargo run -p xtask -- tokens` (regenerating CSS/Swift/Kotlin token outputs from `tokens/cipharx.tokens.json`).
   - Delete stale untracked `basepass/platforms/apple/BasePass.xcodeproj/` and `BasePassFFI.*` when landing back to `basepass`.

---

## §6 Rune Rules for UI Lanes (`W10-B`, `W10-C`, `W10-INT`)

Every UI lane agent **MUST** load the `rune` skill (`/Users/sky/.theuth/skills/rune.md`) and read these **five** Rune docs in `/Users/sky/Develop/misc/rune` before writing a single line of UI code:

1. `/Users/sky/Develop/misc/rune/REACT.md` — state ownership, controlled inputs, focus, overlays, buttons.
2. `/Users/sky/Develop/misc/rune/docs/memory.md` — zero work at rest (`poll() == false`), zero UI-thread I/O/crypto, virtual list hygiene.
3. `/Users/sky/Develop/misc/rune/docs/rust-best-practices.md` — single source of truth, allocation discipline, layout & provenance rules.
4. `/Users/sky/Develop/misc/rune/docs/api-index.md` — layout builders (`El`, `Cx`, `Tx`, `App`, `AppSpec`), `window_drag`, `titlebar_inset`, and key-routing APIs.
5. `/Users/sky/Develop/misc/rune/docs/kit-api-index.md` (and `ARCHITECTURE.md` for the 13-step key-routing pipeline) — `rune-kit-core` widgets and `Kit` tokens.

### Mandatory Pinned `rune@9f5126a` Facts & Guardrails

- **No `Family::Display`:** `rune::Family` does **not** have a `Display` variant in `rune@9f5126a`. Always use `cipharx_theme::fonts::DISPLAY` (`Family::Named("Space Grotesk")`) or `ext.display_h1` / `ext.display_h2` / `ext.wordmark` / `ext.phone_title`.
- **No `El::no_wrap()`:** Does **not** exist in `rune@9f5126a`. Verify text wrapping / truncation methods directly against `/Users/sky/Develop/misc/rune/docs/api-index.md` or `/Users/sky/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a/`.
- **Zero raw hex literals:** Never write `Color::rgb(...)`, `Color::rgba(...)`, or `#rrggbb` in `crates/cipharx-app/src/` or `crates/cipharx-theme/src/`. Always read `Kit` (`k.c.*`) or `CipharxExt` (`ext.*`) tokens sourced from `tokens/cipharx.tokens.json`.
- **Verify before calling:** Before using any unfamiliar `El`, `Cx`, `Tx`, or `rune_kit_core` method, grep `/Users/sky/.cargo/git/checkouts/rune-c9b805e9ed8a3730/9f5126a` — pinned checkout wins over docs.
- **Window drag & chrome:** Place `.window_drag()` **only** on the dedicated `38 pt` non-interactive titlebar strip (`titlebar::titlebar_row`), clearing `cx.titlebar_inset()` on desktop macOS and `safe[0]` on mobile. Never place `.window_drag()` on scrolling containers or interactive parents.
- **Overlays & toasts:** Never wrap toasts in full-viewport `.absolute(0.0, 0.0).w_full().h_full()` containers; pin tight intrinsic bounds with `.pin(...)` + `.wheel_passes_below()`. Mount modals/popovers via root `layer`.
- **Accessibility & keys:** Every interactive card/row must have `.key(...)`, `.role(...)`, `.focusable(true)`, `.press_on_return()`, and `.a11y_selected(...)`; **zero** nested clickable buttons inside clickable rows (WCAG 4.1.2); every build must pass `RUNE_STRICT_KEYS=1`; `virtual_rows_version` must include `(list_rev, selected_id, k.c.bg_base.r.to_bits(), k.is_increased_contrast(), k.text_scale().to_bits())`.
- **Zero work at rest:** `AppSpec::poll` MUST return `false` with zero armed wakes when idle, and TOTP wakes (`TOTP_WAKE_KEY`) MUST never arm in headless scenes or when no TOTP item is selected.

---

## §7 Integrator Verification Gate (`W10-INT`)

Run sequentially on host `333` with `CARGO_BUILD_JOBS=4` and `CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target` (one `cargo` build at a time; never whole-workspace `--release`):

1. **Private Base Re-Pin to `f7cdcd1a` (`W10-PBPIN`):**
   - Update all Private Base git pins in root `Cargo.toml` and `fuzz/Cargo.toml` to `rev = "f7cdcd1a"` (full SHA resolved by cargo fetch), regenerate `Cargo.lock` and `fuzz/Cargo.lock`.
   - Confirm zero references to removed `WalFrameAadVersion` or `decrypt_wal_frame_with_version` anywhere in the repo.
   - **Delete and recreate** any local dev/test SQLite databases written before wire 11 (zero migration code).
   - If any Private Base API changed in `f7cdcd1a`, fix call sites and report any unexpected regression to the Private Base launch desk (`session:01a28986-ff27-7335-9709-e9507163c007`). Do **not** depend on a live v11 relay.
2. **Label Unification (`W10-LABELS`) & Hygiene:**
   - Grep `crates/` for `BasePass 20`, `Cipharx 20`, `CiphArx 20`, `DEFAULT_PRIVATEBASE_AUTH_ISSUER`, `DEFAULT_PRIVATEBASE_JWKS_URL`, `bp-` (in `extension/`/`web/`), and `todo!()` — all must return **0 production matches**.
   - Run the `W10-LABELS` regex + uniqueness conformance test.
3. **Tokens & Formatting:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- tokens
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- tokens --check
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo run -p xtask -- brand --check
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo fmt --all -- --check
   ```
4. **Full Build, Clippy, Docs & Tests:**
   ```bash
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check --workspace --all-targets
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo clippy --workspace --all-targets -- -D warnings
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test --workspace
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target RUNE_STRICT_KEYS=1 cargo test -p cipharx-app --features tooling
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo doc --workspace --no-deps
   CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target cargo check -p cipharx-wasm --target wasm32-unknown-unknown --all-features
   ```
   Also run `extension/` & `web/` `wasm-pack` builds + typecheck + unit tests, and verify Linux packaging scripts reference `cx` cleanly.
5. **Headless `--tree` & `--snap` Visual Gate vs Mockup:**
   - Build `cipharx-app` with `--features tooling` and capture `--tree` + `--snap` for:
     - Desktop (`1180×740`): `lock-dark`, `lock-light`, `workspace-dark`, `workspace-light`, `workspace-contrast`, `views-settings`, `views-shared-vaults`, `views-sends`, `views-requests`, `views-watchtower`, `views-generator`, `desktop-quick-access`
     - Mobile/Tablet (`390×844`, `320×568`, `820×1180`, `2.0x` text scale): `responsive-phone-list`, `responsive-phone-detail`, `responsive-phone-watchtower`, `responsive-phone-generator`, `responsive-phone-settings`, `responsive-tablet-split`
   - Verify geometry assertions (`titlebar == 38 pt`, `sidebar == 200 pt`, `list == 300 pt`, `detail >= 678 pt`, zero traffic-light collisions, zero overflows, `lock/pq-badge` present and muted, real sync footer + gear icon, 5 phone bottom tabs) and inspect PNGs side-by-side against `design/ui-review/snaps/mock-{dark,light}.png` (delegating bulk image audits per session hygiene rules).
6. **Commit & Push:**
   - Land all verified commits cleanly on the integration branch, confirm clean `git status` inside `/Users/sky/Develop/skymoore/basepass` (never touching `/Users/sky`), and push only when instructed by the owner/orchestrator.

## Owner rulings received 2026-12-30 13:53–14:00 (override anything above)

- **No key escrow ever.** No lane may add, request or stub any Private Base or server-side holding/release of key material. Emergency Access wait periods are enforced by the guardian's and owner's CiphArx clients over the CRDT grant table; the Emergency Access UI (`W10-C`) and CLI (`W10-D`) must say plainly that the waiting period is enforced by the apps, not by a server, and that the owner can revoke during it. Remove any "waiting on Private Base escrow" / "not available yet" text for Emergency Access.
- **Share page `Bundle` → "share page kit"** (compose/style Private Base's own components; anything else rejected at submit). Contract not yet written upstream: keep showing "not available yet" for custom share-page content; do not hand-roll a viewer.
- **Private Base is building now** (new pin will be messaged; until then stay on `f7cdcd1a`): `AgentSeat::open`/`open_or_create`; per-viewer-domain `/.well-known` AASA + assetlinks; backup v2 with sealed blobs (v1 deleted); per-DB replica purge without tombstones; postcard/heapless bump; Windows PRF via webauthn.dll. Each stays "not available yet" in CiphArx this wave.
- **Windows security-key unlock** will be tested by the owner on his own Windows machine once the PB commit lands; until then it is labelled untested.
