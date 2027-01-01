<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Handles & Contacts: integration report

Branch `handles` (worktree `arxiph-handles`). Lane output committed as-is in `bb1e4fa`, then `main` (`f498305`) merged in with no conflicts. Contract: `docs/contracts/contract-handles.md`.

## 1. Wiring done (§18)

- **Root `Cargo.toml`**: all 16 `BaseDatum/privatebase` entries and `[patch.crates-io] openmls_sqlite_storage` re-pinned to `9f0ea8530405d60e66b19b006320c529f028c3e8`. Added `handle-directory` (features `bundled`, `test-hooks`) as a workspace dependency. It is a dev-dependency of `arxiph-store`, `arxiph-app` and `arxiph-cli` only. `Cargo.lock` regenerated.
- **arxiph-core**: `pub mod contact_qr; pub mod handles;`.
- **arxiph-store**:
  - `lib.rs`: `#[cfg(full)] pub mod contacts`.
  - `contacts/mod.rs`: exactly the §11.3 listing.
  - `vault.rs`: `contacts_setup: OnceLock<()>` and `contacts_setup_cell()`.
  - `schema.rs`: `contacts::schema::ensure_schema` runs in step 5b. `contact_labels` and `contact_deliveries` were added to `FEATURE_SYNCED_TABLES`, as H-03 asked, so the mobile fast path still registers them.
  - `activity.rs`: the 11 §9.3 variants, in the enum, `as_str` and `parse_str`.
  - `watch.rs`: `ItemChangeEvent::ContactsChanged`.
  - `contacts/setup.rs`: shared `ENV_PRIVATEBASE_HANDLES_URL` and `handles_base_url_from_env()`. The CLI's two copies of that code were deleted.
- **arxiph-agent**: `pub mod agent_handle` plus the 4 re-exports. `contact_labels` and `contact_deliveries` are now in `FORBIDDEN_TABLES`.
- **arxiph-cli**: `Account`, `Handle`, `Contacts` (alias `contact`) and `Share` commands and their dispatch arms. The CLI has one `default_contacts_setup()`; a duplicate was removed.
- **arxiph-app**:
  - `lib.rs`: module exports. Escape calls `contacts_dispatch::dismiss_open_overlay` first.
  - `state.rs`:
    - `NavSection::{Contacts, ContactsInbox}` and `SettingsSection::Account`.
    - `ZeroizingVaultState.contacts`, included in Drop and Debug.
    - `WorkerEvent::Contacts` is routed to the contacts dispatcher.
    - `select_nav` refreshes Contacts, Inbox and Settings › Account.
    - The 17 §13 scenes are appended to `SCENES`. The e2e list is now 97 scenes; main already had 80, not the contract's 78.
    - Audit-trail labels added for the 11 new actions.
  - `worker.rs`:
    - `WorkerCommand::Contacts` and `WorkerEvent::Contacts`, with redacted Debug.
    - `ContactsWorkerState` is part of the worker state.
    - After every unlock path (open, password, PIN, biometric, Recovery Kit reset, and onboarding creation, which goes through the password path), the worker runs `attach_contacts`. This runs `on_vault_unlocked` with `ContactsAuth::Hosted`, after `Unlocked` has been pushed.
    - `detach_contacts` unsubscribes and wipes on lock and when vault bindings are released.
  - `onboarding_state.rs`:
    - `OnboardingStep::Handle`: step 6; Import becomes step 7; `ONBOARDING_TOTAL_STEPS` is 8.
    - New fields `handle_step_available` and `handle`. `handle` is wiped by `wipe_all_secrets`.
    - `handle_step_available` is set only when a Recovery Kit was confirmed and the user did not join an existing account.
    - The step is reached from Biometrics, or directly from the Kit when Biometrics is hidden.
    - New `advance_from_onboarding_handle`.
  - `responsive_state.rs`: on phone, Contacts and Inbox live under the Sends tab.
  - `views/mod.rs`, `views/onboarding/mod.rs` (card width 480), `views/workspace.rs`: main, compact and inspector routes plus `SecondarySplit`. The contacts modals and the share modal are mounted for every unlocked section.
  - `views/sidebar.rs`: Contacts row (count = incoming requests, warning tone) with a nested Inbox row on the guide rail (`sidebar/contacts-children`, `sidebar/inbox-guide`).
  - `views/settings.rs`:
    - 7 tabs, with Account before About. Index and label functions and the round-trip test updated.
    - A shared `refresh_settings_section` helper.
    - `agents_section(state, unlocked, …)` puts `agent_address_card` first on both the iOS and non-iOS branches (4e).
  - Share entry points:
    - `views/detail.rs`: `detail/share-contact-btn` is an icon button. A labelled button overflowed the header at 2× text scale.
    - Phone action sheet: `responsive/sheet-share-contact-btn`.
    - `views/sends.rs`: `sends/share-contact-btn`.
    - `views/shared_vaults.rs`: `shared-vaults/invite-contact-btn`.
    - `views/requests.rs`: `requests/ask-contact-btn`.
  - `views/responsive.rs`: section titles for Contacts and Inbox.
  - `mobile_bridge.rs`: see 4f.
- **Platforms**: contact links live on `link.arxiph.com/c/` (owner decision; the separate contact-link host this lane first added was removed in `handles-account-fixes`). iOS and macOS use the existing `applinks:link.arxiph.com`; Android has an intent filter for `https://link.arxiph.com/c/` (R21). `arxiph-ffi` was not changed (R19).

## 2. Decisions on the known gaps

- **4a, Share from a contact.** New `contacts_dispatch::open_share_for_contact(state, contact_id, tx)`.
  - The recipient is fixed to the contact.
  - The share modal gains an item picker (`ShareModalState.item_picker`): a "What to share" filter field plus up to 5 shareable items (`share-contact/item/{index}`). The selected item, or else the first shareable item, is preselected.
  - `choose_share_item` rebuilds the Send copy. An item that is not decrypted yet is loaded by the worker (`LoadItem`), and `share_item_loaded` finishes it when `ItemLoaded` arrives.
  - A Key-changed contact still opens the key-change review first.
  - With no shareable item there is a toast (`SHARE_NO_SHAREABLE_ITEMS`). The old fallback that navigated to All Items is gone.
  - Tested by `contact_share_lets_user_pick_the_item`.
- **4b, "Save and give to an agent…".** `seats::build_grant_seat_modal` is now mounted globally in `views/workspace.rs`, and the per-view mounts in `seats.rs` were removed, along with their now-unused `layer` parameter. `worker_save_inbox_for_agent_opens_seat_modal` now asserts that `seats/grant-modal` renders over the Inbox.
- **4c, Password-protected Send before any preview exists.**
  - New field `ContactsViewState.inbox_password_entry_id`.
  - On `E7804` (password required) or `E7803` (wrong password), the Inbox inspector shows an inline password card: `inbox/password-input` (secure) and `inbox/password-open-btn`, with `INBOX_PASSWORD_PROMPT` or `INBOX_PASSWORD_WRONG`.
  - The typed password is passed to both Preview and Save.
  - Tested by `inbox_password_required_shows_inline_prompt`.
- **4d, Contacts events during onboarding.** H-09's `apply_contacts_event_onboarding` was checked end to end. `AccountUpdated`, `EmailCodeSent`, `HandleChecked`, `MyHandleUpdated`, `ContactLinkUpdated`, `DirectoryStatus` and `Error` land in both `ob.pending_vault.contacts` and `ob.handle`. The worker's unlock path runs contacts setup for a newly created vault. Tested by `onboarding_handle_step_follows_contacts_events`: sign-in reveals the claim field, an error shows inline, a claim shows the handle, and Continue goes to Import.
- **4e, Agent address card.** Done; see §1 settings.
- **4f, Scanned payloads.** `mobile_bridge::submit_scanned_payload` no longer sends `InviteScanSubmit` directly. It pushes a new `WorkerEvent::ScannedPayload` into the UI inbox. `AppState` then calls `contacts_dispatch::route_scanned_payload` and falls back to `InviteScanSubmit { pasted: false }` only when that returns `false`.
- **4g, Typed key-change error.** Contained change: `ContactsEvent::Error { message, code: Option<u32> }`, where `code` is `StoreError::privatebase_code()`. The share modal now routes to the key-change modal on `code == Some(6219)` instead of matching the message text. The same code field drives 4c.
- **4h, Nickname length check.** `ContactsService::set_nickname` validates the 64-character limit before reading the contact.
- **4i, `TextEdit` defaults.** H-09's manual `impl Default` blocks are kept.

## 3. Fixes to lane code and other deviations

1. **Hang on joined devices.** `AccountService::status()` calls hosted auth's `enabled_methods()` over the network. Run inline on unlock, it blocked the worker's single-thread runtime, so vault close and later commands waited. It hung `onboarding_flow::join_from_device…` and starved the other onboarding tests.
   - New `AccountService::local_status()` (additive to §11.3.3): no network, offline sign-in methods. Unlock snapshots use it.
   - `status()` now bounds `enabled_methods` at 3 s and falls back offline.
   - Settings › Account sends `RefreshAccount` to fetch the real methods.
   - `AccountUpdated` toasts only when the state changes from signed out to signed in.
2. **No desktop passkey for hosted sign-in.** `ContactsAuth::Hosted.passkey` is `mobile_bridge::passkey_authenticator()`, i.e. the platform passkey bridge on mobile. On desktop it is `None`, so desktop signs in by email code. Handing the CTAP security-key authenticator to hosted auth made Private Base enumerate HID devices and hang the worker tests. The contract wanted "the same authenticator as `EnrollPasskeyPrf`".
3. **Loopback test harness** (H-05, H-14). Private Base serves a device-reached Send only while the sender's sync runs, and its process-wide Share-by-Link LAN listener binds to the first runtime that registers a link. Changes:
   - The sender calls `start_sync()`.
   - Opens retry on `E7802` for up to 30 s.
   - `contacts_loopback.rs` runs all 11 tests on one shared runtime, and the two Send-serving tests hold a lock. Test bodies are otherwise unchanged.
4. **`settings_account_tab_present_before_about`**: matched `settings/tabs`, but element paths percent-encode keys (`settings%2Ftabs`). Fixed.
5. **Existing onboarding tests** (`onboarding_flow`, `mobile_onboarding_flow`) pinned Biometrics→Import. They now expect Handle, then Import.
6. **Phone verify sheet**: the footer overflowed at 2× text. It is now full-width, wrapping and right-aligned.
7. **Scene list**: `contacts_scenes::CONTACTS_SCENES` was a duplicate of `SCENES` and was removed. The 17 entries live in `state::SCENES`.
8. **`NavSection::AllItems`** (H-11) does not exist; the code now uses `NavSection::All`.
9. **Clippy (`-D warnings`, current toolchain) on files the lanes did not touch, all present on main:** `arxiph-ffi/src/vault.rs` (`expect_err`), `views/sync_diagnostics.rs` (needless `&` pattern), `arxiph-ios-host/src/lib.rs` (collapsible `if`, complex type), and `mobile_bridge.rs` (complex types, now `BackupExcludeHook` / `AutoFillSyncHook`). Fixed so the workspace is clean.
10. **Contract deviations the lanes already recorded, kept as written:**
    - Hand-written `Debug` that redacts contact ids (`ContactsNotice`, `LookupView`).
    - Extra `Serialize` derives.
    - `ContactsSnapshot.link = None`: refreshes never mint a link.
    - `OpenInboxInBrowser` copies the URL through the concealed clipboard, because there is no off-thread URL opener (A-6).
    - `VerifyEmailCode` keeps the OTP id in worker state.
    - CLI `--grant-agent` is a bool flag.
    - The `{agent}` value is filled into `SHARE_AGENT_VAULT_REFUSED`.

## 4. Post-quantum audit after integration

I added no cryptographic primitive or call. The wiring only routes the lanes' calls, which all go through Private Base `9f0ea853`:
- hybrid Ed25519+ML-DSA-65 signatures;
- X-Wing sealing;
- BLAKE3 security codes;
- XChaCha20-Poly1305 Send and contact-link ciphertext;
- PQ-hybrid TLS.

The only classical parts are the §9.2 named exceptions: ECVRF labels, blind-RSA tokens, and WebAuthn sign-in. None protects vault data.

Other checks:
- No Arxiph-side classical-only path exists.
- `handle-directory` is dev-only.
- New code has no `unsafe`, `todo!` or `unimplemented!`, and uses `rune` only inside `arxiph-app`.
- New tests do not use `OsDefault`.

The H-14 doc updates (`docs/threat-model.md`, `docs/crypto-inventory.md`) are in the lane commit.

## 5. Tests

All runs used `ARXIPH_KEYSTORE=memory` or `InMemoryTest`. No test touches the login keychain, a real vault, or `/Applications/Arxiph.app`.

**Per-crate gates (§19):**

| Crate | Test | Result |
| :--- | :--- | :--- |
| arxiph-core | `handles_core` | 17 / 17 |
| arxiph-agent | `agent_handle` | 5 / 5 |
| arxiph-store | `contacts_offline` | 10 / 10 |
| arxiph-store | `contacts_loopback` | 11 / 11 |
| arxiph-cli | `cli_account_handle` | 6 / 6 |
| arxiph-cli | `cli_contacts_share` | 7 / 7 |
| arxiph-app | `contacts_headless` | 11 / 11 (8 contract + 3 new for 4a, 4c, 4d) |
| arxiph-app | `contacts_worker_flow` | 5 / 5 |
| arxiph-app | `e2e_desktop_rune` | 9 / 9 (97 scenes) |
| arxiph-app | `onboarding_flow` | 14 / 14 |
| arxiph-app | `mobile_onboarding_flow` | 1 / 1 |
| arxiph-app | `responsive_headless` | pass |

**Workspace** (`cargo test --workspace --no-fail-fast -- --test-threads=2`): 813 passed, 1 failed, 3 ignored.

| Crate | Passed | Failed | Ignored |
| :--- | ---: | ---: | ---: |
| arxiph-agent | 35 | 0 | 0 |
| arxiph-app | 169 | 0 | 2 |
| arxiph-cli | 131 | 0 | 0 |
| arxiph-core | 38 | 0 | 0 |
| arxiph-crypto | 28 | 0 | 0 |
| arxiph-ffi | 44 | 0 | 0 |
| arxiph-import | 21 | 0 | 0 |
| arxiph-ios-host | 39 | 0 | 0 |
| arxiph-mcp | 36 | 0 | 0 |
| arxiph-native-host | 34 | 0 | 1 |
| arxiph-platform | 26 | 0 | 0 |
| arxiph-proxy | 13 | 0 | 0 |
| arxiph-ssh | 31 | 0 | 0 |
| arxiph-store | 82 | 0 | 0 |
| arxiph-theme | 13 | 0 | 0 |
| arxiph-wasm | 34 | 0 | 0 |
| arxiph-watchtower | 19 | 0 | 0 |
| arxiph-win-plugin | 12 | 0 | 0 |
| xtask | 8 | 1 | 0 |

**Pre-existing failure:** `xtask tokens_codegen::generated_token_and_icon_files_are_up_to_date` fails with "`crates/arxiph-theme/src/icons.rs` out of date; run `cargo xtask tokens`". This branch changes nothing under `crates/arxiph-theme`, `xtask/` or `assets/` relative to main, so main fails the same way. It was not fixed: AGENTS.md reserves `xtask/` and `assets/`. The security-key test reported failing on main passed in this run.

**Static checks:** `cargo clippy --workspace --all-targets -- -D warnings` is clean, and so is `cargo fmt --all -- --check`.

## 6. Snapshots

`lane-reports/handles-snaps/<scene>-{desktop|phone}.png` plus `.tree.json` and `.log`.
- 13 desktop scenes at 1280×800, each also rendered at 390×844.
- 4 `responsive-phone-*` scenes at 390×844.
- 30 renders in total, all rc 0, no duplicate-key warnings.
- Rendered headless with an isolated `HOME` and `ARXIPH_KEYSTORE=memory`.
- All 17 scenes also pass `assert_clean_frame_at_rest` in 4 contrast modes and at 2× text scale (`contacts_headless`).
- Reviewed by eye: no clipping or overflow, Faience accents only.

## 7. Open for a human

- **A-1 / A-4 / G5, console configuration for app `16b298ce…`:** hosted auth (passkey RP `arxiph.com` plus email OTP), handles enabled, blocked list. Not verified. Until it is done, every directory call fails with `E6200`/`E6212`.
- **A-8:** `link.arxiph.com/c/` landing page and `.well-known` association files.
- **Desktop passkey sign-in:** desktop uses email code only; see §3.2.
- **A-3:** Apple device-only key-storage change. Only automated tests ran; the macOS and TestFlight smokes (§19) are still to do.
- **A-9:** LAN AddContact confirmation. Not exercised; it needs two devices.
