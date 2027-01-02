<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Arxiph Handles & Contacts — Frozen Contract (`handles`)

> **Status:** FROZEN for the writer swarm. Defaults in §15 ("Rulings needed") are in force until the owner overrides one.
> **Branch / worktree:** `handles` at `/Users/sky/Develop/skymoore/arxiph-handles`, based on `origin/main` `045f1e1`.
> **Private Base pin (current):** `054458ec40ecf1914bd8cf2ac8158d27297703a9` (root `Cargo.toml:46-61` plus the `[patch.crates-io]` `openmls_sqlite_storage` line at the end of the file).
> **Private Base pin (required by this contract):** `9f0ea8530405d60e66b19b006320c529f028c3e8` (`BaseDatum/privatebase` `origin/main`, 2026-12-31 23:54 UTC, 93 commits after `054458ec`; `054458ec` is an ancestor). §2 lists the API delta.
> **Rune pin:** `https://github.com/anomalyco/rune.git` @ `9f5126a8ce8e92dda7b061b36487900e30b3219a` (unchanged).
> **Owner request (verbatim intent):** "implement the new handles feature in arxiph. I want users to be able to have contacts and share secrets with people by handle, and if possible agents should be able to have @*-agent handles too."
> **Inputs read:** Private Base `docs/contract-handles.md`, `docs/handles.md`, `crates/privatebase/src/{handles,contacts,auth}.rs`, `crates/sync-engine/src/{handles,contacts}/**`, `crates/handle-log/src/{syntax,reserved,link}.rs`, `crates/handle-directory/src/testing/**`, `crates/privatebase/tests/{handles_api,contacts_api}.rs`, all at `9f0ea853`; `privatebase-platform` `origin/main` (`crates/privatebase-control-plane/src/handles/**`, migration `0042_handles.sql`); Arxiph `crates/**`, `docs/contracts/wave-7.md`, `wave-8.md`, `docs/threat-model.md`, `docs/crypto-inventory.md` at `045f1e1`.
> **Markers:** **[V]** verified in code at the revs above (path given). **[A]** assumption the named lane or the integrator must check first (§20). **[INFERENCE]** reasoned, not observed.

**One-sentence summary.** An Arxiph user may sign in to Private Base (optional, free, no Virtual Device), claim one handle such as `@sky`, add other people by handle, contact link, or in person, verify them with a 60-digit security code or QR, and then share a login or note (as a one-time Send), a Request, or a shared-vault invitation to a contact or a typed `@handle`; agents are reached at `@<owner>-agent`, which routes the delivery to the owner, who grants it to an agent seat through the existing use-only grant model.

---

## 0. Swarm rules (binding on every lane)

1. **Writers never compile or run anything.** No `cargo`, `rustc`, test runners, `xcodebuild`, `gradle`, `npm`. No mutating `git` (`add`, `commit`, `checkout`, `reset`, `stash`, `push`). Read-only inspection is allowed.
2. **File ownership is disjoint (§17).** A lane creates or edits only the files listed for it. Every file not listed for a lane belongs to the integrator (§18), even when a lane "just needs one line" there. Lanes that need such a line state it in their lane report under "Integrator requests".
3. **Interfaces in §11 are frozen.** Type names, field names and order, variant names and order, function names, argument order and return types are exact. A lane that believes an interface is wrong writes the code to the contract anyway and records the problem in its lane report.
4. **Read before you write.** Every lane reads the existing files named in its "May read" list to match local conventions (imports, error helpers, `Debug` redaction, key naming). Private Base sources at rev `9f0ea853` can be read with `git -C /Users/sky/Develop/BaseDatum/privatebase show 9f0ea853:<path>` (read-only; never modify that repo).
5. **No stubs.** No `todo!()`, `unimplemented!()`, placeholder strings or fake success paths. A path that cannot work on Private Base today returns the error named in §10, never a pretend result.
6. **Security invariants (all lanes).** No handle, contact id, fingerprint, security code, contact link, link URL, intro or note text in `tracing` output, `Debug`, `Display` of errors, or CLI stderr diagnostics. `Debug` impls on new types redact those fields (`"[REDACTED]"`), following `crates/arxiph-store/src/sends/mod.rs` (`CreatedSend`). URLs and QR payloads that grant access are `SecretString`.
7. **Rune confinement.** Only `crates/arxiph-app` files use `rune`/`rune-kit-core`. `arxiph-core`, `arxiph-store`, `arxiph-agent`, `arxiph-cli` stay Rune-free and `#![forbid(unsafe_code)]`.
8. **No Arxiph server.** Everything goes through `privatebase` APIs (hosted auth, handle directory, relay, Virtual Device). Nothing in this contract adds a backend, relay, hosted API or deployment.
9. **Tests never touch the user's keychain.** Store/CLI tests use `privatebase::QuickstartKeystore::InMemoryTest`; app worker tests use `KeystoreSelection::Memory` or `ARXIPH_KEYSTORE=memory`; subprocess CLI tests set `ARXIPH_KEYSTORE=memory` and remove `PRIVATEBASE_QUICKSTART_KEYSTORE`.
10. **Lane report.** Each lane writes `lane-reports/H-XX.md` with: 1) Lane and base SHA; 2) Files written; 3) Contract sections implemented, each with a checkbox; 4) Post-quantum audit (every primitive touched, PQ/hybrid/classical and why); 5) Integrator requests; 6) Known risks and `[A]` items checked.

---

## 1. Verified ground truth

### 1.1 Private Base `origin/main` (`9f0ea853`)

| Fact | Evidence |
| :--- | :--- |
| Per-app handles and contacts ship in the engine and the Rust front door behind the `sync` feature. `db.handles()` and `db.contacts()` are borrowed sub-handles. | **[V]** `crates/privatebase/src/lib.rs` (`#[cfg(feature = "sync")] pub mod contacts; pub mod handles;`), `crates/privatebase/src/handles.rs:257-374`, `contacts.rs:64-248`. |
| Re-exported at the `privatebase` crate root: `ConnectOptions, ConnectTarget, Contact, ContactEvent, ContactId, ContactRequest, ContactStateKind, Contacts, DeliveryOutcome, PinProvenance, ReceivedLink, SecurityCode, Verification, ContactLink, HandleAvailability, HandleRulesInfo, Handles, HandlesAlarm, HandlesConfig, HandlesStatus, MyHandle, ResolvedHandle, ResolvedStatus`, plus hosted auth `AuthConfig, AuthError, AuthState, AuthStatus, ExternalTokenProvider, OtpStarted, OtpTarget, PasskeyAuthenticator, SignInOutcome`. | **[V]** `crates/privatebase/src/lib.rs:250-256` and the `+pub use contacts::{…}` / `handles::{…}` block. |
| Handle syntax: optional leading `@`, ASCII only, lowercased, nickname `^[a-z][a-z0-9_]*[a-z0-9]$`, no `__`, length `min_len..=max_len` (3..=32 default), optional `.NN` discriminator only when the app requires it. **The hyphen `-` is never valid.** | **[V]** `crates/handle-log/src/syntax.rs`; `docs/contract-handles.md` §4.1. |
| Platform reserved list is fixed (`admin`, `support`, `me`, `all`, …, 27 names). Developer lists accept exact names and `prefix*` patterns only (no suffix patterns). | **[V]** `crates/handle-log/src/reserved.rs:12-74` (`matches_pattern` rejects `*` anywhere but the last byte). |
| Claim, change, release **and blind-token issuance** need a signed-in hosted-auth (or bring-your-own) user; lookups, availability checks, contact-link open and connect requests spend blind tokens, so every directory call needs a signed-in user on that device. Without auth: `E6211`. | **[V]** `crates/sync-engine/src/handles/claim.rs:52,220,279` (`require_bearer`), `http.rs:177-180` (`POST /tokens` with bearer), `errors.rs:37,88`. |
| The handles engine binds to hosted auth **when it is first built** (first `db.handles()`/`db.contacts()` call): `get_or_init(db, self.db.auth.get().cloned())`. Auth configured later is never seen by that engine; app id falls back to the manifest or zeros. | **[V]** `crates/privatebase/src/handles.rs:216-233,268-272`; `crates/sync-engine/src/handles/config.rs` `resolve_handles_config_with_dirs` (`app_id = auth_cfg… .or(manifest.app_id).unwrap_or([0u8; 16])`). |
| `db.handles().configure()` may be called once and only before the engines are built. | **[V]** `crates/privatebase/src/handles.rs:203-212`. |
| Engines are built lazily; the background scheduler (inbox polling at the share poll interval, daily monitor, weekly tree-head beacon) starts with them, on the tokio runtime that was current when `PrivateBase` was opened. Nothing is polled until some handles/contacts call builds the engines. | **[V]** `crates/privatebase/src/handles.rs:151-200` (`spawn_contacts_scheduler`), `crates/sync-engine/src/contacts/scheduler.rs:68-135`. |
| Contacts, own handle state, outbox, received link deliveries and spent nonces are **synced** engine tables (`_privatebase_contacts`, `_privatebase_handle_state`, `_privatebase_contact_outbox`, `_privatebase_contact_received`, `_privatebase_contact_spent`, `_privatebase_contact_identity` sealed). Tokens and the log cache are device-local. | **[V]** `docs/handles.md` §5. |
| Contact identity per (account, app): hybrid Ed25519 + ML-DSA-65 signing key and X-Wing wrapping key; every device of the account holds it. Cards, bindings, tree heads, requests, accepts and envelopes are hybrid-signed; payloads are X-Wing sealed. | **[V]** `crates/sync-engine/src/contacts/types.rs` (`ContactIdentitySecret`), `docs/handles.md` §3. |
| Classical exceptions inside Private Base handles: ECVRF-EDWARDS25519-SHA512-TAI for labels (privacy of the handle set only), RFC 9474 blind RSA tokens (quota metering only). | **[V]** `docs/contract-handles.md` §4.2, §9.2, rulings R2, R8. |
| Security code: 60 digits, 12 groups of 5, identical on both sides, independent of the handle; QR payload `privatebase-contact-verify:v1:<base64url(app_id‖fp_a‖fp_b)>`. | **[V]** `docs/handles.md` §3; `crates/sync-engine/src/contacts/classify.rs:48-58`. |
| Consent: nothing but a connect request reaches a recipient before they accept; blocks are by key and survive renames. | **[V]** `docs/contract-handles.md` §7.3, §8.1. |
| Delivering to a contact in `OutgoingRequest` state queues the payload in the synced outbox until they accept (30-day expiry); `Accepted` sends now; `IncomingRequest`/`Declined`/`Removed` → `E6217`; `Blocked` → `E6218`; unacknowledged key change → `E6219`. | **[V]** `crates/sync-engine/src/contacts/share_bridge.rs:100-114` (`check_contact_deliverable`). |
| `ShareOptions.to_contact` and `InviteOptions.to_contact: Option<ContactId>` exist; `PendingShareOffer.from_contact: Option<ContactId>` is set for offers that arrived in a contact envelope. | **[V]** `crates/sync-engine/src/share/types.rs:211`, `share/roles/api_types.rs:118`, `contacts/share_bridge.rs:334-346`. |
| `contacts().send_link(contact, url, note)` delivers any URL that `link_core::decode_link_url` accepts (any host, `#` fragment, ≤ 2,048 chars); note ≤ 280 UTF-8 bytes. The front door discards the `DeliveryOutcome` and returns `()`. | **[V]** `crates/sync-engine/src/contacts/link_delivery.rs:25-78`; `crates/privatebase/src/contacts.rs:164-173`. |
| Contact links: `ContactLink { url: "https://<link_host>/c/#<b64>", app_uri: "privatebase://contact/v1/<b64>", created_at_unix_secs }`. `link_host` comes only from `privatebase.json` (`hosted.hosted_viewer_host`, `hosted.link_host`, `hosted.link_base`), else `privatebase.io`. `HandlesConfig` has no link-host field. `decode_contact_link` accepts any `https://<host>/c/#…` host. | **[V]** `crates/sync-engine/src/handles/config.rs` (`DEFAULT_LINK_HOST = "privatebase.io"`, `read_manifest_handles_settings`), `crates/handle-log/src/link.rs:27-31,73-130`. |
| Offline LAN add: `contacts().lan_show() -> String` (`privatebase-lan-pair://v1/…`, purpose `AddContact`) and `contacts().lan_scan(payload).await -> Contact` (provenance `Lan`, marked verified). No directory, no sign-in. | **[V]** `crates/privatebase/src/contacts.rs:202-230`. |
| Delivery window without a Virtual Device: the relay mailbox keeps at most 8 messages per rendezvous for 24 h, but receivers poll only the previous, current and next rendezvous period (`inbox_period_secs = 3600`). A delivery posted in hour *p* is read only if the recipient polls before the end of hour *p+1* (1–2 h). The recipient's Virtual Device durable inbox, when present, removes that limit. There are no delivery receipts. | **[V]** `crates/relay-server/src/types.rs:380-385`; `crates/sync-engine/src/share/offer.rs:339-358`; `share/setup.rs:1237`. |
| Hosted directory: the platform implements the SDK routes, Postgres store, epoch worker, key rotation and console on `privatebase-platform` `origin/main` (migration `0042_handles.sql`). Whether it is deployed and enabled for Arxiph's app `16b298ce987a15b1100107555f7a8ca2` was **not** verified. | **[V]** `privatebase-platform` `crates/privatebase-control-plane/src/handles/**`; deployment **[A-1]**. |
| Agent seats have their own hybrid seat keys but no Private Base account, hosted-auth identity or contact identity; nothing in `handle-log`, `handle-directory`, `sync-engine/src/{handles,contacts}` mentions agents or seats. | **[V]** `crates/agent-seat/src/seat/handle.rs` (seat keys only); grep of the three trees for `agent|seat` returns only an HTTP user-agent string. |
| Passkey sign-up through hosted auth, when the authenticator supports PRF and the vault is unlocked, adds a PRF key factor and publishes hosted envelope v1 (the local database key sealed under the passkey PRF) to the hosted auth service. Email one-time-code sign-in does not. | **[V]** `crates/sync-engine/src/hosted_auth/client_flows/sign_in.rs:57-115` (`add_prf_factor` + `sync_envelope`), `:118-163`. |

### 1.2 Arxiph `045f1e1`

| Fact | Evidence |
| :--- | :--- |
| No handle, contact or `@handle` concept exists anywhere in the app, store, CLI or agent crates. | **[V]** scout grep; `crates/arxiph-app/src/**`. |
| Arxiph never configures hosted auth today; `ctap_prompt.rs` and `mobile_bridge.rs` implement `PasskeyAuthenticator` for local PRF unlock with `ARXIPH_UNLOCK_RP_ID = "arxiph.com"`. | **[V]** `crates/arxiph-app/src/desktop/ctap_prompt.rs:38,346-420`, `mobile_bridge.rs:18,147`. |
| App id `16b298ce987a15b1100107555f7a8ca2`, publishable key `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, relay `tls://relay-0.fra1.relay.privatebase.io:7443`, Send/Request link host `link.arxiph.com`, Virtual Device only from `ARXIPH_PRIVATEBASE_VD_ADDR`. | **[V]** `crates/arxiph-core/src/project.rs:34-43`; `crates/arxiph-store/src/vault.rs:73-186`. |
| `ArxiphVault` wraps `Arc<PrivateBase>` (`vault.privatebase()`); store features `sync` → `privatebase/sync`, `full` → `sync` + `privatebase/full`. | **[V]** `crates/arxiph-store/src/vault.rs:374-552`, `crates/arxiph-store/Cargo.toml`. |
| Schema "migrations" are idempotent `CREATE TABLE IF NOT EXISTS` plus per-module `ensure_schema(pb)` called from `initialize_schema` on every unlock; the only in-place upgrade is `ensure_vault_meta_security_level_column`. This is the migration mechanism this contract uses. Synced tables: TEXT primary key, `DEFAULT` on every `NOT NULL`, no `UNIQUE`/`CHECK`/`AUTOINCREMENT`/cascades; local-only tables use the `_arxiph_` prefix. | **[V]** `crates/arxiph-store/src/schema.rs:344-440`; `emergency/schema.rs:92-106`. |
| UI: `NavSection` drives navigation (no route enum); Settings tabs `Appearance, Security, Agents, Sync & Devices, Import & Export, About`; sidebar groups Vaults / Kinds / Security with Requests nested under Sends; Settings and Lock in the footer. | **[V]** `crates/arxiph-app/src/state.rs:110-119,172-238`; `views/sidebar.rs:12-337`; `views/settings.rs:66-78`. |
| Worker: `WorkerCommand::{Views, FeatureViews, Desktop}` nest feature enums; handlers return `bool` ("items changed"); errors surface as `Error { message }` strings → toast. | **[V]** `crates/arxiph-app/src/worker.rs:98-835,3168-3190`; `views_worker.rs:31-164`. |
| Scenes: `state::SCENES` (78 entries); `tests/e2e_desktop_rune.rs:211-355` asserts the exact ordered list and count; names starting `responsive-phone-` render at 390×844. | **[V]** `crates/arxiph-app/src/state.rs:4464-4714`; `tests/e2e_desktop_rune.rs`. |
| Associated domains: `applinks:link.arxiph.com`, `webcredentials:arxiph.com` (iOS and macOS); Android intent filter host `link.arxiph.com`. | **[V]** `platforms/apple/ArxiphApp/ArxiphApp.entitlements:19-22`, `platforms/apple/macOS/Arxiph.entitlements:40-43`, `platforms/android/app/src/main/AndroidManifest.xml:39`. |

---

## 2. Private Base re-pin and API delta

### 2.1 Pin

The integrator re-pins **every** `BaseDatum/privatebase` entry in root `[workspace.dependencies]` (16 lines, `Cargo.toml:46-61`) **and** the `[patch.crates-io]` `openmls_sqlite_storage` entry to `9f0ea8530405d60e66b19b006320c529f028c3e8`, adds one new workspace dependency, and regenerates `Cargo.lock`:

```toml
handle-directory = { git = "https://github.com/BaseDatum/privatebase.git", rev = "9f0ea8530405d60e66b19b006320c529f028c3e8", default-features = false, features = ["bundled", "test-hooks"] }
```

`handle-directory` is a **dev-dependency only** (`arxiph-store`, `arxiph-app`, `arxiph-cli` tests). It never links into a shipped binary (rule 8).

### 2.2 API delta `054458ec..9f0ea853` visible from Arxiph

| Change | Arxiph impact |
| :--- | :--- |
| `ShareOptions` gains `to_contact: Option<ContactId>` (`#[serde(default)]`). | None today: both constructions use `..ShareOptions::default()` / `ShareOptions::role(..)` (`crates/arxiph-cli/src/commands/shared.rs:254-262`, `crates/arxiph-app/src/feature_views_worker.rs:368`). |
| `InviteOptions` gains `to_contact`. | None: built with `InviteOptions::role(..)` (`crates/arxiph-store/src/shared/rbac.rs:247`). |
| `PendingShareOffer` gains `from_contact: Option<ContactId>`. | Any struct literal or exhaustive destructuring of `PendingShareOffer` breaks; none found by grep **[A-2]**. |
| `LanPairingPurpose` gains `AddContact`. | Exhaustive `match` on a Private Base `LanPairingPurpose` value breaks. Arxiph only converts *into* it (`crates/arxiph-cli/src/commands/sync.rs:40-46`); `crates/arxiph-store/src/sync_control.rs:202` passes it through **[A-2]**. |
| `RecoverOptions` and `RecoveryRuntimeConfig` gain `platform_recovery: PlatformRecoveryPolicy`. | Struct literals without `..Default::default()` break; none found by grep **[A-2]**. |
| `privatebase` re-exports `ShareInboxError, ShareInboxStatus, ShareInboxStep`, `share_inbox_status()`, `DEFAULT_DEVICE_ONLY_KEY_STORAGE`, `configure_device_only_key_storage`, `device_only_key_storage`. | Additive. |
| `encrypted-sqlite` Apple keychain items gain a `device_only` accessibility mode frozen from `key_storage::frozen_device_only_key_storage()`. | Behaviour change on Apple key storage (device-only accessibility default). The integrator runs the existing Apple keystore tests and the macOS smoke (§19) before merging **[A-3]**. |
| `relay-server` mailbox logging; `virtual-device-protocol` `UNSPECIFIED_RECOVERY_STORAGE_ID`. | Additive. |
| Engine: +13k lines in `sync-engine` (handles, contacts, MLS transport, share offer inbox, VD recovery publish). | Compile and test at the integrator gate; no source-level break beyond the rows above was found. |

### 2.3 App configuration required (console, not code)

These are Private Base console settings for app `16b298ce987a15b1100107555f7a8ca2`. None is a server Arxiph runs.

1. **Hosted auth enabled** with methods `passkey` and `email_otp`; passkey relying party `arxiph.com` (related origins for the apps) **[A-4]**.
2. **Handles enabled**: `min_len = 3`, `max_len = 32`, discriminator **off**, `hold_days = 30`, intros **on**, `lookup_tokens_per_day = 200`, `connect_tokens_per_day = 20` (ruling R4, R17).
3. **Blocked list**: exact names `arxiph`, `arxiph_support`, `arxiph_team`, `privatebase_support`; prefix pattern `arxiph*` (reserved for the developer).
4. **Reserved list**: none beyond the platform default.

---

## 3. Scope and non-goals

### 3.1 In scope

- **A. My handle** — optional Private Base sign-in, availability check, claim, show, change, release, contact link (show, reset, delete), reset security code, directory status and alarms; Settings › Account; optional onboarding step.
- **B. Contacts** — add by handle, contact link or in person (LAN QR); connect requests (accept / decline / block); nickname; verify by 60-digit code or QR; trust states; key-change handling; remove; block / unblock; synced across the user's devices.
- **C. Share by handle** — share a login or note (as a new one-time Send), a newly created or just-created Send, a shared-vault invitation, or a Request to a contact or a typed `@handle`; recipient Inbox (open, save to vault, answer request, accept vault invite, dismiss); honest offline behaviour.
- **D. Agent handles** — `@<handle>-agent` addresses routed to the owner; owner-approved, use-only grants through the existing seat model; CLI `arx account`, `arx handle`, `arx contacts`, `arx share --to @handle`.
- **E–G.** Threat model, crypto inventory, audit events, errors, strings, tests.

### 3.2 Non-goals (v1)

1. Live-synced sharing of a single item. Sharing an item sends a **copy** (ruling R7); ongoing sharing uses a shared vault.
2. Messaging, direct-message shares, MLS groups with contacts (`contacts().direct_share` is not used).
3. Profiles, avatars, search, prefix match, "people you may know".
4. Agents initiating connects, shares or lookups; agents receiving vault membership.
5. Contacts in the AutoFill extensions or `arxiph-ffi` (ruling R19).
6. Any Arxiph-side server, relay, directory or retry service.

---

## 4. Product model and placement

### 4.1 Where things live

| Surface | Placement | Key / enum |
| :--- | :--- | :--- |
| **Contacts** | Sidebar **Vaults** group, a row after "Shared Vaults" and before "Trash". Count = incoming connect requests. | `sidebar/nav/contacts`, `NavSection::Contacts`, slug `contacts`, label `Contacts` |
| **Inbox** | Child row nested under Contacts (same guide-rail pattern as Requests under Sends). Count = unhandled inbox entries (connect requests excluded). | `sidebar/nav/contacts-inbox`, `NavSection::ContactsInbox`, slug `contacts-inbox`, label `Inbox` |
| **My handle, sign-in, contact link, agent address, directory status** | **Settings › Account** (new tab, inserted before "About"). | `SettingsSection::Account`, tab label `Account`, compact label `Account` |
| **Agent address card** | Settings › Agents (existing tab), first card. | rendered by `views::account_settings::agent_address_card` |
| **Onboarding** | Optional step "Choose a handle" after "Biometric unlock", before "Import vault". | `OnboardingStep::Handle`, label `Choose a handle` |
| **Share entry points** | Item inspector button "Share with contact…"; Send-created modal button "Send to a contact…"; shared-vault inspector button "Invite a contact…"; Request-created modal button "Ask a contact…". All open the same share modal. | `views::share_to_contact` |
| **Phone (390×844)** | Contacts and Inbox live under the existing `MobileTab::Sends` tab (which already holds Sends, Requests, Shared Vaults). Settings › Account is a Settings tab. | `MobileTab::for_nav(Contacts \| ContactsInbox) = MobileTab::Sends` |

### 4.2 Layout rules

- **Desktop (Expanded):** Contacts and Inbox use `desktop_main_mode() == SecondarySplit` (list + inspector), like Sends. Settings › Account uses the Settings full-width panel.
- **Phone (Compact, 390×844):** list view first (`MobilePane::List`); selecting a contact or inbox entry switches to `MobilePane::Detail`; modals render as full-height sheets using the touch kit (`k.with_touch_controls(true)`, 44 pt targets). The 60-digit code wraps into 4 rows of 3 groups on phone and 3 rows of 4 groups on desktop.
- Every element carries a unique key under the prefixes `contacts/`, `inbox/`, `share-contact/`, `settings/account/`, `onboarding/handle/` (strict keys are on).
- Brand: Faience `#44c4c0` dark / `#0b5d63` light accents via `arxiph-theme` tokens only; `PillTone::Success` for Verified, `PillTone::Danger` for Key changed, `PillTone::Muted` for Not verified. No Carnelian.

### 4.3 Neutral Virtual Device state

A missing Virtual Device is never shown as an error or upsell inside Contacts. The share modal shows one neutral info line when `views_state::virtual_device_configured()` is false (string `SHARE_NO_VD_NOTE`, §10.3). When it is true, no line is shown.

---

## 5. A — My handle

### 5.1 Sign-in (prerequisite for directory calls)

- Sign-in is **optional** and never gates the vault. Without it the user can still receive connect requests, accept them, add contacts in person (LAN), verify, block, and share to existing contacts. Lookups, claims, contact links and sending connect requests need it (§1.1).
- Methods (ruling R3): **passkey** (hosted-auth passkey, relying party `arxiph.com`) when the platform authenticator reports support; otherwise **email one-time code**. Both buttons are shown when both are available; Linux without FIDO2 shows email only.
- Passkey path: `sign_in_with_passkey()`; if it fails with "no account" the UI offers "Create account with passkey" → `sign_up_with_passkey(Some("Arxiph"))`. The UI states the envelope side effect (string `ACCOUNT_PASSKEY_NOTE`).
- Email path: `sign_in_with_otp(OtpTarget::Email(email), true)` → code entry → `verify_otp(otp_id, code)`.
- Sign-out: `sign_out(false)` (this device only). Signing out keeps contacts and the handle; it only stops directory calls on this device.
- Each device signs in separately; the handle and contacts sync regardless.

### 5.2 Display format

- Canonical handle: lowercase ASCII without `@` (`sky`, or `sky.42` if the app ever turns discriminators on). Display: `@` + canonical (`@sky`, `@sky.42`). The display string is produced only by `arxiph_core::handles::display_handle`.
- Agent address: `@<canonical>-agent` (`@sky-agent`), produced only by `display_agent_address`.
- A contact's display name is its nickname if set, else `@handle`, else `Unnamed contact` (`ContactSummary::display_name`).

### 5.3 Claim, change, release

1. User types a handle. `arxiph_core::handles::check_claimable_by_human(input)` runs first (client policy: rejects empty, whitespace, non-ASCII, `-agent` addresses, and nicknames ending in `_agent`, ruling R6).
2. "Check" → `HandleService::check(input)` → `pb.handles().check()` (spends one lookup token) → `HandleAvailabilityView`.
3. "Claim @x" → `HandleService::claim(input)`; if a handle exists the button reads "Change to @x" → `HandleService::change(input)` after a confirm dialog (`HANDLE_CHANGE_CONFIRM`).
4. "Release" → confirm dialog (`HANDLE_RELEASE_CONFIRM`, states the 30-day hold) → `HandleService::release()`.
5. After every success: activity event (§9.3), refresh `mine()`, refresh contact link (a change keeps the link).
6. `MyHandle.published == false` shows "Publishing…" (the directory publishes within 10 s); refresh on next snapshot.

### 5.4 Contact link

- "Create contact link" → `pb.handles().create_link()`; Arxiph never displays `ContactLink.url` as returned: it rebuilds `https://link.arxiph.com/c/#<b64>` from `app_uri` with `arxiph_core::handles::contact_link_https` (ruling R12, gap G4). The QR encodes the same URL (`ErrorCorrection::Medium`, ≤ 200 chars, static QR).
- "Reset link" (`reset_link`, old link stops working), "Turn off link" (`delete_link`).
- Opening a link (paste, scan, or universal link when wired) → `ContactsService::open_contact_link(url)` → same lookup preview as a handle (§6.1).

### 5.5 Reset security code

Settings › Account › "Reset my security code" (danger button, confirm `IDENTITY_RESET_CONFIRM`) → `pb.contacts().reset_identity()`. Every contact sees a rotation (their trust drops to "Key changed") — use after a suspected device compromise.

### 5.6 Onboarding step

`OnboardingStep::Handle` is shown after Biometrics (or after Recovery Kit when Biometrics is skipped) and only when `ob.handle_step_available` is true (the vault was just created, not joined; the join path skips it because the handle syncs). Content: short explainer, sign-in buttons, then the claim field once signed in. Buttons: primary "Continue" (after claim) or "Skip for now" (key `onboarding/handle/skip-btn`). Skipping never shows an error. Failures show inline and keep "Skip for now" enabled.

---

## 6. B — Contacts

### 6.1 Add a contact

Entry: Contacts › "Add contact" (key `contacts/add-btn`), or the empty-state CTA.

1. Field "Handle or contact link". Input is classified by `arxiph_core::contact_qr::classify_contact_payload` on the trimmed UTF-8:
   - `Handle(h)` → `ContactsService::lookup_handle(h)`;
   - `ContactLink(url)` → `ContactsService::open_contact_link(url)`;
   - `LanPairing(p)` → `ContactsService::scan_lan(p)` (adds directly, verified);
   - `VerifyCode(_)` / `NotContact` → inline error `ADD_NOT_RECOGNISED`.
   - An agent address `@sky-agent` is looked up as `@sky` and the preview says `ADD_AGENT_ADDRESS_NOTE`.
2. Lookup returns `LookupView` (status + security code). Statuses:
   - `New` → preview card with the 60-digit code and "Send request" (optional message ≤ 280 bytes).
   - `KnownContact` → "already your contact", button "Open".
   - `Rotated` / `KeyChanged` → "security code changed", button "Review" (opens the key-change modal for that contact).
   - `OwnerChanged` → danger warning "now belongs to someone else; your existing contact is not affected; verify the new owner's 60-digit security code before connecting"; "Send request" stays disabled until the user explicitly confirms the 60-digit code and connects via `ContactsService::connect_owner_changed_lookup`.
   - `Unavailable` → `E6205` text.
3. "Send request" → `ContactsService::connect_lookup(lookup_id, intro)` → contact in `WaitingForThem`.
4. **In person:** "Add in person" shows `lan_show()` as a static QR on one device and "Scan" on the other (phone camera via the existing native scanner hooks; desktop paste). `lan_scan` adds the contact as Verified. Works without sign-in and without the internet when both devices are on the same LAN.

### 6.2 Connect requests (incoming)

Listed at the top of Inbox and counted on the Contacts row. Each shows display handle (with "checked" mark when `handle_checked`), the intro, the security code (collapsed), and "Accept", "Decline", "Block". Accept → `Connected`; decline is silent for the sender; block silently drops future requests from that key.

### 6.3 Trust states

| `TrustState` | Pill | Meaning | Sharing |
| :--- | :--- | :--- | :--- |
| `Unverified` | `Not verified` (Muted) | Key pinned at first contact, codes not compared. | Allowed; share modal shows `SHARE_UNVERIFIED_NOTE`. |
| `Verified` | `Verified` (Success) | Codes compared (or added in person). | Allowed. |
| `KeyChanged` | `Key changed` (Danger) | Rotation or unacknowledged key change. | If PB refuses (`E6219`), the share modal opens the key-change modal instead. After a continuity rotation PB still delivers; Arxiph still warns (`SHARE_KEY_CHANGED_NOTE`). |

`ContactStatus` (from `ContactStateKind`): `WaitingForThem` (OutgoingRequest), `WantsToConnect` (IncomingRequest), `Connected` (Accepted), `Declined`, `Blocked`, `Removed`. Removed contacts are hidden from the list (kept by PB for history).

### 6.4 Verify

Verify modal (`contacts/verify-modal`): the 60 digits from `security_code(contact)`, the QR of `qr_payload` (static QR, prefix `contacts-verify-qr`), "Scan their code" (phone camera or desktop paste), "Mark as verified" (manual comparison), "Not now". Scanning calls `mark_verified(contact, Some(scanned))`; a mismatch returns an error → `VERIFY_MISMATCH`. Manual "Mark as verified" calls `mark_verified(contact, None)` after a confirm (`VERIFY_CONFIRM`).

### 6.5 Key change

On `ContactEvent::KeyChanged` / `KeyRotated`, or a `Rotated`/`KeyChanged` lookup, the contact shows `Key changed` and a toast. The key-change modal (`contacts/key-changed-modal`) offers "Verify now" (opens verify), "Accept new code" (`acknowledge_key_change`; trust becomes `Unverified`), "Block". Arxiph never acknowledges automatically.

### 6.6 Nickname, remove, block

- Nickname: inspector "Rename" → `ContactsService::set_nickname(contact_id, Some(n))` (trimmed, 1–64 chars; empty clears). Stored in synced `contact_labels`.
- Remove: confirm (`REMOVE_CONFIRM`) → `pb.contacts().remove()` (PB tells the other side) + delete the label row.
- Block / Unblock: confirm for block (`BLOCK_CONFIRM`) → `block` / `unblock`.

### 6.7 Storage and sync

- Contact records, pins, trust, outbox and received deliveries: Private Base synced engine tables (§1.1). Arxiph does not copy them.
- Arxiph adds two synced tables (§12): `contact_labels` (nickname) and `contact_deliveries` (what I shared with whom, for the "Shared" list and "Send again"). Both sync to the user's devices through the normal vault stream and are encrypted at rest with the vault.
- Agents must never read them: both names are added to `arxiph-agent` `scope::FORBIDDEN_TABLES` (integrator, §18).

---

## 7. C — Share by handle

### 7.1 Subjects

| `ShareSubject` | How it is delivered | Kind in note |
| :--- | :--- | :--- |
| `NewSend { request }` — from "Share with contact…" on an item (the app builds the `CreateSendRequest` from the cached item exactly as the Sends create modal does, `views_state.rs:1349-1400`) or from the Send create modal | `SendService::create` then `pb.contacts().send_link(contact, url, note)` | `item` when `request.source_item_id.is_some()`, else `send` |
| `CreatedSend { send_id, name, url }` — from the Send-created modal (URL is only in memory right after creation) | `send_link` | `send` |
| `SharedVault { share_id, name, role }` | `pb.invite_to_share(share_id, InviteOptions { to_contact: Some(id), display_hint: Some(name), ..InviteOptions::role(role.to_privatebase()) })` | not applicable (PB share offer) |
| `NewRequest { request }` | `RequestService::create` then `send_link` | `request` |
| `CreatedRequest { request_id, title, url }` | `send_link` | `request` |

Item-share defaults (ruling R7): `expires = 7 days`, `max_opens = Some(5)`, `password_mode = LinkPassword::None` (the envelope is already end-to-end encrypted to the pinned key), `hide_sender = false`, `available_offline = virtual_device_configured`.

### 7.2 Recipient resolution

`ShareRecipient::Contact { contact_id }` uses the contact as is. `ShareRecipient::Handle { input }`:
1. `parse_recipient(input)` → `RecipientAddress { handle, for_agent }`.
2. If an existing non-removed contact has `handle == Some(handle)` and `handle_checked` → use it.
3. Else `lookup_handle` → if `New` → `connect_lookup(intro = SHARE_AUTO_INTRO)`; the payload is then **queued** by PB until they accept (`DeliveryState::QueuedUntilAccepted`). `OwnerChanged` → stop and fail closed (`StoreError::ContactOwnerChanged`; no auto-connect, no secret delivery until explicit re-verification via Contacts). `KeyChanged`/`Rotated` → error `E6219` text. `Unavailable` → `E6205` text. `KnownContact` → use it.
4. Blocked → `E6218` text.

### 7.3 Delivery note (Arxiph metadata inside the E2E envelope)

`send_link` carries at most 280 bytes of note. Arxiph encodes a header line plus the user's message (`arxiph_core::handles::encode_delivery_note`):

```
ax1;k=<item|send|request>;a=<0|1>;d=<32 lowercase hex delivery id>[;t=<percent-encoded title ≤ 64 bytes>]\n<message>
```

- `a=1` marks a delivery for the recipient's agents (§8).
- `d` is the `contact_deliveries.id` UUID as 32 hex chars without dashes; receivers collapse duplicates with the same `d` (so "Send again" never shows twice).
- Percent-encode `%`, `;`, `=`, `\n`, `\r` and bytes outside 0x20..=0x7e in the title.
- Truncate the message at a UTF-8 char boundary so the whole note is ≤ 280 bytes; the header is never truncated (title is dropped first if the header alone would exceed 200 bytes).
- A note without the `ax1;` prefix (or an absent note) decodes as `kind: None, for_agent: false, delivery_id: None, title: None, message: <whole note>`.

### 7.4 Recipient Inbox

`InboxService::list()` merges, newest first:
- connect requests (`pb.contacts().requests()`) → `InboxEntryKind::ConnectRequest` (id = contact id hex);
- received links (`pb.contacts().received_links()`) → kind from the note (`item` → `Item`, `send` → `Send`, `request` → `Request`, missing → `Link`) (id = `envelope_id`); duplicates by `d` keep the newest;
- pending share offers with `from_contact.is_some()` (`pb.pending_shares()`) → `SharedVaultInvite` (id = `offer_id`).

Actions:

| Kind | Primary | Secondary |
| :--- | :--- | :--- |
| `ConnectRequest` | Accept | Decline, Block |
| `Item` / `Send` (credential or text) | "Save to vault" → `save_to_vault(entry_id, password, folder_id)` opens the link with `pb.open_link_with`, decodes the `send_payloads` row (`decode_send_payload_json`), creates a Login (credential) or Secure Note (text) via `VaultStore::put_item`, dismisses all envelopes with the same `d`. Preview first with `preview(entry_id, password)` (non-secret summary). | Dismiss |
| `Item` / `Send` (file) | "Open in browser" (system browser with the link URL) — ruling R16 | Dismiss |
| `Request` | "Answer" → worker inspects the request URL with the existing `inspect_external_request_link` and opens the existing Requests respond modal | Dismiss |
| `SharedVaultInvite` | "Join vault" → existing accept path with `offer.invite_url` and the chosen local name | Dismiss (declines locally) |
| `Link` | "Open in browser" | Dismiss |
| any with `for_agent` | "Save and give to an agent…" → save, then open the existing seat-grant modal preloaded with `arxiph_agent::agent_handle::delivery_scope(item_id)` and `SeatAccessMode::UseOnly` | as above |

Password-protected Sends ask for the password in the preview (`INBOX_PASSWORD_PROMPT`). Opening a Send counts an open.

### 7.5 Offline and delivery honesty

| Situation | Behaviour | String |
| :--- | :--- | :--- |
| Recipient online (or polls within 1–2 h), no Virtual Device | Delivered through the relay. | — |
| Recipient offline longer than ~1–2 h, recipient has no Virtual Device | **The delivery is lost.** The relay keeps it 24 h but the recipient stops polling that inbox after the next hour. No receipt exists. The sender's Shared list keeps a "Send again" action (creates a new envelope with the same `d`). Sends served from the sender's devices (`LinkReach::Devices`) also need one of the sender's devices online when the recipient opens them. | `SHARE_NO_VD_NOTE`, `DELIVERY_SENT_DETAIL` |
| Recipient has a Virtual Device | PB posts to the recipient's durable inbox too; delivered whenever they come online. | — |
| Sender has a Virtual Device | Sends use `available_offline = true` (served by the sender's VD). Does **not** fix envelope loss on the recipient side. | — |
| Recipient has not accepted yet | PB queues the payload in the sender's synced outbox and sends it when their accept arrives (30-day expiry → `OutboxExpired` notice). | `DELIVERY_QUEUED_DETAIL` |
| Sender offline | `send_link` fails (relay unreachable); nothing is recorded as sent. | `SHARE_OFFLINE` |
| Directory down | Existing contacts and sharing to them work; lookups, claims, links fail with `E6212`. | `E6212` text |
| Not signed in | Sharing to an existing contact works; a typed new `@handle` needs sign-in. | `E6211` text |

Arxiph never auto-resends (ruling R15).

### 7.6 Requests by handle

Supported cheaply: a Request link is created with the existing `RequestService::create` and delivered with `send_link`. The recipient answers through the existing respond flow; submissions come back through the existing request-link channel (unchanged). "Ask a contact…" appears in the Request-created modal and in the create modal's recipient field.

---

## 8. D — Agent handles

### 8.1 Model (degraded, because of gaps G1–G2)

- Private Base cannot give an agent seat a directory handle (G1), and directory syntax forbids `-` (G2). So **no agent ever holds a directory handle in v1**.
- Arxiph defines **agent addresses**: `@<handle>-agent`. Because `-` is invalid in every directory handle, no human (and no one else) can ever claim a handle that looks like `@x-agent`; the `-agent` suffix is therefore held only by the agent-address mechanism — enforced by Private Base syntax, not by Arxiph alone.
- Sending to `@sky-agent` = sending to the contact `@sky` with `a=1` in the delivery note. The delivery lands in Sky's Inbox labelled "For your agents". Sky saves it and grants it to an agent seat through the **existing** grant flow, with `SeatAccessMode::UseOnly` preselected and the scope limited to that one item (no proposals, no attachments). Agents stay use-only and grant-scoped; no grant is created without the owner (ruling R14).
- Shared-vault invitations cannot target an agent address (`SHARE_AGENT_VAULT_REFUSED`): agents get scoped grants, never vault membership.
- Human lookalikes: Arxiph refuses to claim nicknames ending in `_agent` (ruling R6, `HandleInputError::AgentSuffixReserved`). The directory cannot enforce this (G2), so the agent badge in Arxiph is **never** derived from a handle string; it is shown only for deliveries carrying `a=1` and for the owner's own agent-address card.
- Settings › Agents shows "Your agent address: @sky-agent" with a copy button when the user has a handle, else `AGENT_ADDRESS_NEEDS_HANDLE`.

### 8.2 CLI

`arx account …`, `arx handle …`, `arx contacts …`, `arx share --to @handle|@handle-agent|<contact-ref> …` (§11.6). `arx seats` (existing) grants saved items to agents; `arx contacts save <entry> --grant-agent <label>` saves and prints the `arx seats grant` command to run, it does not grant silently.

### 8.3 MCP

No new MCP tools in v1 (ruling R20). The five existing `arxiph_*` tools and Private Base seat tools are unchanged; contact tables are forbidden to seats.

---

## 9. E — Security

### 9.1 Threat model additions (`docs/threat-model.md`, new `## 12. Trust Boundary 11 — Handles, Contacts & Share-by-Handle`; existing §12–§15 renumber to §13–§16)

| # | Threat | Defence in Arxiph + Private Base | Residual |
| :--- | :--- | :--- | :--- |
| H-T1 | **Impersonation at first contact** (directory returns an attacker key for `@alice`). | PB verifies VRF, prefix-tree, log-inclusion and consistency proofs under the hybrid-signed tree head pinned to the hosted operator root (`HOSTED_HANDLE_LOG_ROOT_FINGERPRINT`); Alice's devices self-monitor daily. Arxiph shows the 60-digit code on first lookup and labels the contact "Not verified" until compared; share modal warns on unverified recipients. | Between a forged epoch and Alice's next monitor run (≤ 24 h), an unverified sender may connect to an attacker. Comparing codes removes it. |
| H-T2 | **Handle squatting** | Platform reserved list, developer blocked list (§2.3), one handle per signed-in user, 5 claim cycles / 30 days, hold period. | First come, first served within limits. |
| H-T3 | **Reuse after release** (someone claims Sky's old handle). | Contacts are pinned to keys, never handles; PB bumps the generation and Arxiph shows `OwnerChanged` ("now belongs to someone else"); 30-day hold; contact links pin the fingerprint. | Someone who never connected and only remembers the handle may reach the new owner after the hold. |
| H-T4 | **Directory equivocation** (split view). | PB tree-head gossip in requests/accepts and weekly beacons; `E6214` pauses new lookups; Arxiph surfaces `DirectoryInconsistent` in Settings › Account with the PB evidence status. | Two users who never exchange heads can be split. |
| H-T5 | **Key substitution after first contact** | Every envelope is signed by the pinned key; non-continuous change blocks delivery (`E6219`) until the user acknowledges in the key-change modal; continuity rotations still flip trust to "Key changed" in Arxiph. | A user who clicks "Accept new code" without comparing accepts the risk; the modal says so. |
| H-T6 | **Enumeration / lookup privacy** | Exact match only; blind tokens (200/day) hide which user looked up whom; PB stores VRF labels, not handles. Arxiph never batch-resolves (one lookup per explicit user action; no background resolve of contacts). | The operator sees the looked-up handle, time and IP. ECVRF is classical (privacy of the label set only). |
| H-T7 | **Spam / unsolicited shares** | Consent: only a connect request reaches a stranger; requests carry a blind connect token (20/day), ≤ 280-byte intro, silent decline, key-based block; nothing is auto-accepted (`auto_accept_offers_from_contacts = false`); Inbox never auto-saves; agent deliveries always need owner approval. | Sybil accounts within quotas. |
| H-T8 | **Human posing as an agent** | `-agent` addresses are not claimable (PB syntax); Arxiph refuses `_agent` nicknames; agent badge comes only from `a=1` deliveries of an existing contact, never from a string. | A non-Arxiph client using Arxiph's app id could claim `x_agent`; it gains no badge. |
| H-T9 | **Malicious delivery content** | Received links are validated by PB (`E6220`) and opened with `pb.open_link_with` only on user action; payload decoded by the existing strict `decode_send_payload_json`; file Sends only open in the browser; titles from notes are untrusted display text (length-capped, no markup). | The sender's own data can be misleading. |
| H-T10 | **Metadata on the relay** | Connect requests go to a rendezvous derivable from the public card; after acceptance, pairwise rendezvous ids are known only to the two contacts. | IP/timing visible to the relay operator. |
| H-T11 | **Server-held sealed key envelope from passkey sign-up** | Only when the user chooses passkey sign-up; sealed under the passkey PRF; Arxiph discloses it (`ACCOUNT_PASSKEY_NOTE`); email sign-in avoids it. | Loss of the passkey plus compromise of PB hosted auth is needed to exploit; still a new server-held artifact (ruling R3). |
| H-T12 | **Rate-limit exhaustion** | `E6209` / `E6210` shown with plain text; Arxiph never retries a directory call in a loop; "Check" is debounced to one call per explicit press. | — |
| H-T13 | **Compromised own device** | PB rotates the contact key on device removal (`rotate_on_device_removal = true`); "Reset my security code" available. | Until removal the device can act as the user. |

### 9.2 Crypto inventory additions (`docs/crypto-inventory.md`)

Algorithm register rows (table `| Function | Algorithm | Security Level | Where Used |`):

| Function | Algorithm | Security Level | Where Used |
| :--- | :--- | :--- | :--- |
| Contact identity signatures (cards, bindings, requests, accepts, envelopes) | Composite `Ed25519 + ML-DSA-65` (Private Base `sealed-envelope`) | **Hybrid** | Handles & contacts (`privatebase::contacts`) |
| Sealing to a contact (requests, accepts, envelopes, share offers) | `X-Wing` HPKE + `XChaCha20-Poly1305` | **Hybrid** | Handles & contacts |
| Handle transparency log tree heads and config | Composite `Ed25519 + ML-DSA-65` | **Hybrid** | Directory answers verified by Private Base |
| Security code (60 digits) and QR | `BLAKE3` derive-key over both contact fingerprints | **Post-quantum (hash)** | Contacts verify modal |
| Contact link ciphertext | `XChaCha20-Poly1305`, key `BLAKE3` derive-key from 32-byte link entropy | **Post-quantum (symmetric)** | Settings › Account contact link |
| Directory TLS | TLS 1.3 `X25519MLKEM768` only (`FirstPartyPqOnlyTls13`) | **Hybrid** | Handle directory and hosted auth |

Named classical exceptions (table `| Item | Algorithm | Why Classical | Surfaced in Quantum Exposure? |`):

| Item | Algorithm | Why Classical | Surfaced in Quantum Exposure? |
| :--- | :--- | :--- | :--- |
| **Handle labels (Private Base)** | `ECVRF-EDWARDS25519-SHA512-TAI` | No standard PQ VRF; protects only privacy of the handle set in the public log, never which key a handle maps to | No (not user key material) — listed here |
| **Lookup and connect tokens (Private Base)** | RFC 9474 blind RSA | Quota metering only; unlinkability is unconditional, forgery only abuses quota | No — listed here |
| **Private Base sign-in passkey** | WebAuthn `ES256`/`EdDSA` | Platform authenticators do not offer ML-DSA; authenticates the directory session only, not vault data | Yes — shown as "Sign-in passkey: classical" in Quantum Exposure when signed in with a passkey |

Update the §12 count line in `docs/threat-model.md` ("29 inventoried primitives … 14 post-quantum, 5 hybrid, 10 classical") and the matching overview count in `docs/crypto-inventory.md` by the 9 rows above: hybrid +4, post-quantum +2, classical +3 → **38 inventoried primitives: 16 post-quantum, 9 hybrid, 13 classical**.

### 9.3 Audit (activity) events

New `ActivityAction` variants (integrator edits `crates/arxiph-store/src/activity.rs`: enum, `as_str`, `parse_str`). `item_id` is set only where an item is involved; `detail_json` carries `{"contact_id":"<hex>"}` and, where relevant, `"kind"` / `"for_agent"`; never the handle, code, URL or note.

| Variant | `as_str` | Recorded by |
| :--- | :--- | :--- |
| `HandleClaimed` | `handle_claimed` | `HandleService::claim` |
| `HandleChanged` | `handle_changed` | `HandleService::change` |
| `HandleReleased` | `handle_released` | `HandleService::release` |
| `ContactIdentityReset` | `contact_identity_reset` | `HandleService::reset_contact_identity` |
| `ContactAdded` | `contact_added` | `connect_lookup`, `scan_lan`, `accept_request` |
| `ContactVerified` | `contact_verified` | `mark_verified` |
| `ContactKeyChangeAccepted` | `contact_key_change_accepted` | `acknowledge_key_change` |
| `ContactBlocked` | `contact_blocked` | `block` |
| `ContactRemoved` | `contact_removed` | `remove` |
| `SharedWithContact` | `shared_with_contact` | `ShareService::share`, `resend` |
| `ReceivedFromContact` | `received_from_contact` | `InboxService::save_to_vault` |

### 9.4 Rate limits (client side)

- "Check" and "Find" run only on an explicit press; the button is disabled while in flight.
- No background lookups of existing contacts.
- `E6209`/`E6208` carry `retry_after_ms`; the UI shows the plain string and does not schedule retries.

---

## 10. F — Errors, empty and offline states, strings

### 10.1 Error mapping (`arxiph_store::contacts::errors::user_message`)

`user_message(err: &StoreError) -> String` maps `err.privatebase_code()` first, then client-policy `StoreError::Validation(msg)` (returned verbatim), then falls back to `GENERIC_ERROR`. Exact strings:

| Code | String |
| :--- | :--- |
| 6200 | `Handles aren't available right now.` |
| 6201 | `That handle isn't valid. Use 3–32 lowercase letters, numbers or single underscores, starting with a letter.` |
| 6202 | `That handle is taken. Try another.` |
| 6203 | `That handle isn't available. Try another.` |
| 6204 | `You don't have a handle yet.` |
| 6205 | `No one has that handle. Check the spelling, or ask them for their contact link.` |
| 6206 | `That took too long. Try claiming the handle again.` |
| 6207 | `You already have a handle. Change it instead.` |
| 6208 | `You've changed your handle too often. Try again later.` |
| 6209 | `Too many tries. Wait a moment and try again.` |
| 6210 | `You've reached today's limit. Try again tomorrow.` |
| 6211 | `Sign in to Private Base to use handles.` |
| 6212 | `Can't reach the handle directory. Your contacts and vault still work. Try again later.` |
| 6213 | `The directory sent an answer Arxiph couldn't verify, so it wasn't used.` |
| 6214 | `The handle directory gave inconsistent answers. New lookups are paused; your contacts still work.` |
| 6215 | `Your handle was changed from outside your devices. Review it in Settings › Account.` |
| 6216 | `That contact no longer exists.` |
| 6217 | `They haven't accepted your request yet.` |
| 6218 | `You blocked this contact. Unblock them first.` |
| 6219 | `This contact's security code changed. Review it before sharing.` |
| 6220 | `That message or link can't be sent.` |
| 6221 | `You have too many requests waiting. Wait for answers first.` |
| 6222 | `That contact link isn't valid. Ask for a new one.` |
| 6223 | `That contact link was turned off. Ask for a new one.` |
| 6225 | `Your handle was suspended.` |
| 6227 | `That link is for a different app.` |
| 6224, 6226, any other | `GENERIC_ERROR` = `Something went wrong. Try again.` |
| `StoreError::Locked` | `Unlock your vault first.` |

Hosted-auth failures (any `privatebase::AuthError` surfaced as `StoreError::PrivateBase`) during sign-in map to `SIGN_IN_FAILED` unless the code is one of the above.

### 10.2 Client-policy error strings (`StoreError::Validation`)

| Constant (`arxiph_core::handles`) | String |
| :--- | :--- |
| `MSG_EMPTY` | `Enter a handle.` |
| `MSG_WHITESPACE` | `Handles can't contain spaces.` |
| `MSG_NON_ASCII` | `Handles use only a–z, 0–9 and _.` |
| `MSG_TOO_LONG` | `That handle is too long.` |
| `MSG_AGENT_SUFFIX_RESERVED` | `Handles ending in _agent are reserved for agents. Pick another handle.` |
| `MSG_AGENT_ADDRESS_NOT_CLAIMABLE` | `Agent addresses like @name-agent can't be claimed. Your agents use @yourhandle-agent.` |
| `MSG_NOT_A_CONTACT_PAYLOAD` | `That isn't a handle, contact link or contact QR code.` |

### 10.3 UI strings (`crates/arxiph-app/src/contacts_strings.rs`, `pub const NAME: &str`)

The app normally writes literals inline; for this feature every string lives in `contacts_strings.rs` so independently written views and tests agree. `{name}` / `{handle}` / `{agent}` / `{n}` are replaced with `str::replace` by the caller.

| Constant | String |
| :--- | :--- |
| `NAV_CONTACTS` | `Contacts` |
| `NAV_INBOX` | `Inbox` |
| `SETTINGS_TAB_ACCOUNT` | `Account` |
| `CONTACTS_TITLE` | `Contacts` |
| `CONTACTS_ADD` | `Add contact` |
| `CONTACTS_ADD_IN_PERSON` | `Add in person` |
| `CONTACTS_FILTER_PLACEHOLDER` | `Search contacts` |
| `EMPTY_CONTACTS_SIGNED_OUT_TITLE` | `No contacts yet` |
| `EMPTY_CONTACTS_SIGNED_OUT_BODY` | `Sign in to Private Base to pick a handle and find people by theirs. You can also add someone in person without signing in.` |
| `EMPTY_CONTACTS_NO_HANDLE_BODY` | `Pick a handle so people can find you, then add people by theirs.` |
| `EMPTY_CONTACTS_BODY` | `Add people by their handle, or share {handle} with people you trust.` |
| `EMPTY_INBOX_TITLE` | `Nothing here yet` |
| `EMPTY_INBOX_BODY` | `Contact requests and things people share with you show up here.` |
| `BTN_SIGN_IN` | `Sign in` |
| `BTN_CHOOSE_HANDLE` | `Choose a handle` |
| `STATUS_WAITING` | `Waiting for {name} to accept` |
| `STATUS_WANTS_TO_CONNECT` | `Wants to connect` |
| `STATUS_CONNECTED` | `Connected` |
| `STATUS_DECLINED` | `Declined` |
| `STATUS_BLOCKED` | `Blocked` |
| `TRUST_UNVERIFIED` | `Not verified` |
| `TRUST_VERIFIED` | `Verified` |
| `TRUST_KEY_CHANGED` | `Key changed` |
| `UNNAMED_CONTACT` | `Unnamed contact` |
| `ADD_TITLE` | `Add contact` |
| `ADD_FIELD_LABEL` | `Handle or contact link` |
| `ADD_FIELD_PLACEHOLDER` | `@name` |
| `ADD_FIND` | `Find` |
| `ADD_NEW_BODY` | `Found {handle}. Compare this security code with them before you share secrets.` |
| `ADD_KNOWN_BODY` | `{handle} is already your contact.` |
| `ADD_KEY_CHANGED_BODY` | `{handle}'s security code changed since you added them.` |
| `ADD_OWNER_CHANGED_BODY` | `{handle} now belongs to someone else. Your existing contact isn't affected.` |
| `ADD_AGENT_ADDRESS_NOTE` | `{agent} is {handle}'s agent address. You're adding {handle}; things you send to {agent} go to them for approval.` |
| `ADD_NOT_RECOGNISED` | `That isn't a handle, contact link or contact QR code.` |
| `ADD_INTRO_LABEL` | `Message (optional)` |
| `ADD_SEND_REQUEST` | `Send request` |
| `ADD_REQUEST_SENT` | `Request sent to {handle}.` |
| `ADD_IN_PERSON_SHOW` | `Show this code to the other person. They scan it in Arxiph on the same Wi-Fi.` |
| `ADD_IN_PERSON_SCAN` | `Scan their code` |
| `ADD_IN_PERSON_DONE` | `Added {name}. You're verified because you met in person.` |
| `REQ_ACCEPT` | `Accept` |
| `REQ_DECLINE` | `Decline` |
| `REQ_BLOCK` | `Block` |
| `REQ_CHECKED_HANDLE` | `Handle checked` |
| `VERIFY_TITLE` | `Verify {name}` |
| `VERIFY_BODY` | `Compare these numbers with {name} in person or on a call. If every group matches, mark them as verified.` |
| `VERIFY_SCAN` | `Scan their code` |
| `VERIFY_MARK` | `Mark as verified` |
| `VERIFY_NOT_NOW` | `Not now` |
| `VERIFY_CONFIRM` | `Only mark {name} as verified if every number matched.` |
| `VERIFY_MISMATCH` | `That code doesn't match {name}. Don't share secrets until you find out why.` |
| `VERIFY_DONE` | `{name} is verified.` |
| `KEY_CHANGED_TITLE` | `{name}'s security code changed` |
| `KEY_CHANGED_BODY` | `This happens when they reset Arxiph or remove a device. It can also mean someone is trying to intercept what you share. Verify the new code before you share anything.` |
| `KEY_CHANGED_VERIFY` | `Verify now` |
| `KEY_CHANGED_ACCEPT` | `Accept new code` |
| `RENAME_LABEL` | `Nickname` |
| `REMOVE_CONFIRM` | `Remove {name}? They'll be told you removed them. Things you already shared stay where they are.` |
| `BLOCK_CONFIRM` | `Block {name}? You won't get requests or shares from them, even if they change their handle.` |
| `SHARE_TITLE` | `Share with a contact` |
| `SHARE_TO_LABEL` | `To` |
| `SHARE_TO_PLACEHOLDER` | `@handle or contact name` |
| `SHARE_MESSAGE_LABEL` | `Message (optional)` |
| `SHARE_BUTTON` | `Share` |
| `SHARE_ITEM_SUBJECT` | `A copy of “{name}”. It expires in 7 days.` |
| `SHARE_VAULT_SUBJECT` | `An invitation to the shared vault “{name}”.` |
| `SHARE_REQUEST_SUBJECT` | `A request for information: “{name}”.` |
| `SHARE_NO_VD_NOTE` | `{name} needs to open Arxiph within about an hour to receive this. Without a Virtual Device nothing is stored for them.` |
| `SHARE_UNVERIFIED_NOTE` | `You haven't verified {name} yet.` |
| `SHARE_KEY_CHANGED_NOTE` | `{name}'s security code changed recently. Verify it before you share.` |
| `SHARE_AGENT_NOTE` | `This goes to {handle} for approval before any of their agents can use it.` |
| `SHARE_AGENT_VAULT_REFUSED` | `Agents can't join shared vaults. Share a single item with {agent} instead.` |
| `SHARE_AUTO_INTRO` | `I'd like to share something with you in Arxiph.` |
| `SHARE_DONE` | `Shared with {name}.` |
| `SHARE_QUEUED` | `{name} hasn't accepted your request yet. It will be sent when they do.` |
| `SHARE_OFFLINE` | `Couldn't send. Check your connection and try again.` |
| `SHARE_ITEM_TYPE_UNSUPPORTED` | `Only logins, notes and API credentials can be shared with contacts for now.` |
| `DELIVERY_SENT_DETAIL` | `Sent. If {name} doesn't receive it, send it again.` |
| `DELIVERY_QUEUED_DETAIL` | `Waiting for {name} to accept.` |
| `DELIVERY_SEND_AGAIN` | `Send again` |
| `DELIVERY_RESEND_UNAVAILABLE` | `This can't be sent again from here. Share it again instead.` |
| `DELIVERIES_TITLE` | `Shared with them` |
| `INBOX_FOR_AGENTS` | `For your agents` |
| `INBOX_SAVE` | `Save to vault` |
| `INBOX_SAVE_AND_GRANT` | `Save and give to an agent…` |
| `INBOX_OPEN_BROWSER` | `Open in browser` |
| `INBOX_ANSWER` | `Answer` |
| `INBOX_JOIN_VAULT` | `Join vault` |
| `INBOX_DISMISS` | `Dismiss` |
| `INBOX_PASSWORD_PROMPT` | `This share is protected with a password. Ask {name} for it.` |
| `INBOX_SAVED` | `Saved to your vault.` |
| `ACCOUNT_TITLE` | `Private Base account` |
| `ACCOUNT_BODY` | `Sign in to claim a handle and find people by theirs. Your vault never depends on this account.` |
| `ACCOUNT_SIGN_IN_PASSKEY` | `Sign in with passkey` |
| `ACCOUNT_CREATE_PASSKEY` | `Create account with passkey` |
| `ACCOUNT_SIGN_IN_EMAIL` | `Sign in with email` |
| `ACCOUNT_EMAIL_LABEL` | `Email` |
| `ACCOUNT_CODE_LABEL` | `Code from your email` |
| `ACCOUNT_CODE_SENT` | `We sent a code to {name}.` |
| `ACCOUNT_SIGNED_IN` | `Signed in on this device` |
| `ACCOUNT_SIGN_OUT` | `Sign out on this device` |
| `ACCOUNT_PASSKEY_NOTE` | `Creating an account with a passkey also stores a copy of your vault key on Private Base, locked by that passkey. Use email instead if you don't want that.` |
| `SIGN_IN_FAILED` | `Couldn't sign in. Check your connection and try again.` |
| `HANDLE_TITLE` | `Your handle` |
| `HANDLE_FIELD_PLACEHOLDER` | `yourname` |
| `HANDLE_CHECK` | `Check` |
| `HANDLE_AVAILABLE` | `{handle} is available.` |
| `HANDLE_TAKEN` | `{handle} is taken.` |
| `HANDLE_UNAVAILABLE` | `{handle} isn't available.` |
| `HANDLE_CLAIM` | `Claim {handle}` |
| `HANDLE_CHANGE` | `Change to {handle}` |
| `HANDLE_CHANGE_CONFIRM` | `Change your handle to {handle}? Your contacts keep you. Your old handle is held for you for 30 days.` |
| `HANDLE_RELEASE` | `Release handle` |
| `HANDLE_RELEASE_CONFIRM` | `Release {handle}? People won't find you by it. Only you can reclaim it for the next 30 days.` |
| `HANDLE_PUBLISHING` | `Publishing…` |
| `LINK_TITLE` | `Contact link` |
| `LINK_BODY` | `Anyone with this link can send you a contact request. Reset it to stop old copies working.` |
| `LINK_CREATE` | `Create contact link` |
| `LINK_COPY` | `Copy link` |
| `LINK_RESET` | `Reset link` |
| `LINK_DELETE` | `Turn off link` |
| `IDENTITY_RESET` | `Reset my security code` |
| `IDENTITY_RESET_CONFIRM` | `Reset your security code? Every contact will be asked to verify you again. Do this if you think one of your devices was compromised.` |
| `DIRECTORY_UNAVAILABLE_BANNER` | `Can't reach the handle directory. Contacts and sharing still work.` |
| `DIRECTORY_ALARM_UNEXPECTED` | `Your handle was changed from outside your devices. If you didn't do this, reset your security code and contact Arxiph support.` |
| `DIRECTORY_ALARM_INCONSISTENT` | `The handle directory gave inconsistent answers. New lookups are paused.` |
| `DIRECTORY_ALARM_MODERATED` | `Arxiph changed your handle for a policy reason.` |
| `DIRECTORY_ALARM_SUSPENDED` | `Your handle was suspended.` |
| `DIRECTORY_CLEAR_ALARM` | `I've reviewed this` |
| `AGENT_ADDRESS_TITLE` | `Agent address` |
| `AGENT_ADDRESS_BODY` | `Contacts can send secrets for your agents to {agent}. They come to your Inbox first, and you choose which agent gets them.` |
| `AGENT_ADDRESS_NEEDS_HANDLE` | `Claim a handle to get an agent address.` |
| `ONBOARDING_HANDLE_TITLE` | `Choose a handle` |
| `ONBOARDING_HANDLE_BODY` | `A handle like @sky lets people you trust find you and share secrets with you. You can do this later in Settings.` |
| `ONBOARDING_SKIP` | `Skip for now` |
| `ONBOARDING_CONTINUE` | `Continue` |
| `NOTICE_REQUEST_RECEIVED` | `New contact request.` |
| `NOTICE_REQUEST_ACCEPTED` | `{name} accepted your request.` |
| `NOTICE_KEY_ROTATED` | `{name} has a new security code. Verify it when you can.` |
| `NOTICE_KEY_CHANGED` | `{name}'s security code changed. Check it before sharing.` |
| `NOTICE_REMOVED` | `{name} removed you as a contact.` |
| `NOTICE_DELIVERY` | `{name} shared something with you.` |
| `NOTICE_REQUEST_EXPIRED` | `Your request to {name} expired.` |
| `GENERIC_ERROR` | `Something went wrong. Try again.` |

---

## 11. Frozen interfaces

### 11.1 `arxiph-core` — `crates/arxiph-core/src/handles.rs` (H-01)

Pure, no I/O, no Private Base dependency, `wasm32` clean. Private Base's `normalize` stays authoritative for directory syntax; these functions do the client-side policy and formatting only.

```rust
pub const AGENT_ADDRESS_SUFFIX: &str = "-agent";
pub const RESERVED_HUMAN_SUFFIX: &str = "_agent";
pub const HANDLE_INPUT_MAX_LEN: usize = 48;           // pre-check only; directory max is 32
pub const CONTACT_LINK_HOST: &str = "link.arxiph.com";
pub const CONTACT_LINK_HTTPS_PREFIX: &str = "https://link.arxiph.com/c/#";
pub const CONTACT_LINK_APP_URI_PREFIX: &str = "privatebase://contact/v1/";
pub const DELIVERY_NOTE_PREFIX: &str = "ax1;";
pub const DELIVERY_NOTE_MAX_BYTES: usize = 280;
pub const DELIVERY_TITLE_MAX_BYTES: usize = 64;
pub const SECURITY_CODE_DIGITS: usize = 60;
pub const SECURITY_CODE_GROUP: usize = 5;

pub const MSG_EMPTY: &str = "Enter a handle.";
pub const MSG_WHITESPACE: &str = "Handles can't contain spaces.";
pub const MSG_NON_ASCII: &str = "Handles use only a–z, 0–9 and _.";
pub const MSG_TOO_LONG: &str = "That handle is too long.";
pub const MSG_AGENT_SUFFIX_RESERVED: &str = "Handles ending in _agent are reserved for agents. Pick another handle.";
pub const MSG_AGENT_ADDRESS_NOT_CLAIMABLE: &str = "Agent addresses like @name-agent can't be claimed. Your agents use @yourhandle-agent.";
pub const MSG_NOT_A_CONTACT_PAYLOAD: &str = "That isn't a handle, contact link or contact QR code.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleInputError { Empty, Whitespace, NonAscii, TooLong, AgentSuffixReserved, AgentAddressNotClaimable }
impl HandleInputError { pub const fn message(self) -> &'static str; }   // the MSG_* above
impl std::fmt::Display for HandleInputError { /* writes message() */ }
impl std::error::Error for HandleInputError {}

#[derive(Clone, PartialEq, Eq)]
pub struct RecipientAddress { pub handle: String, pub for_agent: bool }   // handle: lowercase, no '@', no suffix
impl std::fmt::Debug for RecipientAddress { /* "RecipientAddress { handle: [REDACTED], for_agent: .. }" */ }

/// Trim, strip one leading '@', reject empty / inner whitespace / non-ASCII / > HANDLE_INPUT_MAX_LEN,
/// lowercase, strip a trailing "-agent" (setting for_agent). "@-agent" or "-agent" alone → Empty.
pub fn parse_recipient(input: &str) -> Result<RecipientAddress, HandleInputError>;
/// Same pre-checks; an input ending in "-agent" → AgentAddressNotClaimable; a nickname (part before
/// the first '.') ending in "_agent" → AgentSuffixReserved. Returns lowercase without '@'.
pub fn check_claimable_by_human(input: &str) -> Result<String, HandleInputError>;
pub fn display_handle(canonical: &str) -> String;               // "@" + canonical
pub fn display_agent_address(canonical: &str) -> String;        // "@" + canonical + "-agent"
/// Keep ASCII digits only; return 12 groups of 5 when exactly 60 digits remain, else an empty Vec.
pub fn security_code_groups(code: &str) -> Vec<String>;
/// Groups joined: `per_row` groups per line separated by one space, lines by '\n'. Empty if invalid.
pub fn format_security_code(code: &str, per_row: usize) -> String;
/// "privatebase://contact/v1/<b64>" → "https://link.arxiph.com/c/#<b64>"; also accepts any
/// "https://<host>/c/#<b64>" and rewrites its host. None for anything else or an empty payload.
pub fn contact_link_https(link: &str) -> Option<String>;
pub fn is_contact_link(input: &str) -> bool;                     // contact_link_https(input).is_some()

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryKind { Item, Send, Request }
impl DeliveryKind { pub const fn as_str(self) -> &'static str; pub fn parse(s: &str) -> Option<Self>; } // "item"|"send"|"request"

#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryNote {
    pub kind: Option<DeliveryKind>,
    pub for_agent: bool,
    pub delivery_id: Option<String>,   // 32 lowercase hex
    pub title: Option<String>,
    pub message: Option<String>,
}
impl std::fmt::Debug for DeliveryNote { /* redacts title and message */ }
/// Encoding rules in §7.3. `kind` None encodes as "send". Output ≤ DELIVERY_NOTE_MAX_BYTES.
pub fn encode_delivery_note(note: &DeliveryNote) -> String;
/// Inverse of encode; never fails (foreign or malformed headers → kind None, message = whole text).
pub fn decode_delivery_note(raw: Option<&str>) -> DeliveryNote;
```

### 11.2 `arxiph-core` — `crates/arxiph-core/src/contact_qr.rs` (H-01)

```rust
pub const VERIFY_QR_PREFIX: &str = "privatebase-contact-verify:v1:";
pub const LAN_PAIR_PREFIX: &str = "privatebase-lan-pair://v1/";

#[derive(Clone, PartialEq, Eq)]
pub enum ContactQrPayload {
    Handle(String),        // input that parse_recipient accepts and is not a link/QR payload (kept as typed, trimmed)
    ContactLink(String),   // normalised by contact_link_https
    VerifyCode(String),    // full "privatebase-contact-verify:v1:…" text
    LanPairing(String),    // full "privatebase-lan-pair://v1/…" text
    NotContact,
}
impl std::fmt::Debug for ContactQrPayload { /* variant name only */ }
/// Decode UTF-8 (invalid → NotContact), trim, then test in order: VERIFY_QR_PREFIX, LAN_PAIR_PREFIX,
/// contact link, handle. Inputs > 4,096 bytes → NotContact.
pub fn classify_contact_payload(bytes: &[u8]) -> ContactQrPayload;
```

### 11.3 `arxiph-store` — module `contacts` (`#[cfg(feature = "full")]`)

`crates/arxiph-store/src/contacts/mod.rs` is integrator-owned and contains exactly:

```rust
//! Handles, contacts and share-by-handle on Private Base (`pb.handles()`, `pb.contacts()`).
pub mod account;
pub mod directory;
pub mod errors;
pub mod handle;
pub mod inbox;
pub mod schema;
pub mod setup;
pub mod share;
pub mod types;

pub use account::AccountService;
pub use directory::ContactsService;
pub use errors::user_message;
pub use handle::HandleService;
pub use inbox::InboxService;
pub use setup::{ContactsAuth, ContactsSetup, configure_contacts, subscribe_contact_notices};
pub use share::ShareService;
pub use types::*;
```

#### 11.3.1 `contacts/types.rs` (H-02) — exact

```rust
use arxiph_core::handles::DeliveryKind;
use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::requests::CreateDataRequest;
use crate::sends::{CreateSendRequest, SendKind};
use crate::shared::VaultRole;

pub use privatebase::{ContactId, ContactStateKind, HandlesAlarm, ResolvedStatus, Verification};

pub const CONTACT_LABELS_TABLE: &str = "contact_labels";
pub const CONTACT_DELIVERIES_TABLE: &str = "contact_deliveries";
pub const NICKNAME_MAX_CHARS: usize = 64;
pub const ITEM_SHARE_EXPIRY_SECS: u64 = 7 * 86_400;
pub const ITEM_SHARE_MAX_OPENS: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState { Unverified, Verified, KeyChanged }
impl From<Verification> for TrustState { /* 1:1 */ }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContactStatus { WaitingForThem, WantsToConnect, Connected, Declined, Blocked, Removed }
impl From<ContactStateKind> for ContactStatus { /* OutgoingRequest→WaitingForThem, IncomingRequest→WantsToConnect, Accepted→Connected, … */ }

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactSummary {
    pub contact_id: String,              // ContactId::to_hex(), 32 lowercase hex
    pub handle: Option<String>,          // canonical, no '@'
    pub handle_checked: bool,
    pub nickname: Option<String>,
    pub status: ContactStatus,
    pub trust: TrustState,
    pub provenance: String,              // "handle" | "link" | "lan" | "request"
    pub created_at_unix_secs: u64,
}
impl ContactSummary {
    pub fn display_name(&self) -> String;     // nickname, else display_handle(handle), else "Unnamed contact"
    pub fn can_receive(&self) -> bool;        // status is Connected or WaitingForThem
}
// Debug: contact_id, handle, nickname → "[REDACTED]"

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectRequestSummary {
    pub contact: ContactSummary,
    pub intro: Option<String>,
    pub security_code: String,
    pub received_at_unix_secs: u64,
}
// Debug redacts intro and security_code

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupStatus { New, KnownContact, Rotated, KeyChanged, OwnerChanged, Unavailable }
impl From<ResolvedStatus> for LookupStatus { /* 1:1 */ }

#[derive(Clone, PartialEq, Eq)]
pub struct LookupView {
    pub lookup_id: u64,
    pub handle: Option<String>,          // canonical; None for a contact link without a handle
    pub for_agent: bool,
    pub status: LookupStatus,
    pub security_code: String,
    pub existing_contact_id: Option<String>,
    pub from_link: bool,
}
// Debug redacts handle and security_code

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInMethods { pub passkey: bool, pub email_code: bool }

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStatus {
    pub configured: bool,                // hosted auth configured on this handle
    pub signed_in: bool,                 // AuthState::SignedInLocked | SignedInUnlocked
    pub methods: SignInMethods,
    pub passkey_authenticator: bool,     // a platform authenticator is installed
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailCodeStarted { pub otp_id: String, pub expires_at_unix_secs: u64, pub resend_after_secs: u32 }
// Debug redacts otp_id

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyHandleSummary { pub handle: String, pub published: bool, pub claimed_at_unix_secs: u64 }
// Debug redacts handle

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandleCheck { Available, Taken, Unavailable, Invalid { message: String } }

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandleDirectoryStatus {
    pub last_check_unix_secs: Option<u64>,
    pub alarm: Option<HandlesAlarm>,
    pub lookups_left: u32,
    pub connect_requests_left: u32,
}

#[derive(Clone)]
pub struct ContactLinkInfo { pub url: SecretString, pub created_at_unix_secs: u64 }   // url = https://link.arxiph.com/c/#…
// Debug redacts url

#[derive(Clone)]
pub enum ShareSubject {
    NewSend { request: Box<CreateSendRequest> },
    CreatedSend { send_id: Uuid, name: String, url: SecretString },
    SharedVault { share_id: String, name: String, role: VaultRole },
    NewRequest { request: Box<CreateDataRequest> },
    CreatedRequest { request_id: Uuid, title: String, url: SecretString },
}
// Debug: variant + ids only

#[derive(Clone, PartialEq, Eq)]
pub enum ShareRecipient { Contact { contact_id: String }, Handle { input: String } }
// Debug redacts contact_id / input

#[derive(Clone)]
pub struct ShareToContactRequest {
    pub recipient: ShareRecipient,
    pub subject: ShareSubject,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryRecordKind { Item, Send, Request, VaultInvite }
impl DeliveryRecordKind { pub const fn as_str(self) -> &'static str; pub fn parse(s: &str) -> Option<Self>; } // "item"|"send"|"request"|"vault_invite"
impl From<DeliveryKind> for DeliveryRecordKind { /* Item→Item, Send→Send, Request→Request */ }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState { Sent, QueuedUntilAccepted }
impl DeliveryState { pub const fn as_str(self) -> &'static str; pub fn parse(s: &str) -> Option<Self>; } // "sent"|"queued"

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    pub id: Uuid,                        // UUIDv7; also the note `d` (simple hex)
    pub contact_id: String,
    pub kind: DeliveryRecordKind,
    pub for_agent: bool,
    pub title: String,
    pub state: DeliveryState,
    pub send_id: Option<Uuid>,
    pub request_id: Option<Uuid>,
    pub share_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}
// Debug redacts contact_id and title

#[derive(Clone)]
pub struct ShareOutcome {
    pub delivery: DeliveryRecord,
    pub contact: ContactSummary,
    pub send: Option<crate::sends::CreatedSend>,          // when a Send was created
    pub request: Option<crate::requests::CreatedDataRequest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxEntryKind { ConnectRequest, Item, Send, Request, SharedVaultInvite, Link }

#[derive(Clone, PartialEq, Eq)]
pub struct InboxEntry {
    pub id: String,                      // contact id hex | envelope_id | offer_id
    pub kind: InboxEntryKind,
    pub from: ContactSummary,
    pub for_agent: bool,
    pub title: Option<String>,
    pub message: Option<String>,
    pub received_at_unix_secs: u64,
}
// Debug redacts id, title, message

#[derive(Clone)]
pub struct ReceivedSendPreview {
    pub entry_id: String,
    pub kind: SendKind,
    pub title: Option<String>,
    pub username: Option<String>,
    pub has_secret: bool,
    pub has_notes: bool,
    pub file_name: Option<String>,
    pub for_agent: bool,
}
// Debug redacts entry_id, title, username, file_name

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactsNotice {
    RequestReceived { contact_id: String },
    RequestAccepted { contact_id: String },
    KeyRotated { contact_id: String },
    KeyChanged { contact_id: String },
    RemovedByThem { contact_id: String },
    DeliveryReceived { contact_id: String },
    RequestExpired { contact_id: String },
    DirectoryAlarm { alarm: HandlesAlarm },
}

#[derive(Clone, Default)]
pub struct ContactsSnapshot {
    pub account: AccountStatus,
    pub my_handle: Option<MyHandleSummary>,
    pub link: Option<ContactLinkInfo>,
    pub directory: HandleDirectoryStatus,
    pub contacts: Vec<ContactSummary>,
    pub requests: Vec<ConnectRequestSummary>,
    pub inbox: Vec<InboxEntry>,
    pub deliveries: Vec<DeliveryRecord>,
}

/// Parse a contact id hex string (`E6216`-style `StoreError::NotFound { kind: "contact", .. }` on bad input).
pub fn parse_contact_id(hex: &str) -> Result<ContactId, crate::StoreError>;
```

`Debug` impls marked "redacts" write `"[REDACTED]"` for those fields, like `CreatedSend`. `ContactsSnapshot` `Debug` prints only counts.

#### 11.3.2 `contacts/setup.rs` (H-02)

```rust
pub enum ContactsAuth {
    /// Production: hosted auth for the vault's configured app id / publishable key.
    Hosted { passkey: Option<Arc<dyn privatebase::PasskeyAuthenticator>> },
    /// Tests: bring-your-own identity (e.g. a TestDirectory bearer); `auth_base_url` overrides the host.
    External { auth_base_url: String, provider: Arc<dyn privatebase::ExternalTokenProvider> },
    /// No sign-in possible on this handle (CLI without a session, tests of the signed-out path).
    None,
}

pub struct ContactsSetup {
    pub app_id_hex: String,                 // PrivateBaseProjectConfig::app_id
    pub publishable_key: String,            // PrivateBaseProjectConfig::publishable_key
    pub handles_base_url: Option<String>,   // None in production (hosted resolution); TestDirectory::base_url() in tests
    pub auth: ContactsAuth,
}

/// Idempotent per `ArxiphVault` handle (uses `vault.contacts_setup_cell()`). Order, exactly:
/// 1. `pb.auth().configure(AuthConfig::new(app_id_hex, publishable_key)?[.with_base_url(url)])`
///    unless `ContactsAuth::None`; for `Hosted { passkey: Some(a) }` then
///    `pb.auth().set_passkey_authenticator(Some(a))`; for `External` then `use_external_identity(Some(p))`.
/// 2. `pb.handles().configure(HandlesConfig { base_url: handles_base_url, rotate_on_device_removal: true,
///    share_my_handle_in_requests: true, auto_accept_offers_from_contacts: false, ohttp_relay: None })`.
/// 3. Build the engines (`pb.contacts().list()`), which starts Private Base's inbox scheduler.
/// Must run after the vault is unlocked and before any other `pb.handles()` / `pb.contacts()` call.
/// A second call on the same handle returns Ok(()) without side effects.
pub fn configure_contacts(vault: &ArxiphVault, setup: ContactsSetup) -> Result<(), StoreError>;

/// Subscribe to Private Base contact events mapped to `ContactsNotice` (DirectShareReady is dropped).
/// Returns the subscription id; callback runs on Private Base's dispatcher thread and must not call
/// back into the vault synchronously (forward into a channel).
pub fn subscribe_contact_notices(
    vault: &ArxiphVault,
    f: Arc<dyn Fn(ContactsNotice) + Send + Sync>,
) -> Result<u64, StoreError>;
pub fn unsubscribe_contact_notices(vault: &ArxiphVault, id: u64) -> Result<(), StoreError>;
```

#### 11.3.3 `contacts/account.rs` (H-02)

```rust
pub struct AccountService<'a> { vault: &'a ArxiphVault }
impl<'a> AccountService<'a> {
    pub fn new(vault: &'a ArxiphVault) -> Self;
    /// `signed_in` from `pb.auth().status()`; `methods` from `pb.auth().enabled_methods()` (`passkey`,
    /// `email_otp` fields). If `enabled_methods` fails (offline), `methods = SignInMethods { passkey:
    /// passkey_authenticator, email_code: true }`. Unconfigured auth → `AccountStatus::default()`.
    pub async fn status(&self) -> Result<AccountStatus, StoreError>;
    pub async fn sign_in_passkey(&self) -> Result<AccountStatus, StoreError>;
    pub async fn sign_up_passkey(&self) -> Result<AccountStatus, StoreError>; // label Some("Arxiph")
    pub async fn start_email_sign_in(&self, email: &str) -> Result<EmailCodeStarted, StoreError>; // create_user = true; trims; rejects empty / no '@' with Validation("Enter your email address.")
    pub async fn verify_email_code(&self, otp_id: &str, code: &SecretString) -> Result<AccountStatus, StoreError>;
    pub async fn sign_out(&self) -> Result<AccountStatus, StoreError>;        // sign_out(false)
}
```

#### 11.3.4 `contacts/errors.rs` (H-02)

```rust
pub fn user_message(err: &StoreError) -> String;            // §10.1 / §10.2
pub fn is_directory_unavailable(err: &StoreError) -> bool;  // code 6212
pub fn is_auth_required(err: &StoreError) -> bool;          // code 6211
pub fn is_key_changed(err: &StoreError) -> bool;            // code 6219
pub fn validation(err: arxiph_core::handles::HandleInputError) -> StoreError; // StoreError::Validation(err.message().to_owned())
```

#### 11.3.5 `contacts/schema.rs` (H-03) — §12

```rust
pub const CONTACT_LABELS_DDL: &str;      // §12 verbatim
pub const CONTACT_DELIVERIES_DDL: &str;  // §12 verbatim
pub const CONTACT_DELIVERIES_INDEX_DDL: &str;
/// Execute the DDL, then `db.sync_table_with_rules(t, &SyncTableOptions::default(), &rules)` for both
/// tables, following `emergency/schema.rs:92-106` (default last-writer-wins rules per column [A-5]).
pub fn ensure_schema(pb: &privatebase::PrivateBase) -> Result<(), StoreError>;
pub fn get_nickname(vault: &ArxiphVault, contact_id: &str) -> Result<Option<String>, StoreError>;
pub fn all_nicknames(vault: &ArxiphVault) -> Result<std::collections::HashMap<String, String>, StoreError>;
pub fn put_nickname(vault: &ArxiphVault, contact_id: &str, nickname: Option<&str>, now_ms: u64) -> Result<(), StoreError>; // None or empty → DELETE
pub fn delete_label(vault: &ArxiphVault, contact_id: &str) -> Result<(), StoreError>;
pub fn insert_delivery(vault: &ArxiphVault, rec: &DeliveryRecord) -> Result<(), StoreError>;
pub fn update_delivery_state(vault: &ArxiphVault, id: Uuid, state: DeliveryState, now_ms: u64) -> Result<(), StoreError>;
pub fn get_delivery(vault: &ArxiphVault, id: Uuid) -> Result<DeliveryRecord, StoreError>;   // NotFound { kind: "delivery", .. }
pub fn list_deliveries(vault: &ArxiphVault, limit: usize) -> Result<Vec<DeliveryRecord>, StoreError>; // newest first
```

#### 11.3.6 `contacts/handle.rs` (H-03)

```rust
pub struct HandleService<'a> { vault: &'a ArxiphVault }
impl<'a> HandleService<'a> {
    pub fn new(vault: &'a ArxiphVault) -> Self;
    pub fn mine(&self) -> Result<Option<MyHandleSummary>, StoreError>;
    pub async fn check(&self, input: &str) -> Result<HandleCheck, StoreError>;      // client policy first (Invalid { message }), then pb check; Invalid { rule } → Invalid { message: E6201 text }
    pub async fn claim(&self, input: &str, now_ms: u64) -> Result<MyHandleSummary, StoreError>;
    pub async fn change(&self, input: &str, now_ms: u64) -> Result<MyHandleSummary, StoreError>;
    pub async fn release(&self, now_ms: u64) -> Result<(), StoreError>;
    pub async fn contact_link(&self) -> Result<ContactLinkInfo, StoreError>;        // create_link (returns existing), rehosted
    pub async fn reset_contact_link(&self) -> Result<ContactLinkInfo, StoreError>;
    pub async fn delete_contact_link(&self) -> Result<(), StoreError>;
    pub async fn reset_contact_identity(&self, now_ms: u64) -> Result<(), StoreError>;
    pub fn directory_status(&self) -> Result<HandleDirectoryStatus, StoreError>;     // pb.handles().status()
    pub async fn check_directory_now(&self) -> Result<HandleDirectoryStatus, StoreError>;
    pub fn clear_directory_alarm(&self) -> Result<(), StoreError>;
    pub fn agent_address(&self) -> Result<Option<String>, StoreError>;              // mine() → display_agent_address
}
```

#### 11.3.7 `contacts/directory.rs` (H-03)

`ContactsService` keeps resolved lookups in-process (a `ResolvedHandle` holds verified proofs and cannot be serialised). The cache is owned by the caller.

```rust
#[derive(Default)]
pub struct LookupCache { next_id: u64, entries: std::collections::HashMap<u64, privatebase::ResolvedHandle> }
impl LookupCache {
    pub fn insert(&mut self, resolved: privatebase::ResolvedHandle) -> u64;   // ids start at 1; cap 16 entries (drop lowest id)
    pub fn take(&mut self, id: u64) -> Option<privatebase::ResolvedHandle>;
    pub fn clear(&mut self);
}

pub struct ContactsService<'a> { vault: &'a ArxiphVault }
impl<'a> ContactsService<'a> {
    pub fn new(vault: &'a ArxiphVault) -> Self;
    pub fn list(&self) -> Result<Vec<ContactSummary>, StoreError>;             // excludes Removed; sorted by display_name (case-insensitive)
    pub fn get(&self, contact_id: &str) -> Result<ContactSummary, StoreError>;
    pub fn requests(&self) -> Result<Vec<ConnectRequestSummary>, StoreError>;
    /// Resolve a contact reference for CLI/share: full 32-hex id, unique hex prefix ≥ 6, "@handle"
    /// of an existing contact, or exact nickname. NotFound { kind: "contact" } otherwise.
    pub fn resolve_ref(&self, input: &str) -> Result<ContactSummary, StoreError>;
    pub async fn lookup_handle(&self, input: &str, cache: &mut LookupCache) -> Result<LookupView, StoreError>; // parse_recipient → pb resolve
    pub async fn open_contact_link(&self, url: &str, cache: &mut LookupCache) -> Result<LookupView, StoreError>;
    pub async fn connect_lookup(&self, lookup_id: u64, intro: Option<&str>, cache: &mut LookupCache, now_ms: u64) -> Result<ContactSummary, StoreError>; // missing id → Validation("Look the handle up again.")
    pub fn lan_offer(&self) -> Result<SecretString, StoreError>;                // lan_show
    pub async fn scan_lan(&self, payload: &str, now_ms: u64) -> Result<ContactSummary, StoreError>;
    pub async fn accept_request(&self, contact_id: &str, now_ms: u64) -> Result<ContactSummary, StoreError>;
    pub fn decline_request(&self, contact_id: &str) -> Result<(), StoreError>;
    pub fn block(&self, contact_id: &str, now_ms: u64) -> Result<ContactSummary, StoreError>;
    pub fn unblock(&self, contact_id: &str) -> Result<ContactSummary, StoreError>;
    pub async fn remove(&self, contact_id: &str, now_ms: u64) -> Result<(), StoreError>;
    pub fn set_nickname(&self, contact_id: &str, nickname: Option<&str>, now_ms: u64) -> Result<ContactSummary, StoreError>; // trims; > 64 chars → Validation("Nicknames can be up to 64 characters.")
    pub fn security_code(&self, contact_id: &str) -> Result<(String, SecretString), StoreError>; // (digits, qr_payload)
    pub fn mark_verified(&self, contact_id: &str, scanned_qr: Option<&str>, now_ms: u64) -> Result<ContactSummary, StoreError>;
    pub fn acknowledge_key_change(&self, contact_id: &str, now_ms: u64) -> Result<ContactSummary, StoreError>;
}
```

#### 11.3.8 `contacts/share.rs` (H-04)

```rust
pub struct ShareService<'a> { vault: &'a ArxiphVault }
impl<'a> ShareService<'a> {
    pub fn new(vault: &'a ArxiphVault) -> Self;
    /// §7.1–§7.3. Resolves the recipient (may lookup + connect using `cache`), creates the Send /
    /// Request when needed, delivers, records `contact_deliveries`, records `SharedWithContact`.
    /// `SharedVault` + for_agent → Validation(SHARE_AGENT_VAULT_REFUSED with {agent} filled).
    pub async fn share(&self, req: ShareToContactRequest, cache: &mut LookupCache, now_ms: u64) -> Result<ShareOutcome, StoreError>;
    /// Re-deliver a Send/Request delivery with the same `d`. Needs the URL again: only possible for
    /// `CreatedSend`/`CreatedRequest` URLs still in memory, so it takes the URL explicitly.
    pub async fn resend(&self, delivery_id: Uuid, url: &SecretString, now_ms: u64) -> Result<DeliveryRecord, StoreError>;
    pub fn deliveries(&self, limit: usize) -> Result<Vec<DeliveryRecord>, StoreError>;
}
/// Build the item-share CreateSendRequest defaults from an already-filled request (§7.1).
pub fn apply_item_share_defaults(req: &mut CreateSendRequest, virtual_device_configured: bool);
```

"Send again" for item/Send deliveries whose URL is gone creates a **new** Send for the same item from the app (it re-enters `share` with `NewSend` and the UI shows the new delivery). `resend` exists for the in-memory URL case only.

#### 11.3.9 `contacts/inbox.rs` (H-04)

```rust
pub struct InboxService<'a> { vault: &'a ArxiphVault }
impl<'a> InboxService<'a> {
    pub fn new(vault: &'a ArxiphVault) -> Self;
    pub fn list(&self) -> Result<Vec<InboxEntry>, StoreError>;                                  // §7.4
    pub async fn preview(&self, entry_id: &str, password: Option<&SecretString>) -> Result<ReceivedSendPreview, StoreError>;
    pub async fn save_to_vault(&self, entry_id: &str, password: Option<&SecretString>, folder_id: Option<arxiph_core::ids::FolderId>, now_ms: u64) -> Result<ItemId, StoreError>;
    pub fn link_url(&self, entry_id: &str) -> Result<SecretString, StoreError>;                 // for Request "Answer" and "Open in browser"
    pub fn vault_invite_url(&self, entry_id: &str) -> Result<SecretString, StoreError>;         // PendingShareOffer.invite_url
    pub fn dismiss(&self, entry_id: &str) -> Result<(), StoreError>;                             // dismiss_link for every envelope sharing the same `d`; offers are hidden via a local `_arxiph_dismissed_offers` table (§12)
}
```

### 11.4 `arxiph-agent` — `crates/arxiph-agent/src/agent_handle.rs` (H-06)

```rust
use arxiph_core::ids::ItemId;
use crate::{ArxiphSeatScope, SeatAccessMode};

pub const AGENT_DELIVERY_ACCESS_MODE: SeatAccessMode = SeatAccessMode::UseOnly;
pub const AGENT_DELIVERY_EXPIRES_IN_SECS: u64 = 7 * 86_400;

pub fn agent_address_for(owner_canonical_handle: &str) -> String;   // arxiph_core::handles::display_agent_address
pub fn is_agent_address(input: &str) -> bool;                        // parse_recipient(input).map(|r| r.for_agent) == Ok(true)
/// Scope for one delivered item: `item_ids = vec![item_id]`, `allow_proposals = false`, `include_attachments = false`.
pub fn delivery_scope(item_id: ItemId) -> ArxiphSeatScope;
/// Label for the grant: "<seat label> · from <contact display name>" truncated to 64 chars.
pub fn delivery_grant_label(seat_label: &str, contact_display_name: &str) -> String;
```

The app/CLI pass `delivery_scope` and `AGENT_DELIVERY_ACCESS_MODE` into the existing `GrantSeatRequest` / seat-grant modal; no other grant path is added.

### 11.5 `arxiph-app`

#### 11.5.1 `src/contacts_state.rs` (H-09)

```rust
use crate::contacts_strings as strings;
use arxiph_store::contacts::{/* all types in 11.3.1 */};

pub enum ContactsCommand {
    Refresh,
    RefreshAccount,
    SignInPasskey,
    SignUpPasskey,
    StartEmailSignIn { email: String },
    VerifyEmailCode { code: SecretString },
    SignOut,
    CheckHandle { input: String },
    ClaimHandle { input: String },
    ChangeHandle { input: String },
    ReleaseHandle,
    LoadContactLink,
    ResetContactLink,
    DeleteContactLink,
    ResetContactIdentity,
    LookupHandle { input: String },
    OpenContactLink { url: SecretString },
    ConnectLookup { lookup_id: u64, intro: Option<String> },
    ShowLanOffer,
    SubmitContactPayload { payload: SecretBytes },   // typed, pasted or scanned; classified by contact_qr
    AcceptRequest { contact_id: String },
    DeclineRequest { contact_id: String },
    BlockContact { contact_id: String },
    UnblockContact { contact_id: String },
    RemoveContact { contact_id: String },
    SetNickname { contact_id: String, nickname: Option<String> },
    LoadSecurityCode { contact_id: String },
    MarkVerified { contact_id: String, scanned_qr: Option<SecretString> },
    AcknowledgeKeyChange { contact_id: String },
    Share { request: Box<ShareToContactRequest> },
    /// Uses `ContactsWorkerState::recent_urls[delivery_id]` with `ShareService::resend`; when the URL
    /// is gone (app restarted, lock wiped it) pushes `Error { message: DELIVERY_RESEND_UNAVAILABLE }`.
    Resend { delivery_id: Uuid },
    PreviewInboxEntry { entry_id: String, password: Option<SecretString> },
    SaveInboxEntry { entry_id: String, password: Option<SecretString>, grant_to_agent: bool },
    AnswerInboxRequest { entry_id: String },
    JoinInboxVault { entry_id: String, local_name: String },
    OpenInboxInBrowser { entry_id: String },
    DismissInboxEntry { entry_id: String },
    CheckDirectoryNow,
    ClearDirectoryAlarm,
}

pub enum ContactsEvent {
    Loaded(Box<ContactsSnapshot>),
    AccountUpdated(AccountStatus),
    EmailCodeSent { email_hint: String, started: EmailCodeStarted },
    HandleChecked { input: String, result: HandleCheck },
    MyHandleUpdated(Option<MyHandleSummary>),
    ContactLinkUpdated(Option<ContactLinkInfo>),
    LookupReady(Box<LookupView>),
    LanOfferReady { payload: SecretString },
    ContactUpdated(ContactSummary),
    ContactRemoved { contact_id: String },
    SecurityCodeLoaded { contact_id: String, digits: String, qr_payload: SecretString },
    Shared(Box<ShareOutcome>),
    InboxPreview(Box<ReceivedSendPreview>),
    InboxSaved { entry_id: String, item_id: ItemId, grant_to_agent: bool },
    InboxRequestUrl { entry_id: String, url: SecretString },
    Notice(ContactsNotice),
    DirectoryStatus(HandleDirectoryStatus),
    Error { message: String },
}
// Both enums: hand-written Debug that prints the variant name and non-secret ids only.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleCheckView { Available, Taken, Unavailable, Invalid { message: String } }
impl From<HandleCheck> for HandleCheckView;

#[derive(Default)]
pub struct HandleClaimForm {
    pub input_edit: TextEdit,
    pub checked: Option<(String, HandleCheckView)>,   // (normalised input, result)
    pub checking: bool,
    pub claiming: bool,
    pub confirm_change_open: bool,
    pub confirm_release_open: bool,
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareSubjectView {
    Item { item_id: ItemId, title: String },
    CreatedSend { send_id: Uuid, title: String },
    SharedVault { share_id: String, name: String },
    CreatedRequest { request_id: Uuid, title: String },
    NewRequest { title: String },
}

pub struct ShareModalState {
    pub subject: ShareSubjectView,
    pub recipient_edit: TextEdit,
    pub selected_contact_id: Option<String>,
    pub message_edit: TextEdit,
    pub role: VaultRole,                    // SharedVault only; default Editor
    pub busy: bool,
    pub error_message: Option<String>,
    pub done_message: Option<String>,
    pub pending_url: Option<SecretString>,  // CreatedSend / CreatedRequest only; wiped on close
    pub pending_new_send: Option<Box<CreateSendRequest>>,   // Item subject, built when opened
    pub pending_new_request: Option<Box<CreateDataRequest>>,
}

#[derive(Default)]
pub struct ContactsViewState {
    pub loaded: bool,
    pub account: AccountStatus,
    pub my_handle: Option<MyHandleSummary>,
    pub contact_link: Option<ContactLinkInfo>,
    pub directory: HandleDirectoryStatus,
    pub contacts: Vec<ContactSummary>,
    pub requests: Vec<ConnectRequestSummary>,
    pub inbox: Vec<InboxEntry>,
    pub deliveries: Vec<DeliveryRecord>,
    pub selected_contact_id: Option<String>,
    pub selected_inbox_id: Option<String>,
    pub filter_edit: TextEdit,
    pub add_modal_open: bool,
    pub add_input_edit: TextEdit,
    pub add_intro_edit: TextEdit,
    pub add_busy: bool,
    pub lookup: Option<LookupView>,
    pub lan_offer: Option<SecretString>,
    pub lan_offer_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub scanning: bool,                     // native scanner routed to contacts
    pub verify_contact_id: Option<String>,
    pub verify_digits: Option<String>,
    pub verify_qr: Option<SecretString>,
    pub verify_qr_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub verify_paste_edit: TextEdit,
    pub verify_confirm_open: bool,
    pub key_changed_contact_id: Option<String>,
    pub confirm_remove_contact_id: Option<String>,
    pub confirm_block_contact_id: Option<String>,
    pub rename_contact_id: Option<String>,
    pub rename_edit: TextEdit,
    pub share_modal: Option<ShareModalState>,
    pub inbox_preview: Option<ReceivedSendPreview>,
    pub inbox_password_edit: TextEdit,
    pub handle_form: HandleClaimForm,
    pub email_edit: TextEdit,
    pub email_code_edit: TextEdit,
    pub email_code: Option<EmailCodeStarted>,
    pub link_matrix: Option<arxiph_core::qr::QrMatrix>,
    pub confirm_identity_reset_open: bool,
    pub busy: bool,
    pub error_message: Option<String>,
}
impl ContactsViewState {
    pub fn pending_request_count(&self) -> usize;
    pub fn inbox_badge_count(&self) -> usize;                    // inbox entries excluding ConnectRequest
    pub fn selected_contact(&self) -> Option<&ContactSummary>;
    pub fn contact_name(&self, contact_id: &str) -> String;      // display_name or UNNAMED_CONTACT
    pub fn filtered_contacts(&self) -> Vec<&ContactSummary>;     // by filter_edit over display_name/handle
    pub fn any_modal_open(&self) -> bool;
    pub fn reset_modals(&mut self);                              // closes every modal, wipes secrets
    pub fn clear_and_zeroize(&mut self);
}
// Debug: counts and booleans only. Drop calls clear_and_zeroize. TextEdits holding codes use .secure().
```

#### 11.5.2 `src/contacts_dispatch.rs` (H-09)

```rust
/// Worker attached → `worker.send(WorkerCommand::Contacts(cmd))`; else deterministic in-memory
/// transition (headless scenes/tests), mirroring `views_state::dispatch_views_command`.
pub fn dispatch_contacts_command(state: &mut AppState, cmd: ContactsCommand, tx: &mut Tx);
pub fn apply_contacts_event(state: &mut AppState, ev: ContactsEvent, now: f64, tx: &mut Tx);
pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool;   // Escape: closes the top-most contacts modal
pub fn open_add_contact(state: &mut AppState, tx: &mut Tx);
pub fn open_verify(state: &mut AppState, contact_id: String, tx: &mut Tx);   // + LoadSecurityCode
pub fn open_share_for_item(state: &mut AppState, item_id: ItemId, tx: &mut Tx);          // builds pending_new_send from item_cache like views_state.rs:1349-1400; unsupported type → toast SHARE_ITEM_TYPE_UNSUPPORTED
pub fn open_share_for_created_send(state: &mut AppState, tx: &mut Tx);                   // from views.sends.last_created
pub fn open_share_for_shared_vault(state: &mut AppState, share_id: String, tx: &mut Tx);
pub fn open_share_for_created_request(state: &mut AppState, tx: &mut Tx);                // from views.requests.last_created
pub fn submit_share(state: &mut AppState, tx: &mut Tx);
pub fn close_share(state: &mut AppState);
/// Route a scanned/pasted payload while `contacts.scanning` or a contacts modal is open. Returns
/// false when contacts is not expecting a scan (caller falls back to the invite scanner).
pub fn route_scanned_payload(state: &mut AppState, payload: Vec<u8>, tx: &mut Tx) -> bool;
pub fn notice_toast(view: &ContactsViewState, notice: &ContactsNotice) -> String;          // NOTICE_* with {name}
```

`apply_contacts_event` rules: `Loaded` replaces the lists and rebuilds `link_matrix`; `Error` sets `error_message` on the open modal (share modal, add modal, handle form) or else toasts; `Notice` toasts `notice_toast` and dispatches `Refresh`; `InboxSaved { grant_to_agent: true }` opens the existing seat-grant modal (`unlocked.seat_modal`) preloaded with `delivery_scope(item_id)` and use-only mode.

#### 11.5.3 `src/contacts_worker.rs` and `src/contacts_worker_share.rs` (H-10)

```rust
pub struct ContactsWorkerState {
    pub lookups: arxiph_store::contacts::directory::LookupCache,
    pub notice_subscription: Option<u64>,
    pub recent_urls: std::collections::HashMap<uuid::Uuid, SecretString>, // delivery id → URL for resend, max 16, wiped on lock
}
impl Default for ContactsWorkerState;
impl ContactsWorkerState { pub fn wipe(&mut self); }

/// Called by the worker right after every successful unlock (and after onboarding creates the vault).
/// Runs `configure_contacts` then (once per handle) `subscribe_contact_notices`, forwarding each
/// notice as `WorkerEvent::Contacts(ContactsEvent::Notice(n))` into `inbox`; then pushes `Loaded`.
pub async fn on_vault_unlocked(
    vault: &Arc<ArxiphVault>,
    setup: arxiph_store::contacts::ContactsSetup,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
);

/// Returns true when the vault item list changed (inbox save), so the worker schedules RefreshVault.
pub async fn handle_contacts_command(
    vault: Option<&Arc<ArxiphVault>>,
    cmd: ContactsCommand,
    state: &mut ContactsWorkerState,
    inbox: &WorkerInbox,
) -> bool;

pub async fn push_snapshot(vault: &ArxiphVault, inbox: &WorkerInbox);   // builds ContactsSnapshot; partial failures (directory down) still push Loaded
```

`contacts_worker_share.rs` holds `pub(crate) async fn handle_share_command(...) -> bool` and `pub(crate) async fn handle_inbox_command(...) -> bool` with the same arguments, called from `handle_contacts_command` for `Share` and the `*Inbox*` variants.

- `AnswerInboxRequest { entry_id }`: `InboxService::link_url(entry_id)` → push `ContactsEvent::InboxRequestUrl { entry_id, url }`. The app (`apply_contacts_event`) opens the existing Requests respond modal (`views.requests.respond_modal_open = true`, `respond_url_edit` set from the URL) and dispatches the existing `FeatureViewsCommand::InspectRequestLink { url, password: None }`; the existing flow takes over from there.
- `JoinInboxVault { entry_id, local_name }`: `InboxService::vault_invite_url(entry_id)` → the same store call `feature_views_worker.rs` makes for `FeatureViewsCommand::AcceptSharedVaultInvite` → push the existing `WorkerEvent::FeatureViews(FeatureViewsEvent::SharedVaultAccepted { share_id })`, then dismiss the entry; returns `true`.
- `OpenInboxInBrowser { entry_id }`: `link_url` → the existing open-URL helper the Sends view uses **[A-6]**.
- `Share`: on success store `(delivery.id, url)` in `recent_urls` when the outcome carries a created Send/Request URL, push `Shared`, then `push_snapshot`.
- Every error goes through `user_message` and is pushed as `ContactsEvent::Error { message }`.

#### 11.5.4 Views (H-11, H-12, H-13) — signatures

```rust
// views/contacts.rs (H-11)
pub fn main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> El;
pub fn compact_main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> El;
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El;
pub fn trust_pill(key: impl Into<String>, trust: TrustState, k: &Kit, ext: &ArxiphExt) -> El;   // used by inbox and share modal too

// views/contacts_inbox.rs (H-11)
pub fn main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> El;
pub fn compact_main_view(state: &AppState, unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> El;
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El;

// views/contacts_modals.rs (H-12) — each pushes into `layer` only when its state is open
pub fn mount_contacts_modals(state: &AppState, unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>);
//   add contact (+ lookup preview + in-person), verify, key changed, confirm remove, confirm block, rename, inbox preview/password

// views/share_to_contact.rs (H-12)
pub fn mount_share_modal(state: &AppState, unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>);
pub fn share_button(key: &str, label: &'static str, on_press: fn(&mut AppState, &mut Tx), k: &Kit) -> El; // Outline, icon USERS; used by integrator in detail/sends/shared_vaults/requests

// views/account_settings.rs (H-13)
pub fn account_section(state: &AppState, unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt, layer: &mut Vec<El>) -> Vec<El>;
pub fn agent_address_card(unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt) -> El;

// views/onboarding/handle_step.rs (H-13)
pub(crate) fn handle_step(state: &AppState, ob: &OnboardingState, k: &Kit, ext: &ArxiphExt, compact: bool) -> El;
```

Key prefixes and required keys (tests assert them):

| View | Required keys |
| :--- | :--- |
| Contacts | `contacts/root`, `contacts/add-btn`, `contacts/in-person-btn`, `contacts/filter`, `contacts/list`, `contacts/row/{index}`, `contacts/row/{index}/trust`, `contacts/empty`, `contacts/inspector`, `contacts/inspector/verify-btn`, `contacts/inspector/share-btn`, `contacts/inspector/rename-btn`, `contacts/inspector/block-btn`, `contacts/inspector/remove-btn`, `contacts/inspector/deliveries`, `contacts/inspector/delivery/{index}`, `contacts/inspector/delivery/{index}/resend-btn`, `contacts/directory-banner` |
| Inbox | `inbox/root`, `inbox/list`, `inbox/row/{index}`, `inbox/row/{index}/agent-tag`, `inbox/empty`, `inbox/inspector`, `inbox/accept-btn`, `inbox/decline-btn`, `inbox/block-btn`, `inbox/save-btn`, `inbox/save-grant-btn`, `inbox/answer-btn`, `inbox/join-btn`, `inbox/open-btn`, `inbox/dismiss-btn` |
| Modals | `contacts/add-modal`, `contacts/add-modal/input`, `contacts/add-modal/find-btn`, `contacts/add-modal/result`, `contacts/add-modal/code`, `contacts/add-modal/send-btn`, `contacts/lan-modal`, `contacts-lan-qr-frame`, `contacts/verify-modal`, `contacts/verify-modal/code`, `contacts-verify-qr-frame`, `contacts/verify-modal/scan-btn`, `contacts/verify-modal/mark-btn`, `contacts/key-changed-modal`, `contacts/confirm-remove`, `contacts/confirm-block`, `contacts/rename-modal`, `inbox/preview-modal` |
| Share modal | `share-contact/modal`, `share-contact/to`, `share-contact/suggestions`, `share-contact/subject`, `share-contact/message`, `share-contact/role`, `share-contact/note`, `share-contact/submit-btn`, `share-contact/done` |
| Account | `settings/account/signin-card`, `settings/account/passkey-btn`, `settings/account/create-passkey-btn`, `settings/account/email-input`, `settings/account/email-btn`, `settings/account/code-input`, `settings/account/verify-btn`, `settings/account/signout-btn`, `settings/account/handle-card`, `settings/account/handle-input`, `settings/account/check-btn`, `settings/account/claim-btn`, `settings/account/release-btn`, `settings/account/link-card`, `settings-account-link-qr-frame`, `settings/account/link-reset-btn`, `settings/account/link-delete-btn`, `settings/account/identity-reset-btn`, `settings/account/directory-card`, `settings/agents/agent-address-card` |
| Onboarding | `onboarding/handle/root`, `onboarding/handle/input`, `onboarding/handle/claim-btn`, `onboarding/handle/skip-btn` |

QR canvases use `totp_well::qr_canvas_with_prefix` with prefixes `contacts-lan-qr`, `contacts-verify-qr`, `settings-account-link-qr` (keys `{prefix}-frame`, `{prefix}-canvas`; the table lists the frame keys). `{index}` is the 0-based position in the rendered (filtered) list; keys never embed contact ids, entry ids, handles or delivery ids, because `--tree` dumps include keys.

### 11.6 CLI (`arx`)

```rust
// commands/account.rs (H-07)
#[derive(Debug, Args)] pub struct AccountArgs { #[command(subcommand)] pub command: AccountCommand }
#[derive(Debug, Subcommand)] pub enum AccountCommand {
    Status { #[arg(long)] vault: Option<PathBuf>, #[arg(long)] json: bool },
    /// Email one-time code sign-in. Without --code: sends the code and prints the otp id.
    Signin { #[arg(long)] email: String, #[arg(long)] otp_id: Option<String>, #[arg(long)] code: Option<String>, #[arg(long)] vault: Option<PathBuf>, #[arg(long)] json: bool },
    Signout { #[arg(long)] vault: Option<PathBuf>, #[arg(long)] json: bool },
}
pub async fn run_account(args: AccountArgs) -> Result<CommandOutput, CliError>;
pub async fn execute_account(vault: &ArxiphVault, command: AccountCommand) -> Result<CommandOutput, CliError>;

// commands/handle.rs (H-07)
#[derive(Debug, Args)] pub struct HandleArgs { #[command(subcommand)] pub command: HandleCommand }
#[derive(Debug, Subcommand)] pub enum HandleCommand {
    Status { vault, json },                                   // my handle, published, agent address, directory status
    Check { handle: String, vault, json },
    Claim { handle: String, vault, json },
    Change { handle: String, #[arg(long)] yes: bool, vault, json },
    Release { #[arg(long)] yes: bool, vault, json },
    Link { #[arg(long)] reset: bool, #[arg(long)] delete: bool, vault, json },   // --reset and --delete conflict
    ResetIdentity { #[arg(long)] yes: bool, vault, json },   // name = "reset-identity"
}
pub async fn run_handle(args: HandleArgs) -> Result<CommandOutput, CliError>;
pub async fn execute_handle(vault: &ArxiphVault, command: HandleCommand, now_ms: u64) -> Result<CommandOutput, CliError>;

// commands/contacts.rs (H-08)
#[derive(Debug, Args)] pub struct ContactsArgs { #[command(subcommand)] pub command: ContactsCommand }
#[derive(Debug, Subcommand)] pub enum ContactsCommand {
    List { vault, json },
    Add { target: String, #[arg(long)] intro: Option<String>, #[arg(long)] yes: bool, vault, json }, // @handle or contact link; prints code, asks unless --yes
    Requests { vault, json },
    Accept { contact: String, vault, json },
    Decline { contact: String, vault, json },
    Block { contact: String, vault, json },
    Unblock { contact: String, vault, json },
    Remove { contact: String, #[arg(long)] yes: bool, vault, json },
    Rename { contact: String, nickname: Option<String>, vault, json },
    Code { contact: String, vault, json },                                      // prints 12 groups, 4 per line
    Verify { contact: String, #[arg(long)] qr: Option<String>, #[arg(long)] confirm: bool, vault, json }, // requires --qr or --confirm
    AckKey { contact: String, vault, json },                                    // name = "ack-key"
    Inbox { vault, json },
    Save { entry: String, #[arg(long)] password_stdin: bool, #[arg(long)] grant_agent: bool, vault, json },
    Dismiss { entry: String, vault, json },
}
pub async fn run_contacts(args: ContactsArgs) -> Result<CommandOutput, CliError>;
pub async fn execute_contacts(vault: &ArxiphVault, command: ContactsCommand, now_ms: u64) -> Result<CommandOutput, CliError>;

// commands/share.rs (H-08)
#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("subject").required(true).args(["item", "vault_share", "request_title"])))]
pub struct ShareArgs {
    #[arg(long)] pub to: String,                            // @handle | @handle-agent | contact ref
    #[arg(long)] pub item: Option<String>,                  // item id
    #[arg(long = "shared-vault")] pub vault_share: Option<String>, // share id
    #[arg(long, value_enum, default_value_t = CliVaultRole::Editor)] pub role: CliVaultRole,
    #[arg(long)] pub request_title: Option<String>,
    #[arg(long = "field")] pub request_fields: Vec<String>, // "Label" or "Label:secret"
    #[arg(long)] pub message: Option<String>,
    #[arg(long)] pub vault: Option<PathBuf>,
    #[arg(long)] pub json: bool,
}
pub async fn run_share(args: ShareArgs) -> Result<CommandOutput, CliError>;
pub async fn execute_share(vault: &ArxiphVault, args: ShareArgs, now_ms: u64) -> Result<CommandOutput, CliError>;
```

(`vault` / `json` abbreviate `#[arg(long)] vault: Option<PathBuf>` and `#[arg(long)] json: bool` on every variant.) `run_*` follow the `sends.rs` pattern: `resolve_vault_path`, `open_and_unlock_vault(&path, true)`, `configure_contacts(vault, ContactsSetup { app_id_hex, publishable_key, handles_base_url: env PRIVATEBASE_HANDLES_URL or None, auth: ContactsAuth::Hosted { passkey: None } })`, `execute_*`, `vault.close().await`. CLI exit codes: `E6211` → `VaultLockedOrAuth` (3); `E6205`, `E6216`, not-found contact refs → `NotFound` (4); `E6212` → `ClipboardOrIpcUnavailable` (5); `E6208`–`E6210`, `E6217`–`E6219`, `E6221` → `PlanOrPolicyDenied` (6); `Validation` and `E6201` → `UsageOrValidation` (2); else `GeneralError` (1). Messages are `user_message` strings. `--json` output uses the serde forms of §11.3.1 types (URLs and codes included only in `handle link` and `contacts code`, which exist to show them).

---

## 12. Schema (migration via `initialize_schema` → `contacts::schema::ensure_schema`)

```sql
-- CONTACT_LABELS_DDL (synced)
CREATE TABLE IF NOT EXISTS contact_labels (
    id TEXT PRIMARY KEY NOT NULL,              -- contact id, 32 lowercase hex
    nickname TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

-- CONTACT_DELIVERIES_DDL (synced)
CREATE TABLE IF NOT EXISTS contact_deliveries (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7 (hyphenated text)
    contact_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'send',         -- item | send | request | vault_invite
    for_agent INTEGER NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'sent',        -- sent | queued
    send_id TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    share_id TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

-- CONTACT_DELIVERIES_INDEX_DDL
CREATE INDEX IF NOT EXISTS contact_deliveries_created_idx ON contact_deliveries (created_at_ms);

-- local, not synced (created in ensure_schema, never passed to sync_table_with_rules)
CREATE TABLE IF NOT EXISTS _arxiph_dismissed_offers (
    offer_id TEXT PRIMARY KEY NOT NULL,
    dismissed_at_ms INTEGER NOT NULL DEFAULT 0
);
```

Empty strings mean "none" for `send_id`, `request_id`, `share_id`. No `UNIQUE`, `CHECK`, `AUTOINCREMENT` or cascades. Nothing to migrate from older vaults (none in production); re-running the DDL is a no-op.

---

## 13. Scenes

17 new entries appended to `state::SCENES` in this order (after the current last entry), builders in `crate::contacts_scenes` (H-13). The e2e list grows 78 → 95.

| # | Scene name | Builder | Viewport | Content |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `contacts-empty-signed-out` | `scene_contacts_empty_signed_out` | desktop | Contacts, no contacts, not signed in |
| 2 | `contacts-list` | `scene_contacts_list` | desktop | 5 contacts (Verified, Not verified, Key changed, Waiting, Wants to connect), first selected |
| 3 | `contacts-add-lookup` | `scene_contacts_add_lookup` | desktop | Add modal, `New` lookup with 60-digit code |
| 4 | `contacts-add-in-person` | `scene_contacts_add_in_person` | desktop | LAN QR shown |
| 5 | `contacts-verify` | `scene_contacts_verify` | desktop | Verify modal with code + QR |
| 6 | `contacts-key-changed` | `scene_contacts_key_changed` | desktop | Key-changed modal |
| 7 | `contacts-inbox` | `scene_contacts_inbox` | desktop | Connect request, item, for-agent Send, vault invite, request |
| 8 | `contacts-inbox-empty` | `scene_contacts_inbox_empty` | desktop | Empty Inbox |
| 9 | `contacts-share-item` | `scene_contacts_share_item` | desktop | Share modal, item subject, typed `@alice`, no-VD note |
| 10 | `settings-account-signed-out` | `scene_settings_account_signed_out` | desktop | Account tab, sign-in card |
| 11 | `settings-account-handle` | `scene_settings_account_handle` | desktop | Signed in, `@sky`, contact link QR, directory OK |
| 12 | `settings-account-claim` | `scene_settings_account_claim` | desktop | Signed in, no handle, `@sky` checked Available |
| 13 | `onboarding-handle` | `scene_onboarding_handle` | desktop | Onboarding handle step |
| 14 | `responsive-phone-contacts` | `scene_responsive_phone_contacts` | 390×844 | Contacts list, Sends tab |
| 15 | `responsive-phone-contacts-inbox` | `scene_responsive_phone_contacts_inbox` | 390×844 | Inbox list |
| 16 | `responsive-phone-contacts-verify` | `scene_responsive_phone_contacts_verify` | 390×844 | Verify sheet (4 rows of 3 groups) |
| 17 | `responsive-phone-settings-account` | `scene_responsive_phone_settings_account` | 390×844 | Account tab with handle |

Fixtures: `SCENE_UNIX_MS`/`SCENE_UNIX_SECS` from `views_state`; contact ids `"51515151515151515151515151515101"`…`05`; handles `alice`, `bob`, `carol`, `dana`, `erin`; own handle `sky`; security code `"12345 67890 …"` (fixed 60 digits `"1234567890"` ×6 grouped); QR matrices built with `QrMatrix::encode(bytes, ErrorCorrection::Medium)` from fixed strings. Every scene must pass `assert_clean_frame_at_rest` in all 4 contrast modes and the 2× text-scale test.

---

## 14. G — Tests (each lane writes its own; the integrator runs them)

| Lane | File | Required tests (names exact) |
| :--- | :--- | :--- |
| H-01 | `crates/arxiph-core/tests/handles_core.rs` | `parse_recipient_strips_at_lowercases_and_detects_agent`, `parse_recipient_rejects_empty_whitespace_non_ascii_and_overlong`, `parse_recipient_bare_agent_suffix_is_empty`, `claimable_refuses_agent_address_and_agent_suffix`, `claimable_accepts_plain_handles_and_discriminators`, `display_handle_and_agent_address_format`, `security_code_groups_requires_exactly_60_digits`, `format_security_code_rows_of_four_and_three`, `contact_link_rehosts_app_uri_and_foreign_https`, `contact_link_rejects_non_contact_urls`, `delivery_note_round_trip_all_kinds`, `delivery_note_truncates_message_to_280_bytes_on_char_boundary`, `delivery_note_title_percent_encoding_round_trip`, `delivery_note_foreign_text_decodes_as_message`, `classify_contact_payload_all_variants`, `classify_contact_payload_rejects_invalid_utf8_and_oversize`, `debug_impls_redact_handles_and_notes` |
| H-05 | `crates/arxiph-store/tests/contacts_offline.rs` | `schema_creates_tables_idempotently`, `nickname_put_get_clear_and_length_limit`, `deliveries_insert_list_update_newest_first`, `signed_out_lookup_returns_auth_required_message`, `claim_refuses_agent_suffix_before_network`, `configure_contacts_is_idempotent`, `user_message_maps_every_handles_code`, `contacts_list_empty_without_directory`, `share_to_unknown_contact_is_not_found`, `share_vault_to_agent_address_refused` |
| H-05 | `crates/arxiph-store/tests/contacts_loopback.rs` (+ `tests/contacts_support/mod.rs`) | `two_vaults_claim_lookup_connect_accept_and_codes_match`, `verify_by_qr_marks_verified_and_mismatch_fails`, `share_login_copy_arrives_in_inbox_and_saves_to_vault`, `share_to_typed_handle_queues_until_accept`, `agent_address_delivery_is_flagged_for_agent`, `shared_vault_invite_to_contact_appears_in_inbox`, `request_by_handle_arrives_as_request_entry`, `block_drops_later_requests`, `reset_identity_flips_trust_to_key_changed`, `nickname_syncs_as_contact_label_row`, `duplicate_delivery_id_collapses_in_inbox` |
| H-06 | `crates/arxiph-agent/tests/agent_handle.rs` | `agent_address_for_formats_suffix`, `is_agent_address_detects_suffix_only`, `delivery_scope_is_single_item_read_only`, `delivery_grant_label_truncates_to_64`, `delivery_access_mode_is_use_only` |
| H-07 | `crates/arxiph-cli/tests/cli_account_handle.rs` | `parser_accepts_account_and_handle_subcommands`, `handle_link_reset_and_delete_conflict`, `handle_status_signed_out_json`, `handle_claim_agent_suffix_exits_usage`, `account_signin_requires_email`, `account_status_subprocess_uses_memory_keystore` |
| H-08 | `crates/arxiph-cli/tests/cli_contacts_share.rs` | `parser_accepts_contacts_and_share`, `share_requires_exactly_one_subject`, `contacts_list_empty_json`, `contacts_verify_requires_qr_or_confirm`, `share_to_unknown_handle_signed_out_exits_auth`, `share_shared_vault_to_agent_address_exits_usage`, `contacts_inbox_empty_json` |
| H-14 | `crates/arxiph-app/tests/contacts_headless.rs` | `contacts_scenes_render_clean_in_four_modes`, `phone_contacts_scenes_fit_390_width`, `contacts_row_keys_and_trust_pills_present`, `share_modal_shows_no_vd_note_without_virtual_device`, `share_modal_hides_no_vd_note_with_virtual_device`, `escape_closes_contacts_modals_top_down`, `sidebar_contacts_row_and_inbox_child_present`, `settings_account_tab_present_before_about` |
| H-14 | `crates/arxiph-app/tests/contacts_worker_flow.rs` | `worker_unlock_configures_contacts_and_pushes_loaded`, `worker_claim_without_sign_in_reports_plain_error`, `worker_lookup_then_connect_uses_cached_lookup`, `worker_share_error_routes_to_share_modal`, `worker_save_inbox_for_agent_opens_seat_modal` (uses `VaultWorkerHandle::spawn_with_keystore(inbox, KeystoreSelection::Memory)` and, for the signed-in cases, a `TestDirectory` with `ContactsAuth::External`) |

### 14.1 Loopback harness (H-05 `tests/contacts_support/mod.rs`, mirrors Private Base `crates/privatebase/tests/contacts_api.rs` at `9f0ea853`)

```rust
pub struct StaticBearer(pub String);
impl privatebase::ExternalTokenProvider for StaticBearer { fn token(&self) -> Result<Option<String>, String> { Ok(Some(self.0.clone())) } }

pub async fn start_directory() -> handle_directory::testing::TestDirectory;  // TestDirectory::start(DEFAULT_PRIVATEBASE_APP_ID_BYTES)
pub fn test_pb_options() -> privatebase::Options;   // keystore(InMemoryTest), listen_addr 127.0.0.1:0, lan_discovery(false), ephemeral(true)
pub async fn open_vault(dir: &std::path::Path, name: &str) -> arxiph_store::ArxiphVault; // VaultOpenOptions::new(name).allow_unprotected_for_tests().with_profile(Desktop).with_privatebase_options(test_pb_options())
pub fn setup_for(dirsrv: &TestDirectory, subject: &str) -> ContactsSetup;  // External { auth_base_url: base_url, provider: StaticBearer(dirsrv.issue_test_bearer(subject)) }, handles_base_url: Some(base_url)
pub async fn wait_until<F: FnMut() -> bool>(timeout: std::time::Duration, f: F) -> bool; // polls every 50 ms
```

Tests run `#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`, publish epochs with `dir.publish_epoch().await` after claims, and wait ≤ 10 s for deliveries. If two in-process vaults cannot reach each other without a relay **[A-7]**, the integrator starts an in-process `relay_server` (already a workspace dependency) and sets it on both option sets; the test bodies do not change.

---

## 15. Rulings needed (defaults in force)

| # | Decision | Recommended default (in force) | Alternative |
| :---: | :--- | :--- | :--- |
| R1 | Re-pin Private Base to `9f0ea853` (takes the whole 93-commit delta, including the Apple device-only key storage change). | **Yes.** | Cherry-pick nothing; handles need the new engine. |
| R2 | Handles need a Private Base hosted-auth sign-in; add an optional "Private Base account" to Arxiph. | **Yes, optional, never gates the vault; per device.** | Contact links/LAN only (no handles). |
| R3 | Sign-in method. | **Passkey (RP `arxiph.com`) where an authenticator exists, email code otherwise; disclose that passkey sign-up stores a PRF-sealed vault key envelope on Private Base.** | Email code only (no envelope; Private Base learns an email). |
| R4 | Discriminator. | **Off** (plain `@name`). | Required (`@name.42`). |
| R5 | Agent handles. | **Agent addresses `@<handle>-agent` routed to the owner; no directory handle for agents until Private Base supports seat-owned handles (G1).** | Wait for Private Base; ship no agent addressing. |
| R6 | Human handles ending in `_agent`. | **Refused client-side.** | Allowed. |
| R7 | What "share an item" means. | **A one-time Send copy: 7 days, 5 opens, no extra password.** | Create a one-item shared vault (live). |
| R8 | Placement. | **Contacts row in Vaults + Inbox child; Settings › Account tab before About; Agents tab gets the agent-address card; phone under the Sends tab.** | A top-level "People" group. |
| R9 | Onboarding. | **Optional "Choose a handle" step after Biometrics on newly created vaults; skippable.** | No onboarding step. |
| R10 | Show my handle in connect requests. | **Yes** (`share_my_handle_in_requests = true`). | Signal-style: recipient sees only the intro and code. |
| R11 | Rotate contact key when a device is removed. | **Yes** (Private Base default). | No. |
| R12 | Contact link host. | **`https://link.arxiph.com/c/#…`, rebuilt client-side (G4). Owner decision: `link.arxiph.com` (hosted on Private Base) serves share links, requests and contact links; `arxiph.com` is the website and passkey RP domain; `link.arxiph.com` is not used.** | A separate contact-link host. |
| R13 | Auto-accept share offers from contacts. | **No.** | Yes for accepted contacts. |
| R14 | Agent deliveries. | **Always owner-approved; grant is use-only, single item, 7 days.** | Owner pre-selects an auto-grant seat. |
| R15 | Resend. | **Manual "Send again" only; duplicates collapse by `d`.** | Automatic periodic resend. |
| R16 | File Sends from contacts. | **Open in browser only.** | Save attachment into the vault. |
| R17 | Intros in connect requests. | **On (≤ 280 bytes).** | Off. |
| R18 | Moderation (Arxiph as the developer can release/suspend handles in the console). | **Only for legal or abuse reports; every action is public in the transparency log.** | Never moderate. |
| R19 | Contacts in `arxiph-ffi` / AutoFill extensions. | **No.** | Expose read-only contacts. |
| R20 | MCP tools for agents (e.g. "my agent address"). | **None in v1.** | Add `arxiph_agent_address`. |
| R21 | Universal links for `https://link.arxiph.com/c/*`. | **The existing `applinks:link.arxiph.com` (iOS, macOS) covers `/c/*` via the AASA `/c/*` component; Android has an intent filter for `https://link.arxiph.com/c/`; route opened URLs to `OpenContactLink` if the host already delivers opened URLs to the app [A-6]; paste and scan always work.** | Paste/scan only. |

---

## 16. Platform gaps (Private Base)

| # | Gap | Arxiph degradation |
| :---: | :--- | :--- |
| G1 | **Agent seats cannot own handles.** Handles belong to a signed-in account's per-app contact identity; seats have neither a hosted-auth identity nor a contact identity. | Agent addresses `@<handle>-agent` routed to the owner (§8). Ask: seat-owned handles (`kind: Agent` on the card, claimed by the owner for a seat). |
| G2 | **No handle kinds and no suffix policy in the directory.** Syntax excludes `-`; blocked lists support exact names and `prefix*` only; nothing marks a handle as an agent. | `-agent` exists only as an Arxiph address; `_agent` refused client-side; agent badge never derived from strings. Ask: `*suffix` patterns in developer lists and a signed `kind` field. |
| G3 | **No durable delivery without the recipient's Virtual Device, and no receipts.** Relay mailbox 24 h / 8 messages, but receivers poll only ±1 hourly period, so deliveries to a recipient offline for > 1–2 h are lost silently. | Honest copy (`SHARE_NO_VD_NOTE`), delivery log with "Send again", dedupe by `d`. Ask: poll the full mailbox TTL window or a delivery ack envelope. |
| G4 | **`HandlesConfig` has no link host.** Contact links use `privatebase.json` `hosted.link_host` or `privatebase.io`. | Arxiph rebuilds `https://link.arxiph.com/c/#…` from `app_uri`. Someone must serve an "Open in Arxiph" page at `link.arxiph.com/c/` and the `.well-known` association files (Private Base hosted viewer custom domain) **[A-8]**. Ask: `HandlesConfig.link_host`. |
| G5 | **Console configuration not verified**: hosted auth methods and passkey RP `arxiph.com` for app `16b298ce…`, handles enabled, and whether the hosted directory is deployed to production. | Without it every directory call fails with `E6200`/`E6212`; Arxiph shows plain errors and all local contact features still work **[A-1, A-4]**. |
| G6 | **Every directory call needs sign-in on that device**, including lookups and opening contact links (tokens are issued to bearers). | Signed-out users can receive/accept requests, add in person and share to existing contacts; the UI explains sign-in is needed only for finding people. |
| G7 | **`contacts().send_link` returns `()`**, discarding `DeliveryOutcome`. | Arxiph infers queued vs sent from the contact state before sending. Ask: return `DeliveryOutcome`. |
| G8 | **Passkey sign-up publishes a hosted key envelope** as a side effect. | Disclosed (`ACCOUNT_PASSKEY_NOTE`); email alternative (R3). Ask: an identity-only passkey sign-up option. |
| G9 | **Classical parts inside Private Base handles**: ECVRF labels, blind RSA tokens; WebAuthn sign-in is classical. | Listed as named classical exceptions (§9.2); none protects vault data. |
| G10 | **LAN `AddContact` confirmation semantics** on the showing side (whether Arxiph's existing `PendingPairingConfirmation` UI must approve) are unverified **[A-9]**. | Integrator checks in the loopback/manual smoke and, if a confirmation is raised, routes it to the existing LAN confirmation prompt. |

---

## 17. Lane split (14 lanes, file-disjoint)

All paths are workspace-relative. "(new)" files do not exist at `045f1e1`. Every lane also writes `lane-reports/H-XX.md` (new). Keep each source file under ~400 lines.

### H-01 — Core handle grammar, notes and QR classification
- **Creates:** `crates/arxiph-core/src/handles.rs` (new), `crates/arxiph-core/src/contact_qr.rs` (new), `crates/arxiph-core/tests/handles_core.rs` (new), `lane-reports/H-01.md` — **4 files**.
- **May read:** `crates/arxiph-core/src/{lib.rs,invite_qr.rs,project.rs}`, `crates/arxiph-core/Cargo.toml`, PB `crates/handle-log/src/{syntax.rs,link.rs}`.
- **Defines:** everything in §11.1 and §11.2.
- **Tests:** H-01 row of §14.
- **Implements:** §5.2, §7.3, §8.1 (policy), §10.2.

### H-02 — Store foundation: types, setup, account, errors
- **Creates:** `crates/arxiph-store/src/contacts/types.rs`, `contacts/setup.rs`, `contacts/account.rs`, `contacts/errors.rs` (all new), `lane-reports/H-02.md` — **5 files**.
- **May read:** `crates/arxiph-store/src/{lib.rs,error.rs,vault.rs,sends/mod.rs,requests/mod.rs,shared/rbac.rs,emergency/schema.rs}`, PB `crates/privatebase/src/{handles.rs,contacts.rs,auth.rs}`, `crates/sync-engine/src/hosted_auth/types.rs`.
- **Defines:** §11.3.1–§11.3.4 exactly. Uses `vault.contacts_setup_cell()` (integrator adds it, §18).
- **Tests:** none of its own (H-05 covers it).
- **Implements:** §5.1, §10.1, §10.2.

### H-03 — Store: my handle, contacts directory, schema
- **Creates:** `crates/arxiph-store/src/contacts/schema.rs`, `contacts/handle.rs`, `contacts/directory.rs` (new), `lane-reports/H-03.md` — **4 files**.
- **May read:** as H-02 plus `crates/arxiph-store/src/{schema.rs,activity.rs}`, PB `crates/sync-engine/src/contacts/{types.rs,classify.rs}`, `crates/sync-engine/src/handles/types.rs`.
- **Defines:** §11.3.5–§11.3.7; §12 DDL; records §9.3 activity events through `VaultStore::record_activity` with the new `ActivityAction` variants.
- **Implements:** §5.3–§5.5, §6, §12.

### H-04 — Store: share-by-handle and inbox
- **Creates:** `crates/arxiph-store/src/contacts/share.rs`, `contacts/inbox.rs` (new), `lane-reports/H-04.md` — **3 files**.
- **May read:** as H-03 plus `crates/arxiph-store/src/sends/{mod.rs,payload.rs,backend.rs}`, `requests/{mod.rs,responder.rs}`, `shared/{mod.rs,rbac.rs}`, `items.rs`, `traits.rs`, `crates/arxiph-core/src/item/**`, PB `crates/sync-engine/src/links/{open.rs,types.rs}`, `contacts/link_delivery.rs`, `contacts/share_bridge.rs`.
- **Defines:** §11.3.8–§11.3.9.
- **Implements:** §7, §8.1 (routing), §9.3 (`SharedWithContact`, `ReceivedFromContact`).

### H-05 — Store tests (offline + two-device loopback)
- **Creates:** `crates/arxiph-store/tests/contacts_offline.rs`, `crates/arxiph-store/tests/contacts_loopback.rs`, `crates/arxiph-store/tests/contacts_support/mod.rs` (new), `lane-reports/H-05.md` — **4 files**.
- **May read:** §11.3, existing `crates/arxiph-store/tests/*.rs` (vault-open helpers), PB `crates/privatebase/tests/{handles_api.rs,contacts_api.rs}`, `crates/handle-directory/src/testing/directory.rs`.
- **Tests:** H-05 rows of §14; harness §14.1.

### H-06 — Agent addresses and delivery grants
- **Creates:** `crates/arxiph-agent/src/agent_handle.rs`, `crates/arxiph-agent/tests/agent_handle.rs` (new), `lane-reports/H-06.md` — **3 files**.
- **May read:** `crates/arxiph-agent/src/{lib.rs,manager.rs,scope.rs,disclosure.rs}`.
- **Defines:** §11.4. **Tests:** H-06 row. **Implements:** §8.

### H-07 — CLI: `arx account`, `arx handle`
- **Creates:** `crates/arxiph-cli/src/commands/account.rs`, `crates/arxiph-cli/src/commands/handle.rs`, `crates/arxiph-cli/tests/cli_account_handle.rs` (new), `lane-reports/H-07.md` — **4 files**.
- **May read:** `crates/arxiph-cli/src/{lib.rs,exit.rs,session.rs,commands/{mod.rs,sends.rs,shared.rs}}`, `crates/arxiph-cli/tests/{cli_core.rs,cli_session_and_subcommands.rs}`.
- **Defines:** §11.6 account + handle, including `pub(crate) fn cli_error_from_contacts(err: StoreError) -> CliError` in `handle.rs` (exit-code mapping, reused by H-08).
- **Implements:** §5, §8.2.

### H-08 — CLI: `arx contacts`, `arx share`
- **Creates:** `crates/arxiph-cli/src/commands/contacts.rs`, `crates/arxiph-cli/src/commands/share.rs`, `crates/arxiph-cli/tests/cli_contacts_share.rs` (new), `lane-reports/H-08.md` — **4 files**.
- **May read:** as H-07 plus `crates/arxiph-cli/src/commands/{requests.rs,items.rs}`.
- **Defines:** §11.6 contacts + share (uses `crate::commands::handle::cli_error_from_contacts`).
- **Implements:** §6, §7, §8.2.

### H-09 — App state, dispatch and strings
- **Creates:** `crates/arxiph-app/src/contacts_state.rs`, `crates/arxiph-app/src/contacts_dispatch.rs`, `crates/arxiph-app/src/contacts_strings.rs` (new), `lane-reports/H-09.md` — **4 files**.
- **May read:** `crates/arxiph-app/src/{state.rs,views_state.rs,feature_views_state.rs,worker.rs,onboarding_state.rs,invite_scan_state.rs,responsive_state.rs}`.
- **Defines:** §11.5.1, §11.5.2, §10.3.
- **Implements:** §4, §6, §7.4 (state), §10.3.

### H-10 — App worker
- **Creates:** `crates/arxiph-app/src/contacts_worker.rs`, `crates/arxiph-app/src/contacts_worker_share.rs` (new), `lane-reports/H-10.md` — **3 files**.
- **May read:** `crates/arxiph-app/src/{worker.rs,views_worker.rs,feature_views_worker.rs,feature_views_state.rs}`, §11.3.
- **Defines:** §11.5.3.
- **Implements:** §5–§7 worker side.

### H-11 — App views: Contacts and Inbox
- **Creates:** `crates/arxiph-app/src/views/contacts.rs`, `crates/arxiph-app/src/views/contacts_inbox.rs` (new), `lane-reports/H-11.md` — **3 files**.
- **May read:** `crates/arxiph-app/src/views/{sends.rs,requests.rs,shared_vaults.rs,seats.rs,components/**,responsive.rs,totp_well.rs}`, `crates/arxiph-theme/src/**`.
- **Defines:** §11.5.4 contacts + inbox; keys in §11.5.4.
- **Implements:** §4.2, §6.2–§6.3, §7.4 (UI), empty states.

### H-12 — App views: modals and share modal
- **Creates:** `crates/arxiph-app/src/views/contacts_modals.rs`, `crates/arxiph-app/src/views/share_to_contact.rs` (new), `lane-reports/H-12.md` — **3 files**.
- **May read:** as H-11 plus `crates/arxiph-app/src/views/sync_diagnostics.rs` (QR layout), `views_state.rs` (`virtual_device_configured`).
- **Defines:** §11.5.4 modals + share.
- **Implements:** §6.1, §6.4–§6.6, §7.1–§7.2 (UI), §7.5 strings.

### H-13 — App views: Account settings, onboarding step, scenes
- **Creates:** `crates/arxiph-app/src/views/account_settings.rs`, `crates/arxiph-app/src/views/onboarding/handle_step.rs`, `crates/arxiph-app/src/contacts_scenes.rs` (new), `lane-reports/H-13.md` — **4 files**.
- **May read:** `crates/arxiph-app/src/views/{settings.rs,onboarding/**}`, `onboarding_state.rs`, `responsive_state.rs`, `state.rs` (`demo_vault_state`, scene helpers).
- **Defines:** §11.5.4 account + onboarding; §13 builders (`pub fn scene_*(state: &mut AppState)`).
- **Implements:** §4.1, §5, §8.1 (card), §13.

### H-14 — App tests and security docs
- **Creates:** `crates/arxiph-app/tests/contacts_headless.rs`, `crates/arxiph-app/tests/contacts_worker_flow.rs` (new), `lane-reports/H-14.md`; **modifies** `docs/threat-model.md`, `docs/crypto-inventory.md` — **5 files**.
- **May read:** `crates/arxiph-app/tests/{e2e_desktop_rune.rs,responsive_headless.rs,secure_sync_worker.rs,onboarding_flow.rs}`, §9.
- **Tests:** H-14 rows of §14. **Docs:** §9.1 as a new trust boundary section, §9.2 rows, count lines updated.
- **Implements:** §9, §14.

**Totals:** 14 lanes, 53 lane-owned files (51 new, 2 modified), 0 overlaps.

---

## 18. Integrator-owned shared files (exact additions)

| File | Addition |
| :--- | :--- |
| `Cargo.toml` (root) | Re-pin 16 `privatebase` entries + `[patch.crates-io] openmls_sqlite_storage` to `9f0ea8530405d60e66b19b006320c529f028c3e8`; add `handle-directory` (§2.1). |
| `Cargo.lock` | Regenerate; `cargo tree -d` must not gain duplicates beyond those Private Base itself carries. |
| `crates/arxiph-store/Cargo.toml` | `[dev-dependencies] handle-directory.workspace = true`; ensure `hex`, `tokio` (`macros`, `rt-multi-thread`) for tests. |
| `crates/arxiph-app/Cargo.toml`, `crates/arxiph-cli/Cargo.toml` | `[dev-dependencies] handle-directory.workspace = true`. |
| `crates/arxiph-core/src/lib.rs` | `pub mod contact_qr; pub mod handles;` |
| `crates/arxiph-store/src/lib.rs` | `#[cfg(feature = "full")] pub mod contacts;` |
| `crates/arxiph-store/src/contacts/mod.rs` (new) | Exactly §11.3 listing. |
| `crates/arxiph-store/src/vault.rs` | Field `contacts_setup: std::sync::OnceLock<()>` on `ArxiphVault`, initialised in every constructor; `pub(crate) fn contacts_setup_cell(&self) -> &std::sync::OnceLock<()>`. |
| `crates/arxiph-store/src/schema.rs` | In `initialize_schema` step 5b under `#[cfg(feature = "full")]`: `crate::contacts::schema::ensure_schema(pb)?;` |
| `crates/arxiph-store/src/activity.rs` | 11 `ActivityAction` variants of §9.3 in enum, `as_str`, `parse_str`. |
| `crates/arxiph-store/src/watch.rs` | `ItemChangeEvent::ContactsChanged` (emitted by `put_nickname`, `insert_delivery`, `update_delivery_state`). |
| `crates/arxiph-agent/src/lib.rs` | `pub mod agent_handle;` and `pub use agent_handle::{AGENT_DELIVERY_ACCESS_MODE, agent_address_for, delivery_scope, is_agent_address};` |
| `crates/arxiph-agent/src/scope.rs` | Append `"contact_labels"`, `"contact_deliveries"` to `FORBIDDEN_TABLES`. |
| `crates/arxiph-cli/src/lib.rs` | `Command::Account(commands::account::AccountArgs)`, `Command::Handle(commands::handle::HandleArgs)`, `#[command(visible_alias = "contact")] Command::Contacts(commands::contacts::ContactsArgs)`, `Command::Share(commands::share::ShareArgs)` after `Requests`; matching `dispatch_cli` arms. |
| `crates/arxiph-cli/src/commands/mod.rs` | `pub mod account; pub mod contacts; pub mod handle; pub mod share;` |
| `crates/arxiph-app/src/lib.rs` | `pub mod contacts_dispatch; pub mod contacts_scenes; pub mod contacts_state; pub mod contacts_strings; pub mod contacts_worker; mod contacts_worker_share;` Escape handling calls `contacts_dispatch::dismiss_open_overlay(unlocked)` before the views/feature-views dismissers. |
| `crates/arxiph-app/src/worker.rs` | `WorkerCommand::Contacts(crate::contacts_state::ContactsCommand)`, `WorkerEvent::Contacts(crate::contacts_state::ContactsEvent)` with `Debug` arms; loop state field `contacts: crate::contacts_worker::ContactsWorkerState`; arm `WorkerCommand::Contacts(cmd) => if contacts_worker::handle_contacts_command(state.vault.as_ref(), cmd, &mut state.contacts, &inbox).await { schedule_refresh(..) }`; call `contacts_worker::on_vault_unlocked(vault, setup, &mut state.contacts, &inbox)` after every successful unlock and after onboarding vault creation, with `ContactsSetup { app_id_hex: client_config.app_id, publishable_key: client_config.publishable_key, handles_base_url: env PRIVATEBASE_HANDLES_URL, auth: ContactsAuth::Hosted { passkey: <the same platform PasskeyAuthenticator used for EnrollPasskeyPrf, if any> } }`; `state.contacts.wipe()` on lock. |
| `crates/arxiph-app/src/state.rs` | `NavSection::Contacts`, `NavSection::ContactsInbox` (slug/label per §4.1); `SettingsSection::Account`; `ZeroizingVaultState.contacts: crate::contacts_state::ContactsViewState` (+ `Debug`, `Drop` → `clear_and_zeroize`); `apply_worker_event` arm `WorkerEvent::Contacts(ev) => contacts_dispatch::apply_contacts_event(self, ev, now, tx)`; `select_nav` refresh `Contacts`/`ContactsInbox` → `WorkerCommand::Contacts(ContactsCommand::Refresh)`, `Settings` with `Account` → `Refresh`; 17 `SCENES` entries (§13). |
| `crates/arxiph-app/src/onboarding_state.rs` | `OnboardingStep::Handle` (after `Biometrics`, before `Import`; `step_number` 6, `Import` 7; label "Choose a handle"); `ONBOARDING_TOTAL_STEPS = 8`; `OnboardingState.handle_step_available: bool`, `OnboardingState.handle: crate::contacts_state::HandleClaimForm`; `advance_from_onboarding_biometrics` goes to `Handle` when available; `AppState::advance_from_onboarding_handle(tx)` → `Import`. |
| `crates/arxiph-app/src/views/mod.rs` | `pub mod account_settings; pub mod contacts; pub mod contacts_inbox; pub mod contacts_modals; pub mod share_to_contact;` |
| `crates/arxiph-app/src/views/onboarding/mod.rs` | `mod handle_step;` and the `OnboardingStep::Handle => handle_step::handle_step(state, ob, k, ext, compact)` arm; card width 480. |
| `crates/arxiph-app/src/views/workspace.rs` | Route both nav sections (main/compact/inspector); `desktop_main_mode` → `SecondarySplit`; call `contacts_modals::mount_contacts_modals` and `share_to_contact::mount_share_modal` for every unlocked nav. |
| `crates/arxiph-app/src/views/sidebar.rs` | Contacts row + nested Inbox child (§4.1) using `build_nav_row` and the `sidebar/requests-guide` pattern (`sidebar/contacts-children`, `sidebar/inbox-guide`). |
| `crates/arxiph-app/src/views/settings.rs` | Tab arrays 6 → 7 (`Account` before `About`), index/label functions and round-trip test, `settings_shell` arm → `account_settings::account_section`; Agents section prepends `account_settings::agent_address_card`. |
| `crates/arxiph-app/src/responsive_state.rs` | `MobileTab::for_nav`: `Contacts \| ContactsInbox => MobileTab::Sends`. |
| `crates/arxiph-app/src/views/detail.rs` | Item inspector: `share_to_contact::share_button("detail/share-contact-btn", "Share with contact…", ..)` calling `contacts_dispatch::open_share_for_item` (Login, SecureNote, ApiCredential only). |
| `crates/arxiph-app/src/views/sends.rs` | Send-created modal: `share_button("sends/share-contact-btn", "Send to a contact…", ..)` → `open_share_for_created_send`. |
| `crates/arxiph-app/src/views/shared_vaults.rs` | Inspector: `share_button("shared-vaults/invite-contact-btn", "Invite a contact…", ..)` → `open_share_for_shared_vault`. |
| `crates/arxiph-app/src/views/requests.rs` | Request-created modal: `share_button("requests/ask-contact-btn", "Ask a contact…", ..)` → `open_share_for_created_request`. |
| `crates/arxiph-app/src/mobile_bridge.rs` | `submit_scanned_payload`: call `contacts_dispatch::route_scanned_payload` first when the contacts view expects a scan (via a `WorkerCommand::Contacts(SubmitContactPayload)`), else existing invite path. |
| `crates/arxiph-app/tests/e2e_desktop_rune.rs` | Append the 17 names of §13 to `expected_scene_names`; count 78 → 95 (assert message and test names that embed the count may stay). |
| `platforms/apple/ArxiphApp/ArxiphApp.entitlements`, `platforms/apple/macOS/Arxiph.entitlements` | No new domain: `applinks:link.arxiph.com` already present (R21). |
| `platforms/android/app/src/main/AndroidManifest.xml` | Intent filter `https://link.arxiph.com/c/` (R21). |
| `crates/arxiph-ffi/**` | **No change** (R19). |
| `lane-reports/H-INTEGRATION.md` (new) | Integration report. |

---

## 19. Acceptance (integrator)

All `cargo` commands use `CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=/Users/sky/Develop/skymoore/basepass/target`, one build at a time, no whole-workspace `--release`.

- [ ] Re-pin done (§2.1, §18); `cargo tree -d` reviewed; `cargo deny check` still passes.
- [ ] `cargo check --workspace` and `cargo fmt --all -- --check` pass; `cargo clippy --workspace --all-targets -- -D warnings` passes for the touched crates.
- [ ] `cargo test -p arxiph-core --test handles_core`
- [ ] `cargo test -p arxiph-store --test contacts_offline --test contacts_loopback`
- [ ] `cargo test -p arxiph-agent --test agent_handle`
- [ ] `cargo test -p arxiph-cli --test cli_account_handle --test cli_contacts_share`
- [ ] `cargo test -p arxiph-app --test contacts_headless --test contacts_worker_flow --test e2e_desktop_rune --test responsive_headless --test onboarding_flow --test mobile_onboarding_flow`
- [ ] Existing store/app tests that exercise Apple key storage and recovery still pass after the re-pin (§2.2 row "encrypted-sqlite").
- [ ] No test reads the OS keychain (`ARXIPH_KEYSTORE=memory` / `InMemoryTest` only); grep the new tests for `OsDefault` returns nothing.
- [ ] Grep of new code: no `todo!`, `unimplemented!`, `rune` outside `arxiph-app`, no `unsafe`; `Debug` of every §11 type redacts as specified.
- [ ] Snapshot PNGs for the 17 scenes written with `arxiph-app --features tooling --scene <name> [--size 390x844] --snap lane-reports/handles-snaps/<scene>-{desktop|phone}.png` and reviewed for overflow, contrast, brand tokens.
- [ ] Console configuration of §2.3 confirmed with the owner (or recorded as not done; then the smoke stops at step 2 with `E6200`/`E6212` and the rest is reported as blocked).
- [ ] **macOS smoke** (signed dev build, `scripts/package-macos.sh`, separate data dir): 1) unlock; 2) Settings › Account: sign in (passkey), claim `@<test>`; contact link QR shows `https://link.arxiph.com/c/#…`; 3) Settings › Agents shows `@<test>-agent`; 4) `arx handle status --json` (same vault) shows the handle; 5) second macOS user or second data dir signed in as another test account: add first by handle, send request; accept on the first; codes match; verify by pasting the QR payload; 6) share a login; receive in Inbox; save; item appears; 7) send to `@<test>-agent`; Inbox shows "For your agents"; "Save and give to an agent…" opens the seat grant modal with use-only; 8) reset security code on one side; the other shows "Key changed" and the share modal routes to the key-change modal; 9) sign out; existing contact share still works; lookup shows `E6211` text.
- [ ] **TestFlight smoke** (`platforms/apple/Scripts/testflight.sh`, build on this machine within the job limits): on iPhone, onboarding shows "Choose a handle" (skip once, claim once on a fresh install); phone Contacts under the Sends tab at 390×844; scan the Mac's verify QR with the camera (native scanner hook) → Verified; scan the Mac's LAN add-contact QR on the same Wi-Fi without signing in → contact added as Verified; receive a share from the Mac while the app is open; with the phone app closed for > 2 h and no Virtual Device, confirm the honest loss case and that "Send again" delivers once the phone is open (dedupe: one Inbox row).
- [ ] `lane-reports/H-INTEGRATION.md` lists every `[A]` item with its verdict, every contract deviation, and test output summaries.

---

## 20. Assumptions to check first

| # | Assumption | Check owner |
| :---: | :--- | :--- |
| A-1 | The hosted handle directory is deployed at `https://api.privatebase.io` and enabled for app `16b298ce…`. | Integrator (console / owner) |
| A-2 | No Arxiph code destructures `PendingShareOffer`, matches `LanPairingPurpose` exhaustively, or builds `RecoverOptions`/`RecoveryRuntimeConfig` literally. | Integrator (compile) |
| A-3 | The Apple device-only key-storage change in `encrypted-sqlite` does not break existing vault unlock on macOS/iOS. | Integrator (tests + smoke) |
| A-4 | Hosted-auth passkey RP for the app can be `arxiph.com` and the existing `PasskeyAuthenticator` impls work for hosted sign-in ceremonies. | Integrator / owner |
| A-5 | `sync_table_with_rules` with the default (last-writer-wins per column) rule set is appropriate for both new tables; copy the emergency pattern. | H-03, integrator |
| A-6 | An existing helper opens URLs in the system browser on each platform, and the app host delivers universal/app links to Rust. If not, "Open in browser" copies the URL with a toast and R21 routing is deferred. | H-10, integrator |
| A-7 | Two in-process vaults exchange contact envelopes in tests without an explicit relay (as Private Base's `contacts_api.rs` does). | H-05, integrator |
| A-8 | `link.arxiph.com` (Private Base hosted viewer custom domain) serves `/c/` and the association files. | Owner |
| A-9 | LAN `AddContact` completes without an extra confirmation on the showing device (or raises one through the existing pending-pairing list). | Integrator |
| A-10 | `OpenedLink::rows()` exposes the single `send_payloads` row (`payload_json` column) for a row-target Send link opened by a recipient. | H-04 |
