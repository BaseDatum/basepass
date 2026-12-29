# BasePass Research 01: Private Base Capabilities, Gaps & Data Model

> **Prepared from live code audit:** `/Users/sky/Develop/BaseDatum/privatebase` (open-core engine, Rust edition 2024, MSRV 1.94, wire v9) and `/Users/sky/Develop/BaseDatum/privatebase-platform` (closed hosted control plane, migrations `0001`–`0014`, `webauthn-rs 0.6.3`).
> **Target platforms:** Linux, macOS, Windows, iOS, and Android (Rust core + `anomalyco/rune` GPU GUI + Rust CLI).

---

## 1. Executive Summary & Capability Scorecard

Private Base already implements **~75–80% of the hard cryptographic, sync, storage, sharing, recovery, hosted auth, and enterprise governance infrastructure** that BasePass needs. Its hybrid post-quantum primitives (HPKE X-Wing `X25519 + ML-KEM-768`, composite `Ed25519 + ML-DSA-65`, `XChaCha20-Poly1305`, `BLAKE3`, `Argon2id`), page-in-place encrypted SQLite VFS (`PBPAGE02`), causal-length per-column CRDT sync, secret columns, per-column value history, chunked encrypted blobs, share links, roles/permissions, enterprise quorum tenants, hosted auth with two-proof identity envelopes, and offline-verifiable audit evidence packs align extraordinarily well with a modern password manager.

However, auditing the live code reveals **six high-impact gaps** that BasePass (as a **pure-Rust cross-platform password manager** targeting Linux, macOS, Windows, iOS, and Android) cannot work around silently — every one must be addressed as explicit Private Base engine/platform work packages or BasePass native platform adapters:

| # | Gap | Severity | Root Cause (Verified in Code) | Owner |
| :---: | :--- | :---: | :--- | :--- |
| **G1** | **Rust front-door Vault Lock is API-gate only** | **Blocker** | `crates/privatebase::PrivateBase` wraps `QuickstartDatabase` (`SyncedDatabase`), **not** `sync_engine::VaultedDatabase` (`crates/privatebase/src/park_while_locked.rs:10`, `push_wake.rs:69`). Locking leaves `LocalDbKey` and `DataKey`s in RAM and disables `ReceiveAndPark` fetching. | Private Base Engine |
| **G2** | **No Collaborative / Sealed-Submission Share Links (BasePass Requests)** | **Blocker** | `share_link` (`crates/link-core`, `crates/sync-engine/src/links`) supports `View` (browser reader) and `Edit` (app-only `shares-v1` join, `E7807`). There is **no** write-only, requester-public-key-sealed browser intake link where an unauthenticated responder submits secrets only the requester can decrypt. | Private Base Engine + VD / Viewer |
| **G3** | **No offline `max_opens` (burn-after-read) on Share Link Stores (BasePass Sends)** | **High** | `share_link` refuses `max_opens` whenever a store copy (S3/VD) is used (`E7805 LINK_MAX_OPENS_NEEDS_DEVICE`), forcing the sender's device to stay online to enforce "burn after N views". Also, `privatebase_secret_decls` columns are withheld from `rows.json`. | Private Base Engine + VD |
| **G4** | **Zero built-in Rust OS adapters for Biometrics, Passkey/PRF, and Platform Recovery Keys** | **Blocker (5-OS)** | `BiometricProvider`, `PasskeyAuthenticator`, and `PlatformKeyStore` are pure traits in Rust; native implementations exist only in Swift/Kotlin/C#/Browser SDK wrappers, and Linux has `UnsupportedBiometricProvider` (`E7204`) and no OS passkey UI daemon. | Private Base Native Crate + BasePass |
| **G5** | **iOS / macOS Keychain Access Group missing in `OsKeystore` + 64 MiB Argon2id OOM risk in AutoFill Extensions** | **Blocker (iOS/macOS)** | `crates/encrypted-sqlite/src/keystore_ios.rs` and `keystore.rs` do not set `kSecAttrAccessGroup`, so an iOS/macOS AutoFill Credential Provider extension process cannot unwrap the main app's keystore slot. Default 64 MiB Argon2id risks OOM in iOS extensions (~30–60 MiB cap). | Private Base Engine |
| **G6** | **Blob API & `VaultedDatabase` / `PasskeyPrfKeyGate` ergonomics missing on `crates/privatebase` facade** | **Medium** | `put_blob`, `open_blob`, `set_blob_policy`, `pin_blob`, `blob_status` exist on `SyncedDatabase` (`crates/sync-engine/src/blob_api.rs`) but are not forwarded on `PrivateBase`. No built-in `PasskeyPrfKeyGate` adapter bridges `PasskeyAuthenticator` to local `.privatebase-lock` `KeyGate`. | Private Base Engine |

### Summary Scorecard by Private Base Subsystem

| Subsystem | Readiness for BasePass | Notes |
| :--- | :--- | :--- |
| **Crypto & At-Rest SQLite (`PBPAGE02`)** | **Ready (with iOS/macOS Access Group fix)** | Hybrid PQ + XChaCha20-Poly1305 page-in-place VFS; zero plaintext SQLite pages/WAL. |
| **CRDT Sync & Live Queries (`watch()`)** | **Ready** | Causal-length LWW + Counter/Max/Min/Ranked; reactive `Watch` streams for Rune UI. |
| **Secret Columns & Column History** | **Ready** | Synced redaction (`SecretHandle`), plain-SQL interception, last-N password history. |
| **Vault Lock & `ReceiveAndPark`** | **Needs Engine Upgrade (G1)** | Core `VaultedDatabase` is complete and proven in FFI/Node; must be wired into `crates/privatebase`. |
| **Attachments (`blob-chunks` / `BlobRef`)** | **Ready (needs facade forwarding, G6)** | 256 KiB sealed chunks, streaming up to 100 GB, eager/on-demand fetch, GC, VD backup. |
| **Share Links (BasePass Sends)** | **Mostly Ready (needs VD `max_opens`, G3)** | `#1` fragment key, Argon2id/BIP39 password, expiry, revocation, static WASM viewer. |
| **Collaborative Share Links (BasePass Requests)** | **Missing (G2)** | Requires new `LinkMode::Collect` / sealed-submission protocol + VD intake + WASM form. |
| **Shared Vaults & Orgs (`shares-v1`, `roles-v1`, `tenant-v1`)** | **Ready** | Roles (`owner`/`admin`/`editor`/custom/`viewer`), private tables, quorum governance, IdP/SCIM proposals. |
| **Hosted Auth, Passkeys & Recovery** | **Engine Ready; Native Rust Adapters Needed (G4)** | Two-proof `AuthEnvelopeV1`, `webauthn-rs` PRF, 24-word Kit, device approval, 72 h delayed removal. |
| **Audit Logs & Evidence Packs** | **Ready for Teams/Enterprise; Personal Log App-Side** | `audit-export` (tenant), `evidence-verify` + `audit-controls` (roles shares), trusted time attestor. |

---

## 2. Rust Client SDK & Front Door (`crates/privatebase` vs `crates/sync-engine`)

Private Base's Rust workspace (`Cargo.toml`, edition `2024`, `rust-version = "1.94"`, `unsafe_code = "forbid"` at workspace level except targeted FFI modules) exposes two client layers:

1. **Ergonomic front door — `crates/privatebase` (`PrivateBase`):**
   - Single entry point `PrivateBase::open(path)` / `open_with(path, Options)` / `join(path, invite)` wrapping `sync_engine::quickstart::QuickstartDatabase`.
   - Sub-facades exposed directly on `PrivateBase`:
     - SQL & Transactions: `execute`, `query`, `transaction` (blocking `Tx`), `transaction_async` (`Arc<Tx>`), `sync_table`, `sync_table_with`, `unsync_table`, `list_synced_tables`.
     - Reactive UI queries: `watch()`, `watch_with()`, `watch_as::<T>()` (`crates/privatebase/src/watch.rs`) returning `Watch` / `WatchChanges` / `BlockingWatch` / `WatchGuard`.
     - Path Sync: `sync(path)`, `sync_with(path, PathSyncOptions)`.
     - Secrets, Lock & History: `declare_secret_column`, `get_secret`, `set_secret`, `secret_handle_from_token`, `lock`, `is_locked`, `lock_status`, `set_lock_config`, `touch_activity`, `extend_lock_deadline`, `notify_platform_signal`, `configure_master_password`, `change_master_password`, `unlock_with_password`, `configure_biometric_unlock`, `unlock_with_biometric`, `enroll_key_gate`, `unlock_with_key_gate`, `set_column_history_depth`, `list_column_history`, `restore_column_history`, `purge_column_history` (`crates/privatebase/src/secrets_lock.rs`).
     - Park-while-locked config/status: `set_park_config`, `park_status`, `subscribe_park_status`, `clear_park_store` (`crates/privatebase/src/park_while_locked.rs`).
     - Share Links: `share_link`, `share_link_with`, `share_links`, `revoke_link`, `open_link`, `join_link`, `set_link_config` (`crates/privatebase/src/share_links.rs`).
     - Sharing & Roles: `share`, `accept_share`, `shares`, `retract_share`, `members`, `invite_to_share`, `set_role`, `remove_member`, `add_owner`, `set_permissions`, `can`, `rejected_writes` (`shares.rs`, `roles.rs`).
     - Hosted Auth: `db.auth()` (`configure`, `set_passkey_authenticator`, `sign_in_with_passkey`, `sign_up_with_passkey`, `sign_in_with_otp`, `verify_otp`, `sign_in_with_oauth`, `exchange_oauth_callback`, `enrol_passkey`, `status`, `access_token`, `sign_out`) plus handle-consuming `PrivateBase::unlock_with_passkey`, `unlock_with_recovery_kit`, `sign_out_and_seal` (`auth.rs`).
     - Recovery: `db.recovery()` (`status`, `kit`, `confirm_kit`, `replace_kit`, `approve`, `add_passkey`, `export_backup`, `devices`, `factors`, `remove_device`, `object_to_removal`, `reset_lock_with_kit`) plus `PrivateBase::recover` / `recover_request` (`recovery.rs`).
     - Enterprise, Tenant, Controls & Evidence: `db.tenant()`, `db.enterprise()`, `db.controls()`, `db.evidence()`, `db.account()` (GDPR export/erase), `db.inbox()`, `db.insights()`, `db.agents()`, `db.collab()`.
   - Escape hatch: `db.database() -> &Arc<SyncedDatabase>` and `db.service() -> Option<&SyncService>`.

2. **Known Critical Residuals in `crates/privatebase`:**
   - **Residual 1 — `PrivateBase` does NOT wrap `VaultedDatabase`:** Confirmed in `crates/privatebase/src/lib.rs:238-251`, `crates/privatebase/src/park_while_locked.rs:10-13`, and `crates/privatebase/src/push_wake.rs:69`:
     > *"The Rust front door's lock is an API gate (the database stays open and keeps its key while locked), so it never runs a locked fetcher: these methods configure and report park state, while parking itself runs on the UniFFI, Node and browser hosts."*
     By contrast, `crates/ffi-bindings/src/database.rs:186` (`Database`) wraps `Arc<VaultedDatabase>` (`crates/sync-engine/src/app_lock/vault.rs`), which genuinely opens locked (`Slot::Sealed`) with **zero keys in RAM**, calls `SyncedDatabase::seal()` on `WholeDatabase` lock to close SQLite and zeroize `LocalDbKey`/`DataKey`s, and spawns `ParkFetchService` under `ReceiveAndPark`. **BasePass MUST NOT ship on an API-gate-only lock**; `crates/privatebase` must be upgraded to wrap `VaultedDatabase` (Work Package `PB-WP1`), or BasePass would have to bypass `PrivateBase` and re-implement the entire facade over `VaultedDatabase` + `SyncService`.
   - **Residual 2 — Blob API not forwarded on `PrivateBase`:** `put_blob`, `put_blob_from_path`, `put_blob_stream`, `open_blob`, `export_blob`, `blob_path`, `blob_status`, `blobs_status`, `pin_blob`, `unpin_blob`, `set_blob_policy`, and `subscribe_blobs` exist on `sync_engine::SyncedDatabase` (`crates/sync-engine/src/blob_api.rs:640-914`) and `blob_async.rs`, but are **not exposed on `PrivateBase`** (currently reachable only via `db.database().put_blob(...)`). Forwarding them on `PrivateBase` (respecting `VaultedDatabase` lock state) should be part of `PB-WP1`/`PB-WP6`.
   - **Residual 3 — `sync_for_at_most` not forwarded on `PrivateBase`:** Bounded mobile background wake (`db.database().sync_for_at_most(Duration, SyncWindowOptions)`) exists in `sync-engine` and `ffi-bindings`, and needs forwarding on `PrivateBase` (and `VaultedDatabase` for locked `ReceiveAndPark` wakes) for iOS/Android Rune apps.
   - **SQLite linking:** Every Private Base crate defaults to the `bundled` feature (`rusqlite >=0.38, <0.45`, `libsqlite3-sys >=0.36, <0.42`). BasePass should keep `bundled` enabled on all 5 platforms so Android API 26–30 (which ship SQLite 3.18–3.28, below Private Base's `MIN_SQLITE_VERSION = (3, 32, 2)`) work identically to desktop and iOS.

---

## 3. Encryption Model, Key Hierarchy, Vault Lock & OS Keystore

### 3.1 Cryptographic Primitives & At-Rest Format (`PBPAGE02`)

Private Base enforces a frozen, zero-escrow, hybrid post-quantum cryptographic suite (`crates/sealed-envelope`, `crates/device-keys`, `crates/encrypted-sqlite`):

- **Symmetric AEAD:** `XChaCha20-Poly1305` (`chacha20poly1305 0.11.0`, 24-byte random nonces, 16-byte tags, `zeroize` enabled). Wire payloads are padded to `SizeBuckets::BUCKETS` to resist traffic-size analysis (`R27`).
- **Hybrid PQ Key Wrapping:** HPKE Base + X-Wing (`X25519 + ML-KEM-768`, suite `0x647a`, `hpke 0.15.3` + `x-wing 0.1.1` + `ml-kem 0.3.8`).
- **Hybrid PQ Signatures:** Composite `Ed25519 + ML-DSA-65` (`ed25519-dalek 3.0.0` + `ml-dsa 0.1.3`; ~3.4 KiB signature size).
- **Hashing & KDFs:** `BLAKE3` (`blake3 1.8.9`, domain-separated `derive_key` / `keyed_hash`), `HKDF-SHA256` (`hkdf 0.13.0`), `Argon2id` (`argon2 0.6.0`), `BIP-39` (`bip39 3.0.0`).
- **At-Rest SQLite VFS (`PBPAGE02`, `crates/encrypted-sqlite/src/page_format.rs`):**
  - Page-in-place encryption with `40` reserved bytes per page (`[P-40..P-16]` = 24-byte nonce, `[P-16..P]` = 16-byte Poly1305 tag).
  - Page 1 `[0..16]` stores a random 16-byte `file_salt` in place of `"SQLite format 3\0"`; page key = `BLAKE3::derive_key("privatebase.v2.vfs.page-aead", LocalDbKey || file_salt)`.
  - 36-byte AAD binds `b"PBPAGE02" || file_salt || file_kind (MainDb|Wal|RollbackJournal|Temp) || page_no || page_size`, preventing page transplantation across files, WAL/journal, or page offsets.
  - **Honest limit (`docs/threat-model.md:420`):** Per-page AEAD does not prevent an adversary with repeated local disk access from rolling back a single page to an older valid ciphertext of that same page.

### 3.2 Key Hierarchy

```text
Account RootSecret (256-bit, NEVER persisted on devices; unwrapped only via Recovery Factors)
 ├── Account DataKey (per key_generation; rotated on device removal / recovery)
 │    └── Per-Database Wire DataKey = BLAKE3("...", account_data_key || database_id)
 │         └── Frozen vault invariant (contract-secrets-lock.md §1.1a): each open DB's
 │             InMemoryKeyRing holds ONLY pre-derived per-DB wire keys and zeroizes parent account_data_key
 ├── Account DiscoverySecret (peer discovery / relay presence)
 ├── Membership Log (hybrid-signed DAG of InitAccount, EnrolDevice, RemoveDevice, RegisterFactor, ...)
 └── Per-Device Identity (DeviceKeyPair: HybridSigningKey + X-Wing WrappingKeyPair)
      ├── Local SQLite LocalDbKey (random 256-bit per database file, independent of wire DataKey)
      │    ├── Unvaulted: stored in OS Keystore slot "privatebase.db.<storage_id>.<database_id>"
      │    └── Vaulted: removed from OS Keystore; sealed inside <db>.privatebase-lock ("ORCHLK01")
      │         under random Unlock Bundle Key (UBK), where UBK is wrapped per enrolled KeyGate:
      │          • Password slot (Argon2id + OS keystore "<slot>.unlock-bind" binding secret)
      │          • Biometric slot (platform-sealed secret + OS "<slot>.unlock-bind")
      │          • Extra KeyGate slots (PasskeyPrf, Custom) (+ OS "<slot>.unlock-bind")
      └── Share Keys (per cross-account ShareId & epoch; optional private-table ReadClass keys)
```

### 3.3 Vault Lock, Secret Columns, Column History & `ReceiveAndPark`

Private Base's `vault-swarm` (`docs/contract-secrets-lock.md`, implemented in `crates/device-keys`, `crates/sqlite-change-capture`, `crates/sync-engine`) is tailor-made for BasePass:

1. **Secret Columns (`privatebase_secret_decls`):**
   - Fail-closed union across devices; SQLite prepare-time authorizer intercepts plain `SELECT` reads into opaque `privatebase-secret:v1:<32-hex>` tokens and rejects exfiltrating SQL (`WHERE`, `substr`, `ORDER BY` on secret columns) with `E1000`.
   - Values read via `get_secret()` / `secret_handle_from_token()` return a zeroizing `SecretHandle` whose `Debug`/`Display`/JSON/logs/diagnostics are redacted. All live `SecretHandle`s invalidate immediately (`E7201`) upon lock.
   - **Important interaction:** Secret columns are **omitted** from `share_link` `rows.json` (listed under `withheld`) and mutually exclusive with `StreamRef` columns (`E7317`).
2. **Column History (`privatebase_history_decls`, `privatebase_col_history`):**
   - Synced per-column retention of the last `N` (`1..=1000`) previous values with `author_device_id`, `hlc_physical_ms`, `causal_length`, and `disposition` (`local_write`, `remote_winner`, `merge_loser`, `restored`).
   - Automatically captures concurrent **losing-merge** writes across offline devices — a huge win for BasePass password history (if a user rotates a password on two offline devices simultaneously, neither password is lost!).
   - History values on secret columns automatically redact as `SecretHandle`s; `purge_column_history` respects enterprise legal holds.
3. **Composable `KeyGate`s & `.privatebase-lock` (`ORCHLK01`):**
   - Supports multiple concurrent unlock slots wrapping one random `UBK` over `UnlockPayloadV1 { local_db_key, credentials_json }`:
     - **Master Password:** Argon2id (`standard`: 64 MiB `t=3 p=1`; `mobile`: 19 MiB `t=4 p=1`) + OS keystore `.unlock-bind` secret + persisted exponential backoff (`UnlockBackoffPolicy::DEFAULT`: attempts 1–3 = 0 s, 4 = 1 s, ..., ≥10 = 300 s, `E7203`).
     - **Biometrics (`BiometricProvider` / `BiometricKeyGate`):** Platform-sealed secret + OS `.unlock-bind` secret.
     - **Passkey PRF / Custom (`CustomUnlockSlot`, `KeyGateKind::PasskeyPrf`):** Arbitrary 32-byte unlock secret from WebAuthn PRF or FIDO2 `hmac-secret`.
   - **Important gap:** `KeyGateKind::PasskeyPrf` exists in `device-keys`, but there is **no built-in `PasskeyPrfKeyGate` implementation** tying `PasskeyAuthenticator` (WebAuthn PRF) into `.privatebase-lock` local unlock. BasePass needs this so a user can unlock an **already-signed-in local vault offline** using their passkey PRF (distinct from `db.auth().unlock_with_passkey` which unlocks the hosted `AuthEnvelopeV1` on a new/signed-out device).
4. **Lock Policy, Scopes & `LockedSyncMode`:**
   - Scopes: `WholeDatabase` (BasePass default — evicts `LocalDbKey` + `DataKey`s via `VaultedDatabase`), `SecretsOnly`, and `PerReveal { grace_window }` (ideal for BasePass "require master password / biometric re-prompt on sensitive items").
   - Triggers: idle timeout (`MonotonicClock` + sleep/wake drift detection), `max_session_duration`, `lock_on_background`, `lock_on_screen_lock`, `lock_on_system_sleep`, bounded `in_flight_drain_timeout` (default 2 s).
   - `LockedSyncMode`: `Stop` (default — zero keys in RAM), **`ReceiveAndPark`** (zero decryption keys in RAM; spools raw AEAD `SealedSyncBatch`es into `<db>.privatebase-parked/` using a short-lived fetch-only delegation credential `<db>.privatebase-park-cred`, then drains & applies on unlock — ideal for BasePass so vaults stay up-to-date while locked!), and `FullSync` (weaker, do not use for BasePass).
   - **Crucial reminder:** `WholeDatabase` key eviction and `ReceiveAndPark` ONLY execute when opened through `VaultedDatabase` (`PB-WP1`).

### 3.4 OS Keystore Implementation Across All Five Platforms

Verified directly in `crates/encrypted-sqlite/src/keystore.rs`, `keystore_ios.rs`, and `keystore_android.rs`:

| OS | Backend (`OsKeystore`) | Non-Migrating Device-Bound Secret | Verified Gaps / Requirements for BasePass |
| :--- | :--- | :--- | :--- |
| **macOS** | `keyring 3.6.3` (`apple-native`) + direct `Security.framework` FFI | Data Protection Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecUseDataProtectionKeychain`) with `gethostuuid` machine-binding fallback when unsigned (`-34018`) | **Gap:** No `kSecAttrAccessGroup` parameter — macOS AutoFill extension (`ASCredentialProviderViewController`) cannot share the main app's keystore slot without adding an access-group option (`PB-WP4`). Must be code-signed with Keychain Access Groups entitlement for Data Protection Keychain. |
| **iOS** | Pure-Rust `Security.framework` C FFI (`keystore_ios.rs`, zero Swift needed) | `kSecAttrSynchronizable = false`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (Secure Enclave UID class key) | **Blocker Gap:** `keystore_ios.rs` does **not** set `kSecAttrAccessGroup`. An iOS AutoFill Extension runs in a separate process and will receive `ERR_SEC_ITEM_NOT_FOUND` unless `OsKeystore` supports an optional Keychain Access Group (`PB-WP4`). |
| **Windows** | `keyring 3.6.3` (`windows-native` Credential Manager / DPAPI) | Direct Win32 `CredWriteW` / `CredReadW` with `CRED_PERSIST_LOCAL_MACHINE` (`keystore.rs:1200-1309`) | Works out of the box in pure Rust. Note: Credential Manager protects blobs with DPAPI user credentials (not hardware-gated per access unless paired with Windows Hello `BiometricProvider`). |
| **Linux** | `keyring 3.6.3` (`sync-secret-service`, D-Bus Secret Service) | Secret Service item tagged with `BLAKE3(/etc/machine-id)` (`keystore.rs:1312-1443`) | **Operational caveat:** Fails with `E2004` / `NonMigratingKeystoreUnavailable` on headless servers, minimal WMs without `gnome-keyring-daemon`/`kwallet`, or containers without `/etc/machine-id`. BasePass CLI on headless Linux needs a clear fallback mode (e.g., master-password-only `.privatebase-lock` without OS binding secret, or explicit `--no-keyring` / file-backed machine key warning). |
| **Android** | Pure-Rust JNI `AndroidKeyStore` (`keystore_android.rs`), StrongBox AES-256-GCM with TEE fallback, framed `ORAK` blobs in `Context.getFilesDir()/privatebase-keystore/` | Hardware-backed StrongBox/TEE master key never leaves hardware (`is_non_migrating() == true`) | Works in pure Rust! **Requirement:** BasePass's Android `Application.onCreate()` (not only `MainActivity`, so `AutofillService` / `WorkManager` wakes work cold!) must ensure `JNI_OnLoad` ran or call `encrypted_sqlite::init_android_keystore_raw(vm, app_context)`. Use `no-jni-onload` feature if Rune/Android wrapper defines its own `JNI_OnLoad`. |

---

## 4. Sync Engine (CRDT SQLite), Live Queries & Schema Constraints

### 4.1 CRDT Merge Semantics & Strict Schema Rules

Private Base captures local SQL writes via SQLite triggers (`crates/sqlite-change-capture`) and merges concurrent writes deterministically (`crates/crdt-merge`):

- **Row existence:** Causal-length counter (`CausalLength`: odd = alive, even = deleted). Delete followed by re-create advances causal length so stale pre-delete column writes never resurrect old values.
- **Per-column merge rules (`crdt_merge::ColumnMergeRule`, closed set):**
  - `Lww` (default): Hybrid Logical Clock `(causal_length, physical_ms, logical, device_id)` total order.
  - `Counter`: delta-additive CRDT counter (great for login `use_count` / `opens`).
  - `Max` / `Min`: causal-length-scoped lattice joins (`NULL` is identity; great for `last_used_at_ms`, `revoked_at_ms`, `trashed_at_ms`).
  - `Ranked(RankTable)`: explicit state-machine rank join (great for monotone status fields like `active < expired < revoked`).
- **Frozen Schema Violations (`crates/sqlite-change-capture/src/adoption_check.rs:144-156`):** Every synced table passed to `sync_table()` **MUST** obey all 9 rules (violating any fails `sync_table` / `pb check-schema`):
  1. **NO `INTEGER PRIMARY KEY` (rowid alias) and NO `AUTOINCREMENT`** — use `TEXT PRIMARY KEY NOT NULL` (e.g., UUIDv7 / ULID) or `BLOB PRIMARY KEY NOT NULL` (16/32-byte random IDs). Composite PKs are supported (`TEXT`/`BLOB`/`INTEGER` non-rowid).
  2. **NO missing primary key, NO nullable primary key, NO `REAL`/untyped PK.**
  3. **Every `NOT NULL` non-PK column MUST have a constant non-NULL `DEFAULT`** (e.g., `TEXT NOT NULL DEFAULT ''`, `INTEGER NOT NULL DEFAULT 0`, `BLOB NOT NULL DEFAULT x''`).
  4. **NO secondary `UNIQUE` constraints or `CREATE UNIQUE INDEX`** (concurrent offline inserts would conflict non-deterministically; enforce uniqueness in app UI/logic or make the unique key the PK).
  5. **NO `CHECK` constraints** (enforce in Rust).
  6. **NO `ON DELETE CASCADE` / `ON UPDATE CASCADE` foreign keys** (use soft deletes / explicit app-level cleanup; non-cascading `REFERENCES` or index-only logical FKs are fine, and `PRAGMA foreign_keys` is disabled during remote apply).
  7. **NO `CREATE VIRTUAL TABLE` (e.g., FTS5) as a synced table!** — **Crucial for BasePass search:** keep a **local-only** (unsynced, prefixed `_basepass_fts` or unsynced table) FTS5 index updated on local writes + `watch()` / remote sync events, OR search in-memory in Rust while unlocked (so plaintext search tokens are also zeroized on lock — much safer than a persistent FTS5 table!).

### 4.2 Reactive Live Queries (`watch()`) & Background Sync

- **`db.watch(sql, params)` (`crates/privatebase/src/watch.rs`):** Supports any read-only `SELECT`, returning async `Watch` / `WatchAs<T>` / `WatchChanges` streams or callback `WatchGuard`. Powered by `live::QueryHub`, which survives `VaultedDatabase` seal/reopen cycles (`vault.rs:108-113`), emitting `Locked` / `Unlocked` states cleanly so the Rune UI can immediately blank vault views on lock and repopulate on unlock.
- **Networking:** Direct peer-to-peer over QUIC (`iroh 1.7.0`) + LAN mDNS (`mdns-sd 0.23.1`), fallback through blind forwarding relays (`crates/relay-server`), plus optional always-online blind **Virtual Device** (`crates/virtual-device-server`, `LicenseRef-PrivateBase-VD-1.0`) for asynchronous mobile/desktop sync when devices are never online simultaneously.
- **Mobile Bounded Background Sync (`docs/mobile-background-sync.md`):**
  - `sync_for_at_most(Duration::from_secs(25), SyncWindowOptions)` persists mid-reconcile Negentropy checkpoints (`_privatebase_catch_up_checkpoint`) and paged VD cursors (`_privatebase_vd_catch_up_checkpoint`) so iOS 30 s `BGAppRefreshTask` and Android `WorkManager` jobs resume cleanly across wakes.
  - Peer-originated encrypted push wake (`crates/push-wake`, APNs/FCM silent wakes) triggers `wake_sync_all` — and under `VaultedDatabase` + `ReceiveAndPark`, `poll_park_fetch_now()` (`vault.rs:253`) lets a locked phone pull encrypted batches into `.privatebase-parked/` in the background without decrypting the vault!
  - **Device expiry (`DEFAULT_DEVICE_EXPIRY_SECS = 90 days`):** Weekly-syncing phones stay alive indefinitely via signed `SignedDeleteAck` heartbeats.

---

## 5. Blob & File Storage (Attachments)

Private Base's blob subsystem (`crates/blob-chunks`, `crates/sync-engine/src/blob_api.rs`, `docs/blobs.md`) directly backs **BasePass File Attachments** with zero custom crypto needed:

- **Storage Model:** Files are stored **outside** SQLite rows; rows store a small canonical `BlobRef` (`b"pvtbase.bref"` magic + `{ blob_id, size, manifest_hash, media_type, name }`) in a `BLOB` column. Identical files deduplicate automatically within a database.
- **Encryption & Chunking:** Split into 256 KiB chunks (`DEFAULT_CHUNK_SIZE`), named by keyed BLAKE3 hash (`BlobId`), AEAD-sealed under the database `DataKey`, covered by a hybrid-signed manifest. Chunk IDs survive key rotation (`R9`, `R28`).
- **At-Rest Mode (`BlobStorageMode::Sealed` — Default):** For BasePass, **ALWAYS use `BlobStorageMode::Sealed`** (never `Plaintext`!) so attachment chunks stay AEAD-encrypted on disk on every OS. Temporary export/preview (`export_blob` or streaming `open_blob` into Rune in-memory viewer) should avoid leaving plaintext files in `/tmp` wherever possible.
- **Fetch Policy (`BlobFetchPolicy`):**
  - Desktop (macOS/Windows/Linux): `Eager` (default) ensures offline availability of all attachments (SSH keys, recovery PDFs, passport scans).
  - Mobile (iOS/Android): `OnDemand { cache_budget_bytes }` (explicit opt-in per `(table, column)`) prevents large attachments from exhausting mobile storage or cellular bandwidth, while allowing explicit `pin_blob()` for critical offline items.
- **Streaming & Resumability:** `put_blob_stream` / `open_blob` stream with bounded memory (tested up to multi-GB targets) over a dedicated `OBLB` peer stream so large attachments never block fast vault row sync; interrupted transfers resume per verified chunk across peers and the Virtual Device.
- **Garbage Collection:** Unreferenced blobs are collected only after the delete tombstone has been acknowledged by all live devices + configurable grace period (default 7 days; aligns naturally with BasePass 30-day Trash retention!).
- **Cross-Account Shared Vaults:** Blobs referenced by `BlobRef` columns in a `shares-v1` data share are replicated to share members (and VD share copies) encrypted under the share's epoch key (`crates/blob-chunks/src/share_chunks.rs`).
- **Gaps to Close:**
  1. Forward `put_blob`, `put_blob_stream`, `open_blob`, `export_blob`, `blob_status`, `blobs_status`, `pin_blob`, `unpin_blob`, `set_blob_policy`, and `subscribe_blobs` onto `crates/privatebase::PrivateBase` (`PB-WP6`), respecting `VaultedDatabase` lock state (`E7200`).
  2. Confirm `BlobRef` attachment size caps for BasePass (e.g., 100 MiB per attachment default; Share Link bundles cap at 2 GiB total, VD link objects cap at 1 MiB per single object / 262,140 B per chunk).


## 6. Share Links (BasePass Sends) & Collaborative Share Links (BasePass Requests)

### 6.1 BasePass Sends — Built on Private Base `share_link`

Private Base's Share by Link subsystem (`crates/link-core`, `crates/link-web`, `crates/link-viewer`, `crates/link-viewer-assets`, `crates/sync-engine/src/links`, `crates/virtual-device-server/src/link_*`, `docs/share-links.md`) already implements almost everything required for **BasePass Sends** (encrypted one-way sharing of text, credentials, or files with anyone via a browser URL):

- **Cryptographic design (`link-core`):**
  - URL format: `https://<link_base>#1<base64url_nopad(postcard(LinkFragmentV1))>` (customizable `link_base`, e.g. `https://send.basepass.app/` — zero identifying path/query segments; secret `S` stays strictly in `#fragment`, never sent to HTTP servers or `Referer`).
  - Key schedule: 32-byte random `S` → 16-byte `locator`; optional password stretched via Argon2id (`64 MiB, t=3, p=1`, salt `b"privatebase.v1.link.pw" || locator`), or auto-generated 5-word BIP-39 passphrase (~55 bits, min 10 chars custom `E7818`); `M = S || pw_stretch` derives `K_read`, `K_fetch`, `K_join`, `K_manifest`, `K_chunk`, `K_chunk_id`.
  - Authenticated bundles: manifests signed with a per-link hybrid key (`Ed25519 + ML-DSA-65`) pinned by 16-byte `link_fpr` in the URL fragment; chunks are `262,140 B` plaintext (exact `256 KiB` padded bucket) sealed with `XChaCha20-Poly1305` and verified against keyed BLAKE3 `chunk_id` + entry `content_hash`.
- **Lifecycle controls:**
  - **Expiry:** Default 7 days (`LINK_DEFAULT_EXPIRY_SECS = 604_800`), configurable down to 1 s (`LINK_MIN_EXPIRY_SECS`). Enforced by sender devices, signed manifest check in viewer, and lazy deletion on Virtual Device (`404`).
  - **Revocation:** `db.revoke_link(id_or_url)` writes a `Max`-merged `revoked_at_ms` synced across all of the sender's devices, stops serving immediately, and deletes the offline store copy (10 s sync timeout + 30 s background retry tick).
  - **Access counts (`max_opens`):** Counted on human **Open** click (`LinkRequest::Open` minting a 24 h `open_token`), merged across devices with CRDT `Counter`, with rate limiting (`10` failed password proofs/min/locator → `E7819`).
  - **Delivery paths:** Try order `LAN` (native HTTP/1.1 port 47474) → `Relay` (WebSocket + PoW, per-DB inbox) → `Store` (Virtual Device public GET `/l/v1/<locator>/m`, Developer S3/R2 bucket, or custom `LinkStoreBackend`).
  - **Static WASM Viewer (`crates/link-viewer`):** Zero-backend static HTML/JS/CSS + WASM decryptor + streaming Service Worker with strict CSP, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. BasePass can host a custom-branded BasePass Send viewer on its own domain (e.g. `https://send.basepass.app/`) linking `link-core` / `link-web` WASM directly.

#### Critical Gaps in `share_link` for BasePass Sends

1. **Offline `max_opens` ("burn after N views" while sender is offline) is refused (`E7805`):**
   - Today (`docs/share-links.md` §1.5, `E7805 LINK_MAX_OPENS_NEEDS_DEVICE`), `max_opens` **cannot** be combined with a store copy (`VirtualDevice` or `S3`) because static object buckets cannot count opens. For a password manager, a user creating a "1-view Send" on their laptop and closing the lid **expects** the recipient to open it once and have the 2nd attempt fail.
   - **Recommended Private Base work package (`PB-WP3`):** Extend `virtual-device-server`'s `LinkVdOwnerRecord` and `LinkHttpServer` with an **atomic blind open-counter / burn-after-N-views gate** (`POST /l/v1/<locator>/open` requiring a `K_fetch` HMAC proof or signed open cap in `PutLinkObject`): the VD tracks `opens_remaining` atomically, deletes the manifest & chunks immediately once exhausted (or returns `410 Gone` / `E7806`), while still seeing **zero plaintext** and zero password/read key. (Note: an S3-only static bucket still cannot enforce `max_opens`, so `E7805` remains for raw S3 while `VirtualDevice` supports offline `max_opens`!)
2. **Secret Columns are withheld from `rows.json`:**
   - `docs/share-links.md:136`: any column in `privatebase_secret_decls` is omitted from `rows.json` and listed under `withheld`.
   - **Design consequence for BasePass:** Never call `share_link(LinkTarget::row("vault_items", id))` directly on live vault rows! Instead, copy the explicitly selected fields (and/or attachment `BlobRef`) into a dedicated ephemeral `send_payloads` table (NOT declared in `privatebase_secret_decls`, still encrypted at rest via `PBPAGE02` and on the wire via `DataKey`, with a `live: false` snapshot), and hard-delete the `send_payloads` row upon expiry or revocation.
3. **Link-level metadata hiding (`hide_email`, `notes`, custom Send UI):**
   - The default `link-viewer` renders generic `rows.json` tables; BasePass should build a thin branded `send.basepass.app` static viewer using `link-core` / `link-web` WASM that renders BasePass Send payloads cleanly (copy-to-clipboard buttons, reveal toggle, file download, countdown timer).

---

### 6.2 BasePass Requests for Sensitive Data — Collaborative / Sealed-Submission Share Links (MISSING GAP)

**BasePass Requirement (2):** *"requests for sensitive data via Private Base collaborative share links (a requester creates a link, the other person fills in secrets, only the requester can decrypt)."*

#### Why Existing Private Base Primitives Do NOT Satisfy This Yet

Auditing the entire `privatebase` and `privatebase-platform` codebases confirms **this primitive does not exist today**:

| Existing Primitive | What It Actually Does | Why It Fails BasePass Requests |
| :--- | :--- | :--- |
| **`share_link` with `LinkMode::Edit`** (`crates/sync-engine/src/links`) | Creates a `shares-v1` share; recipient must open the link **inside a Private Base native/web app** (`E7807 LINK_EDIT_NEEDS_APP`), execute `LinkRequest::Join`, and receive the **symmetric share epoch key**. | (1) Requires recipient to have a BasePass/Private Base app (fails anonymous browser user); (2) symmetric share key lets the recipient (and any other link holder) **read** everything in the share, violating *"only the requester can decrypt"*. |
| **`collab-streams`** (`crates/collab-merge`, `docs/collab-streams.md`) | Authenticated Yjs/Automerge/raw append-only streams inside an account DB or `shares-v1` share. **Not supported in browser SDK** (`E1008 UNSUPPORTED_ON_PLATFORM`). | Requires full share membership + symmetric stream key; browser unsupported; no anonymous dropbox mode. |
| **`webhook-inbox`** (`crates/webhook-inbox`, `crates/inbox-server`) | Blind server-side HTTP ingest endpoint (`whin_...`) that HPKE-seals inbound payloads to a user's/device's public wrapping key (`DeviceTargeting`) and delivers encrypted envelopes to the user's DB. | Architecturally closest in crypto! **However**, designed for developer-configured third-party webhooks (Stripe/GitHub HMAC-signed JSON), not per-request dynamic links with ephemeral keys, browser WASM encryption (zero server plaintext!), expiry, max-submissions, or interactive form schemas. |

#### Recommended Design for Private Base: **Sealed-Submission / Intake Share Links (`PB-WP2`)**

Private Base should add a first-class **Collaborative Intake / Sealed-Submission Link** (`LinkMode::Collect` or `collect_link(...)`) to `link-core` + `sync-engine/src/links` + `virtual-device-server` + `link-viewer` — reusing 100% of Private Base's existing frozen crypto primitives (zero new crates, zero wire-protocol breakage):

1. **Cryptographic Construction (Zero-Knowledge, Post-Quantum, One-Way):**
   - When the requester creates a request link, their device generates:
     - Random 32-byte link secret `S` (derives 16-byte `locator`, `K_meta` to decrypt the request prompt/form schema, and `K_submit_proof` to authenticate submissions against spam/DoS).
     - Fresh ephemeral **X-Wing HPKE wrapping keypair** `(pk_req, sk_req)` (`sealed_envelope::generate_wrapping_key()`). **`sk_req` stays ONLY in the requester's encrypted `privatebase_collect_links` table (synced across the requester's devices)**; `pk_req` is signed by the per-link hybrid key (`Ed25519 + ML-DSA-65`) inside the `CollectManifestV1` (and pinned by `link_fpr` in `#fragment`!).
   - **Why `pk_req` goes in the signed manifest, NOT `#fragment`:** An X-Wing public key is ~1,216 bytes (would blow up the URL length if put in `#fragment`). Instead, the URL stays compact (`#1<LinkFragmentV1>` with `LINK_FLAG_COLLECT = 0x10`, `S`, `link_fpr`, hints). The browser viewer fetches the `CollectManifestV1`, decrypts the prompt/schema with `K_meta`, verifies the hybrid signature against `link_fpr`, and extracts the authenticated `pk_req`!
   - **Submission Sealing (in browser WASM, zero server plaintext):**
     - Responder fills in sensitive fields (password, API key, credit card, secure note, optional file attachments).
     - Browser WASM generates a fresh 32-byte random `submission_key`, encrypts the submission payload + chunked attachments with `XChaCha20-Poly1305` under `submission_key`, and HPKE-wraps `submission_key` to `pk_req` (`sealed_envelope::wrap_key(pk_req, submission_key, collect_aad)`).
     - Browser POSTs the sealed submission (plus `K_submit_proof` + optional password proof + PoW) to:
       - **Online requester device** (LAN or Relay `LinkRequest::Submit`), OR
       - **Blind Virtual Device intake store** (`POST /l/v1/<locator>/submit`, bounded by `max_submissions`, `max_submission_bytes`, `expires_at_unix_secs`, rate-limited per IP and per locator).
   - **Cryptographic guarantee:** Even an adversary who steals the full request URL (including `#fragment`!) **cannot decrypt any submission**, because `#fragment` only gives `K_meta` (to read the request prompt) and verifies `pk_req` (public key); only the requester holding `sk_req` in their encrypted vault can run `unwrap_key(sk_req, ...)`.
   - **Requester pickup:** On the next VD sync or live relay push, the requester's device pulls pending sealed submissions via a new VD RPC (`FetchLinkSubmissions` / `AckLinkSubmission`), unwraps them locally with `sk_req`, writes them into the BasePass `request_submissions` / `vault_items` table, and deletes the ciphertext from the VD.

---

## 7. Sharing, Roles, Organisations & Enterprise Tenants

Private Base provides **three progressive layers of multi-user collaboration** that map cleanly onto BasePass's Personal, Family/Team Shared Vaults, and Enterprise Organisation features:

### 7.1 Layer 1: Cross-Account Data Shares (`shares-v1`)
- `db.share(target, ShareOptions)` shares a whole database, specific tables, or parameterized row subsets (`ShareTarget::Rows { database, table, where_clause, params }`) across distinct Private Base accounts (`crates/privatebase/src/shares.rs`).
- Every share has its own random `ShareId`, hybrid-signed `ShareLog`, per-epoch CSPRNG symmetric `DataKey`, disjoint ephemeral `PeerId`s (relays/VD cannot correlate a user's shares or account ID), and eager key rotation on member removal (`retract_share`).
- **Hard limit:** `ROLES_MAX_MEMBERS = 50` members per share (`E7911`). **Design impact for BasePass:** Large enterprises (>50 users) should partition credentials into **Collections / Team Vaults** (each a separate `roles-v1` share of ≤50 members), OR request a Private Base work package if >50-member shares are needed (TreeKEM / MLS-style group key agreement is not in Private Base v1).

### 7.2 Layer 2: Device-Enforced Roles & Private Tables (`roles-v1`)
- Implemented across all 12 SDKs (`docs/contract-roles.md`, `crates/privatebase/src/roles.rs`, `E7900`–`E7912`).
- **Built-in & Custom Roles:**
  - `owner` (rank ∞, supports co-owners; last owner cannot leave `E7908`)
  - `admin` (rank 100 — invites & manages editors/custom/viewers without owner online!)
  - `editor` (rank 50 — reads & writes allowed tables)
  - Custom roles (rank 30, up to 16 per share — e.g., `password_rotator`, `auditor`)
  - `viewer` (rank 10 — read-only)
- **Per-Table Rules (`writers` & `readers`):**
  - `writers`: `editor` | `author` (editors edit/delete only rows they created, enforced via `privatebase_author()`) | `admin` | `owner`.
  - `readers` (Private Tables): `editor` or `admin` — encrypted under separate class keys with padded wraps (so VD cannot count privileged members); below-class members never receive the table at all (`E7904`).
  - **Conflict rule ("restrictive wins"):** Deterministic DAG evaluation; concurrent removal/demotion/tightening voids uncovered ops and unwinds them within the 30-day / 64 MiB local journal window.
- **Mapping to BasePass Shared Vaults & Collections:**
  - **Important architectural rule (`E7905 ROLES_ROW_READ_RULE_UNSUPPORTED`):** Private Base explicitly forbids row-level read ACLs inside a single share because all members of a share hold the same epoch key!
  - Therefore, in BasePass: **each Shared Vault (or each Collection with a distinct member ACL) MUST map to its own `roles-v1` Data Share** (or a `ShareTarget::Rows` subset filtered by `collection_id = ?1`). Inside a Shared Vault share, Private Tables can optionally hold admin-only collection metadata (`admin` class) or hidden-password items (note: "hide password in UI while still allowing autofill" is a UI-only restriction, not cryptographic, since any client that autofills must decrypt the secret).

### 7.3 Layer 3: Enterprise Tenants (`tenant-v1` + `enterprise`)
- Implemented on `main` (`docs/contract-tenant.md`, `crates/privatebase/src/tenant.rs`, `crates/privatebase/src/enterprise.rs`, `E8100`–`E8121`):
  - **Quorum Governance (`m`-of-`n` keyholders, up to 64):** Offline DAG proposals (`propose` → `approve` → `commit`), default 2-of-N once ≥2 keyholders exist. No master key, no single-admin takeover.
  - **Tenant-Anchored Shares (`db.tenant().anchor_share(...)`):** Binds `roles-v1` shared vaults to the enterprise tenant's root of trust; tenant-level member/device revocations override local share state and force eager key rotation.
  - **Company-Owned Recovery (`escrow_keys` / `recover_member`):** Employee-side constant-time GF(256) Shamir Secret Sharing + X-Wing HPKE to keyholders. Recovers **only tenant-bound shares/data** (personal non-tenant vaults are NEVER escrowed!). Requires `>= m` keyholder approvals to release shares.
  - **Immediate Lost-Device Revocation (`revoke_device`):** Signed `DeviceRevocationCert` + `RelayFrame::RevokeDeviceNotice` (relay drops live socket immediately and rejects future `Hello`/`Forward`), plus eager key rotation (no 72 h wait).
  - **Checkable Merkle Key Log (`OTNT` v2):** RFC 6962-style BLAKE3 Merkle tree binding `(member_id, device_id, keys, peer_id)` with witness-cosigned STHs; fails closed on split-view (`E8116`) or unauthorized device addition (`E8117`).
  - **IdP / SSO / SCIM Provisioning ("IdP proposes, tenant approves"):** `crates/byo-auth` (`tenant_provisioning.rs`, `scim.rs`) translates OIDC/SCIM events into `TenantProposal` / `IdpDeprovisionNotice` — supports bounded auto-approval rules for `editor`/`viewer` (never `admin`/keyholder, `E8119`, `E8121`).
  - **Enterprise Controls (`db.enterprise()`):** Quorum-governed **Legal Hold** (blocks erasure, history purge, retention sweep), **Data Retention Policies**, and **Data Residency Pins** (BYO S3 region enforcement).
- **Important distinction vs Control Plane `organisations`:**
  - `privatebase-platform`'s PostgreSQL `organisations` table (`docs/architecture/auth.md` §3) is strictly for **developer billing & console RBAC** (BasePass Inc. managing its Private Base app, API keys, and billing) — NOT for BasePass's end-user customer organisations. BasePass customer orgs use `tenant-v1` + `roles-v1` shares!

---

## 8. Hosted Auth, Two-Proof Identity, Passkey/WebAuthn PRF & Recovery

### 8.1 Two-Proof Architecture (`privatebase-auth` + `privatebase-control-plane`)

Private Base's Hosted Auth (`docs/contract-auth.md`, `crates/privatebase-auth`, `crates/privatebase/src/auth.rs`, `privatebase-platform/crates/privatebase-control-plane/src/hosted_auth/`) strictly enforces a **two-proof boundary**:

1. **Proof 1 — Identity Proof (Hosted Auth Service, `/v1/auth/apps/{app_id}/*`):**
   - Authenticated via `X-PB-Publishable-Key` (`pb_pub_live_...`) + short-lived Ed25519 JWT access tokens (JWKS at `/.well-known/jwks.json`, rotating refresh tokens with reuse detection).
   - Supported sign-in methods: **Email OTP / Magic Link** (Resend / SES), **SMS OTP** (paid plan), **WebAuthn Passkeys** (discoverable, usernameless, `ES256`/`ES384`/`RS256` via `webauthn-rs 0.6.3`, passkey-only sign-up allowed), and **Google / Apple OAuth** (PKCE S256). Also supports **BYO OIDC** (`Clerk`, `Supabase`, `Auth0`, `Firebase`, `GenericOidc`, `Apple`, `Google`) via `db.auth().use_external_identity(...)`.
   - Links to `byo-auth` `POST /v1/apps/{id}/byo-auth/resolve` to mint **blind RSA payment/quota tokens** (`blind-token`, RFC 9474) for relay & virtual-device access without the relay/VD ever seeing a user ID (`R11a`).
2. **Proof 2 — Cryptographic Key Proof (`AuthEnvelopeV1`, `ORCHAE01`):**
   - The server stores an opaque, client-encrypted, CAS-versioned `AuthEnvelopeV1` (max 4.5 MiB, max 64 slots) containing the account's `SharedRecoveryVault` sealed with `XChaCha20-Poly1305` under a fresh per-write `envelope_key`, HPKE-wrapped (X-Wing) to each active **Device**, **Recovery Kit (24 words)**, **Passkey PRF**, **Platform Key**, or **Tenant Quorum** slot.
   - Server enforces writer authorization (`V5`–`V8`: must be signed by an active device of the previous version or endorsed by a previous factor slot) so an email/OAuth takeover **cannot** overwrite or delete an existing envelope.
   - Client persists `<db>.privatebase-auth-seen` across sign-out to detect server rollback (`E8218`).
   - **Honest TOFU limit (`contract-auth.md` §3.13-2):** Version 1 is trust-on-first-use; BasePass UI must display `envelope_set_up_at` and `envelope_set_up_label` on the Unlock screen and warn if a brand-new sign-up sees `signed_in_locked`.

### 8.2 Passkey / WebAuthn PRF Details & Gaps

- **Server-side (Ready):** `privatebase-control-plane` (`auth/passkey/webauthn.rs:107-137`) supports exact web origins **and** native origins such as `android:apk-key-hash:<b64>` (requiring at least one web origin on `rp_id`, e.g., `https://basepass.app`). It injects `extensions.prf.eval.first` on every start response; the client overwrites it with locally computed `prf_salt(app_id) = BLAKE3("privatebase-passkey-prf-v1" || "privatebase-auth/v1/" || hex(app_id))` (mitigation `N1`) and strips `clientExtensionResults.prf.results` before sending to the server (server never sees PRF output).
- **Double ceremony & never-sole-factor (`D9`, `D10`):** Enrolling a PRF passkey as an unlock factor requires two matching non-zero 32-byte PRF outputs and a companion full factor (the 24-word Recovery Kit). If an authenticator lacks PRF, it degrades gracefully to an identity-only passkey.
- **One-tap sign-in + unlock:** `sign_in_with_passkey` caches the PRF output in zeroizing RAM for up to 120 s so `PrivateBase::unlock_with_passkey` completes without a second prompt.
- **CRITICAL GAPS for BasePass:**
  1. **No Rust `PasskeyAuthenticator` implementations ship in Private Base:** `crates/privatebase/src/auth.rs:230` requires the Rust app to implement `PasskeyAuthenticator` (`capabilities()`, `create(req_json)`, `get(req_json)`) for all 5 OSes (see Section 10).
  2. **No `PasskeyPrfKeyGate` for local `.privatebase-lock` offline unlock:** `db.auth().unlock_with_passkey()` unlocks the hosted `AuthEnvelopeV1` when signing in on a new/sealed device, whereas unlocking a locally locked `VaultedDatabase` offline requires a `KeyGate` wrapping `.privatebase-lock` (`ORCHLK01`). BasePass needs a thin `PasskeyPrfKeyGate` implementing `device_keys::KeyGate` with `KeyGateKind::PasskeyPrf` (using a distinct PRF salt or HKDF-derived local-unlock subkey so local unlock works completely offline!).
  3. **Apple / Android domain association files:** BasePass must host `/.well-known/apple-app-site-association` (with `webcredentials`) and `/.well-known/assetlinks.json` (with `delegate_permission/common.get_login_creds` and SHA-256 cert fingerprint) on its RP ID domain (`basepass.app`). Private Base custom domains (`custom-domains`) serve auth endpoints; confirm whether BasePass hosts these `.well-known` files on `basepass.app` (separate from `auth.basepass.app` or via custom-domain route).
  4. **Synced passkey PRF caveat (`contract-auth.md` §3.13-5):** PRF output consistency across third-party password managers and cross-OS passkey sync is not guaranteed for every provider; Private Base degrades cleanly to Recovery Kit / device approval (`E8211`).

### 8.3 Account & Vault Recovery (`db.recovery()`)

Private Base's `recovery-swarm` (`docs/contract-recovery.md`, `crates/privatebase/src/recovery.rs`, `E7500`–`E7518`) is **ready as-is** for BasePass's zero-knowledge recovery story:

- **24-Word Recovery Kit (Default ON):** Generated at `PrivateBase::open`, sealed in `<db>.privatebase-kit-pending` until confirmed via 3-word challenge (`confirm_kit`), printable PDF + `privatebase-kit:v1:` QR code, Argon2id-stretched (`19 MiB, t=2, p=1`), `replace_kit` rotates root.
- **Recovery Capsule (`<db>.privatebase-recovery`, `ORCHRC01`):** Stores `SharedRecoveryVault` + per-factor HPKE wraps of `LocalDbKey`; included in OS backups (while `.privatebase-account.json`, `.privatebase-kit-pending`, `.privatebase-lock` are excluded).
- **Forgot Master Password (Offline Reset):** `db.recovery().reset_lock_with_kit(words)` unwraps `LocalDbKey` from the capsule, removes the forgotten `.privatebase-lock` gate, and keeps all local vault data intact offline!
- **Approve From Another Device:** Zero-secret `privatebase-recover://v1/...` QR/text code (600 s TTL) + 4 BIP-39 comparison words (`recover_request` / `approve` / `confirm`).
- **72-Hour Delayed Device Removal:** Evicts a lost/stolen device even without the Recovery Kit, unless another device objects (`object_to_removal`), enforced via local first-seen timestamps (`_privatebase_removal_first_seen`).
- **Portable Encrypted Backup:** `export_backup("vault.privatebase-backup")` exports signed, encrypted DB snapshot + capsule (note: **blobs are NOT included in `.privatebase-backup` v1** — they re-fetch from peers/VD; BasePass should warn users or offer an optional encrypted archive export including attachments).
- **Platform Restore-Only Key (`PlatformKeyStore`):** Supported in engine for iCloud Keychain (synchronizable) and Android Block Store (strictly only when `isEndToEndEncryptionAvailable()`); **gap:** Rust apps must supply the `PlatformKeyStore` adapter on macOS/iOS/Android (only Swift/Kotlin wrappers ship one today; unavailable on Windows/Linux).

---

## 9. Audit Logs, Evidence Packs & Compliance Primitives

Private Base provides **three distinct audit mechanisms** — understanding their boundaries avoids misusing them:

1. **Enterprise Tenant Audit Journal (`crates/audit-export`, `crates/privatebase/src/enterprise.rs`):**
   - BLAKE3 hash-chained `AuditEventBodyV1` (strictly metadata-only, zero secrets/PII), hybrid-signed checkpoints, 5 sinks (file, S3, OTLP, syslog, webhook), offline verifier `pb enterprise audit verify`.
   - **Scope limit (`docs/contract-audit-controls.md` F3):** Collects **enterprise tenant governance events ONLY** (proposals, approvals, revocations, key-log STHs/alerts), and is **per-device and unsynced**. It does **not** automatically log personal vault item views, password copies, or Send creations.
2. **Roles-Share Audit Controls & Evidence Packs (`crates/evidence-verify`, `crates/privatebase/src/controls.rs`, `crates/privatebase/src/evidence.rs`, `crates/time-attestor`):**
   - **Zero-declaration evidence packs (`db.evidence().export(share, Period)`):** For ANY `roles-v1` shared vault (no tenant required!), Private Base exports an offline-verifiable `.pbevidence` JSONL pack covering membership changes, role grants/removals, write counts per member/table, rejected/voided writes, and optional **Trusted Time Attestations** (`db.evidence().set_time_attestor(...)` — hosted on `privatebase-platform` or self-hostable `privatebase-time-attestor`). Verified offline by standalone open-source binary `privatebase-evidence`.
   - **Two-Person Change Approvals (`db.controls()`):** BasePass Enterprise can offer **"Break-Glass / Four-Eyes Credential Approval"** out of the box! Declaring a `ControlRule` on a controlled `access_requests` or `secret_releases` table enforces cryptographically that ≥1 distinct `approver` (not the author) signs an approval before a transition executes, optionally gated by a weekly change window!
3. **Personal / Team Item-Access Activity Log (BasePass Application-Layer Table):**
   - Private Base does **not** automatically record read-only events (`item_viewed`, `password_copied`, `totp_copied`, `autofilled`, `send_created`, `vault_unlocked`) because read queries do not generate SQLite write-capture events.
   - **Recommendation:** BasePass should store a lightweight, append-only synced SQLite table `activity_events` (in personal vaults and optionally per shared vault with `writers: editor` / append-only semantics, storing only item IDs + action enum + device ID + timestamp — **never secret values**) AND optionally feed enterprise tenant SIEM sinks via `audit-export` custom/extended event hooks if requested by enterprise customers.
4. **GDPR Account Export & Erasure (`db.account()`):**
   - `db.account().export_data(...)`, `erase(...)`, `verify_erasure_receipt(...)`, and `server_report()` are **ready as-is** in `crates/privatebase/src/account.rs` and `privatebase-platform` migration `0012` (signed VD erasure receipts + statutory financial retention separation).

---

## 10. Per-Platform Matrix (Linux, macOS, Windows, iOS, Android)

Because BasePass is built in **Rust + Rune GUI + Rust CLI** (not Swift/Kotlin UniFFI wrappers), every OS integration point must work cleanly from a Rust binary/cdylib on **all five operating systems**. Items marked **[FAILS / BLOCKER]** require explicit remediation before shipping on that OS.

| Capability | **macOS** | **iOS** | **Windows** | **Linux** | **Android** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Rust Engine Targets** | `aarch64-apple-darwin`, `x86_64-apple-darwin` (CI tested) | `aarch64-apple-ios`, `aarch64-apple-ios-sim` (Rust core compiles; verify `aws-lc-rs` + `iroh` on iOS CI) | `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` (CI tested) | `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` (CI tested) | `aarch64-linux-android`, `x86_64-linux-android`, `armv7-linux-androideabi` (use bundled SQLite; verify `aws-lc-rs` NDK build) |
| **OS Keystore (`encrypted-sqlite`)** | `keyring` + Data Protection Keychain (`Security.framework`). **[GAP]** Needs `kSecAttrAccessGroup` for AutoFill extension (`PB-WP4`). | Pure-Rust `keystore_ios.rs` (`SecItem*`, Secure Enclave UID non-migrating). **[BLOCKER]** Missing `kSecAttrAccessGroup` breaks AutoFill extension (`PB-WP4`). | `keyring` Credential Manager + Win32 `CRED_PERSIST_LOCAL_MACHINE` (`keystore.rs`). Works as-is. | `keyring` D-Bus Secret Service + `/etc/machine-id`. **[GAP on Headless/Minimal]** Fails (`E2004`) if no Secret Service daemon (`gnome-keyring`/`kwallet`) is running (CLI needs fallback/config). | Pure-Rust JNI `keystore_android.rs` (StrongBox AES-256-GCM → TEE fallback). Works as-is if `init_android_keystore_raw` runs in `Application.onCreate()`. |
| **Vault Lock & Argon2id Memory** | `VaultedDatabase` (`PB-WP1`) + Argon2id 64 MiB (`standard`). | `VaultedDatabase` (`PB-WP1`) + **MUST use `ARGON2ID_MOBILE_MEMORY_KIB` (19 MiB)** in app and especially AutoFill extension! **[FAILS if 64 MiB]** iOS AutoFill extensions are OOM-killed above ~30–60 MiB RAM. | `VaultedDatabase` (`PB-WP1`) + Argon2id 64 MiB (`standard`). | `VaultedDatabase` (`PB-WP1`) + Argon2id 64 MiB (`standard`). | `VaultedDatabase` (`PB-WP1`) + Argon2id 19 MiB (`mobile`) or 64 MiB depending on device RAM class. |
| **Biometrics (`BiometricProvider`)** | **[NO RUST ADAPTER IN PB]** Must build Rust adapter via `objc2-local-authentication` (`LAContext`) + Keychain `SecAccessControl` (`biometryCurrentSet`) for Touch ID. | **[NO RUST ADAPTER IN PB]** Same `objc2-local-authentication` + `SecAccessControl` (`biometryCurrentSet`) for Face ID / Touch ID. | **[NO RUST ADAPTER IN PB]** Build Rust adapter via `windows` crate (`UserConsentVerifier` + Windows Hello Key Credential Manager / TPM-backed `KeyCredentialManager`). | **[PLATFORM LIMIT / FAILS]** Private Base ships `UnsupportedBiometricProvider` (`E7204`). Linux has no universal hardware-sealed biometric keystore (Polkit/`fprintd` only returns boolean user-presence, not a hardware-sealed key). **Must fall back cleanly to Master Password / FIDO2 hardware key** (optional opt-in Polkit/TPM2 unlock only if clearly documented). | **[NO RUST ADAPTER IN PB]** Build Rust JNI bridge to `androidx.biometric.BiometricPrompt` + `CryptoObject` wrapping an `AndroidKeyStore` AES-GCM key (`setUserAuthenticationRequired(true)`). |
| **Passkey / WebAuthn PRF Unlock (`PasskeyAuthenticator` + `KeyGate`)** | **[NO RUST ADAPTER IN PB]** Build via `objc2-authentication-services` (`ASAuthorizationPlatformPublicKeyCredentialProvider`). **OS floor:** Apple iCloud Keychain PRF requires **macOS 15+ (Sequoia)**; older macOS falls back to security key / password. | **[NO RUST ADAPTER IN PB]** Same `objc2-authentication-services`. **OS floor:** Native `ASAuthorizationPublicKeyCredentialPRFAssertionInput` requires **iOS 18+**; iOS 16–17 degrade to identity-only passkey + Recovery Kit (`E8211`). | **[NO RUST ADAPTER IN PB]** Build via Win32 `webauthn.dll` (`WebAuthNAuthenticatorMakeCredential` / `GetAssertion` v4+, `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES`). Works well with FIDO2 keys; Windows Hello platform PRF availability varies by Windows 11 build (runtime detection via `D9`). | **[HARD PLATFORM GAP]** Linux has **NO** OS WebAuthn platform passkey daemon! Native Linux desktop & CLI can ONLY do WebAuthn PRF via **USB/BLE/NFC CTAP2 FIDO2 security keys** (`webauthn-authenticator-rs` / `ctap-hid-fido2` using `hmac-secret`), NOT synced platform passkeys. Hosted sign-in on Linux also works via OTP / OAuth / browser handoff / device pairing. | **[NO RUST ADAPTER IN PB]** Build JNI bridge to `androidx.credentials.CredentialManager` (Android 9+ via Play Services; PRF support requires compatible provider like Google Password Manager on Android 14+ or FIDO2 key; runtime detection via `D9`). |
| **Platform Recovery Key (`PlatformKeyStore`)** | **[NO RUST ADAPTER IN PB]** iCloud Keychain synchronizable item (`kSecAttrSynchronizable = true`, `Security.framework`). Easy to add in Rust (`PB-WP5`). | **[NO RUST ADAPTER IN PB]** Same iCloud Keychain synchronizable item via `Security.framework` (`PB-WP5`). | Not supported by OS (use 24-word Kit + passkey PRF + device approval). | Not supported by OS (use 24-word Kit + FIDO2 + device approval). | **[NO RUST ADAPTER IN PB]** JNI bridge to Google Play Services `BlockstoreClient` (strictly only when `isEndToEndEncryptionAvailable()`). |
| **Autofill & Passkey Provider (OS Integration)** | `ASCredentialProviderViewController` app extension (macOS 12+ passwords, macOS 14+ passkey provider) + Browser Native Messaging host (Chrome/Firefox/Safari). Needs App Group + `kSecAttrAccessGroup` (`PB-WP4`). | `ASCredentialProviderViewController` app extension (iOS 12+ passwords, iOS 17+ passkeys). **Hard constraints:** separate process, ~30–60 MiB RAM cap, App Group SQLite path, shared `kSecAttrAccessGroup` (`PB-WP4`), WAL locking awareness (close/checkpoint cleanly). | Browser Native Messaging host (Chrome/Edge/Firefox) + Windows 11 Passkey Plugin Provider API (`IPluginAuthenticator`, Windows 11 24H2+ / WebAuthn Plugin model) + optional global auto-type. | Browser Native Messaging host (Chrome/Firefox/Brave) + `org.freedesktop.secrets` Secret Service provider (optional) + Wayland/X11 clipboard/auto-type (`xdg-desktop-portal` / `wl-clipboard`). No OS-wide passkey provider API yet. | `AutofillService` (passwords/cards) + `CredentialProviderService` (Android 14+ API 34+ passkey provider in `androidx.credentials.provider`). Runs in same APK UID, shares `AndroidKeyStore` + files dir cleanly. |
| **Background Sync & Push Wake** | Always-on `SyncService` (iroh QUIC + LAN mDNS + relay + VD). | `BGAppRefreshTask` (25 s budget via `sync_for_at_most`) + APNs silent push wake + `ReceiveAndPark` (`poll_park_fetch_now`). Compaction in `BGProcessingTask` (charging). | Always-on `SyncService`. | Always-on `SyncService` (desktop); on-demand sync in CLI (`sync_for_at_most` / `flush_virtual_device`). | `WorkManager` (`CoroutineWorker`, 25 s budget via `sync_for_at_most`) + FCM data wake + `ReceiveAndPark`. Compaction on charging + unmetered constraint. |
| **Mobile vs Desktop Layout & Packaging** | Desktop multi-pane Rune window + menu-bar quick unlock + CLI binary. | Single-column touch Rune UI (bottom nav, sheet unlock) + Swift thin host shell for `ASCredentialProviderViewController` + `BGTaskScheduler` + APNs delegate. | Desktop multi-pane Rune window + system tray + CLI binary. | Desktop multi-pane Rune window + CLI binary (AppImage/Flatpak/deb/rpm; note Flatpak needs Secret Service portal & FIDO2 `hidraw` permissions!). | Single-column touch Rune UI + Kotlin thin host shell for `Application.onCreate`, `AutofillService`, `CredentialProviderService`, `BiometricPrompt`, `WorkManager`, FCM. |

### Platform Failure Flags Summary (Must Be Designed Around From Day 1)
1. **Linux Biometrics (`E7204`) & Platform Passkeys:** Cannot assume OS biometric key sealing or OS synced passkeys on Linux. Master password + FIDO2/CTAP2 hardware security keys (`hmac-secret` / PRF) + Recovery Kit + device approval are the primary Linux flows; headless Linux CLI must also support non-Secret-Service operation.
2. **iOS & macOS AutoFill Extension Isolation (`kSecAttrAccessGroup` + RAM Cap):** Without `kSecAttrAccessGroup` in `encrypted-sqlite` (`PB-WP4`) and 19 MiB Argon2id / Keychain-biometric unlock, the iOS AutoFill extension **will fail to open the vault or crash with OOM**. Also note SQLite concurrency: the main app and the iOS/macOS AutoFill extension must use WAL mode cleanly (Private Base `PBPAGE02` already supports WAL encryption!) and open the extension's DB handle read-only or with short busy timeouts / `LockScope::WholeDatabase` immediate seal on extension dismissal.
3. **iOS < 18 / macOS < 15 Passkey PRF:** Apple added native WebAuthn PRF support only in iOS 18 / macOS 15. Older Apple OS versions fall back cleanly to Face ID / Touch ID + Master Password + Recovery Kit.
4. **Android < 12 System SQLite & < 14 Passkey Provider:** Using Private Base's `bundled` SQLite avoids the Android API 26–30 SQLite `< 3.32.2` failure (`docs/android-sqlite-versions.md`). Android `CredentialProviderService` (serving stored passkeys to other apps) requires Android 14 (API 34+), while `AutofillService` works back to Android 8 (API 26+).
5. **Flatpak / Snap Sandboxing on Linux:** Flatpak apps need `--device=all` or udev/portal access for FIDO2 USB keys and `org.freedesktop.portal.Secret` (which differs slightly from direct D-Bus `org.freedesktop.secrets` unless bridged).


## 11. Feature-by-Feature Mapping (BasePass Requirements vs Private Base)

| BasePass Feature | Private Base Status | Private Base Mechanism / Gap Explanation | Required Private Base WP |
| :--- | :--- | :--- | :--- |
| **(1) Sends (encrypted expiring links for text/credentials/files)** | **Provided with changes** | `share_link` (`link-core`, `link-viewer`, `VirtualDevice` store) provides `#1` fragment key, Argon2id/BIP-39 password, expiry, revocation, and static WASM viewer. **Gaps:** (a) offline `max_opens` (burn-after-N-views) is refused with `E7805` on VD/S3 stores; (b) `privatebase_secret_decls` columns are withheld from `rows.json` (BasePass must copy into a dedicated `send_payloads` table). | `PB-WP3` (VD atomic `max_opens`) |
| **(2) Requests for sensitive data (collaborative sealed-submission links)** | **Missing in Private Base** | Neither `LinkMode::Edit` (app-only symmetric `shares-v1` join, `E7807`), nor `collab-streams` (symmetric, no browser), nor `webhook-inbox` (developer webhook endpoints) supports an anonymous browser form where the responder encrypts secrets to the requester's X-Wing public key and only the requester can decrypt. | `PB-WP2` (Sealed-Submission Collect Links) |
| **(3a) Vault encryption at rest & key eviction on lock** | **Provided with changes** | `PBPAGE02` at-rest SQLite + `VaultedDatabase` key eviction + `ReceiveAndPark` exist in `sync-engine` and `ffi-bindings`, **but** `crates/privatebase::PrivateBase` is API-gate only (keeps keys in RAM). Also needs `kSecAttrAccessGroup` on iOS/macOS for AutoFill extensions. | `PB-WP1`, `PB-WP4` |
| **(3b) Unlock by Master Password** | **Provided with changes** | `configure_master_password` / `unlock_with_password` (Argon2id + `.unlock-bind` + exponential backoff `E7203`). Needs `PB-WP1` for real key eviction on `PrivateBase` and mobile 19 MiB KDF selection (`KdfParamRecord::mobile()` exposed on facade). | `PB-WP1`, `PB-WP6` |
| **(3c) Unlock by Face ID / Touch ID / Windows Hello** | **Provided with changes** | `BiometricProvider` trait & `BiometricUnlockSlot` exist in `device-keys`/`sync-engine`, but **zero native Rust adapters** ship in Private Base (only Swift/Kotlin/C# wrappers). Linux returns `E7204 BiometricUnavailable`. | `PB-WP5` (Rust native OS adapters crate) |
| **(3d) Unlock by Passkey (WebAuthn PRF)** | **Provided with changes** | Hosted Auth (`privatebase-auth`, `webauthn-rs`) + `AuthEnvelopeV1` + `KeyGateKind::PasskeyPrf` exist, but: (a) no native Rust `PasskeyAuthenticator` adapters; (b) no `PasskeyPrfKeyGate` helper for local offline `.privatebase-lock` unlock; (c) Linux has no OS platform passkey daemon (CTAP2 security keys only). | `PB-WP5`, `PB-WP6` |
| **(4a) TOTP authenticator codes stored in vault** | **Provided as-is (storage/sync)** + BasePass logic | Private Base stores/syncs TOTP seeds as `SecretColumn`s with `SecretHandle` redaction and history. RFC 6238/4226 code generation & `otpauth://` parsing live in BasePass (`totp-rs`). | None (engine) |
| **(4b) Passkeys stored in vault (BasePass as Passkey Provider)** | **Provided as-is (storage/sync)** + BasePass logic | Private Base stores/syncs credential private keys (`PKCS#8`/COSE) as `SecretColumn`s + `sign_count` as `Max` CRDT column. WebAuthn authenticator signing (`passkey-authenticator`) & OS Credential Provider UI live in BasePass. | `PB-WP4` (iOS/macOS extension access) |
| **(5) Password generation & strength/breach checks** | **App-layer (BasePass)** | Pure client-side logic in BasePass (CSPRNG via `getrandom`, EFF diceware/BIP-39 passphrases, `zxcvbn` strength, k-anonymity HIBP SHA-1 prefix check). Private Base already has `bip39 3.0.0` in workspace. | None |
| **(6) File attachments** | **Provided with changes** | `blob-chunks` (`BlobRef`, `BlobStorageMode::Sealed`, streaming, dedup, eager/on-demand fetch, VD backup, GC, cross-account share blobs) is complete in `sync-engine`, but not yet forwarded on `crates/privatebase::PrivateBase`. | `PB-WP6` (facade forwarding) |
| **(7) Website associations for logins (URI matching)** | **Provided as-is (storage/sync)** + BasePass logic | Stored in synced `item_uris` table with per-URI `match_type` (`base_domain`, `host`, `starts_with`, `exact`, `regex`, `never`) and indexed `registered_domain` (`psl`) for fast SQL lookup. | None |
| **(8) Secure notes, cards, identities, SSH keys, custom fields** | **Provided as-is** | Stored in synced CRDT SQLite tables (`vault_items`, `item_fields`) with `SecretColumn`s + `ColumnHistory`. | None |
| **(9a) Password history (incl. concurrent offline edits)** | **Provided as-is** | `set_column_history_depth` (`privatebase_col_history`) automatically retains last N values **including losing CRDT merges** and redacts secret history as `SecretHandle`s. | None |
| **(9b) Multi-device E2EE sync & offline-first** | **Provided with changes** | CRDT SQLite + `iroh` P2P/LAN + relay + blind Virtual Device + `sync_for_at_most` + `ReceiveAndPark` + push wake. Needs `sync_for_at_most` forwarded on `PrivateBase` and mobile CI target verification. | `PB-WP1`, `PB-WP6`, `PB-WP7` |
| **(9c) Shared vaults, collections & family/team roles** | **Provided as-is (≤50 members/share)** | `shares-v1` + `roles-v1` (`owner`, `admin`, `editor`, custom roles, `viewer`, private tables, restrictive-wins unwinding). Each Shared Vault / Collection maps to one `roles-v1` share (up to 50 members/share). | None (v1); optional `PB-WP8` if >50 members/share needed |
| **(9d) Enterprise orgs, SSO/SCIM, company recovery, audit controls** | **Provided as-is** | `tenant-v1` (m-of-n quorum governance, Shamir company recovery of tenant shares only, immediate relay+peer device revocation, Merkle key log, OIDC/SCIM proposals) + `controls` (two-person break-glass approvals) + `evidence` (`.pbevidence` packs + trusted time) + `enterprise` (legal hold, retention, residency). | None |
| **(9e) Account recovery & Emergency Access** | **Provided as-is (recovery); Partial (emergency access)** | 24-word Recovery Kit, device approval (`recover_request`/`approve`), 72 h delayed removal, offline `reset_lock_with_kit`, encrypted `.privatebase-backup` (note: blobs not in backup v1). Note: Consumer "Emergency Access" (trusted family member requests access after N-day wait) can be modeled via `tenant-v1` 1-of-1/quorum escrow or a future Private Base guardian factor (`contract-recovery.md` D7). | Optional future (guardians) |
| **(9f) Personal / Team Audit Logs** | **Provided with changes / App-layer** | `evidence` + `audit-export` cover membership, writes, rejections, and governance. Read-only access events (`viewed`, `copied`, `autofilled`) are app-layer synced `activity_events` rows. | None |
| **(9g) Cross-OS Autofill & Browser Extension Sync** | **App-layer (BasePass) + Engine support** | BasePass builds OS extensions + native messaging host; relies on `PB-WP4` (`kSecAttrAccessGroup` on iOS/macOS) and `PB-WP1` (quick unlock/seal). | `PB-WP1`, `PB-WP4` |

---

## 12. Recommended BasePass Data Model on Private Base

### 12.1 Database Topology (Personal Vault + Shared Vaults + Local-Only State)

To align strictly with Private Base's cryptographic boundaries (`E7905` no row-level read ACLs inside one share, per-DB `VaultedDatabase` isolation, `ROLES_MAX_MEMBERS = 50`):

1. **Personal Account Database (`personal.db`):**
   - One encrypted Private Base database per user account (`VaultedDatabase` with `LockScope::WholeDatabase` + `LockedSyncMode::ReceiveAndPark`).
   - Holds the user's personal vault items, folders, tags, Sends metadata/payloads, Requests (collect links & decrypted submissions), user preferences, and personal activity log.
   - Synced across all of the user's own devices (desktop, mobile, CLI) via P2P/relay/VD.
2. **Shared Vaults / Collections (One `roles-v1` Data Share per Shared Vault or Collection):**
   - Every Family/Team Shared Vault or Enterprise Collection with a distinct membership set is a separate `roles-v1` data share (either created as a share of a dedicated `vault_<id>.db` or a `ShareTarget::Rows` / dedicated share-bound database).
   - **Recommended:** **One dedicated share-bound database per Shared Vault/Collection**, added to a single `LockGroup` (`sync_engine::LockGroup`) alongside `personal.db` so one master password / biometric / passkey unlock unlocks all of the user's vaults atomically, while preserving clean cryptographic separation, independent `roles-v1` logs, optional `tenant-v1` anchoring (so company recovery escrows **only** work vaults, NEVER `personal.db`!), and zero schema collision.
3. **Local-Only Unsynced Tables (Prefixed `_basepass_`):**
   - Never synced or shared (`_privatebase_*` is reserved for the engine; BasePass uses unsynced tables — simply never passed to `sync_table()`).
   - Used for: device-local preferences, cached HIBP breach-check timestamps, non-secret search index (or keep full-text search strictly **in-memory** while unlocked so zero search tokens ever hit disk — recommended for a password manager!).

### 12.2 Synced SQLite Schema (100% Compliant With All 9 Private Base CRDT Rules)

Every synced table below obeys all 9 `validate_table_for_sync` rules: `TEXT PRIMARY KEY NOT NULL` (UUIDv7 strings, 36 chars, time-sortable and globally unique across offline devices), **zero** `INTEGER PRIMARY KEY` / `AUTOINCREMENT`, **zero** secondary `UNIQUE` constraints, **zero** `CHECK` constraints, **zero** `ON DELETE CASCADE`, and constant non-NULL `DEFAULT` on every `NOT NULL` column.

#### Core Vault Tables (Used Identically in `personal.db` and Each Shared Vault DB)

```sql
-- 1. Folders (hierarchical via parent_id; personal organization)
CREATE TABLE folders (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    parent_id TEXT,                            -- NULL = root
    name TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT '',
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    trashed_at_ms INTEGER                      -- NULL = active; soft delete
);

-- 2. Vault Items (Logins, Secure Notes, Cards, Identities, SSH Keys, Passkeys, API Keys)
-- Non-secret metadata columns allow fast SQL filtering, sorting, and list rendering;
-- all sensitive payloads live in declared Secret Columns!
CREATE TABLE vault_items (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_type TEXT NOT NULL DEFAULT 'login',   -- 'login'|'note'|'card'|'identity'|'ssh_key'|'api_key'|'passkey'
    folder_id TEXT,                            -- logical ref -> folders.id
    title TEXT NOT NULL DEFAULT '',            -- displayed in vault list
    subtitle TEXT NOT NULL DEFAULT '',         -- e.g., masked username or card last-4
    icon_hint TEXT NOT NULL DEFAULT '',        -- domain/favicon key
    favorite INTEGER NOT NULL DEFAULT 0,       -- 0|1
    reprompt INTEGER NOT NULL DEFAULT 0,       -- 0|1 (trigger PerReveal / biometric re-auth)
    -- === SECRET COLUMNS (declared via db.declare_secret_column) ===
    username_secret TEXT,                      -- SecretColumn (login username/email if sensitive, or keep in subtitle)
    password_secret TEXT,                      -- SecretColumn + ColumnHistory(depth=20)
    totp_secret TEXT,                          -- SecretColumn (otpauth:// URI or JSON config) + ColumnHistory(depth=5)
    notes_secret TEXT,                         -- SecretColumn (secure note body / login notes) + ColumnHistory(depth=10)
    payload_secret BLOB,                       -- SecretColumn (postcard/JSON typed blob: card PAN/CVV, SSH private key, identity fields) + ColumnHistory(depth=10)
    -- === METADATA & CRDT COUNTERS ===
    use_count INTEGER NOT NULL DEFAULT 0,      -- MergeRule::Counter
    last_used_at_ms INTEGER NOT NULL DEFAULT 0,-- MergeRule::Max
    password_changed_at_ms INTEGER NOT NULL DEFAULT 0, -- MergeRule::Max
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    trashed_at_ms INTEGER                      -- NULL = active; hard-purged after 30d trash window
);
CREATE INDEX idx_vault_items_type_trash ON vault_items (trashed_at_ms, item_type, title);
CREATE INDEX idx_vault_items_folder ON vault_items (folder_id, trashed_at_ms);

-- 3. Custom Fields (per-item key/value fields; supports hidden & visible custom fields)
CREATE TABLE item_custom_fields (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_id TEXT NOT NULL DEFAULT '',          -- logical ref -> vault_items.id
    field_type TEXT NOT NULL DEFAULT 'text',   -- 'text'|'hidden'|'boolean'|'linked'|'totp'
    label TEXT NOT NULL DEFAULT '',
    value_plain TEXT NOT NULL DEFAULT '',      -- used when field_type != 'hidden'/'totp'
    value_secret TEXT,                         -- SecretColumn + ColumnHistory(depth=10) when hidden/totp
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_item_custom_fields_item ON item_custom_fields (item_id, sort_order);

-- 4. Website / App URI Associations (for Autofill & URI Matching)
CREATE TABLE item_uris (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_id TEXT NOT NULL DEFAULT '',          -- logical ref -> vault_items.id
    uri TEXT NOT NULL DEFAULT '',              -- raw URL, androidapp://pkg, ios://bundle, etc.
    registered_domain TEXT NOT NULL DEFAULT '',-- eTLD+1 via `psl` (e.g., "example.com") for O(log N) lookup
    host TEXT NOT NULL DEFAULT '',             -- normalized lowercase host (punycode)
    scheme TEXT NOT NULL DEFAULT '',           -- 'https'|'http'|'androidapp'|...
    match_type TEXT NOT NULL DEFAULT 'base_domain', -- 'base_domain'|'host'|'starts_with'|'exact'|'regex'|'never'
    sort_order INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_item_uris_domain ON item_uris (registered_domain);
CREATE INDEX idx_item_uris_host ON item_uris (host);
CREATE INDEX idx_item_uris_item ON item_uris (item_id);

-- 5. Stored Passkeys (WebAuthn credentials served by BasePass as Passkey Provider)
CREATE TABLE item_passkeys (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_id TEXT NOT NULL DEFAULT '',          -- logical ref -> vault_items.id (can attach to a login item)
    credential_id BLOB NOT NULL DEFAULT x'',   -- raw WebAuthn credential ID bytes
    rp_id TEXT NOT NULL DEFAULT '',            -- relying party ID (e.g., "github.com")
    rp_name TEXT NOT NULL DEFAULT '',
    user_handle BLOB NOT NULL DEFAULT x'',
    user_name TEXT NOT NULL DEFAULT '',
    user_display_name TEXT NOT NULL DEFAULT '',
    key_algorithm INTEGER NOT NULL DEFAULT -7, -- COSE alg (-7 = ES256, -8 = EdDSA, -257 = RS256)
    private_key_secret BLOB,                   -- SecretColumn (PKCS#8 / COSE private key)
    prf_secret_seed BLOB,                      -- SecretColumn (optional 32-byte seed for WebAuthn PRF provider support!)
    sign_count INTEGER NOT NULL DEFAULT 0,     -- MergeRule::Max (monotone counter across synced devices)
    discoverable INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    last_used_at_ms INTEGER NOT NULL DEFAULT 0 -- MergeRule::Max
);
CREATE INDEX idx_item_passkeys_rp ON item_passkeys (rp_id);
CREATE INDEX idx_item_passkeys_cred ON item_passkeys (credential_id);
CREATE INDEX idx_item_passkeys_item ON item_passkeys (item_id);

-- 6. File Attachments (Backed by Private Base `BlobRef` in `BlobStorageMode::Sealed`)
CREATE TABLE item_attachments (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_id TEXT NOT NULL DEFAULT '',          -- logical ref -> vault_items.id
    file_name TEXT NOT NULL DEFAULT '',
    media_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    blob_ref BLOB NOT NULL DEFAULT x'',        -- Private Base `BlobRef` (b"pvtbase.bref"...); Sealed chunks!
    created_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_item_attachments_item ON item_attachments (item_id);

-- 7. Tags (Many-to-Many using composite PK — no secondary UNIQUE needed!)
CREATE TABLE tags (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    color TEXT NOT NULL DEFAULT ''
);
CREATE TABLE item_tags (
    item_id TEXT NOT NULL DEFAULT '',
    tag_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (item_id, tag_id)
);
CREATE INDEX idx_item_tags_tag ON item_tags (tag_id);
```

#### Sends, Requests & Activity Tables (`personal.db`, and optionally Shared Vaults)

```sql
-- 8. BasePass Sends (Maps 1:1 to Private Base `share_link` `lk_...`)
-- NOTE: `payload_json` is intentionally NOT in `privatebase_secret_decls` so
-- `share_link(LinkTarget::row("send_payloads", id))` includes it in `rows.json`!
-- Still 100% encrypted at rest (PBPAGE02) and on the wire (DataKey).
-- Row is HARD-DELETED immediately when Send expires or is revoked.
CREATE TABLE send_payloads (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7 (also referenced by sends.payload_id)
    send_kind TEXT NOT NULL DEFAULT 'text',    -- 'text'|'credential'|'file'
    title TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL DEFAULT '{}',   -- snapshot of chosen fields only (never live vault row!)
    attachment_ref BLOB,                       -- optional BlobRef (included in link bundle automatically!)
    hide_sender INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE sends (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    payload_id TEXT NOT NULL DEFAULT '',       -- ref -> send_payloads.id
    pb_link_id TEXT NOT NULL DEFAULT '',       -- Private Base `ShareLink.id` ("lk_...")
    source_item_id TEXT,                       -- optional ref -> vault_items.id (audit provenance)
    name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',     -- MergeRule::Ranked(['active','expired','revoked'])
    max_opens INTEGER NOT NULL DEFAULT 0,      -- 0 = unlimited
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms INTEGER NOT NULL DEFAULT 0   -- MergeRule::Max
);

-- 9. BasePass Sensitive-Data Requests (Backed by Private Base `PB-WP2` Collect Links)
CREATE TABLE data_requests (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    pb_collect_link_id TEXT NOT NULL DEFAULT '', -- Private Base Collect Link id ("cl_...")
    title TEXT NOT NULL DEFAULT '',            -- e.g., "AWS Prod Root Credentials from Alice"
    prompt_schema_json TEXT NOT NULL DEFAULT '{}', -- fields requested (text/password/file)
    target_folder_id TEXT,                     -- where to import decrypted submission
    status TEXT NOT NULL DEFAULT 'open',       -- MergeRule::Ranked(['open','fulfilled','expired','revoked'])
    max_submissions INTEGER NOT NULL DEFAULT 1,
    submission_count INTEGER NOT NULL DEFAULT 0, -- MergeRule::Counter
    expires_at_ms INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL DEFAULT 0,
    revoked_at_ms INTEGER NOT NULL DEFAULT 0   -- MergeRule::Max
);

CREATE TABLE data_request_submissions (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7 (submission_id)
    request_id TEXT NOT NULL DEFAULT '',       -- ref -> data_requests.id
    responder_label TEXT NOT NULL DEFAULT '',  -- self-declared name/note from responder
    payload_secret BLOB,                       -- SecretColumn: decrypted submission JSON (only requester could unwrap!)
    attachment_ref BLOB,                       -- optional BlobRef imported from submission chunks
    imported_item_id TEXT,                     -- populated once user clicks "Save to Vault"
    received_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_req_submissions_req ON data_request_submissions (request_id, received_at_ms);

-- 10. Append-Only Vault Activity Log (Metadata-Only; ZERO secret values!)
CREATE TABLE activity_events (
    id TEXT PRIMARY KEY NOT NULL,              -- UUIDv7
    item_id TEXT,                              -- optional ref -> vault_items.id
    action TEXT NOT NULL DEFAULT '',           -- 'item_viewed'|'password_copied'|'totp_copied'|'autofilled'|'send_created'|'request_received'|'vault_unlocked'
    actor_device_id TEXT NOT NULL DEFAULT '',
    occurred_at_ms INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_activity_time ON activity_events (occurred_at_ms DESC);
```

### 12.3 Exact Engine Registration Sequence on Vault Open

1. Call `sync_table_with(table, opts)` with explicit `ColumnMergeRule`s:
   - `vault_items`: `use_count => Counter`, `last_used_at_ms => Max`, `password_changed_at_ms => Max`.
   - `item_passkeys`: `sign_count => Max`, `last_used_at_ms => Max`.
   - `sends`: `status => Ranked(["active", "expired", "revoked"])`, `revoked_at_ms => Max`.
   - `data_requests`: `status => Ranked(["open", "fulfilled", "expired", "revoked"])`, `submission_count => Counter`, `revoked_at_ms => Max`.
2. Call `declare_secret_column(...)` on:
   - `vault_items`: `username_secret`, `password_secret`, `totp_secret`, `notes_secret`, `payload_secret`.
   - `item_custom_fields`: `value_secret`.
   - `item_passkeys`: `private_key_secret`, `prf_secret_seed`.
   - `data_request_submissions`: `payload_secret`.
3. Call `set_column_history_depth(...)` on:
   - `vault_items.password_secret` → `20`
   - `vault_items.totp_secret` → `5`
   - `vault_items.notes_secret` / `payload_secret` → `10`
   - `item_custom_fields.value_secret` → `10`
4. Call `set_blob_policy("item_attachments", "blob_ref", ...)`:
   - Desktop: `BlobFetchPolicy::Eager`, `BlobStorageMode::Sealed`, `inline = false`.
   - Mobile (iOS/Android): `BlobFetchPolicy::OnDemand { cache_budget_bytes: 128 * 1024 * 1024 }`, `BlobStorageMode::Sealed`, `inline = false`.
5. Configure `LockConfig`:
   - `LockScope::WholeDatabase`, `LockedSyncMode::receive_and_park_default()`, `lock_on_screen_lock = true`, `lock_on_system_sleep = true`, `lock_on_background = true` (mobile), user-configurable `idle_timeout` (default 5 min desktop / 1 min mobile).
   - Use `KdfParamRecord::mobile()` (19 MiB) on iOS/Android and `KdfParamRecord::standard()` (64 MiB) on desktop (or `mobile()` everywhere if iOS AutoFill extension might ever unwrap a desktop-enrolled password slot — actually `.privatebase-lock` is **strictly per-device**, never synced! So each device picks its own Argon2id params: 64 MiB on desktop, 19 MiB on iOS/Android!).

---

## 13. Recommended Rust Crates & Platform Libraries

Following the owner's rule (*"build with existing libraries wherever possible, do not reinvent the wheel"*), BasePass should reuse every crate already pinned in Private Base's workspace (`Cargo.toml` — `argon2 0.6.0`, `chacha20poly1305 0.11.0`, `blake3 1.8.9`, `zeroize 1.9.2`, `bip39 3.0.0`, `uuid 1.29.3`, `qrcode 0.14`, `psl 2.1.280`, `url 2.5.9`, `jni 0.21.1`) and add only mature, actively maintained crates for password-manager and OS-adapter gaps:

| Purpose | Recommended Crate | Latest Version | Licence | Maintenance Status | Why Recommended |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TOTP / HOTP & `otpauth://` URIs** | [`totp-rs`](https://crates.io/crates/totp-rs) | `6.0.0` (or `5.x`) | `MIT` | Actively maintained (2025–2026 releases) | RFC 6238/4226 compliant, `otpauth://` URL parser/builder, SHA1/SHA256/SHA512, Steam guard, zero-copy secret support. |
| **Passkey Vault Provider (Authenticator)** | [`passkey-authenticator`](https://crates.io/crates/passkey-authenticator) + [`passkey-client`](https://crates.io/crates/passkey-client) (`passkey-rs` by 1Password) | `0.6.0` | `MIT OR Apache-2.0` | Actively maintained by 1Password | Production-grade Rust WebAuthn L3 / CTAP2 authenticator implementation built specifically for password managers storing & signing passkeys. |
| **Password Strength Estimation** | [`zxcvbn`](https://crates.io/crates/zxcvbn) | `3.1.2` | `MIT` | Actively maintained | Industry-standard Rust port of Dropbox's entropy/pattern password strength estimator (no network calls, offline watchtower). |
| **macOS & iOS Biometrics (Face ID / Touch ID)** | [`objc2-local-authentication`](https://crates.io/crates/objc2-local-authentication) + `Security.framework` | `0.3.2` | `MIT OR Apache-2.0 OR Zlib` | Actively maintained (`objc2` ecosystem standard) | Safe, modern Rust bindings to Apple `LAContext` (`canEvaluatePolicy`, `evaluatePolicy`) without Swift boilerplate; pairs with `SecAccessControl` Keychain items for hardware-gated biometric key unwrapping. |
| **macOS & iOS Passkey / WebAuthn PRF Client** | [`objc2-authentication-services`](https://crates.io/crates/objc2-authentication-services) | `0.3.2` | `MIT OR Apache-2.0 OR Zlib` | Actively maintained (`objc2` ecosystem) | Direct Rust bindings to `ASAuthorizationPlatformPublicKeyCredentialProvider`, `ASAuthorizationController`, and iOS 18+/macOS 15+ PRF extensions (`PasskeyAuthenticator` impl). |
| **Windows Hello Biometrics & Win32 WebAuthn** | [`windows`](https://crates.io/crates/windows) (Microsoft official) | `0.101.0` | `MIT OR Apache-2.0` | Officially maintained by Microsoft | Covers `Security::Credentials::UI::UserConsentVerifier` + `KeyCredentialManager` (Windows Hello TPM-backed biometric unlock) AND `Win32::Networking::WindowsWebServices` / `webauthn.dll` (`WebAuthNAuthenticatorGetAssertion` with PRF / `hmac-secret`). |
| **Linux & Cross-Platform FIDO2 / CTAP2 Hardware Keys** | [`webauthn-authenticator-rs`](https://crates.io/crates/webauthn-authenticator-rs) (Kanidm project; pairs with `webauthn-rs 0.6.3` already in `privatebase-platform`!) | `0.6.3` | `MPL-2.0` *(check licence boundary)* or [`ctap-hid-fido2`](https://crates.io/crates/ctap-hid-fido2) (`3.7.0`, `MIT`) | Actively maintained (Kanidm team / `ctap-hid-fido2`) | Implements CTAP2 USB/HID/NFC/BLE + `hmac-secret` / PRF on Linux (and macOS/Windows) for hardware security keys. **Licence note:** `webauthn-authenticator-rs` is `MPL-2.0` (file-level copyleft, same footing as `uniffi` and `webauthn-rs` already accepted in Private Base); if strict MIT/Apache-2.0 is preferred for BasePass, use `ctap-hid-fido2` (`MIT`). |
| **Domain / eTLD+1 URI Matching** | [`psl`](https://crates.io/crates/psl) + [`url`](https://crates.io/crates/url) + [`idna`](https://crates.io/crates/idna) | `2.1.280` / `2.5.9` / `1.1.0` | `MIT OR Apache-2.0` | Already pinned in `privatebase-platform` | Exact Public Suffix List matching (`example.co.uk` vs `co.uk`) and punycode normalization for login URI matching with zero new dependencies. |

---

## 14. Private Base Work Packages Required for BasePass

These work packages are owned by the **Private Base** repositories (`BaseDatum/privatebase` and `BaseDatum/privatebase-platform`) and unblock BasePass cleanly without polluting BasePass with engine workarounds:

| ID | Work Package Title | Repo / Crates | Scope (One-Line + Key Deliverables) | Priority | Dependencies |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`PB-WP1`** | **Wire `VaultedDatabase` into Rust `PrivateBase` Front Door** | `privatebase`: `crates/privatebase`, `crates/sync-engine` | Replace `QuickstartDatabase`'s direct `SyncedDatabase` with `VaultedDatabase` + `VaultHooks` (matching `ffi-bindings`), so `PrivateBase::open` boots `Slot::Sealed` when `.privatebase-lock` exists, `db.lock()` truly closes SQLite & zeroizes keys in RAM, and `ReceiveAndPark` spawns `ParkFetchService` + `poll_park_fetch_now()`. | **P0 (Blocker)** | None |
| **`PB-WP2`** | **Collaborative / Sealed-Submission Share Links (`LinkMode::Collect`)** | `privatebase`: `link-core`, `sync-engine/src/links`, `virtual-device-protocol`, `virtual-device-server`, `link-web`, `link-viewer`, `privatebase` | Add one-way public-key-sealed intake links (ephemeral X-Wing `(pk_req, sk_req)`, signed `CollectManifestV1`, browser WASM encryption + chunked attachment upload, VD `SubmitLinkPayload`/`FetchLinkSubmissions`/`AckLinkSubmission` RPCs + `POST /l/v1/<locator>/submit` rate-limited/capped endpoint, expiry & revocation) so unauthenticated browser responders submit secrets only the requester can decrypt. | **P0 (Blocker)** | None |
| **`PB-WP3`** | **Virtual Device Blind Atomic `max_opens` (Burn-After-Read Sends)** | `privatebase`: `link-core`, `sync-engine/src/links`, `virtual-device-protocol`, `virtual-device-server` | Extend `PutLinkObject` / `LinkVdOwnerRecord` and `LinkHttpServer` with optional `max_opens` and an authenticated `POST /l/v1/<locator>/open` blind counter that atomically decrements and purges objects on exhaustion (`E7806`), lifting `E7805` when using the Virtual Device store. | **P1 (High)** | None |
| **`PB-WP4`** | **Apple Keychain Access Group (`kSecAttrAccessGroup`) Support in `OsKeystore`** | `privatebase`: `crates/encrypted-sqlite` (`keystore.rs`, `keystore_ios.rs`), `sync-engine`, `privatebase` | Add optional `keychain_access_group: Option<String>` on `OsKeystore` / `QuickstartOptions` and pass `kSecAttrAccessGroup` to `SecItem*` on iOS and macOS Data Protection Keychain so AutoFill Credential Provider extensions can unwrap the main app's keystore slot. | **P0 (iOS/macOS Blocker)** | None |
| **`PB-WP5`** | **Native Rust Platform Adapters Crate (`privatebase-platform-native`)** | `privatebase`: new crate `crates/privatebase-platform-native` (optional) | Provide reusable Rust implementations of `BiometricProvider`, `PasskeyAuthenticator`, and `PlatformKeyStore` for macOS/iOS (`objc2-local-authentication` + `objc2-authentication-services` + `Security.framework`), Windows (`windows` Hello + `webauthn.dll`), Android (JNI `BiometricPrompt` + `CredentialManager` + `BlockstoreClient`), and Linux (CTAP2 FIDO2 `hmac-secret` + explicit `BiometricUnavailable` / headless fallback). | **P0 (5-OS Blocker)** | None (can be co-developed with BasePass) |
| **`PB-WP6`** | **Rust Front-Door Ergonomics: Blobs, Mobile KDF, `sync_for_at_most`, `PasskeyPrfKeyGate`** | `privatebase`: `crates/privatebase`, `crates/device-keys`, `crates/sync-engine` | Forward `put_blob`/`put_blob_stream`/`open_blob`/`export_blob`/`blob_status`/`pin_blob`/`set_blob_policy`/`subscribe_blobs` and `sync_for_at_most` onto `PrivateBase`; add `KdfParamRecord` option to `configure_master_password` (for 19 MiB mobile/extension Argon2id); ship a built-in `PasskeyPrfKeyGate` implementing `KeyGate` for offline local `.privatebase-lock` passkey unlock. | **P1 (High)** | `PB-WP1` |
| **`PB-WP7`** | **Mobile Rust Cross-Compile CI & Footprint Verification (iOS + Android)** | `privatebase`: `.github/workflows/ci.yml`, `scripts/footprint/` | Add CI build/check gates for `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `aarch64-linux-android`, `x86_64-linux-android` on `crates/privatebase` (including `aws-lc-rs`, `iroh`, bundled `rusqlite`, `keystore_ios`, `keystore_android`) and verify release-small binary size + iOS AutoFill extension RAM footprint. | **P1 (High)** | `PB-WP1`, `PB-WP4` |
| **`PB-WP8`** *(Optional / Post-v1)* | **Custom-Domain `.well-known` Apple/Android Passkey Association Hosting & >50-Member Shares** | `privatebase-platform` + `privatebase` | (a) Confirm whether `privatebase-platform` custom domains should serve `/.well-known/apple-app-site-association` and `/.well-known/assetlinks.json` or if BasePass hosts them on `basepass.app`; (b) evaluate raising or sharding `ROLES_MAX_MEMBERS = 50` if enterprise vaults need >50 direct members in one share. | **P2 (Medium / Post-v1)** | None |

---

## 15. Open Questions for the Owner

1. **Where should `PB-WP5` (Rust native OS adapters for Biometrics, Passkey PRF, and Platform Key) live?** Should it live as a reusable open-core crate inside `BaseDatum/privatebase` (benefiting every Rust Private Base app, including BasePass and Rune apps) or initially inside `basepass` and upstreamed later?
2. **Linux Biometrics & Passkeys policy:** Since Linux lacks both a hardware-sealed OS biometric keystore (`E7204`) and an OS synced-passkey daemon, should Linux v1 strictly support **Master Password + FIDO2/CTAP2 hardware security keys (`hmac-secret`) + Recovery Kit** (and explicitly document that fingerprint/Polkit is unsupported for cryptographic unsealing), or do you also want an opt-in TPM2/Polkit unlock mode on Linux?
3. **Headless Linux CLI keystore behavior:** When running `basepass` CLI on a headless Linux server/SSH session with no D-Bus Secret Service daemon, should it allow a password-only `.privatebase-lock` mode (zero OS binding secret, relying solely on Argon2id master password) so CLI works out-of-the-box in CI/SSH environments?
4. **Hosted Auth vs Self-Hosted / Offline-Only Mode for BasePass:** Should BasePass allow 100% offline / self-hosted LAN + personal-VD use without ever signing into Private Base Hosted Auth (leveraging Private Base's anonymous-first bootstrap), with Hosted Auth + VD as the default BasePass Cloud tier?
5. **Custom domain for Sends & Requests (`PB-WP2` / `PB-WP3`):** Should BasePass host its own branded static WASM viewer/intake pages (e.g., `https://send.basepass.app/` and `https://request.basepass.app/`) backed by Private Base's Virtual Device public link/intake endpoints, or reuse `https://privatebase.io/s/`?
6. **Consumer Emergency Access:** Do you want Bitwarden/1Password-style consumer "Emergency Access" (designated trusted contact requests vault access with an N-day wait/rejection window) in v1, or defer it until Private Base's guardian recovery factor (`contract-recovery.md` D7) ships?

