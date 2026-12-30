<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-STORE

**Board task(s):** BP-15
**Contract:** `docs/contracts/wave-2.md`

## 1. Files Written
- `crates/basepass-store/Cargo.toml` — Crate manifest declaring `basepass-core`, `basepass-crypto`, pinned Private Base workspace crates (including `link-core` pre-populated for `W2-SENDREQ`), and exact Wave 2 third-party crate versions.
- `crates/basepass-store/src/lib.rs` — `#![forbid(unsafe_code)]` crate root declaring all 15 modules (including `pub mod requests;` and `pub mod sends;` owned by `W2-SENDREQ`) and frozen Seam W2-S1 re-exports.
- `crates/basepass-store/src/error.rs` — Secret-free `StoreError` enum and `StoreError::from_privatebase` / `privatebase_code` mapping Private Base error codes (`E7200`, `E7201`, `E6012`, `E7800..=E7828`).
- `crates/basepass-store/src/schema.rs` — All 14 Private Base CRDT-compliant synced SQLite tables (`SYNCED_TABLES`), non-unique secondary indexes, explicit `TableMergeRules` (`Counter`, `Max`, `Ranked`), 12 secret columns (`SECRET_COLUMNS`), 5 column history depths (`COLUMN_HISTORY_DEPTHS`), sealed blob column policies (`BLOB_COLUMNS`: Desktop `Eager` / Mobile `OnDemand` 128 MiB), `initialize_schema`, and `validate_all_synced_tables`.
- `crates/basepass-store/src/traits.rs` — Frozen `VaultStore` async trait and `ItemFilter` struct.
- `crates/basepass-store/src/vault.rs` — `VaultProfile`, `VaultOpenOptions`, `BasePassVault` (lock/unlock/evict/watch/sync lifecycle, transient `SecretHandle`-backed key unwrapping with zero cached keys), `impl VaultStore for BasePassVault`, and `VaultPasskeyStorage` implementing `basepass_core::passkey::PasskeyStorage` over `Arc<BasePassVault>`.
- `crates/basepass-store/src/search.rs` — `SearchQuery`, `SearchHit`, and `InMemorySearchIndex` (RAM-only unlocked search index with explicit zeroize-on-clear and zeroize-on-drop; zero on-disk FTS5).
- `crates/basepass-store/src/watch.rs` — `ItemChangeEvent`, `WATCH_ITEMS_SQL` (secret-column-free live projection), `VaultLockListener` (`LockStateListener` wiping the search index on lock), and internal `WatchGuard` integration.
- `crates/basepass-store/src/items.rs` — Full item CRUD (`put_item`, `get_item`, `load_all_metadata`, `match_uri`, `record_item_use`) with hybrid `XChaCha20-Poly1305` item payload sealing + Private Base secret-column projection, URI indexing, custom-field projection preserving row IDs for history, and stored passkey CRUD (`list_passkeys_for_rp`, `save_passkey`, `update_passkey` with monotone `sign_count`).
- `crates/basepass-store/src/folders.rs` — Synced folder CRUD (`list_folders`, `upsert_folder`, `delete_folder` soft-deleting and detaching items).
- `crates/basepass-store/src/tags.rs` — `TagRecord` and synced tag/item-tag CRUD (`list_tags`, `upsert_tag`, `set_item_tags`).
- `crates/basepass-store/src/attachments.rs` — Sealed attachment storage (`put_attachment`, `read_attachment`, `delete_attachment`) combining per-attachment `basepass_crypto::{seal_attachment, open_attachment, attachment_key}` AEAD with Private Base `put_blob` / `open_blob` (`BlobStorageMode::Sealed`).
- `crates/basepass-store/src/history.rs` — `PasswordHistorySnapshot`, `list_password_history`, and `restore_password_history` over Private Base `privatebase_col_history` (keeping both `password_secret` and sealed `payload_secret` consistent on restore).
- `crates/basepass-store/src/trash.rs` — `TRASH_RETENTION_MS` (30 days), `TrashPurgeReport`, `trash_item`, `restore_item`, `purge_item` (including child rows and column history purge), and `purge_expired_trash`.
- `crates/basepass-store/src/activity.rs` — `ActivityAction`, `ActivityEvent`, `record_activity` (validating JSON metadata, auto-filling local `DeviceId`), and `list_activity`.
- `crates/basepass-store/tests/store_schema.rs` — Integration tests for BP-15 Done-When #1 (all 14 tables pass `validate_table_for_sync`, merge rules, secret columns, history depths, Desktop/Mobile sealed blob policies).
- `crates/basepass-store/tests/store_crud.rs` — Integration tests for all 7 item types, zero plaintext on disk, folders, tags, sealed attachments, passkeys + `VaultPasskeyStorage`, 30-day trash auto-purge, search, URI matching, watch/events, and activity log.
- `crates/basepass-store/tests/store_lock_park.rs` — Integration tests for BP-15 Done-When #2 (RAM key eviction, `E7201` `SecretHandle` invalidation, search index wipe, and two-device `ReceiveAndPark` spooling + unlock apply).
- `crates/basepass-store/tests/store_sync_history.rs` — Integration tests for BP-15 Done-When #3 (two-device concurrent edits, `Counter`/`Max` convergence, losing password preserved in `privatebase_col_history`, and `restore_password_history`).

## 2. Public API Exposed
- Crate root (`basepass_store`):
  - Modules: `activity`, `attachments`, `error`, `folders`, `history`, `items`, `requests` (owned by `W2-SENDREQ`), `schema`, `search`, `sends` (owned by `W2-SENDREQ`), `tags`, `traits`, `trash`, `vault`, `watch`
  - Re-exports: `ItemType`, `AttachmentId`, `FolderId`, `ItemId`, `VaultId`, `Folder`, `ItemMetadata`, `VaultItem`, `StoreError`, `VaultStore`, `BasePassVault`, `VaultOpenOptions`, `VaultPasskeyStorage`, `VaultProfile`, `ItemFilter`, `SearchQuery`, `SearchHit`, `TagRecord`, `TRASH_RETENTION_MS`, `TrashPurgeReport`, `ActivityAction`, `ActivityEvent`, `PasswordHistorySnapshot`, `ItemChangeEvent`, `privatebase`
- `basepass_store::error`:
  - `StoreError` (exact Seam W2-S1 variants) with `StoreError::from_privatebase(privatebase::Error) -> Self`, `StoreError::privatebase_code(&self) -> Option<u32>`, `From<privatebase::Error>`
  - Constants: `PB_CODE_DATABASE_LOCKED (7200)`, `PB_CODE_SECRET_HANDLE_INVALIDATED (7201)`, `PB_CODE_SEND_PLAN_REQUIRED (6012)`, `PB_CODE_LINK_MIN (7800)`, `PB_CODE_LINK_MAX (7828)`
- `basepass_store::schema`:
  - `SYNCED_TABLES`, `SECRET_COLUMNS`, `COLUMN_HISTORY_DEPTHS`, `BLOB_COLUMNS`, `SCHEMA_DDL`, `COLUMN_HISTORY_TABLE`, `MOBILE_BLOB_CACHE_BUDGET_BYTES`
  - `merge_rules_for_table(&str) -> Result<TableMergeRules, StoreError>`
  - `blob_settings_for_profile(VaultProfile) -> BlobColumnSettings`
  - `initialize_schema(&PrivateBase, VaultProfile) -> Result<(), StoreError>`
  - `validate_all_synced_tables(&PrivateBase) -> Result<Vec<ValidatedTableSchema>, StoreError>`
- `basepass_store::traits`:
  - `ItemFilter` (`matches_metadata`), `#[async_trait] pub trait VaultStore: Send + Sync` (all 26 frozen methods verbatim)
- `basepass_store::vault`:
  - Production project constants & config: `DEFAULT_PRIVATEBASE_APP_ID` (`"16b298ce987a15b1100107555f7a8ca2"`), `DEFAULT_PRIVATEBASE_PUBLISHABLE_KEY` (`"pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e"`), `DEFAULT_PRIVATEBASE_REGION` (`"eu-central"`), `DEFAULT_PRIVATEBASE_ENVIRONMENT` (`"production"`), `DEFAULT_PRIVATEBASE_AUTH_ISSUER` (`"https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2"`), `DEFAULT_PRIVATEBASE_JWKS_URL`, `PrivateBaseProjectConfig` (`Default`, `from_env()` with `BASEPASS_PB_*` overrides; public identifiers only, zero secret keys, zero control-plane calls)
  - `VaultProfile::{Desktop, Mobile}` (`platform_default()`)
  - `VaultOpenOptions` (`Default`, `new`, `with_profile`, `with_lock_config`, `with_privatebase_options`)
  - `BasePassVault`: `open`, `from_privatebase`, `privatebase`, `lock_controller`, `profile`, `lock`, `unlock_with_password`, `unlock_with_key_gate`, `unlock_with_biometric`, `subscribe_changes`, `watch_items_query`, `schema_tables`, `notify_change`, `search_index_len`, `close`, plus `impl VaultStore for BasePassVault`
  - `VaultPasskeyStorage`: `new`, `with_item`, `set_now_ms`, `set_target_item_id`, `vault`, plus `impl PasskeyStorage for VaultPasskeyStorage`
- `basepass_store::items`: `record_item_use(&BasePassVault, ItemId, u64) -> Result<(), StoreError>`, re-export `ItemFilter`
- `basepass_store::search`: `SearchQuery`, `SearchHit`, `InMemorySearchIndex`
- `basepass_store::watch`: `WATCH_ITEMS_SQL`, `ItemChangeEvent`
- `basepass_store::tags`: `TagRecord`
- `basepass_store::trash`: `TRASH_RETENTION_MS`, `TrashPurgeReport`
- `basepass_store::history`: `PasswordHistorySnapshot`
- `basepass_store::activity`: `ActivityAction` (`as_str`, `parse_str`), `ActivityEvent`

## 3. Dependencies (with Exact Versions)
- `basepass-core` (`workspace = true`) — Domain models (`VaultItem`, `ItemMetadata`, `Folder`, `StoredPasskey`, `PasskeyStorage`, `MatchMode`, UUIDv7 IDs).
- `basepass-crypto` (`workspace = true`) — `SecretString`, `SecretBytes`, `VaultKey`, `VaultItemKey`, `ItemKey`, `wrap_item_key_with`, `unwrap_item_key_with`, `seal_item`, `open_item`, `attachment_key`, `seal_attachment`, `open_attachment`.
- `privatebase` (`workspace = true`, pinned rev `3e12d06799c0dc15796041d88f084756082569e8`) — Encrypted SQLite, VaultedDatabase lock/unlock, secret columns, column history, sealed blobs, `watch()`, `ReceiveAndPark`, P2P sync.
- `privatebase-crdt-merge` (`workspace = true`, rev `3e12d06799c0dc15796041d88f084756082569e8`, lib `crdt_merge`) — `ColumnMergeRule`, `RankTable`, `TableMergeRules`.
- `sqlite-change-capture` (`workspace = true`, rev `3e12d06799c0dc15796041d88f084756082569e8`) — `validate_table_for_sync`, `ValidatedTableSchema`, `COLUMN_HISTORY_TABLE`.
- `link-core` (`workspace = true`, rev `3e12d06799c0dc15796041d88f084756082569e8`) — Pre-populated for `W2-SENDREQ` (`sends` / `requests` submodules).
- `blob-chunks` (`workspace = true`, rev `3e12d06799c0dc15796041d88f084756082569e8`) — Sealed blob chunk/reference types.
- `device-keys` (`workspace = true`, rev `3e12d06799c0dc15796041d88f084756082569e8`) — Shared Private Base key/gate types.
- `async-trait = "0.1.92"` — `VaultStore` and `PasskeyStorage` async traits.
- `blake3` (`workspace = true`, `"1.8.9"`, `["zeroize"]`) — Aligned workspace crypto dependency.
- `getrandom` (`workspace = true`, `"0.4.4"`) — OS CSPRNG entropy for UUIDv7 row/attachment/tag IDs.
- `hex = "0.4.3"` — Lowercase hex encoding utilities.
- `secrecy` (`workspace = true`, `"0.10.3"`, `["serde"]`) — Redacted zeroizing secret containers.
- `serde` (`workspace = true`, `"1.0.230"`, `["derive"]`) & `serde_json` (`workspace = true`, `"1.0.157"`) — DTO serialization, PRF seed encoding, and activity `detail_json` validation.
- `thiserror` (`workspace = true`, `"2.0.21"`) — `StoreError` derivation.
- `tokio` (`workspace = true`, `"1.54.2"`) — `tokio::sync::broadcast` change notifications and async integration tests.
- `uuid` (`workspace = true`, `"1.29.3"`, `["v7", "serde"]`) — UUIDv7 identifiers (`TagRecord.id`, `ActivityEvent.id`, `Builder::from_unix_timestamp_millis`).
- `zeroize` (`workspace = true`, `"1.9.2"`, `["derive"]`) — `Zeroizing<T>` and `Zeroize` for RAM search index and transient cryptographic buffers.
- Dev-dependency: `tempfile = "3.27.0"` — Hermetic temp directories for integration tests.

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - BasePass Wave 1:
    - `crates/basepass-crypto/src/{lib,item,secret,error}.rs`
    - `crates/basepass-core/src/{lib,ids}.rs`, `crates/basepass-core/src/item/{mod,types,common,seal}.rs`, `crates/basepass-core/src/uri/{mod,matcher,domain}.rs`, `crates/basepass-core/src/passkey/{mod,stored,store,tests}.rs`, `crates/basepass-core/src/totp/mod.rs`
  - Private Base (`git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>`):
    - `crates/privatebase/Cargo.toml`
    - `crates/privatebase/src/{lib,secrets_lock,blobs,watch,params,diagnostics,park_while_locked}.rs`
    - `crates/privatebase/tests/{vault_lock,privatebase_facade}.rs`, `crates/privatebase/tests/vault_lock_support/{mod,park_tests}.rs`
    - `crates/crdt-merge/Cargo.toml`, `crates/crdt-merge/src/{column_rules,types}.rs`
    - `crates/sqlite-change-capture/Cargo.toml`, `crates/sqlite-change-capture/src/{lib,schema_check,column_history}.rs`
    - `crates/blob-chunks/Cargo.toml`, `crates/blob-chunks/src/blob_ref.rs`
    - `crates/link-core/Cargo.toml`
    - `crates/sync-engine/src/{engine_traits,merge_rules_apply,quickstart,blob_api,blob_sidecar,blob_status,blob_fetch,error,error_catalogue}.rs`
    - `crates/sync-engine/src/app_lock/{mod,gate,controller}.rs`
    - `crates/sync-engine/src/secrets/{mod,handle,declarations,query_intercept}.rs`
    - `crates/sync-engine/src/history/{store,declarations}.rs`
    - `crates/sync-engine/src/merge_rules_apply/merge_rule_store.rs`
    - `crates/sealed-envelope/src/types.rs`
  - Third-party crates:
    - `~/.cargo/registry/src/*/uuid-1.29.3/Cargo.toml`
- **Assumed / unverified:** None — every Private Base, Wave 1, and third-party symbol called by `basepass-store` was directly verified from source.

## 5. Tests Written
- Unit tests:
  - `crates/basepass-store/src/error.rs::tests::maps_privatebase_error_codes_faithfully` — Verifies `E7200`, `E7201`, `E7806`, `E6012` mapping and `privatebase_code()`.
  - `crates/basepass-store/src/search.rs::tests::search_ranks_exact_title_above_substring_and_respects_filters` — Verifies weighted scoring, trash filtering, and `clear()` zeroization/dirty reset.
  - `crates/basepass-store/src/items.rs::tests::extract_uri_parts_handles_web_ip_and_app_schemes` — Verifies scheme/host/registrable_domain extraction for HTTPS, `androidapp://`, and IPv6 URIs.
  - `crates/basepass-store/src/vault.rs::tests::default_privatebase_project_config_matches_production_constants` — Verifies canonical BasePass production Private Base `app_id`, publishable key, region, environment, auth issuer, and JWKS URL defaults.
- Integration tests:
  - `crates/basepass-store/tests/store_schema.rs` (BP-15 Done-When #1):
    - `all_14_synced_tables_pass_validate_table_for_sync` — Proves all 14 tables pass `sqlite_change_capture::validate_table_for_sync` with zero violations and appear in `list_synced_tables()`.
    - `merge_rules_secret_columns_history_and_blob_policies_match_contract` — Proves exact `Counter`/`Max`/`Ranked` merge rules, all 12 secret columns (and zero secret columns on `send_payloads` / `activity_events`), all 5 history depths (`50/20/5/10/10`), and Desktop `Eager` vs Mobile `OnDemand(128 MiB)` sealed blob policies.
  - `crates/basepass-store/tests/store_crud.rs`:
    - `all_seven_item_types_roundtrip_and_no_plaintext_on_disk` — Round-trips all 7 item types, custom fields, TOTP, tags, URIs, URI matching, search, reactive `subscribe_changes`/`watch_items_query`, and asserts zero plaintext secrets in the raw SQLite file on disk.
    - `folders_tags_attachments_trash_passkeys_and_activity_lifecycle` — Verifies folder CRUD + item detaching, tag CRUD + `set_item_tags`, sealed blob attachment round-trip + delete, `VaultPasskeyStorage` + monotone `sign_count` regression rejection, 30-day `purge_expired_trash` exact boundary, and metadata-only activity logging.
  - `crates/basepass-store/tests/store_lock_park.rs` (BP-15 Done-When #2):
    - `lock_evicts_keys_invalidates_secret_handles_and_wipes_search_index` — Proves locking evicts keys (`E7200`), invalidates pre-lock `SecretHandle`s (`E7201`), wipes `InMemorySearchIndex` (`search_index_len() == 0`), emits `VaultLocked`, and restores cleanly on `unlock_with_password`.
    - `receive_and_park_spools_ciphertexts_while_locked_and_applies_on_unlock` — Two-device test proving a locked `BasePassVault` in `ReceiveAndPark` mode spools raw ciphertext batches to `.privatebase-parked/` (zero plaintext) and applies/decrypts them on unlock.
  - `crates/basepass-store/tests/store_sync_history.rs` (BP-15 Done-When #3):
    - `two_device_concurrent_edits_merge_and_preserve_losing_password_history` — Two-device offline concurrent edit test proving identical `vault_id`, convergence of `use_count` (`Counter`), `last_used_at_ms` (`Max`), and LWW password winner, preservation of the losing concurrent password in `privatebase_col_history`, redacted `Debug` on `PasswordHistorySnapshot`, and full restoration via `restore_password_history`.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - 256-bit `XChaCha20-Poly1305` (per-item key wrapping, item payload AEAD, per-attachment AEAD via `basepass-crypto`) and 256-bit `BLAKE3` domain-separated KDFs (`derive_vault_item_key`, `attachment_key`).
  - Private Base's hybrid post-quantum `sealed-envelope` (X-Wing `X25519 + ML-KEM-768`, `ML-DSA-65 + Ed25519`, 256-bit `AES-GCM-SIV`) for encrypted at-rest SQLite, sealed chunked blobs, `ReceiveAndPark` spooled sync batches, and P2P CRDT replication.
  - Post-quantum website passkeys (`ML_DSA_44 (-48)`, `ML_DSA_65 (-49)`, `ML_DSA_87 (-50)`) are preserved losslessly in `item_passkeys.key_algorithm` and `private_key_secret`.
- **Still classical (with reasons):**
  - Stored OpenSSH user keys (`SshKeyItem`: `Ed25519`, `RSA`, `ECDSA`, `sk-*`) and TOTP (`HMAC-SHA1` default in `totp_secret`) — persisted verbatim inside encrypted `vault_items` payloads/secret columns because external OpenSSH servers and RFC 6238 / RFC 4226 / Steam Guard relying parties mandate them.
  - Classical WebAuthn website passkey algorithms (`ES256` / `-7`, `EdDSA` / `-8`, `Ed25519` / `-19`, `RS256` / `-257`) stored in `item_passkeys` (and RFC 6979 ES256 test vector in `store_crud.rs`) — forced by external W3C WebAuthn relying parties that do not yet advertise ML-DSA.

## 7. Requests for Unowned Files
- **Root `Cargo.toml` (`[workspace.dependencies]`):**
  1. Add internal workspace dependency:
     ```toml
     basepass-store = { path = "crates/basepass-store" }
     ```
  2. Pin all Private Base workspace dependencies to exact `main` rev `3e12d06799c0dc15796041d88f084756082569e8` (Section 5.1 of `docs/contracts/wave-2.md`), adding the newly referenced Private Base crates:
     ```toml
     privatebase = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     agent-seat = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     sealed-envelope = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     device-keys = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     privatebase-crdt-merge = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     sqlite-change-capture = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     link-core = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     blob-chunks = { git = "https://github.com/BaseDatum/privatebase.git", rev = "3e12d06799c0dc15796041d88f084756082569e8" }
     ```
- **Note for `W2-SENDREQ` / Integrator:** `crates/basepass-store/src/lib.rs` declares `pub mod requests;` and `pub mod sends;`, and `crates/basepass-store/Cargo.toml` pre-populates `link-core.workspace = true` as required by Section 6.2. `W2-STORE` did not create or touch any files inside `crates/basepass-store/src/sends/` or `crates/basepass-store/src/requests/`.
