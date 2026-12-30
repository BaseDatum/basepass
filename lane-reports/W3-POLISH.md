<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 3 Lane Report: `W3-POLISH` (Seam W3-S7)

Status: **Complete (no-compile writer lane; ready for Integrator Gate)**
Base commit: `fa258d7` (`main`)
Upstream Private Base target: `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`

---

## 1. Summary & Owned Files Written

Completed all 5 deliverables in Frozen Seam **W3-S7** across `basepass-store`, `basepass-platform`, `basepass-ffi`, `basepass-import`, and `basepass-native-host` without modifying root `Cargo.toml`, `Cargo.lock`, or any unowned file:

### Created
- `crates/basepass-store/src/util.rs` — Canonical `pub(crate)` helpers (`new_uuid_v7`, `u64_to_i64`, `i64_to_u64`, `u64_to_i64_clamped`, `system_now_ms`, `local_device_id_string`) plus unit tests.
- `crates/basepass-import/src/zip_guard.rs` — Consolidated hardened in-memory ZIP reader (`SafeZipContents`, `ZipLimits`, `MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_BYTES = 256 MiB`) combining symlink skip (`entry.is_symlink()`), path-traversal rejection (`enclosed_name()`), streaming `Read::take(max + 1)` decompression cap, zeroize-on-error, and archive-order preservation (`into_ordered_entries`).
- `crates/basepass-import/src/util.rs` — Consolidated importer helpers (`strip_utf8_bom`, `derive_item_id`, `parse_totp`, `sanitize_totp_label`, `decode_base64_flexible`, `infer_mime_type`, `parse_ssh_key_type`, `parse_openssh_public_key_meta`, `parse_card_expiry`, `parse_iso8601_ms`) plus unit tests.
- `lane-reports/W3-POLISH.md` — This report.

### Modified
- `crates/basepass-store/src/lib.rs` — Declared `pub mod shared;` and `pub(crate) mod util;`; re-exported all 11 Seam W3-S1 root symbols (`SharedVaultManager`, `VaultRole`, `VaultGroup`, `VaultGroupLockReport`, `SharedVaultSummary`, `SharedMemberInfo`, `EvictionRotationReport`, `TenantAnchorOptions`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`).
- `crates/basepass-store/src/vault.rs` — Migrated internal UUIDv7, SQL integer conversion, and wall-clock helpers to `crate::util` while keeping `pub(crate) use crate::util::{i64_to_u64, new_uuid_v7, u64_to_i64};` so unowned sibling modules (`activity`, `attachments`, `folders`, `items`, `tags`, `trash`) require zero edits.
- `crates/basepass-store/src/sends/backend.rs` — Finalized `PrivateBaseVdShareLinkBackend` against SQ-321 (`privatebase@e8e67b90`): removed all `PENDING(SQ-321)` comments and references to `offline_shares_entitled`, enforced `LinkStoreConfig::VirtualDevice` when `options.reach == LinkReach::Auto` and the store is still `LinkStoreConfig::Auto`, promoted `map_vd_link_error` to `pub`, and verified `E6012 -> StoreError::SendPlanRequired` and `E7817 -> StoreError::Link { code: 7817, .. }`.
- `crates/basepass-store/src/sends/mod.rs` — Removed `PENDING(SQ-321)` / `offline_shares_entitled` docs, re-exported `map_vd_link_error`, migrated to `crate::util::{local_device_id_string, new_uuid_v7, u64_to_i64_clamped}` and `self.vault.ensure_unlocked()?`, and deleted duplicated helpers (`generate_uuid_v7`, `to_sql_i64`, `local_device_id_string`).
- `crates/basepass-store/src/requests/mod.rs` — Migrated to `crate::util::{local_device_id_string, new_uuid_v7, u64_to_i64_clamped}` and `self.vault.ensure_unlocked()?` (replacing 7 inline `is_locked()` checks).
- `crates/basepass-store/tests/sendreq_sends.rs` — Added direct SQ-321 test `concrete_privatebase_vd_backend_maps_sq321_e6012_and_e7817_cleanly` exercising `map_vd_link_error`, `PrivateBaseVdShareLinkBackend::new(vault.privatebase())`, and default `SendService::new(&vault)` against real `privatebase@e8e67b90`.
- `crates/basepass-platform/src/keychain/mod.rs` — Kept `current_apple_keychain_sharing()` calling the unchanged Rust symbol `privatebase::apple_keychain_sharing()` and updated doc comment referencing Private Base commit `9b335402` FFI parity.
- `crates/basepass-ffi/src/keychain.rs` — Added `FfiAppleKeychainSharing` (`#[derive(uniffi::Record)]`), `From<KeychainSharingRole>` / `From<AppleKeychainSharing>` conversions, `#[uniffi::export] pub fn current_apple_keychain_sharing() -> Option<FfiAppleKeychainSharing>`, and unit tests.
- `crates/basepass-ffi/src/lib.rs` — Re-exported `FfiAppleKeychainSharing` and `current_apple_keychain_sharing`.
- `crates/basepass-ffi/tests/ffi_facade.rs` — Imported and tested `current_apple_keychain_sharing()` and `FfiAppleKeychainSharing` alongside `configure_apple_keychain_sharing`.
- `crates/basepass-import/src/lib.rs` — Declared `pub(crate) mod util;` and `pub(crate) mod zip_guard;`.
- `crates/basepass-import/src/bitwarden/{mod.rs,json.rs,csv.rs,zip.rs}` — Migrated to `crate::util::*` and `crate::zip_guard::*`; removed `bitwarden::time` module declaration and `parse_totp_field` re-export.
- `crates/basepass-import/src/csv_generic/mod.rs` — Migrated to `crate::util::{parse_totp, strip_utf8_bom}`.
- `crates/basepass-import/src/keepass/mod.rs` — Migrated to `crate::util::{derive_item_id, infer_mime_type, parse_totp, sanitize_totp_label}`.
- `crates/basepass-import/src/onepassword/mod.rs` — Removed `mod zip_guard`, migrated to `crate::zip_guard::SafeZipContents` and `crate::util::*`.
- `crates/basepass-import/src/proton/mod.rs` — Migrated from `crate::onepassword::zip_guard` to `crate::zip_guard::SafeZipContents` and `crate::util::*`.
- `crates/basepass-import/src/dashlane/mod.rs` — Migrated to `crate::util::{derive_item_id, parse_totp, strip_utf8_bom}`.
- `crates/basepass-import/src/browser_csv/mod.rs` — Migrated to `crate::util::{derive_item_id, parse_totp, strip_utf8_bom}`.
- `crates/basepass-import/src/cxf/mod.rs` — Migrated to `crate::util::{decode_base64_flexible, derive_item_id, parse_card_expiry, strip_utf8_bom}`.
- `crates/basepass-native-host/src/manifest.rs` — Added `#[cfg(windows)] pub fn unregister_windows_hkcu_key(browser: BrowserTarget) -> io::Result<()>`, wired it into `uninstall_manifests` on `#[cfg(windows)]` when `override_root.is_none()`, added cross-platform `pub fn render_windows_uninstall_reg_script(targets: &[BrowserTarget]) -> String`, and added unit tests.
- `crates/basepass-native-host/src/bridge.rs` — Added cross-platform `pub(crate) fn format_windows_acl_principal(domain: Option<&str>, username: Option<&str>) -> Option<String>`, updated `#[cfg(windows)] fn apply_windows_user_only_acl(path: &Path) -> io::Result<()>` to use `USERDOMAIN` + `USERNAME` and propagate `icacls.exe` failures via `?` in `write_owner_only_temp_file` and `save_pairing_credentials`, and added cross-platform unit tests.
- `crates/basepass-native-host/tests/native_host_integration.rs` — Extended `desktop_installer_manifest_lifecycle_and_windows_reg_script` to assert `render_windows_uninstall_reg_script(BrowserTarget::ALL)` emits `[-HKEY_CURRENT_USER\<key>]` for all 5 browsers.

### Deleted
- `crates/basepass-import/src/onepassword/zip_guard.rs` (consolidated into `crates/basepass-import/src/zip_guard.rs`).
- `crates/basepass-import/src/bitwarden/time.rs` (consolidated into `crates/basepass-import/src/util.rs` with all unit tests preserved verbatim).

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen signatures and literals in Section 6 (**Seam W3-S7** and **Seam W3-S1** root re-exports) match verbatim:

- **`basepass-store`:**
  - `pub mod shared;` declared and root-re-exports: `SharedVaultManager`, `VaultRole`, `VaultGroup`, `VaultGroupLockReport`, `SharedVaultSummary`, `SharedMemberInfo`, `EvictionRotationReport`, `TenantAnchorOptions`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`.
  - `pub(crate) mod util;` exposing `new_uuid_v7`, `u64_to_i64`, `i64_to_u64`, `u64_to_i64_clamped`, `system_now_ms`, `local_device_id_string`.
  - `PrivateBaseVdShareLinkBackend` (SQ-321) + `pub fn map_vd_link_error(err: privatebase::Error) -> StoreError` (zero `PENDING(SQ-321)` comments, zero `offline_shares_entitled` references).
- **`basepass-platform`:**
  - `pub fn current_apple_keychain_sharing() -> Option<AppleKeychainSharing>` (calls `privatebase::apple_keychain_sharing()`).
- **`basepass-ffi`:**
  - `#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)] pub struct FfiAppleKeychainSharing { pub access_group: String, pub role: FfiKeychainSharingRole }`
  - `#[uniffi::export] pub fn current_apple_keychain_sharing() -> Option<FfiAppleKeychainSharing>`
  - Both re-exported at `basepass_ffi` crate root.
- **`basepass-import`:**
  - All existing public importer/exporter signatures unchanged.
  - `pub(crate) mod zip_guard` (`SafeZipContents`, `ZipLimits`, `MAX_ZIP_ENTRIES = 10_000`, `MAX_ZIP_ENTRY_BYTES = 64 MiB`, `MAX_ZIP_TOTAL_BYTES = 256 MiB`).
  - `pub(crate) mod util` (`strip_utf8_bom`, `derive_item_id`, `parse_totp`, `sanitize_totp_label`, `decode_base64_flexible`, `infer_mime_type`, `parse_ssh_key_type`, `parse_openssh_public_key_meta`, `parse_card_expiry`, `parse_iso8601_ms`).
- **`basepass-native-host`:**
  - `#[cfg(windows)] pub fn manifest::unregister_windows_hkcu_key(browser: BrowserTarget) -> io::Result<()>`
  - `pub fn manifest::render_windows_uninstall_reg_script(targets: &[BrowserTarget]) -> String`
  - `pub(crate) fn bridge::format_windows_acl_principal(domain: Option<&str>, username: Option<&str>) -> Option<String>`

---

## 3. Dependency Asks (for Integrator)

### No new crate dependencies added by `W3-POLISH`
All `W3-POLISH` edits use only existing workspace dependencies.

### Root `Cargo.toml`
- Re-pin all Private Base crates to `rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0"` (or newer Counter-merge fix SHA if supplied by the owner's desk) per Section 4.

### `crates/basepass-store/Cargo.toml` Audit (Unused Direct Dependencies)
Audited all direct dependencies in `crates/basepass-store/Cargo.toml` against existing `basepass-store/src` and `tests` (pre-`W3-SHARE` merge):

| Dependency | Direct references in existing `basepass-store` (`src` + `tests`) | Integrator action |
|---|---|---|
| `blob-chunks` | **0** direct references | Candidate for removal (confirm `W3-SHARE` does not import it directly). |
| `device-keys` | **0** direct references | Candidate for removal (confirm `W3-SHARE` does not import it directly). |
| `privatebase-crdt-merge` | **0** direct references (`ColumnMergeRule` comes via `privatebase::*`) | Candidate for removal (confirm `W3-SHARE` does not import it directly). |
| `blake3` | **0** direct references | Candidate for removal (confirm `W3-SHARE` does not import it directly). |
| `secrecy` | **0** direct references (`SecretString`/`SecretBytes` come via `basepass_crypto::secret`) | Candidate for removal (confirm `W3-SHARE` does not import it directly). |
| `hex = "0.4.3"` | Used in `vault.rs::app_id_bytes` and `sendreq_{sends,requests}.rs` | **Keep** (also used by `W3-SHARE`). |
| `sqlite-change-capture` | Used in `schema.rs` | **Keep**. |
| `link-core` | Used in `requests/mod.rs` and `sendreq_{sends,requests}.rs` | **Keep**. |
| `evidence-verify` | Required by `W3-SHARE` (Section 7) | Add `evidence-verify.workspace = true` per `W3-SHARE` report. |

---

## 4. Glue / Cross-File Requests (for Integrator)

- **Zero extra Rust glue needed for `W3-POLISH`:**
  - `crates/basepass-store/src/lib.rs` already declares `pub mod shared;` and re-exports all 11 Seam W3-S1 root items.
  - `crates/basepass-store/src/vault.rs` re-exports `pub(crate) use crate::util::{i64_to_u64, new_uuid_v7, u64_to_i64};` so unowned sibling modules in `basepass-store` compile cleanly without edits.
- **Manifest work for Integrator:**
  - Re-pin `privatebase` workspace entries in root `Cargo.toml` to `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`.
  - Apply optional unused-dep removals in `crates/basepass-store/Cargo.toml` listed in Section 3 after confirming none are imported by `W3-SHARE`.

---

## 5. Crate APIs Verified vs Assumed

Every upstream `privatebase@e8e67b90` API used by `W3-POLISH` was verified directly from source at `/Users/sky/Develop/BaseDatum/privatebase` via `git show e8e67b90:<path>`:

| Symbol / Behavior | Verified Source (`privatebase@e8e67b90`) | Status |
|---|---|---|
| `VdLinkStore` mapping `PaymentRequired` / `StorageExpiredAndDeleted` -> `SyncEngineError::ShareOfflineEntitlementRequired` (`E6012`), other VD refusals -> `SyncEngineError::LinkStoreFailed` (`E7817`) | `crates/sync-engine/src/links/store_vd.rs:34-47` | Verified |
| `resolve_link_store` handling `LinkStoreConfig::VirtualDevice` (no `offline_shares_entitled`; returns `LinkStoreFailed("no virtual device is configured")` when `vd_sync` is `None`) vs `LinkStoreConfig::Auto` | `crates/sync-engine/src/links/publisher.rs:284-349` | Verified |
| `LinkConfig::default().store == LinkStoreConfig::Auto` | `crates/sync-engine/src/links/types.rs:471-484` | Verified |
| `PrivateBase::{share_link_with, open_link_with, revoke_link_with, link_config, set_link_config}` | `crates/privatebase/src/share_links.rs:45-105` and `crates/sync-engine/src/links/facade.rs:70-85` | Verified |
| `SyncEngineError::ShareOfflineEntitlementRequired(String)` (`6012`) and `SyncEngineError::LinkStoreFailed(String)` (`7817`) + `privatebase::error_codes::{SHARE_OFFLINE_ENTITLEMENT_REQUIRED, LINK_STORE_FAILED}` | `crates/sync-engine/src/error.rs:308,525`, `crates/sync-engine/src/error_catalogue.rs:130,264`, `crates/privatebase/src/lib.rs:99-103` | Verified |
| `privatebase::apple_keychain_sharing` (Rust symbol unchanged) vs `ffi-bindings` UniFFI export `current_apple_keychain_sharing()` (`9b335402`) and `AppleKeychainSharing { access_group: KeychainAccessGroup, role: KeychainSharingRole }` | `crates/encrypted-sqlite/src/keychain_sharing.rs:75-126`, `crates/ffi-bindings/src/keychain_sharing.rs:29-68`, `crates/privatebase/src/lib.rs:185-191` | Verified |
| `zip::write::SimpleFileOptions::unix_permissions` & `zip::read::ZipFile::is_symlink` | Already used in workspace `basepass-import` (`zip 9.x`) | Verified in repo (`bitwarden/zip.rs:100`) |

---

## 6. Tests Written

| Crate & File | Test Name | Invariants Asserted |
|---|---|---|
| `basepass-store` (`src/util.rs`) | `uuid_v7_preserves_version_and_variant_bits` | `new_uuid_v7` produces distinct RFC 9562 v7 UUIDs. |
| `basepass-store` (`src/util.rs`) | `checked_and_clamped_sql_integer_conversions_behave_as_specified` | `u64_to_i64` rejects `> i64::MAX`, `i64_to_u64` rejects negative values, `u64_to_i64_clamped` clamps `u64::MAX -> i64::MAX`, `system_now_ms() > 0`. |
| `basepass-store` (`tests/sendreq_sends.rs`) | `concrete_privatebase_vd_backend_maps_sq321_e6012_and_e7817_cleanly` | `map_vd_link_error(ShareOfflineEntitlementRequired)` -> `StoreError::SendPlanRequired (6012)`; `map_vd_link_error(LinkStoreFailed)` -> `StoreError::Link (7817)`; concrete `PrivateBaseVdShareLinkBackend::new(vault.privatebase())` forces `LinkStoreConfig::VirtualDevice` and returns `E7817` with no VD attached; default `SendService::new(&vault)` returns `E7817` and hard-deletes ephemeral `send_payloads`. |
| `basepass-ffi` (`src/keychain.rs`) | `non_apple_targets_reject_apple_keychain_sharing` (extended) | Confirms `current_apple_keychain_sharing() == None` on non-Apple targets after rejection. |
| `basepass-ffi` (`src/keychain.rs`) | `apple_keychain_sharing_record_converts_both_roles` | Verifies `FfiAppleKeychainSharing::from(AppleKeychainSharing::{owner,reader})` maps `access_group` and `FfiKeychainSharingRole` accurately. |
| `basepass-ffi` (`tests/ffi_facade.rs`) | `passkey_make_credential_and_get_assertion_over_vault_handle` (extended) | Imports and verifies `current_apple_keychain_sharing()` returns `None` (`Option<FfiAppleKeychainSharing>`) alongside `configure_apple_keychain_sharing` validation. |
| `basepass-import` (`src/zip_guard.rs`) | `enforces_entry_count_entry_size_and_total_size_limits` | Enforces `max_entries`, `max_entry_bytes`, and `max_total_bytes` via `ZipLimits`. |
| `basepass-import` (`src/zip_guard.rs`) | `rejects_path_traversal_and_skips_symlinks_while_preserving_order` | Rejects `../` path traversal, skips Unix symlink (`0o120777`) entries, and preserves ZIP entry order in `into_ordered_entries()`. |
| `basepass-import` (`src/util.rs`) | `strip_utf8_bom_strips_only_bom_prefix` | Strips `EF BB BF` prefix only. |
| `basepass-import` (`src/util.rs`) | `derive_item_id_is_deterministic_and_distinct_per_input` | Verifies BLAKE3 domain-separated deterministic UUIDv7 derivation. |
| `basepass-import` (`src/util.rs`) | `parse_totp_handles_otpauth_steam_and_raw_base32` | Mixed-case `OTPAUTH://`, `steam://`, and raw Base32 with `:` label sanitization. |
| `basepass-import` (`src/util.rs`) | `decode_base64_flexible_handles_standard_and_urlsafe_variants` | Handles standard, unpadded, URL-safe, and rejects empty/whitespace. |
| `basepass-import` (`src/util.rs`) | `infer_mime_type_and_ssh_key_parsers_cover_canonical_formats` | MIME mapping (`.txt`, `.csv`, `.pem`, `.pub`, missing ext) and OpenSSH key type + comment extraction. |
| `basepass-import` (`src/util.rs`) | `parse_card_expiry_handles_yyyymm_mm_yy_and_iso_formats` | Parses `YYYYMM`, `YYYY-MM`, `MM/YY`, `MM/YYYY`, rejects malformed strings. |
| `basepass-import` (`src/util.rs`) | `parses_unix_epoch_and_bitwarden_timestamps` / `rejects_invalid_dates_and_pre_epoch` | Preserved ISO-8601 / RFC 3339 parser unit tests (leap years, sub-ms ticks, offsets, pre-epoch rejection). |
| `basepass-native-host` (`src/manifest.rs`) | `render_windows_uninstall_reg_script_emits_hkcu_key_deletions` | Emits `Windows Registry Editor Version 5.00` + `[-HKEY_CURRENT_USER\<key>]` for all 5 `BrowserTarget::ALL`. |
| `basepass-native-host` (`tests/native_host_integration.rs`) | `desktop_installer_manifest_lifecycle_and_windows_reg_script` (extended) | Verifies `render_windows_uninstall_reg_script(BrowserTarget::ALL)` end-to-end. |
| `basepass-native-host` (`src/bridge.rs`) | `format_windows_acl_principal_handles_domain_whitespace_and_missing_user` | Cross-platform unit test for `USERDOMAIN\USERNAME`, trimmed whitespace, empty/absent domain, and missing/blank username rejection. |

---

## 7. Post-Quantum

### PQ / Quantum-Safe Primitives Used & Preserved
- **X-Wing (`X25519 + ML-KEM-768`):** Preserved in `basepass-store::requests` (ephemeral `pk_req` / `sk_req` Request Link sealing), `basepass-native-host::bridge` (`KEM_ALG_XWING_V1 = 0x01` local IPC pairing), and `basepass-store::shared` re-exports (`W3-S1`).
- **ML-DSA-65 + Ed25519 (RFC 10073 hybrid signatures):** Preserved in `basepass-store::sends` (`link-core` Send manifests) and `basepass-store::requests` (`CollectManifestV1` signatures).
- **FIPS 204 ML-DSA-65 / ML-DSA-44 passkeys:** Preserved in `basepass-ffi` (`tests/ffi_facade.rs` asserts `-49` ML-DSA-65 passkey registration & assertion).
- **Symmetric / Hashing / KDF:** 256-bit `XChaCha20-Poly1305` (per-item AEAD & IPC sessions), 256-bit `AES-GCM-SIV` (inside Private Base), 256-bit `BLAKE3` (`basepass_crypto::keyed_domain_digest` in `basepass-import/src/util.rs::derive_item_id`), and `Argon2id` (Send/Request link password stretching & vault unlock).
- No new cryptographic crates or custom cryptography were added.

### Still Classical (Approved External Standard / Hardware / Upstream Exceptions per §3)
| Primitive / Algorithm | Location Touched | Reason (External Standard / Hardware / Upstream) |
|---|---|---|
| `HMAC-SHA1` (RFC 6238 / RFC 4226 / Steam Guard TOTP) | `crates/basepass-import/src/util.rs::parse_totp` | External TOTP / `otpauth://` / Steam Guard interoperability standard. |
| OpenSSH key algorithms (`Ed25519`, `RSA`, `ECDSA-P256/384/521`, `sk-*`) | `crates/basepass-import/src/util.rs::{parse_ssh_key_type, parse_openssh_public_key_meta}` | External OpenSSH public-key format interoperability. |
| Bitwarden `EncString` (`AES-256-CBC` + `HMAC-SHA256`, `PBKDF2-SHA256`), KeePass KDB/KDBX (`keepass`), Proton OpenPGP detection | `crates/basepass-import/src/{bitwarden,keepass,proton}/*` | External third-party vault export format compatibility (inbound import / KDBX4 export only). |
| Classical WebAuthn passkeys (`ES256`/`EdDSA`/`RS256` fallback) | `crates/basepass-import/src/{bitwarden/json.rs,cxf/mod.rs,proton/mod.rs}`, `crates/basepass-ffi` | External Relying Party and FIDO CXF interoperability; PQ `ML-DSA-65 (-49)` remains default when supported. |
| Upstream `privatebase` `link-core` Ed25519 submit-auth key | `crates/basepass-store/src/requests/mod.rs` | Upstream Private Base `link-core` wire protocol (payload confidentiality remains X-Wing HPKE; manifests remain ML-DSA-65 + Ed25519). |

---

## 8. Open Questions / Risks & Contract Gaps

### Contract Gaps
1. **Minor helper-name mismatch in Seam W3-S7 item 5 (`bridge.rs`):** Section 6 (line 991) refers to propagating `apply_windows_user_only_acl(...)?` in `write_file_atomic_0600`. In `crates/basepass-native-host/src/bridge.rs`, the atomic 0600 write helper is named `write_owner_only_temp_file` (called by `save_pairing_credentials`, which also calls `apply_windows_user_only_acl(path)` after `fs::rename`). `apply_windows_user_only_acl` now returns `io::Result<()>` and is propagated with `?` at both call sites (converting into `BridgeError::Io` via `#[from]`).

### Risks / Integrator Verification Notes
1. **Coordination with `W3-SHARE`:** `crates/basepass-store/src/lib.rs` re-exports the 11 frozen Seam W3-S1 symbols from `pub mod shared;`. Integrator will verify exact name match once `W3-SHARE` lands `crates/basepass-store/src/shared/**`.
2. **Windows-only paths (`unregister_windows_hkcu_key`, `apply_windows_user_only_acl`):** Guarded with `#[cfg(windows)]`; pure formatting/rendering helpers (`format_windows_acl_principal`, `render_windows_uninstall_reg_script`) are compiled and unit-tested on all OSes. Recommend checking Windows compilation (`--target x86_64-pc-windows-gnu` or CI Windows runner) when available.
3. **`zip` crate symlink test (`zip_guard.rs`):** `rejects_path_traversal_and_skips_symlinks_while_preserving_order` uses `SimpleFileOptions::default().unix_permissions(0o120_777)` to construct a POSIX symlink entry in RAM without touching the host filesystem; integrator should confirm `entry.is_symlink()` returns `true` on `zip 9.10.1` across macOS/Linux/Windows.
