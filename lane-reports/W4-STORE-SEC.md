<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 4 Lane Report — `W4-STORE-SEC` (T39 Travel Mode & T40 Post-Quantum Emergency Access)

- **Lane:** `W4-STORE-SEC`
- **Tasks:** **T39** (Travel Mode selective local purge & Private Base re-sync) and **T40** (Post-Quantum Emergency Access with independent per-guardian X-Wing grants, waiting periods, and ML-DSA-65 + Ed25519 signed transitions)
- **Contract:** `docs/contracts/wave-4.md` (Seam `W4-S4`, Sections 2–5, 6.4, 10, 12)
- **Mode:** NO-COMPILE writer lane (zero `cargo`/`rustc`/test runs; zero mutating `git` commands; every API verified directly against workspace source, `/Users/sky/Develop/BaseDatum/privatebase` at `7cb9c50d`, and `~/.cargo/registry/src`)

---

## 1. Summary & Owned Files Written

All files written fall strictly within `W4-STORE-SEC`'s exclusive Section 5 ownership. `crates/basepass-store/src/schema.rs` (`SYNCED_TABLES`, 14 core tables) and `crates/basepass-store/tests/store_schema.rs` were **not** modified.

### Modified
- `crates/basepass-store/src/activity.rs` — Added the 5 metadata-only Wave 4 `ActivityAction` variants (`TravelModeEnabled`, `TravelModeDisabled`, `EmergencyAccessRequested`, `EmergencyAccessResolved`, `EmergencyAccessCompleted`) with exact `snake_case` `as_str` and `parse_str` mappings, preserving all 9 existing variants verbatim.
- `crates/basepass-store/src/lib.rs` — Exposed `pub mod travel;` and `pub mod emergency;` and re-exported all frozen `W4-S4` symbols at `basepass_store` crate root (`#![forbid(unsafe_code)]` preserved).

### Created
- `crates/basepass-store/src/travel/mod.rs` — `TravelModeManager<'a>` and Travel Mode module exports.
- `crates/basepass-store/src/travel/policy.rs` — CRDT-compliant `travel_mode_policies` table DDL, idempotent `ensure_schema`, `validate_travel_mode_table`, `VaultTravelPolicy` CRUD (`UPDATE`/`INSERT`, never `INSERT OR REPLACE`), and Section 12 Ruling #5 defaults (`personal.db` defaults to `safe_for_travel = true`; secondary/shared vaults default to `safe_for_travel = false`).
- `crates/basepass-store/src/travel/purge.rs` — Zero-tombstone local vault file/sidecar/blob purge (`close().await` followed by direct filesystem removal of `.db`, `-wal`, `-shm`, `-journal`, `.privatebase-lock`, `.privatebase-park-cred`, `.privatebase-recovery`, `.privatebase-kit-pending`, `.privatebase-account.json`, `.privatebase-adopt.json`, `.privatebase-auth`, `.privatebase-auth-seen`, `.privatebase-parked/`, `.blobs/`, and any `<db>.privatebase-*` sidecars without issuing SQL `DELETE`), atomic owner-only (`0o600` inside `0o700` on Unix, symlink-rejecting) secret-free `TravelModeState` JSON persistence, last-safe-vault protection, `disable_travel_mode` re-sync restoration, and post-quantum ML-DSA-65 + Ed25519 `SignedTravelAuditManifest`.
- `crates/basepass-store/src/emergency/mod.rs` — `EmergencyAccessManager<'a>` and Emergency Access module exports.
- `crates/basepass-store/src/emergency/schema.rs` — CRDT-compliant `emergency_access_grants` DDL, non-unique status index, `ColumnMergeRule::Ranked` status ordering (`invited < confirmed < recovery_requested < approved < completed < rejected < revoked`), `ColumnMergeRule::Max` timestamps, `sealed_envelope_secret` Private Base secret-column declaration, idempotent `ensure_schema`, and `validate_emergency_access_table`.
- `crates/basepass-store/src/emergency/crypto.rs` — Independent per-guardian HPKE X-Wing (`0x01`) envelope sealing/opening with domain-separated AAD and RFC 10073 strict AND-gate ML-DSA-65 + Ed25519 manifest & transition signatures (`sign_emergency_transition`, `verify_emergency_transition`, `open_emergency_envelope`), redacted `Debug` + `ZeroizeOnDrop` `EmergencyRecoverySecret`, and zeroized intermediate serialization buffers.
- `crates/basepass-store/src/emergency/grant.rs` — Guardian invite (`1h..=30d` wait-period bounds), confirm-and-seal, optional guardian signing-key pinning, signed recovery request verification (rejecting impersonation, wrong action, backdating, tampered signatures), owner rejection/revocation (wiping `sealed_envelope_secret`), owner early approval, deterministic wait-period evaluation, envelope release (transitioning to `Completed` and refusing early/`Rejected`/`Revoked` release), and metadata-only `activity_events` logging.
- `crates/basepass-store/tests/travel_mode.rs` — Integration tests for T39 (CRDT validation, selective purge + sidecar/blob cleanup + secret-free `0o600` manifest, last-safe-vault guard, real 2-device P2P zero-tombstone purge & re-sync, PQ audit manifest tamper resistance).
- `crates/basepass-store/tests/emergency_access.rs` — Integration tests for T40 (CRDT validation + `Ranked` merge rule + secret column, wait-period bounds & expiry release, early approval & `ViewOnly` enforcement, reject/revoke envelope wipe, multi-guardian X-Wing isolation & ML-DSA-65/Ed25519 tamper resistance, CRDT rank ordering).
- `lane-reports/W4-STORE-SEC.md` — This lane report.

---

## 2. Public API Exposed & Frozen Seam Compliance

### Frozen Seam `W4-S4` Compliance — **0 Divergences**

Every constant, enum, struct, field, derive, and method signature specified in `docs/contracts/wave-4.md` Section 6.4 is implemented verbatim and re-exported at `basepass_store` crate root:

- **6.4.1 `ActivityAction` (`crates/basepass-store/src/activity.rs`):**
  - Preserved all 9 existing variants verbatim.
  - Added `TravelModeEnabled` (`"travel_mode_enabled"`), `TravelModeDisabled` (`"travel_mode_disabled"`), `EmergencyAccessRequested` (`"emergency_access_requested"`), `EmergencyAccessResolved` (`"emergency_access_resolved"`), `EmergencyAccessCompleted` (`"emergency_access_completed"`).
- **6.4.2 Travel Mode (`basepass_store::travel` & crate root):**
  - `TRAVEL_MODE_TABLE = "travel_mode_policies"`
  - `VaultTravelPolicy`, `PurgedVaultRecord`, `TravelModeState`, `ManagedLocalVault`, `TravelPurgeReport`, `TravelRestoreReport`
  - `TravelModeManager<'a>` with `new`, `ensure_schema`, `set_vault_safe_for_travel`, `list_policies`, `load_state`, `enable_travel_mode`, `disable_travel_mode`.
  - Additive non-breaking helpers: `TravelModeManager::state_file_path`, `TravelModeManager::enable_travel_mode_with_options(managed_vaults, now_ms, allow_purge_all)` (explicit opt-in for purging all vaults per Section 6.4.2 / Section 12 #5), `TravelModeManager::disable_travel_mode_open` (returns live reopened `Vec<BasePassVault>` handles for callers keeping P2P sync running immediately), `TRAVEL_MODE_DDL`, `travel_mode_merge_rules`, `validate_travel_mode_table`, `TRAVEL_AUDIT_SIG_CONTEXT`, `SignedTravelAuditManifest`, `sign_travel_audit_manifest`, `verify_travel_audit_manifest`.
- **6.4.3 Post-Quantum Emergency Access (`basepass_store::emergency` & crate root):**
  - `EMERGENCY_ACCESS_TABLE = "emergency_access_grants"`, `MIN_EMERGENCY_WAIT_SECS = 3_600`, `DEFAULT_EMERGENCY_WAIT_SECS = 604_800`, `MAX_EMERGENCY_WAIT_SECS = 2_592_000`, `EMERGENCY_WRAP_ALG_XWING_V1 = 0x01`, `EMERGENCY_SIG_CONTEXT = "BasePass 2026 emergency-access v1"`.
  - `EmergencyAccessLevel`, `EmergencyGrantStatus`, `EmergencyRecoverySecret` (redacted `Debug`, `ZeroizeOnDrop`), `PqEmergencyEnvelope`, `EmergencyGrantRecord`, `SignedEmergencyTransition`.
  - `EmergencyAccessManager<'a>` with `new`, `ensure_schema`, `invite_guardian`, `confirm_guardian_and_seal`, `list_grants`, `submit_recovery_request`, `reject_recovery_request`, `approve_recovery_request_early`, `revoke_grant`, `evaluate_wait_periods`, `release_envelope`, `open_emergency_envelope`.
  - `sign_emergency_transition`.
  - Additive non-breaking helpers: `EmergencyAccessManager::pin_guardian_verifying_key`, `EmergencyAccessManager::get_grant`, `verify_emergency_transition`, `EMERGENCY_ACCESS_DDL`, `EMERGENCY_ACCESS_INDEX_DDL`, `EMERGENCY_GRANT_STATUS_RANK_ORDER`, `EMERGENCY_SEALED_ENVELOPE_COLUMN`, `emergency_access_merge_rules`, `validate_emergency_access_table`.

---

## 3. Dependency Asks (for Integrator)

**None.** `crates/basepass-store/Cargo.toml` and root `Cargo.toml` require **zero** new dependencies or feature flags for `W4-STORE-SEC`. Both `travel` and `emergency` reuse only existing `basepass-store` dependencies (`basepass-core`, `basepass-crypto`, `privatebase`, `privatebase-crdt-merge`, `sqlite-change-capture`, `getrandom`, `hex`, `serde`, `serde_json`, `uuid`, `zeroize`, and dev-dep `tempfile`), keeping `basepass-store` 100% Rune-free and keeping `basepass-ffi`'s dependency graph unchanged.

---

## 4. Glue / Cross-File Requests (for Integrator)

### Required: Exhaustive `ActivityAction` match in `crates/basepass-app/src/state.rs`

`crates/basepass-app/src/state.rs` (owned by Integrator) has an exhaustive match over `basepass_store::ActivityAction` in `activity_action_label` (lines 1926–1938). Adding the 5 frozen `W4-S4` variants to `ActivityAction` requires adding these 5 arms so `basepass-app` compiles cleanly:

```rust
// crates/basepass-app/src/state.rs (inside `fn activity_action_label`)
        ActivityAction::TravelModeEnabled => "enabled travel mode",
        ActivityAction::TravelModeDisabled => "disabled travel mode",
        ActivityAction::EmergencyAccessRequested => "requested emergency access",
        ActivityAction::EmergencyAccessResolved => "resolved emergency access",
        ActivityAction::EmergencyAccessCompleted => "completed emergency access",
```

No other crate in the workspace has an exhaustive `match` on `ActivityAction` (verified via workspace-wide search).

---

## 5. Crate APIs Verified vs Assumed

Every external and workspace API used by `W4-STORE-SEC` was verified directly from source; zero APIs were guessed:

- **`privatebase@7cb9c50df873b018cdfe46c2f99a5d2838f62b18` (read-only at `/Users/sky/Develop/BaseDatum/privatebase`):**
  - `crates/crdt-merge/src/{lib,column_rules}.rs`: `ColumnMergeRule::{Lww, Max, Ranked}`, `RankTable::new`, `RankTable::rank_of`, `TableMergeRules::declare`, `SqlValue::Text`.
  - `crates/sqlite-change-capture/src/schema_check.rs`: `validate_table_for_sync` (all 9 CRDT rules verified), `ValidatedTableSchema`.
  - `crates/sync-engine/src/merge_rules_apply.rs`: `SyncedDatabase::sync_table_with_rules` (confirmed idempotent).
  - `crates/sync-engine/src/secrets/{handle,query_intercept}.rs` & `crates/privatebase/src/secrets_lock.rs`: `PrivateBase::declare_secret_column`, `set_secret`, `get_secret`, `SecretValue::blob`, `SecretHandle::reveal_bytes`, `SecretHandle::close` (confirmed `SecretValue::blob(Vec::new())` overwrites/wipes cell cleanly).
  - `crates/sync-engine/src/quickstart.rs`: `QuickstartOptions` public fields `peers: Vec<String>`, `virtual_device: Option<String>`, `network_enabled: bool`, builder methods `.keystore(...)`, `.key_slot(...)`, `.listen_addr(...)`, `.lan_discovery(...)`, `.ephemeral(...)`, `.invite(...)`, `PrivateBase::join_with`, `PrivateBase::invite`.
  - `crates/sync-engine/src/{account_erase,blob_api}.rs`, `account_recovery/capsule_store.rs`, `adopt/backup.rs`, `app_lock/{controller,park_credential_store,park_spool}.rs`, `hosted_auth/session_store.rs`: exact companion file/dir suffixes (`-wal`, `-shm`, `-journal`, `.privatebase-lock`, `.privatebase-park-cred`, `.privatebase-recovery`, `.privatebase-kit-pending`, `.privatebase-account.json`, `.privatebase-adopt.json`, `.privatebase-auth`, `.privatebase-auth-seen`, `.privatebase-parked`, `.blobs`).
- **Workspace crates:**
  - `crates/basepass-crypto/src/{lib,item,recipient,secret,signature}.rs`: `VaultItemKey`, `VaultKey`, `derive_vault_item_key`, `SYMMETRIC_KEY_LEN`, `RecipientPublicKey`, `RecipientSecretKey`, `RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305`, `RecipientWrappedKey`, `wrap_for_recipient`, `unwrap_from_recipient`, `HybridSigningKey`, `SignatureAlgorithm::MlDsa65Ed25519`, `TaggedSignature`, `TaggedVerifyingKey`, `sign_tagged`, `verify_tagged`, `validate_hybrid_verifying_key`, `signing_key_from_seeds_deterministic`, `SecretString`, `ExposeSecret`, `REDACTED`, `redacted_opt`, `secret_string`, `CryptoError`.
  - `crates/basepass-core/src/ids.rs`: `VaultId`, `ItemId`, `new_v7`, `as_uuid`, `parse_str`.
  - `crates/basepass-store/src/{vault,schema,util,activity,error,shared/mod,shared/rotation}.rs` & `tests/{store_schema,store_sync_history}.rs`: `BasePassVault`, `VaultOpenOptions`, `VaultProfile`, `VaultStore`, `StoreError`, `PERSONAL_VAULT_DB_NAME`, `new_uuid_v7`, `u64_to_i64`, `i64_to_u64`, `local_device_id_string`, `QueryRow`, `QueryRowExt`, `params!`.
- **Registry crates (`~/.cargo/registry/src`):**
  - `secrecy-0.10.3/src/lib.rs`: confirmed `SecretBox<S>` implements `Zeroize`, `Drop`, and `ZeroizeOnDrop`.
  - `zeroize-1.9.2`: confirmed `#[derive(Zeroize, ZeroizeOnDrop)]` with `#[zeroize(skip)]` (matching `crates/basepass-crypto/src/recipient.rs`).

**Assumed (none):** No unverified crate APIs were used.

---

## 6. Tests Written

### `crates/basepass-store/tests/travel_mode.rs` (5 tests, zero `#[ignore]`)
1. `travel_mode_schema_passes_crdt_validation_and_preserves_14_core_tables` — Verifies idempotent `ensure_schema`, `BasePassVault::schema_tables().len() == 14`, `validate_travel_mode_table` (`sqlite_change_capture::validate_table_for_sync`), `ColumnMergeRule::Max` on `updated_at_ms`, `Lww` on `safe_for_travel`, policy upsert/toggle, and empty-name rejection.
2. `travel_mode_selective_purge_keeps_safe_removes_sidecars_and_manifest_has_no_secrets` — Verifies `personal.db` stays intact while `work.db` and companion sidecars (`.privatebase-lock`, `.privatebase-account.json`, `.blobs/`, `.privatebase-parked/`) are removed, state manifest contains zero vault secrets and has `0o600` permissions on Unix, `TravelModeEnabled` / `TravelModeDisabled` activity events are logged, and `disable_travel_mode` restores cleanly.
3. `travel_mode_refuses_purging_last_remaining_safe_vault_unless_opted_in` — Verifies `enable_travel_mode` fails closed with `StoreError::Validation` when no safe vault would remain (leaving all files untouched), while explicit opt-in via `enable_travel_mode_with_options(..., true)` succeeds.
4. `travel_mode_two_device_purge_emits_zero_tombstones_and_resyncs_cleanly` — Live 2-device loopback UDP Private Base sync test proving local Travel Mode purge on Device B emits zero CRDT delete tombstones (Device A keeps 100% of items intact) and `disable_travel_mode_open` re-syncs and decrypts the item back onto Device B.
5. `travel_mode_pq_audit_manifest_sign_verify_and_tamper_resistance` — Verifies ML-DSA-65 + Ed25519 signing/verification of Travel Mode audit manifests and fail-closed rejection on wrong verifying key, ML-DSA-65 bit flip, Ed25519 bit flip, metadata tampering, and unsupported action.

### `crates/basepass-store/tests/emergency_access.rs` (6 tests, zero `#[ignore]`)
1. `emergency_access_schema_passes_crdt_validation_and_declares_secret_column` — Verifies idempotent `ensure_schema`, `BasePassVault::schema_tables().len() == 14`, `validate_emergency_access_table`, `ColumnMergeRule::Ranked` on `status`, `ColumnMergeRule::Max` on timestamps, and `sealed_envelope_secret` registration in `list_secret_columns()`.
2. `emergency_access_wait_period_bounds_and_full_expiry_release_flow` — Verifies `1h..=30d` bounds, invite -> confirm/seal -> signed recovery request -> refusal at `expires_at - 1` -> approval at `expires_at` -> `release_envelope` (`Completed`) -> offline guardian `open_emergency_envelope` recovering exact `VaultItemKey`, `recovery_kit_words`, and `vault_share_hint`, plus redacted `Debug` and metadata-only `activity_events`.
3. `emergency_access_early_approval_and_view_only_enforcement` — Verifies `ViewOnly` grants reject `recovery_kit_words`, owner `approve_recovery_request_early` bypasses the wait period immediately, and offline guardian open returns `ViewOnly` material cleanly.
4. `emergency_access_reject_and_revoke_wipe_envelopes_and_block_release` — Verifies owner `reject_recovery_request` and `revoke_grant` wipe `sealed_envelope_secret` to empty bytes, prevent `evaluate_wait_periods` from ever approving, and fail closed on `release_envelope`.
5. `emergency_access_independent_guardians_and_pq_tamper_resistance` — Verifies two independent guardians cannot decrypt each other's X-Wing envelopes, guardian signing-key pinning blocks wrong keys, impersonation/wrong-action/backdating are rejected, ML-DSA-65 or Ed25519 bit flips fail closed on both transitions and envelopes, `ViewOnly -> Takeover` metadata escalation fails closed, and `alg_id` downgrade fails closed.
6. `emergency_access_ranked_crdt_order_ensures_reject_and_revoke_outrank_approve` — Verifies strict total CRDT rank order `invited < confirmed < recovery_requested < approved < completed < rejected < revoked` so owner `Rejected` and `Revoked` always beat concurrent offline auto-approval.

---

## 7. Post-Quantum

### Post-Quantum & Hybrid Primitives Used
- **HPKE X-Wing (`X25519 + ML-KEM-768`, `RecipientWrapAlgorithm::HpkeXWingChaCha20Poly1305 = 0x01`):** Used via `basepass_crypto::recipient::{wrap_for_recipient, unwrap_from_recipient}` for every independent per-guardian `PqEmergencyEnvelope` (`T40`), with domain-separated AAD binding `grant_id`, `vault_id`, `guardian_id`, `access_level`, `wait_period_secs`, and `issued_at_ms`. Never uses bare X25519.
- **RFC 10073 Composite Signatures (`ML-DSA-65 + Ed25519`, `SignatureAlgorithm::MlDsa65Ed25519 = 0x01`):** Used via `basepass_crypto::signature::{sign_tagged, verify_tagged}` (strict AND-gate) for:
  - `PqEmergencyEnvelope` manifest attestation under `EMERGENCY_SIG_CONTEXT = "BasePass 2026 emergency-access v1"` (`T40`).
  - `SignedEmergencyTransition` (`request`, `approve`, `reject`, `revoke`) under `EMERGENCY_SIG_CONTEXT` (`T40`).
  - `SignedTravelAuditManifest` (`enable`, `disable`) under `TRAVEL_AUDIT_SIG_CONTEXT = "BasePass 2026 travel-mode-audit v1"` (`T39`).
  Never uses bare Ed25519.
- **Grover-safe 256-bit Symmetric & Hashing (via `basepass-crypto` & `privatebase`):** `VaultItemKey` (256-bit `BLAKE3` derived), `XChaCha20-Poly1305` item encryption, `AES-256-GCM-SIV` encrypted SQLite at rest in Private Base.

### Still Classical
| Primitive | Where Used | Reason / External Standard |
|---|---|---|
| `X25519` (classical half of X-Wing) | `basepass_crypto::recipient` (`PqEmergencyEnvelope`) | Hybrid combiner component alongside `ML-KEM-768` per `draft-connolly-cfrg-xwing-kem-09` (never used standalone). |
| `Ed25519` (classical half of RFC 10073 composite) | `basepass_crypto::signature` (`PqEmergencyEnvelope`, `SignedEmergencyTransition`, `SignedTravelAuditManifest`) | Strict AND-gate hybrid component alongside FIPS 204 `ML-DSA-65` per RFC 10073 (never used standalone). |

No standalone classical cryptographic primitive was introduced or used by `W4-STORE-SEC`.

---

## 8. Open Questions / Risks

1. **Upstream Private Base Ask #2 (Section 4.2 — non-tombstoning local purge + OS keystore slot eviction):** In Wave 4, `purge_local_vault_files` closes the `BasePassVault` handle and deletes local SQLite, WAL/SHM/journal, `.privatebase*` sidecars, and `.blobs` directories without issuing SQL `DELETE` statements. Local OS keystore slots created by `PrivateBase::open_with` for a purged vault are not cleared by `TravelModeManager` because `PrivateBase` does not yet expose a non-erasing per-database keystore-slot clear API at `7cb9c50d`; this should be wired once upstream adds `PrivateBase::purge_local_replica_without_tombstone`.
2. **Upstream Private Base Ask #3 (Section 4.2 — VD timed dead-man's-switch escrow):** At `7cb9c50d`, no Virtual Device timed-escrow endpoint exists. `T40` enforces waiting periods and PQ envelope release deterministically over synced `emergency_access_grants`, which requires at least one synced client/owner device (or a future VD timed-escrow release hook) to evaluate expiration and release the sealed envelope if all owner devices are permanently offline.
3. **Integrator compilation & formatting gate:** Because `W4-STORE-SEC` is a NO-COMPILE lane, the Integrator must apply the Section 4 `activity_action_label` glue in `crates/basepass-app/src/state.rs` and run `cargo test -p basepass-store --test store_schema --test store_sync_history --test travel_mode --test emergency_access`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --all -- --check`.
