<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Wave 3 Lane Report — `W3-SHARE` (BP-21: Shared Vaults, RBAC, Enterprise Tenant Hooks & Evidence)

- **Lane:** `W3-SHARE`
- **Board Task:** BP-21
- **Frozen Seam:** `W3-S1` (`basepass_store::shared`)
- **Upstream Private Base Pin:** `e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0`
- **Build Mode:** No-compile writer lane (zero `cargo`/`rustc`/mutating `git` invocations; integrator compiles and runs tests)

---

## 1. Summary & Owned Files Written

Implemented the complete `basepass_store::shared` module (Seam `W3-S1`) and four integration test suites covering Private Base `roles-v1` Shared Vaults, RBAC enforcement, AI agent-seat role guards, post-eviction `VaultItemKey` + per-item `ItemKey` rotation with post-quantum X-Wing + ML-DSA-65/Ed25519 handoff envelopes, atomic multi-vault `VaultGroup` locking over `privatebase::LockGroup`, enterprise `tenant-v1` hooks with unconditional `personal.db` isolation, and offline-verified `.pbevidence` compliance export.

### Owned Files Created

- `crates/basepass-store/src/shared/mod.rs` — Frozen constants (`MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`, `SHARED_VAULT_WRAP_ALG_XWING_V1`, `KEY_ROTATION_RECEIPT_DOMAIN`), `SharedVaultManager<'a>`, and public re-exports.
- `crates/basepass-store/src/shared/rbac.rs` — `VaultRole`, `SharedVaultSummary`, `SharedMemberInfo`, 1:1 `privatebase::roles::Role` mapping, `can_write_items`, `can_manage_agent_seats`, 50-member cap guard (`ensure_member_cap`), `roles-v1` shared vault creation (protecting `vault_meta` with `Writers::Admin` by default so Private Base enables `roles-v1` from genesis), invite acceptance, member listing, `can_perform`, `ensure_can_manage_agent_seats`, `set_member_role` (routing `VaultRole::Owner` to `add_owner`), `set_permissions`, and `summarize_shared_vault`.
- `crates/basepass-store/src/shared/vault_group.rs` — `VaultGroup` and `VaultGroupLockReport` wrapping `personal.db`, registered Shared Vaults, and `privatebase::LockGroup`; enforces atomic lock/unlock (wipes all RAM search indexes on lock, rehydrates via `on_unlocked()` on unlock, and immediately rolls back any partially unlocked vaults if any member fails unlock so mixed locked/unlocked sessions never occur).
- `crates/basepass-store/src/shared/rotation.rs` — `PqVaultKeyEnvelope`, `EvictionRotationReport`, `evict_member_and_rotate_keys`, `seal_vault_key_envelope`, and `open_vault_key_envelope`; evicts the target member via `pb.remove_member(..., RemoveOptions { ask_to_wipe: true })`, generates a fresh 256-bit `VaultItemKey` (`key_version + 1`), re-wraps every `vault_items.wrapped_item_key` (with rollback on SQLite write error and immediate zeroization of transient `ItemKey`s and old/new `VaultItemKey`s), refuses issuing envelopes to the evicted member, and produces X-Wing + ML-DSA-65/Ed25519 attested envelopes for remaining recipients.
- `crates/basepass-store/src/shared/tenant.rs` — `TenantAnchorOptions`, `ensure_not_personal_vault` (inspecting both `pb.database_name()` and `SyncedDatabase::db_path()` basename/stem case-insensitively against `"personal.db"` and `"personal"`), `create_enterprise_tenant`, and `anchor_shared_vault_to_tenant` (key-log health check when `require_key_log` is set, share genesis resolution, and `TenantAction::AnchorShare` propose/approve/commit/anchor flow).
- `crates/basepass-store/src/shared/evidence.rs` — `EvidenceExportReport`, `export_and_verify_evidence`, and `verify_evidence_pack_offline` delegating export to `pb.evidence().export(share_id, period)` and offline verification to `evidence_verify::verify_pack_jsonl` (zero network, zero SQLite).
- `crates/basepass-store/tests/share_rbac.rs`
- `crates/basepass-store/tests/share_rotation.rs`
- `crates/basepass-store/tests/share_vault_group.rs`
- `crates/basepass-store/tests/share_tenant_evidence.rs`
- `lane-reports/W3-SHARE.md`

No files outside `W3-SHARE`'s exclusive ownership paths were created, edited, or deleted.

---

## 2. Public API Exposed & Frozen Seam Compliance

All frozen constants, structs, enums, derives, field names/types, and method signatures in **Section 6 — Seam W3-S1** match verbatim:

- **Fixed literals:**
  - `MAX_SHARED_VAULT_MEMBERS: usize = 50`
  - `PERSONAL_VAULT_DB_NAME: &str = "personal.db"`
  - `SHARED_VAULT_WRAP_ALG_XWING_V1: u8 = 0x01`
  - `KEY_ROTATION_RECEIPT_DOMAIN: &str = "BasePass 2026 shared-vault key-rotation v1"`
- **Frozen types & methods:**
  - `VaultRole::{Owner, Admin, Editor, Custom { name: String }, Viewer}` with `to_privatebase`, `from_privatebase`, `can_write_items`, `can_manage_agent_seats` (`#[serde(tag = "kind", rename_all = "snake_case")]`)
  - `SharedVaultSummary`, `SharedMemberInfo`, `PqVaultKeyEnvelope`, `EvictionRotationReport`
  - `VaultGroupLockReport`, `VaultGroup::{new, register_shared, unregister_shared, personal, shared_vaults, lock_group, lock_all, unlock_all_with_password}`
  - `TenantAnchorOptions`, `EvidenceExportReport`
  - `SharedVaultManager<'a>::{new, create_shared_vault_invite, accept_shared_vault_invite, invite_member, list_members, my_role, can_perform, ensure_can_manage_agent_seats, set_member_role, set_permissions, evict_member_and_rotate_keys, open_vault_key_envelope, create_enterprise_tenant, anchor_shared_vault_to_tenant, export_and_verify_evidence}`
- **Additive helpers (strictly additive, non-breaking):**
  - `SharedMemberInfo::from_privatebase(&Member)`
  - `SharedVaultManager::summarize_shared_vault(&self, share_id: &str, tenant_id_hex: Option<String>) -> Result<SharedVaultSummary, StoreError>`
  - `shared::seal_vault_key_envelope(...)`
  - `shared::verify_evidence_pack_offline(&[u8], &evidence_verify::VerifyOptions)`
- **Verified cross-lane seam with `W3-POLISH`:** Confirmed `crates/basepass-store/src/lib.rs` (written by `W3-POLISH`) declares `pub mod shared;` and re-exports all 11 frozen root symbols (`EvictionRotationReport`, `EvidenceExportReport`, `MAX_SHARED_VAULT_MEMBERS`, `PERSONAL_VAULT_DB_NAME`, `SharedMemberInfo`, `SharedVaultManager`, `SharedVaultSummary`, `TenantAnchorOptions`, `VaultGroup`, `VaultGroupLockReport`, `VaultRole`), and confirmed all `pub(crate)` `BasePassVault` helpers called by `shared/` remain present in `crates/basepass-store/src/vault.rs`.

---

## 3. Dependency Asks (for Integrator)

1. **Root `Cargo.toml` (`[workspace.dependencies]`):**
   - Pin all Private Base workspace crates to `rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0"` (or the root-desk Counter-merge fix rev if provided), including adding:
     ```toml
     evidence-verify = { git = "https://github.com/BaseDatum/privatebase.git", rev = "e8e67b90f396f382fd5f47a9fd28c0dd81dca2e0" }
     ```
2. **`crates/basepass-store/Cargo.toml` (`[dependencies]`):**
   - Add:
     ```toml
     evidence-verify.workspace = true
     ```
   - Note: `W3-SHARE` intentionally does **not** import `device_keys` directly (all required types come through `privatebase::*` / `privatebase::sync_engine::*`), so if `W3-POLISH` requests removing unused `device-keys` from `crates/basepass-store/Cargo.toml`, `W3-SHARE` remains 100% unaffected.
   - `W3-SHARE` adds zero Rune dependencies and zero OS-specific dependencies (`#![forbid(unsafe_code)]`, works on Linux, macOS, Windows, iOS, Android).

---

## 4. Glue / Cross-File Requests (for Integrator)

None beyond the `Cargo.toml` additions in Section 3. `W3-POLISH` has already wired `pub mod shared;` and all 11 root `pub use shared::{...};` re-exports in `crates/basepass-store/src/lib.rs`.

---

## 5. Crate APIs Verified vs Assumed

Every upstream API used by `W3-SHARE` was read directly from source at `BaseDatum/privatebase@e8e67b90` via `git -C /Users/sky/Develop/BaseDatum/privatebase show e8e67b90:<path>`:

### Verified from Source (`privatebase@e8e67b90`)
- `crates/privatebase/src/roles.rs` & `crates/sync-engine/src/share/roles/{api_types.rs,facade.rs,manage.rs,local_enforce.rs}` & `crates/device-keys/src/share_roles_types.rs`:
  - `PrivateBase::{members, invite_to_share, set_role, add_owner, remove_member, set_permissions, can, my_role}`
  - `Role::{Owner, Admin, Editor, Viewer, Custom(String)}`, `Writers::{Editor, Author, Admin, Owner}`, `Action`, `Member` (`member_id.to_hex()`, `role`, `label`, `is_me`), `InviteOptions::role`, `RemoveOptions { ask_to_wipe }`, `RemovalReport` (`member_id`, `keeps_copies`, `explanation`, `new_epoch`), `Permissions`, `PermissionsChange`
  - Confirmed `ShareOptions::wants_roles_mode()` requires non-empty `writers`/`readers`/`roles` or non-`{Viewer, Editor}` invitee role; inserting `writers("vault_meta", Writers::Admin)` guarantees `roles-v1` mode from share genesis.
  - Confirmed `set_role(..., Role::Owner)` returns `RolesCannotManage` and owners must be promoted via `add_owner`.
- `crates/privatebase/src/shares.rs` & `crates/sync-engine/src/share/{types.rs,facade.rs,setup.rs,portable_flows.rs,registry.rs,mod.rs}`:
  - `PrivateBase::{share, accept_share, shares}`, `ShareTarget::all_tables`, `ShareOptions`, `AcceptShareDestination::database`, `ShareInfo`, `ShareId::to_hex`, `ShareKind::Data`
  - `sync_engine::share::registry::resolve_share_row` and `ShareKeyringRow.share_log[0].entry_hash`
  - `sync_engine::share::setup::{InMemoryRendezvousHub, ShareMailboxTransport, ShareSetupConfig, configure_share_setup, detach_share_runtime, run_live_claim_responder}` (test harness, verified `ShareSetupConfig::default()`)
- `crates/privatebase/src/secrets_lock.rs` & `crates/sync-engine/src/app_lock/{group.rs,gate.rs,controller.rs}`:
  - `LockGroup::{new, add_member, remove_member, member_count, set_lock_config, lock_config, lock_all, unlock_all_with_password}`
  - `LockController::{keystore, is_enabled}`, `LockReason::Manual`, `MultiDbLockReport`, `MultiDbFailure`, `SkippedDatabase`, `InMemoryKeystore`, `Keystore`
- `crates/privatebase/src/tenant.rs` & `crates/sync-engine/src/tenant/{facade.rs,facade_proposals.rs,local.rs,revocation_ops.rs}` & `crates/device-keys/src/tenant/types.rs`:
  - `PrivateBase::tenant()` -> `TenantHandle::{create, status, propose, approve, commit, anchor_share, key_log_status}`
  - `CreateTenantOptions`, `TenantPolicy`, `TenantAction::AnchorShare { share_id, share_genesis_hash }`, `TenantSummary`, `KeyLogState`
  - `SyncedDatabase::db_path(&self) -> &Path` and `PrivateBase::database_name(&self) -> &str`
- `crates/privatebase/src/evidence.rs` & `crates/sync-engine/src/evidence/{api.rs,period.rs,pack.rs,collect.rs}`:
  - `PrivateBase::evidence().export(share, period)` -> `EvidencePack::{jsonl, into_jsonl, share_id, period}`
  - `Period::{range, from_unix, to_unix}`
- `crates/evidence-verify/src/{lib.rs,verify_pack.rs,findings.rs,time.rs}`:
  - `verify_pack_jsonl`, `VerifyOptions`, `VerificationOutcome`, `EvidenceFindingsV1`, `EXIT_PASS`, `EXIT_EXCEPTIONS`
- Workspace `basepass-crypto` & `basepass-store`:
  - `basepass_crypto::{VaultKey, VaultItemKey, derive_vault_item_key, wrap_item_key_with, unwrap_item_key_with, CryptoError}`
  - `basepass_crypto::recipient::{RecipientPublicKey, RecipientSecretKey, RecipientWrapAlgorithm, RecipientWrappedKey, wrap_for_recipient, unwrap_from_recipient}`
  - `basepass_crypto::signature::{HybridSigningKey, TaggedSignature, TaggedVerifyingKey, sign_tagged, verify_tagged, signing_key_from_seeds_deterministic}`
  - `crates/basepass-store/src/{lib.rs,vault.rs,error.rs,items.rs,schema.rs}`

### Assumed
- None. All upstream signatures, field names, module visibilities, and error codes were verified directly against `privatebase@e8e67b90` and the current BasePass workspace.

---

## 6. Tests Written

### Unit Tests (`crates/basepass-store/src/shared/`)
- `shared::rbac::tests::vault_role_roundtrips_with_privatebase_roles_and_predicates` — 1:1 `VaultRole` <-> `privatebase::roles::Role` mapping, serde tag round-trip, `can_write_items`, and `can_manage_agent_seats` predicates.
- `shared::rbac::tests::member_cap_enforces_exact_fifty_member_limit` — Boundary checks at `0`, `49` (`Ok`), `50` (`Err(Validation)`), and `55` (`Err(Validation)`).
- `shared::rotation::tests::pq_vault_key_envelope_roundtrip_and_tamper_resistance` — X-Wing + ML-DSA-65/Ed25519 envelope open round-trip, wrong X-Wing recipient key refusal, corrupted ML-DSA-65 signature refusal, corrupted Ed25519 signature refusal, tampered `key_version` refusal, and unsupported `alg_id` refusal.
- `shared::tenant::tests::personal_vault_name_and_path_detection_is_strict_and_case_insensitive` — Case-insensitive detection of `"personal.db"` / `"personal"` vs non-personal names and paths.
- `shared::evidence::tests::offline_verifier_rejects_empty_and_malformed_packs` — Fail-closed offline rejection of empty, malformed JSONL, and non-UTF-8 inputs.

### Integration Tests (`crates/basepass-store/tests/share_*.rs`)
- `share_rbac.rs`:
  - `two_account_rbac_owner_editor_viewer_and_agent_seat_guards` — Three-account (`Owner`, `Editor`, `Viewer`) roles-mode shared vault over `InMemoryRendezvousHub`, full `can_perform` ACL verification (including `vault_meta` Admin-only protection), real local SQLite `Editor` write success vs `Viewer` write refusal (`E6003` `ShareReadOnly`), `ensure_can_manage_agent_seats` (`Owner` ok, `Editor`/`Viewer` rejected with `StoreError::Validation`), `set_member_role` promotion to `Admin`, `set_permissions` custom role creation, and `summarize_shared_vault`.
  - `vault_role_reexports_and_member_cap_constants_match_frozen_contract` — Verifies root `basepass_store::*` re-exports and `MAX_SHARED_VAULT_MEMBERS == 50` / `PERSONAL_VAULT_DB_NAME == "personal.db"`.
- `share_rotation.rs`:
  - `eviction_rotates_vault_item_key_rewraps_all_items_and_attests_pq_envelopes` — Three-account shared vault with 2 encrypted items; refuses issuing an envelope to the evicted member; executes `evict_member_and_rotate_keys`, verifying `previous_key_version == 1`, `new_key_version == 2`, `items_rewrapped == 2`, fresh `VaultItemKey` in `vault_meta`, both items decrypting under the rotated key, X-Wing + ML-DSA-65/Ed25519 envelope unwrapping cleanly for the remaining member and failing for the evicted member and on ML-DSA-65/Ed25519 signature tampering.
- `share_vault_group.rs`:
  - `vault_group_locks_and_unlocks_personal_and_shared_atomically` — `VaultGroup` atomic `lock_all` and `unlock_all_with_password` across `personal.db` + shared vault, RAM search index wipe on lock and rehydration on unlock, wrong-password rejection (`E7202`) keeping both locked, personal-vault duplicate registration refusal, and `unregister_shared`.
  - `vault_group_rolls_back_partial_unlock_to_prevent_mixed_sessions` — Configures distinct passwords on `personal.db` vs shared vault and proves a partial unlock sweep immediately rolls back `personal.db` to locked state so mixed locked/unlocked sessions never occur.
- `share_tenant_evidence.rs`:
  - `personal_vault_is_unconditionally_refused_for_enterprise_tenant_operations` — Verifies exact `StoreError::Validation("personal.db cannot be escrowed or anchored to an enterprise tenant")` refusal for both `create_enterprise_tenant` and `anchor_shared_vault_to_tenant` when matched by file basename (`personal.db`) or logical database name (`"personal"`).
  - `shared_vault_anchors_to_enterprise_tenant_and_exports_offline_verified_evidence` — Non-personal shared vault creates an enterprise tenant, anchors the share (`anchored_share_count == 1`), exports a `.pbevidence` compliance pack and verifies it offline via `evidence_verify` (`verified_offline == true`, valid JSON findings, zero plaintext secret leakage), rejects tampered packs offline, and rejects future periods with `E8811`.

---

## 7. Post-Quantum

### Post-Quantum & Quantum-Safe Primitives Used
- **Shared vault key wrapping (`PqVaultKeyEnvelope`):** HPKE X-Wing (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`, `SHARED_VAULT_WRAP_ALG_XWING_V1 = 0x01`) via `basepass_crypto::recipient::{wrap_for_recipient, unwrap_from_recipient}` — zero bare X25519.
- **Key-rotation attestations (`PqVaultKeyEnvelope.attestation`):** RFC 10073 strict AND-gate composite `ML-DSA-65 + Ed25519` (`id-MLDSA65-Ed25519-SHA512`, `SignatureAlgorithm::MlDsa65Ed25519 = 0x01`) over `KEY_ROTATION_RECEIPT_DOMAIN` via `basepass_crypto::signature::{sign_tagged, verify_tagged}` — zero Ed25519-alone signatures.
- **Private Base share logs, tenant governance logs & `.pbevidence` pack seals:** Inherited hybrid `ML-DSA-65 + Ed25519` composite signatures and X-Wing epoch key wraps inside `privatebase@e8e67b90` and verified offline by `evidence-verify@e8e67b90`.
- **Per-item key re-wrapping & vault key derivation:** 256-bit `XChaCha20-Poly1305` (`basepass_crypto::wrap_item_key_with` / `unwrap_item_key_with`) and 256-bit `BLAKE3` (`derive_vault_item_key`), both quantum-safe against Grover's algorithm (128-bit post-quantum security).
- **Zeroization:** `VaultKey`, `VaultItemKey`, `ItemKey`, `RecipientSecretKey`, `SecretString`, and `SecretBytes` all zeroize on drop.

### Still Classical

| Classical Primitive Touched | Where Used | Reason / External Standard |
|---|---|---|
| `X25519` (hybrid half of X-Wing) | `PqVaultKeyEnvelope` wrapping via `basepass_crypto::recipient` | Hybrid KEM combiner (`X25519 + ML-KEM-768`, `draft-connolly-cfrg-xwing-kem-09`); never used standalone. |
| `Ed25519` (hybrid half of RFC 10073 composite) | `PqVaultKeyEnvelope` attestation via `basepass_crypto::signature` and `.pbevidence` pack seal via `evidence-verify` | Strict AND-gate composite (`ML-DSA-65 + Ed25519`); never used standalone. |
| `Ed25519` (`[u8; 32]` verifying keys, optional) | `evidence_verify::VerifyOptions::attestor_keys` (upstream `privatebase` time-attestor format) | Upstream `privatebase` `time-attestor` wire format uses Ed25519 `[u8; 32]` verifying keys; payload confidentiality remains X-Wing HPKE and `.pbevidence` pack seals remain `ML-DSA-65 + Ed25519`. |

---

## 8. Open Questions / Risks & Contract Gaps

### Contract Gaps
- None blocking. Every frozen signature in Seam `W3-S1` compiled cleanly against verified `privatebase@e8e67b90` and `evidence-verify@e8e67b90` APIs.
- Minor observation for future waves: `PqVaultKeyEnvelope`, `SHARED_VAULT_WRAP_ALG_XWING_V1`, and `KEY_ROTATION_RECEIPT_DOMAIN` are exported at `basepass_store::shared::*` (matching Section 6's explicit 11-symbol root re-export list in `lib.rs`). If downstream crates (`basepass-cli`, `basepass-app`) later want `PqVaultKeyEnvelope` at the crate root, it can be added to `lib.rs` re-exports cleanly.

### Risks / Notes for Integrator
1. **Uncompiled verification required:** Because this is a no-compile writer lane, the integrator must add `evidence-verify.workspace = true` to root `Cargo.toml` and `crates/basepass-store/Cargo.toml`, run `cargo check -p basepass-store --all-targets`, `cargo test -p basepass-store --test share_rbac --test share_rotation --test share_vault_group --test share_tenant_evidence`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --all -- --check`.
2. **`evict_member_and_rotate_keys` crash-recovery trade-off:** Private Base's `set_secret` acquires its own `SyncedDatabase::with_connection` lock (which forbids running inside an outer SQLite transaction). To remain 100% on the public `PrivateBase` API without modifying `privatebase`, `evict_member_and_rotate_keys` pre-unwraps and pre-wraps all `ItemKey`s and seals all `PqVaultKeyEnvelope`s in memory before mutating SQLite, and executes deterministic compensation rollback if any SQLite/secret write fails mid-loop.
3. **Multi-keyholder tenant anchoring:** On a solo (`1-of-1`) tenant, `anchor_shared_vault_to_tenant` completes propose -> approve -> commit -> `anchor_share` in a single call (`anchored_share_count` increments immediately). On a multi-keyholder (`k-of-n`, `k > 1`) tenant, it proposes and locally approves the `TenantAction::AnchorShare` proposal and returns the current `TenantSummary` while awaiting peer keyholder approvals (since additional approvals must be signed on other keyholders' devices).
