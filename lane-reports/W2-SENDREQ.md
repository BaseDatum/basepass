<!-- SPDX-FileCopyrightText: 2026 BaseDatum -->
<!-- SPDX-License-Identifier: Apache-2.0 OR MIT -->

# Lane Report: W2-SENDREQ

**Board task(s):** BP-17 (Sends over `share_link`), BP-18 (Sensitive-Data Requests over `LINK_FLAG_COLLECT`)
**Contract:** `docs/contracts/wave-2.md` (Seam W2-S3)

## 1. Files Written
- `crates/basepass-store/src/sends/backend.rs` — Narrow `VdShareLinkBackend` trait, `VD_PLAN_REQUIRED_ERROR_CODE` (`E6012`), `PrivateBaseVdShareLinkBackend<'a>` (marked pending final SQ-321 binding; never sets `offline_shares_entitled`), and internal `OwnedPrivateBaseVdShareLinkBackend` adapter.
- `crates/basepass-store/src/sends/payload.rs` — Ephemeral `SendPayloadDocument` selective-field serializer/deserializer (`encode_send_payload_json`, `decode_send_payload_json`), request validation, link base URL validation, and SQL tag helpers.
- `crates/basepass-store/src/sends/mod.rs` — Public BP-17 Sends API (`DEFAULT_SEND_EXPIRY_SECS`, `DEFAULT_SEND_LINK_BASE`, `SendKind`, `SendStatus`, `CreateSendRequest`, `SendRecord`, `CreatedSend`, `SendCleanupReport`, `SendService<'a>` with `new`, `with_backend`, `create`, `list`, `get`, `revoke`, `cleanup_expired`, `read_ephemeral_payload`).
- `crates/basepass-store/src/requests/codec.rs` — BP-18 Request prompt schema codec (`PromptSchemaEnvelope`), secret-column submission payload codec (`StoredSubmissionPayload`), v1 constraint & 32,764-byte inline cap validation, and typed `VaultItem` + attachment builder (`build_vault_item_from_submission`).
- `crates/basepass-store/src/requests/mod.rs` — Public BP-18 Requests API (`DEFAULT_REQUEST_LINK_BASE`, `MAX_REQUEST_SUBMISSION_BYTES`, `RequestStatus`, `RequestFieldSpec`, `RequestFieldKindDto`, `CreateDataRequest`, `DataRequestRecord`, `CreatedDataRequest`, `RequestSubmissionRecord`, `SubmittedAnswer`, `SubmittedAnswerValue`, `RequestService<'a>` with `new`, `create`, `list`, `poll_submissions`, `list_submissions`, `import_submission_as_item`, `revoke`, `ingest_decrypted_submission`).
- `crates/basepass-store/tests/sendreq_sends.rs` — Integration test suite covering text/credential/file Sends via `link-core`, offline VD `max_opens = 1` burn-after-first-open (`E7806`), unpaid VD refusal (`E6012` -> `StoreError::SendPlanRequired`) with ephemeral payload cleanup, raw S3 & `E7805` automatic fallback to `LinkReach::Devices`, revocation hard-deleting `send_payloads` and remote objects, expiry cleanup, and `Debug` secret redaction.
- `crates/basepass-store/tests/sendreq_requests.rs` — Integration test suite covering simulated responder `CollectManifestV1` verification and X-Wing `pk_req` sealing of credentials + inline file, adversarial proof that possession of the full request URL (`#1` fragment included) + password + `LinkKeys` cannot decrypt submissions without `sk_req`, oversized submission (`> 32,764` B) rejection, end-to-end `RequestService` create/ingest/Secret Column + sealed `BlobRef` storage/import into `vault_items` + `read_attachment`/auto-revoke/purge, validation caps, and `Debug` secret redaction.
- `lane-reports/W2-SENDREQ.md` — This lane report.

## 2. Public API Exposed
- **`basepass_store::sends`** (`#![forbid(unsafe_code)]`, Rune-free):
  - `DEFAULT_SEND_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60`
  - `DEFAULT_SEND_LINK_BASE: &str = "https://send.basepass.app"`
  - `VD_PLAN_REQUIRED_ERROR_CODE: u32 = privatebase::error_codes::SHARE_OFFLINE_ENTITLEMENT_REQUIRED` (`6012`)
  - `SEND_PAYLOAD_SCHEMA_VERSION: u16 = 1`
  - `#[async_trait] pub trait VdShareLinkBackend: Send + Sync { async fn create_vd_stored_link(&self, target: privatebase::LinkTarget, options: privatebase::LinkOptions) -> Result<privatebase::ShareLink, StoreError>; async fn resolve_vd_stored_link(&self, url: &str, options: privatebase::OpenLinkOptions) -> Result<privatebase::OpenedLink, StoreError>; async fn revoke_vd_stored_link(&self, id_or_url: &str, options: privatebase::RevokeLinkOptions) -> Result<privatebase::RevokeLinkReport, StoreError>; }`
  - `pub struct PrivateBaseVdShareLinkBackend<'a>` (`new(&'a privatebase::PrivateBase) -> Self`, `privatebase(&self) -> &'a privatebase::PrivateBase`, `impl VdShareLinkBackend`) — **pending final SQ-321 binding** to the `privatebase` `main` rev containing conformance case 220; never sets `offline_shares_entitled`.
  - `pub enum SendKind { Text, Credential, File }`
  - `pub enum SendStatus { Active, Expired, Revoked }`
  - `pub struct CreateSendRequest` (redacted `Debug`)
  - `pub struct SendRecord`
  - `pub struct CreatedSend` (redacted `Debug`)
  - `pub struct SendCleanupReport { pub expired_marked: usize, pub payloads_deleted: usize }`
  - `pub struct SendPayloadDocument` (redacted `Debug`), `pub fn encode_send_payload_json(&SendPayloadDocument) -> Result<Zeroizing<String>, StoreError>`, `pub fn decode_send_payload_json(&str) -> Result<SendPayloadDocument, StoreError>`
  - `pub struct SendService<'a>`:
    - `pub fn new(vault: &'a BasePassVault) -> Self`
    - `pub fn with_backend(vault: &'a BasePassVault, backend: Arc<dyn VdShareLinkBackend>) -> Self`
    - `pub async fn create(&self, req: CreateSendRequest, now_ms: u64) -> Result<CreatedSend, StoreError>`
    - `pub fn list(&self) -> Result<Vec<SendRecord>, StoreError>`
    - `pub fn get(&self, id: Uuid) -> Result<SendRecord, StoreError>`
    - `pub async fn revoke(&self, id: Uuid, now_ms: u64) -> Result<privatebase::RevokeLinkReport, StoreError>`
    - `pub async fn cleanup_expired(&self, now_ms: u64) -> Result<SendCleanupReport, StoreError>`
    - `pub fn read_ephemeral_payload(&self, payload_id: Uuid) -> Result<Option<(SendPayloadDocument, Option<privatebase::BlobRef>)>, StoreError>`
- **`basepass_store::requests`** (`#![forbid(unsafe_code)]`, Rune-free):
  - `DEFAULT_REQUEST_LINK_BASE: &str = "https://request.basepass.app"`
  - `MAX_REQUEST_SUBMISSION_BYTES: usize = link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES` (`32_764`)
  - `pub enum RequestStatus { Open, Fulfilled, Expired, Revoked }`
  - `pub struct RequestFieldSpec { pub name: String, pub label: String, pub kind: RequestFieldKindDto, pub required: bool }`
  - `pub enum RequestFieldKindDto { Text, Secret, Multiline, File }`
  - `pub struct CreateDataRequest` (redacted `Debug`)
  - `pub struct DataRequestRecord`
  - `pub struct CreatedDataRequest` (redacted `Debug`)
  - `pub struct RequestSubmissionRecord` (redacted `Debug`)
  - `pub struct SubmittedAnswer` (redacted `Debug`)
  - `pub enum SubmittedAnswerValue { Text(SecretString), File { name: String, mime: String, bytes: SecretBytes } }` (redacted `Debug`)
  - `pub struct RequestService<'a>`:
    - `pub fn new(vault: &'a BasePassVault) -> Self`
    - `pub async fn create(&self, req: CreateDataRequest, now_ms: u64) -> Result<CreatedDataRequest, StoreError>`
    - `pub fn list(&self) -> Result<Vec<DataRequestRecord>, StoreError>`
    - `pub async fn poll_submissions(&self, now_ms: u64) -> Result<Vec<RequestSubmissionRecord>, StoreError>`
    - `pub fn list_submissions(&self, request_id: Uuid) -> Result<Vec<RequestSubmissionRecord>, StoreError>`
    - `pub async fn import_submission_as_item(&self, submission_id: Uuid, item_type: ItemType, title: String, folder_id: Option<FolderId>, now_ms: u64) -> Result<ItemMetadata, StoreError>`
    - `pub async fn revoke(&self, id: Uuid, purge: bool, now_ms: u64) -> Result<privatebase::RevokeRequestLinkReport, StoreError>`
    - `pub async fn ingest_decrypted_submission(&self, request_id: Uuid, pb_submission_id: &str, responder_label: Option<String>, answers: Vec<SubmittedAnswer>, received_at_ms: u64, now_ms: u64) -> Result<RequestSubmissionRecord, StoreError>`

## 3. Dependencies (with Exact Versions)
All dependencies are already present in `crates/basepass-store/Cargo.toml` (owned by `W2-STORE`):
- `privatebase` (workspace, pinned `BaseDatum/privatebase` rev `3e12d06799c0dc15796041d88f084756082569e8`) — SQLite vault, secret columns, sealed blobs, share links, request links.
- `link-core` (workspace, pinned `BaseDatum/privatebase` rev `3e12d06799c0dc15796041d88f084756082569e8`) — link constants (`LINK_COLLECT_MAX_*`, `LINK_FLAG_*`), URL fragment codec, rows codec, manifest/chunk/submission sealing & opening.
- `basepass-core` (workspace) — `ItemType`, `FolderId`, `ItemId`, `VaultItem`, `ItemMetadata`, `ItemPayload`, `ItemContent`, `TotpSecret`.
- `basepass-crypto` (workspace) — `SecretString`, `SecretBytes`, `REDACTED`, `redacted_opt`, `ExposeSecret`, `serde_helpers`, re-exported `sealed_envelope` (used in tests).
- `async-trait = "0.1.92"` — async `VdShareLinkBackend` and `LinkFetch` mock traits.
- `getrandom = "0.4.4"` (workspace) — CSPRNG bytes for UUIDv7 identifiers.
- `hex = "0.4.3"` — decodes `basepass_store::DEFAULT_PRIVATEBASE_APP_ID` (`16b298ce987a15b1100107555f7a8ca2`) into `[u8; 16]` in integration tests.
- `serde = "1.0.230"` (workspace, `derive`) & `serde_json = "1.0.157"` (workspace) — ephemeral Send payload JSON, prompt schema JSON, secret-column submission payload JSON, activity metadata JSON.
- `uuid = "1.29.3"` (workspace, `["v7", "serde"]`) — `Uuid`, `uuid::Builder::from_unix_timestamp_millis`.
- `zeroize = "1.9.2"` (workspace, `derive`) — `Zeroize`, `Zeroizing` for transient secret buffers.
- `tokio = "1.54.2"` (workspace) — async integration tests.
- `tempfile = "3.27.0"` (dev-dependency) — hermetic temporary database directories in tests.

## 4. Crate APIs Read vs Assumed
- **Verified from source:**
  - Private Base rev `3e12d06799c0dc15796041d88f084756082569e8` via `git -C /Users/sky/Develop/BaseDatum/privatebase show 3e12d067:<path>`:
    - `crates/privatebase/src/lib.rs`, `share_links.rs`, `request_links.rs`, `blobs.rs`, `secrets_lock.rs`, `params.rs`, `diagnostics.rs`
    - `crates/sync-engine/src/links/{mod.rs, types.rs, core.rs, facade.rs, open.rs, open_counter.rs, publisher.rs, hub.rs}`
    - `crates/sync-engine/src/links/request/{types.rs, submission_types.rs, create.rs, facade.rs, ingest.rs, manifest.rs, read.rs, respond.rs, revoke.rs}`
    - `crates/sync-engine/src/secrets/{mod.rs, handle.rs, query_intercept.rs}`
    - `crates/sync-engine/src/{types.rs, blob_api.rs, quickstart.rs, error_catalogue.rs, lib.rs}`
    - `crates/link-core/src/{lib.rs, bundle.rs, client.rs, collect.rs, collect_client.rs, collect_submission.rs, error.rs, fetch.rs, fragment.rs, hints.rs, keys.rs, passphrase.rs, rows.rs, wire.rs}`
    - `crates/blob-chunks/src/blob_ref.rs`
    - `crates/sealed-envelope/src/{lib.rs, hpke_wrap.rs, types.rs}`
  - Workspace Wave 1 & Wave 2 `basepass-store` / `basepass-core` / `basepass-crypto` source:
    - `crates/basepass-crypto/src/{lib.rs, secret.rs}`
    - `crates/basepass-core/src/{lib.rs, ids.rs, item/mod.rs, item/common.rs, item/types.rs, totp/mod.rs}`
    - `crates/basepass-store/{Cargo.toml, src/lib.rs, src/error.rs, src/schema.rs, src/activity.rs, src/vault.rs}`
  - Registry crates verified in `~/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/`:
    - `getrandom-0.4.4/src/lib.rs` (`getrandom::fill`)
    - `hex-0.4.3/src/lib.rs` (`hex::decode_to_slice`)
    - `uuid-1.29.3/src/v7.rs` (`Uuid`, `Builder::from_unix_timestamp_millis`)
- **Assumed / unverified:** None (every Private Base, `link-core`, `sealed-envelope`, `basepass-core`, `basepass-crypto`, `basepass-store`, `getrandom`, and `uuid` symbol called was directly verified from source).
- **Pending external binding (open dependency):** `PrivateBaseVdShareLinkBackend` concrete facade calls (`share_link_with`, `open_link_with`, `revoke_link_with`) are marked pending final binding to the `privatebase` `main` revision that merges **SQ-321** (conformance case 220, server-enforced VD paid-plan refusal `E6012` without any client `offline_shares_entitled` flag).

## 5. Tests Written
- `crates/basepass-store/tests/sendreq_sends.rs` (BP-17 Done-When):
  - `text_credential_and_file_sends_decrypt_cleanly_via_link_core`: proves text (generated BIP-39 passphrase + `E7804` missing-password check), credential (custom Argon2id password), and file attachment (sealed `BlobRef` + decrypted file bytes) Sends decrypt cleanly through `link-core` (`LinkClient` / `open_link_with_fetch`).
  - `vd_max_opens_one_burns_after_first_open_while_sender_offline`: proves `max_opens = 1` embeds `LINK_HINT_COUNTED_STORE`, opens once while sender is strictly offline, and rejects the second open with `E7806` (`LINK_MAX_OPENS_REACHED`).
  - `unpaid_vd_refusal_maps_to_send_plan_required_and_deletes_ephemeral_payload`: proves VD server `E6012` maps to `StoreError::SendPlanRequired` and hard-deletes the ephemeral `send_payloads` row.
  - `raw_s3_store_and_e7805_fall_back_to_devices_reach_when_max_opens_set`: proves both proactive `LinkStoreConfig::S3` detection and reactive `E7805` (`LINK_MAX_OPENS_NEEDS_DEVICE`) retry fall back to `LinkReach::Devices`.
  - `revoke_and_cleanup_expired_hard_delete_send_payloads_and_remote_objects`: proves revocation deletes remote store objects + local `send_payloads` row and marks `SendStatus::Revoked` (while preserving `SendKind`), and `cleanup_expired` marks expired sends and hard-deletes expired `send_payloads`.
  - `send_debug_output_redacts_all_secrets_and_url_fragments`: proves `Debug` output of `CreateSendRequest` and `CreatedSend` never leaks plaintext secrets, URL `#1` fragments, or generated passphrases.
- `crates/basepass-store/tests/sendreq_requests.rs` (BP-18 Done-When):
  - `responder_seals_credentials_and_file_to_pk_req_and_adversary_with_full_url_cannot_decrypt`: proves simulated responder verifies ML-DSA-65 + Ed25519 `CollectManifestV1` and seals credentials + inline file (`<= 32,764` B) to X-Wing `pk_req`; proves an attacker holding the complete request URL (`#1` fragment included), link password, `LinkKeys`, and wire submission cannot decrypt without `sk_req`; proves requester with `sk_req` unwraps cleanly; proves submissions exceeding `MAX_REQUEST_SUBMISSION_BYTES` (`32,764` B) fail with `LinkError::TooLarge`.
  - `request_service_end_to_end_create_ingest_import_to_vault_item_and_revoke`: proves `RequestService::create` (`LINK_FLAG_COLLECT`), `poll_submissions`, `ingest_decrypted_submission` into `payload_secret` Secret Column + sealed `BlobRef` `attachment_ref`, `auto_revoke_on_fulfilled`, `list_submissions`, `import_submission_as_item` into `vault_items` + `VaultStore::read_attachment`, and `revoke(id, purge = true, now_ms)`.
  - `request_validation_and_secret_redaction`: proves rejection of `Expiry::Never`, expiry `> 30` days, and `> 16` fields, plus strict `Debug` redaction of `CreatedDataRequest`, `SubmittedAnswer`, and `SubmittedAnswerValue`.

## 6. Post-Quantum
- **PQ / quantum-safe primitives used:**
  - **Request Links (`pk_req` / `sk_req`):** HPKE **X-Wing (`X25519 + ML-KEM-768`, `0x647a` + HKDF-SHA256 + ChaCha20-Poly1305)** via Private Base `link-core` / `sealed-envelope` (`seal_collect_submission`, `open_collect_submission`, `wrapping_key_from_seed_deterministic`, `generate_wrapping_key`). `sk_req` stays strictly inside the requester's encrypted Private Base vault and is never placed in request URLs.
  - **Send & Request Manifest Signatures:** **ML-DSA-65 + Ed25519** RFC 10073 strict AND-gate composite signatures via `link-core` (`seal_link_manifest`, `open_link_manifest`, `seal_collect_manifest`, `open_collect_manifest`).
  - **Symmetric / KDF / Hash:** 256-bit `XChaCha20-Poly1305` (with size-bucket padding), 256-bit `BLAKE3` keyed derivation & open proofs, `Argon2id` (64 MiB, `t = 3`, `p = 1`) link password stretching, and sealed Private Base blobs (`BlobStorageMode::Sealed`).
- **Still classical (with reasons):**
  - `link-core` internally uses an Ed25519 submit-authorization key (`LinkKeys::submit_verifying_key` / `sign_submit`) for Virtual Device request-link intake authentication; this is fixed by Private Base's `link-core` wire protocol (confidentiality of every submission remains protected by hybrid X-Wing HPKE + XChaCha20-Poly1305, and manifest authenticity remains protected by hybrid ML-DSA-65 + Ed25519). No classical crypto was introduced by `W2-SENDREQ`.

## 7. Requests for Unowned Files
- **Production Private Base project constants:** `W2-SENDREQ` tests consume `basepass_store::DEFAULT_PRIVATEBASE_APP_ID` (`16b298ce987a15b1100107555f7a8ca2`, defined once in `crates/basepass-store/src/vault.rs` alongside `pb_pub_live_9d8f2bccd9bfd2dbf0d1155d3b82892e`, region `eu-central`, environment `production`, and auth issuer `https://api.privatebase.io/v1/auth/apps/16b298ce987a15b1100107555f7a8ca2`) instead of placeholder `app_id` bytes. No secret keys are hard-coded and no control-plane API calls are made.
- **Root `Cargo.toml` (owned by integrator):** Pin all Private Base workspace crates (`privatebase`, `link-core`, `blob-chunks`, `device-keys`, `sealed-envelope`, `privatebase-crdt-merge`, `sqlite-change-capture`, `agent-seat`, `privatebase-native`) to rev `3e12d06799c0dc15796041d88f084756082569e8` (as specified in Contract Section 5.1).
- **`crates/basepass-store/Cargo.toml` (owned by `W2-STORE`):** Already verified — contains every required dependency (`privatebase`, `link-core`, `basepass-core`, `basepass-crypto`, `async-trait = "0.1.92"`, `getrandom`, `serde`, `serde_json`, `tokio`, `uuid`, `zeroize`, dev-dep `tempfile = "3.27.0"`). No extra dependencies needed.
- **Future Private Base bump (post-SQ-321):** Once Private Base **SQ-321** (conformance case 220) merges to `privatebase` `main`, update root `Cargo.toml` to that rev and confirm `PrivateBaseVdShareLinkBackend` in `crates/basepass-store/src/sends/backend.rs` binds cleanly against live VD-stored share links without any `offline_shares_entitled` flag.
