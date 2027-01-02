// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Optional browser Standalone Mode bridge over `privatebase-wasm` (`feature = "standalone-sync"`).
//!
//! Off by default so Paired Mode browser extensions and Send/Request web viewers remain
//! well within the `< 1.5 MiB` gzipped WASM budget. When enabled, re-exports Private Base's
//! browser key providers (`BrowserKeyProvider`, `PasskeyPrfKeyProvider`, `verify_m22_passkey_prf`,
//! `WebCryptoIndexedDbKeyProvider`), OPFS database & blob stores (`init_opfs_pool`,
//! `BrowserDatabase`, `BrowserBlobs`), relay live sync (`BrowserLiveConnection`,
//! `sync_browser_with_relay_peer`), account enrolment, recovery center, and secret-column
//! lock exports alongside Arxiph schema DDL and per-item AEAD seal/open helpers.
//!
//! NOTE: `connect_virtual_device` is intentionally never called or re-exported here because
//! `privatebase-wasm` returns `E1008` on `wasm32`; Standalone browser sync uses
//! `BrowserLiveConnection` / `sync_browser_with_relay_peer` over WebSocket relay.

use arxiph_core::item::{ItemContent, ItemMetadata, ItemPayload, SealablePayload, VaultItem};
use arxiph_crypto::secret::ExposeSecret;
use arxiph_crypto::{
    ItemKey, ItemType, SealedPayload, VaultItemKey, WrappedItemKey, open_item, seal_item,
    unwrap_item_key_with, wrap_item_key_with,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_arch = "wasm32")]
pub use privatebase_wasm::recovery_center::{
    BrowserPendingApproval, BrowserRecoveryKit, BrowserRecoveryRequest, bootstrap_account,
    check_kit_words, create_recovery_request, recover_account,
};
#[cfg(target_arch = "wasm32")]
pub use privatebase_wasm::secrets_lock_exports;
#[cfg(target_arch = "wasm32")]
pub use privatebase_wasm::{
    BrowserBlobs, BrowserDatabase, BrowserLiveConnection, create_enrolment_invite,
    create_new_account, init_opfs_pool, join_account_with_invite, sync_browser_with_relay_peer,
};
pub use privatebase_wasm::{
    BrowserKeyMode, BrowserKeyModeKind, BrowserKeyProvider, InMemoryBrowserKeyProvider,
    PasskeyPrfKeyProvider, PasskeyPrfVerification, WasmError, WebCryptoIndexedDbKeyProvider,
    build_browser_key_provider, verify_m22_passkey_prf,
};

const PRF_FINGERPRINT_CONTEXT: &str = "Arxiph 2026 wasm standalone prf fingerprint v1";

/// Maximum accepted item JSON payload size in Standalone Mode (`2 MiB`).
const MAX_STANDALONE_ITEM_JSON_BYTES: usize = 2 * 1024 * 1024;

/// All 14 Arxiph synced SQLite tables in canonical initialization order (mirrors
/// `arxiph_store::schema::SYNCED_TABLES`).
const STANDALONE_SYNCED_TABLES: &[&str] = &[
    "vault_meta",
    "folders",
    "vault_items",
    "item_custom_fields",
    "item_uris",
    "item_passkeys",
    "item_attachments",
    "tags",
    "item_tags",
    "send_payloads",
    "sends",
    "data_requests",
    "data_request_submissions",
    "activity_events",
];

/// Every `(table, column)` declared as a Private Base secret column.
const STANDALONE_SECRET_COLUMNS: &[(&str, &str)] = &[
    ("vault_meta", "vault_item_key"),
    ("vault_items", "wrapped_item_key"),
    ("vault_items", "username_secret"),
    ("vault_items", "password_secret"),
    ("vault_items", "totp_secret"),
    ("vault_items", "notes_secret"),
    ("vault_items", "payload_secret"),
    ("item_custom_fields", "value_secret"),
    ("item_passkeys", "private_key_secret"),
    ("item_passkeys", "prf_secret_seed"),
    ("item_attachments", "wrapped_file_key"),
    ("data_request_submissions", "payload_secret"),
];

/// Per-column value history retention policies.
const STANDALONE_COLUMN_HISTORY_DEPTHS: &[(&str, &str, u32)] = &[
    ("vault_items", "payload_secret", 50),
    ("vault_items", "password_secret", 20),
    ("vault_items", "totp_secret", 5),
    ("vault_items", "notes_secret", 10),
    ("item_custom_fields", "value_secret", 10),
];

/// Sealed blob-reference columns.
const STANDALONE_BLOB_COLUMNS: &[(&str, &str)] = &[
    ("item_attachments", "blob_ref"),
    ("send_payloads", "attachment_ref"),
    ("data_request_submissions", "attachment_ref"),
];

/// Canonical 14-table CRDT SQLite DDL + non-unique lookup indexes for `BrowserDatabase`.
///
/// Mirrors `arxiph_store::schema::SCHEMA_DDL` (including non-secret `has_totp` on `vault_items`).
const STANDALONE_SCHEMA_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS vault_meta (
        singleton TEXT PRIMARY KEY NOT NULL,
        vault_id TEXT NOT NULL DEFAULT '',
        vault_name TEXT NOT NULL DEFAULT '',
        vault_item_key BLOB NOT NULL DEFAULT X'',
        key_version INTEGER NOT NULL DEFAULT 1,
        security_level TEXT NOT NULL DEFAULT 'cnsa_2_0',
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS folders (
        id TEXT PRIMARY KEY NOT NULL,
        parent_id TEXT,
        name TEXT NOT NULL DEFAULT '',
        icon TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0,
        trashed_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS vault_items (
        id TEXT PRIMARY KEY NOT NULL,
        item_type INTEGER NOT NULL DEFAULT 1,
        folder_id TEXT,
        title TEXT NOT NULL DEFAULT '',
        subtitle TEXT,
        icon_hint TEXT NOT NULL DEFAULT '',
        favorite INTEGER NOT NULL DEFAULT 0,
        reprompt INTEGER NOT NULL DEFAULT 0,
        has_totp INTEGER NOT NULL DEFAULT 0,
        wrapped_item_key BLOB NOT NULL DEFAULT X'',
        key_version INTEGER NOT NULL DEFAULT 1,
        rev INTEGER NOT NULL DEFAULT 1,
        username_secret TEXT NOT NULL DEFAULT '',
        password_secret TEXT NOT NULL DEFAULT '',
        totp_secret TEXT NOT NULL DEFAULT '',
        notes_secret TEXT NOT NULL DEFAULT '',
        payload_secret BLOB NOT NULL DEFAULT X'',
        use_count INTEGER NOT NULL DEFAULT 0,
        last_used_at_ms INTEGER NOT NULL DEFAULT 0,
        password_changed_at_ms INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0,
        trashed_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS item_custom_fields (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        field_type TEXT NOT NULL DEFAULT 'text',
        label TEXT NOT NULL DEFAULT '',
        value_plain TEXT NOT NULL DEFAULT '',
        value_secret TEXT NOT NULL DEFAULT '',
        sort_order INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS item_uris (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        uri TEXT NOT NULL DEFAULT '',
        registered_domain TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL DEFAULT '',
        scheme TEXT NOT NULL DEFAULT '',
        match_type INTEGER NOT NULL DEFAULT -1,
        sort_order INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS item_passkeys (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        credential_id BLOB NOT NULL DEFAULT X'',
        rp_id TEXT NOT NULL DEFAULT '',
        rp_name TEXT,
        user_handle BLOB,
        user_name TEXT,
        user_display_name TEXT,
        key_algorithm INTEGER NOT NULL DEFAULT -7,
        private_key_secret BLOB NOT NULL DEFAULT X'',
        prf_secret_seed BLOB NOT NULL DEFAULT X'',
        sign_count INTEGER NOT NULL DEFAULT 0,
        discoverable INTEGER NOT NULL DEFAULT 1,
        backup_eligible INTEGER NOT NULL DEFAULT 1,
        backup_state INTEGER NOT NULL DEFAULT 1,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        last_used_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS item_attachments (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT NOT NULL DEFAULT '',
        file_name TEXT NOT NULL DEFAULT '',
        media_type TEXT,
        size_bytes INTEGER NOT NULL DEFAULT 0,
        blob_ref BLOB NOT NULL DEFAULT X'',
        wrapped_file_key BLOB NOT NULL DEFAULT X'',
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS tags (
        id TEXT PRIMARY KEY NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        color TEXT,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS item_tags (
        item_id TEXT NOT NULL,
        tag_id TEXT NOT NULL,
        PRIMARY KEY (item_id, tag_id)
    )",
    "CREATE TABLE IF NOT EXISTS send_payloads (
        id TEXT PRIMARY KEY NOT NULL,
        send_kind TEXT NOT NULL DEFAULT 'text',
        title TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}',
        attachment_ref BLOB,
        hide_sender INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS sends (
        id TEXT PRIMARY KEY NOT NULL,
        payload_id TEXT NOT NULL DEFAULT '',
        pb_link_id TEXT NOT NULL DEFAULT '',
        source_item_id TEXT,
        name TEXT NOT NULL DEFAULT '',
        send_kind TEXT NOT NULL DEFAULT 'text',
        status TEXT NOT NULL DEFAULT 'active',
        max_opens INTEGER,
        opens INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS data_requests (
        id TEXT PRIMARY KEY NOT NULL,
        pb_collect_link_id TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        prompt_schema_json TEXT NOT NULL DEFAULT '[]',
        target_folder_id TEXT,
        status TEXT NOT NULL DEFAULT 'open',
        max_submissions INTEGER NOT NULL DEFAULT 1,
        submission_count INTEGER NOT NULL DEFAULT 0,
        auto_revoke_on_fulfilled INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL DEFAULT 0,
        revoked_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS data_request_submissions (
        id TEXT PRIMARY KEY NOT NULL,
        request_id TEXT NOT NULL DEFAULT '',
        pb_submission_id TEXT NOT NULL DEFAULT '',
        responder_label TEXT,
        payload_secret BLOB NOT NULL DEFAULT X'',
        attachment_ref BLOB,
        imported_item_id TEXT,
        received_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS activity_events (
        id TEXT PRIMARY KEY NOT NULL,
        item_id TEXT,
        action TEXT NOT NULL DEFAULT '',
        actor_device_id TEXT NOT NULL DEFAULT '',
        detail_json TEXT NOT NULL DEFAULT '{}',
        occurred_at_ms INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE INDEX IF NOT EXISTS idx_vault_items_folder ON vault_items (folder_id)",
    "CREATE INDEX IF NOT EXISTS idx_vault_items_trashed ON vault_items (trashed_at_ms)",
    "CREATE INDEX IF NOT EXISTS idx_item_custom_fields_item ON item_custom_fields (item_id, sort_order)",
    "CREATE INDEX IF NOT EXISTS idx_item_uris_item ON item_uris (item_id, sort_order)",
    "CREATE INDEX IF NOT EXISTS idx_item_uris_domain ON item_uris (registered_domain)",
    "CREATE INDEX IF NOT EXISTS idx_item_passkeys_item ON item_passkeys (item_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_passkeys_rp ON item_passkeys (rp_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_attachments_item ON item_attachments (item_id)",
    "CREATE INDEX IF NOT EXISTS idx_item_tags_tag ON item_tags (tag_id)",
    "CREATE INDEX IF NOT EXISTS idx_sends_status ON sends (status)",
    "CREATE INDEX IF NOT EXISTS idx_data_requests_status ON data_requests (status)",
    "CREATE INDEX IF NOT EXISTS idx_data_request_submissions_req ON data_request_submissions (request_id)",
    "CREATE INDEX IF NOT EXISTS idx_activity_events_time ON activity_events (occurred_at_ms)",
];

#[cold]
fn hex_decode_err(label: &str) -> String {
    format!("invalid 32-byte hex encoding for {label}")
}

fn decode_hex_32(input: &str, label: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = input.trim();
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed, out.as_mut_slice()).map_err(|_| hex_decode_err(label))?;
    Ok(out)
}

#[derive(Serialize)]
struct PasskeyPrfVerificationReceipt {
    verified: bool,
    mode: BrowserKeyModeKind,
    prf_fingerprint_hex: String,
}

#[derive(Serialize)]
struct KeyModeValidationResult {
    valid: bool,
    mode: BrowserKeyModeKind,
}

#[derive(Serialize)]
struct ColumnHistoryPolicyDto {
    table: &'static str,
    column: &'static str,
    max_versions: u32,
}

#[derive(Serialize)]
struct StandaloneSchemaDescriptorDto {
    schema_version: u32,
    ddl: &'static [&'static str],
    synced_tables: &'static [&'static str],
    secret_columns: &'static [(&'static str, &'static str)],
    column_history_depths: Vec<ColumnHistoryPolicyDto>,
    blob_columns: &'static [(&'static str, &'static str)],
}

#[derive(Deserialize)]
struct StandaloneItemInput {
    metadata: ItemMetadata,
    payload: ItemPayload,
}

#[derive(Serialize)]
struct StandaloneSealedRowDto {
    metadata: ItemMetadata,
    has_totp: bool,
    has_passkey: bool,
    wrapped_item_key: WrappedItemKey,
    wrapped_item_key_b64: String,
    sealed_payload: SealedPayload,
    sealed_payload_b64: String,
    key_version: u32,
    rev: u64,
}

#[derive(Deserialize)]
struct StandaloneWrappedRowInput {
    metadata: ItemMetadata,
    wrapped_item_key: WrappedItemKey,
    sealed_payload: SealedPayload,
}

#[derive(Serialize)]
struct StandaloneOpenedItemDto<'a> {
    metadata: &'a ItemMetadata,
    payload: SealablePayload<'a>,
}

/// Return the canonical Arxiph 14-table CRDT SQLite schema DDL, synced table list, secret
/// column declarations, per-column history depths, and sealed blob columns as JSON for
/// Standalone Mode `BrowserDatabase` initialization.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
#[must_use]
pub fn standalone_schema_ddl_json() -> String {
    let column_history_depths = STANDALONE_COLUMN_HISTORY_DEPTHS
        .iter()
        .map(|&(table, column, max_versions)| ColumnHistoryPolicyDto {
            table,
            column,
            max_versions,
        })
        .collect();

    let descriptor = StandaloneSchemaDescriptorDto {
        schema_version: 1,
        ddl: STANDALONE_SCHEMA_DDL,
        synced_tables: STANDALONE_SYNCED_TABLES,
        secret_columns: STANDALONE_SECRET_COLUMNS,
        column_history_depths,
        blob_columns: STANDALONE_BLOB_COLUMNS,
    };

    serde_json::to_string(&descriptor)
        .expect("static StandaloneSchemaDescriptorDto must serialize to JSON")
}

/// Validate, synchronize non-secret metadata, wrap a fresh 256-bit per-item [`ItemKey`] under
/// `vault_item_key_hex`, and AEAD-seal a Arxiph vault item (`{"metadata": ..., "payload": ...}`)
/// for storage in Standalone Mode `BrowserDatabase`.
///
/// Zeroizes all intermediate key material and plaintext payload bytes on drop.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_seal_item_json(
    vault_item_key_hex: &str,
    item_json: &str,
) -> Result<String, String> {
    if item_json.len() > MAX_STANDALONE_ITEM_JSON_BYTES {
        return Err(format!(
            "item_json exceeds maximum allowed {} bytes",
            MAX_STANDALONE_ITEM_JSON_BYTES
        ));
    }

    let raw_vault_item_key = decode_hex_32(vault_item_key_hex, "vault_item_key_hex")?;
    let vault_item_key = VaultItemKey::from_bytes(*raw_vault_item_key);
    drop(raw_vault_item_key);

    let parsed: StandaloneItemInput = serde_json::from_str(item_json)
        .map_err(|err| format!("invalid standalone item JSON ({:?})", err.classify()))?;

    let mut item =
        VaultItem::new(parsed.metadata, parsed.payload).map_err(|err| err.to_string())?;
    item.sync_metadata_from_payload();
    if item.metadata.rev == 0 {
        item.metadata.rev = 1;
    }
    if item.metadata.key_version == 0 {
        item.metadata.key_version = 1;
    }

    let has_totp = matches!(
        &item.payload.content,
        ItemContent::Login(login) if login.totp.is_some()
    );
    let has_passkey = item.metadata.item_type == ItemType::Passkey
        || matches!(
            &item.payload.content,
            ItemContent::Login(login) if !login.passkeys.is_empty()
        );

    let item_key = ItemKey::try_generate().map_err(|err| err.to_string())?;
    let vault_uuid = item.metadata.vault_id.as_uuid();
    let item_uuid = item.metadata.id.as_uuid();

    let wrapped_item_key = wrap_item_key_with(
        &vault_item_key,
        vault_uuid,
        item_uuid,
        item.metadata.key_version,
        &item_key,
    )
    .map_err(|err| err.to_string())?;

    let plaintext = item.to_sealable_json().map_err(|err| err.to_string())?;
    let sealed_payload = seal_item(
        &item_key,
        vault_uuid,
        item_uuid,
        item.metadata.item_type,
        item.metadata.rev,
        plaintext.expose_secret(),
    )
    .map_err(|err| err.to_string())?;

    drop(plaintext);
    drop(item_key);
    drop(vault_item_key);

    let wrapped_item_key_bytes = serde_json::to_vec(&wrapped_item_key)
        .map_err(|err| format!("failed to encode wrapped_item_key: {err}"))?;
    let sealed_payload_bytes = serde_json::to_vec(&sealed_payload)
        .map_err(|err| format!("failed to encode sealed_payload: {err}"))?;

    let key_version = item.metadata.key_version;
    let rev = item.metadata.rev;
    let out = StandaloneSealedRowDto {
        metadata: item.metadata,
        has_totp,
        has_passkey,
        wrapped_item_key,
        wrapped_item_key_b64: STANDARD.encode(&wrapped_item_key_bytes),
        sealed_payload,
        sealed_payload_b64: STANDARD.encode(&sealed_payload_bytes),
        key_version,
        rev,
    };

    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize standalone sealed row: {err}"))
}

/// Unwrap the per-item [`ItemKey`] under `vault_item_key_hex`, authenticate and decrypt a
/// Standalone Mode wrapped vault row (`{"metadata", "wrapped_item_key", "sealed_payload"}`),
/// and return the decrypted `{"metadata", "payload"}` JSON.
///
/// Fails closed on any vault/item/type/revision AAD mismatch or ciphertext tampering, and
/// zeroizes all keys and plaintext buffers before returning.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_open_item_json(
    vault_item_key_hex: &str,
    wrapped_row_json: &str,
) -> Result<String, String> {
    if wrapped_row_json.len() > MAX_STANDALONE_ITEM_JSON_BYTES {
        return Err(format!(
            "wrapped_row_json exceeds maximum allowed {} bytes",
            MAX_STANDALONE_ITEM_JSON_BYTES
        ));
    }

    let raw_vault_item_key = decode_hex_32(vault_item_key_hex, "vault_item_key_hex")?;
    let vault_item_key = VaultItemKey::from_bytes(*raw_vault_item_key);
    drop(raw_vault_item_key);

    let row: StandaloneWrappedRowInput = serde_json::from_str(wrapped_row_json)
        .map_err(|err| format!("invalid standalone wrapped row JSON ({:?})", err.classify()))?;

    let vault_uuid = row.metadata.vault_id.as_uuid();
    let item_uuid = row.metadata.id.as_uuid();

    let item_key = unwrap_item_key_with(
        &vault_item_key,
        vault_uuid,
        item_uuid,
        &row.wrapped_item_key,
    )
    .map_err(|err| err.to_string())?;
    drop(vault_item_key);

    let plaintext = open_item(
        &item_key,
        vault_uuid,
        item_uuid,
        row.metadata.item_type,
        row.metadata.rev,
        &row.sealed_payload,
    )
    .map_err(|err| err.to_string())?;
    drop(item_key);

    let payload = ItemPayload::from_opened_json(&plaintext).map_err(|err| err.to_string())?;
    drop(plaintext);

    if payload.item_type() != row.metadata.item_type {
        return Err(format!(
            "opened payload item_type {:?} does not match metadata item_type {:?}",
            payload.item_type(),
            row.metadata.item_type
        ));
    }

    let dto = StandaloneOpenedItemDto {
        metadata: &row.metadata,
        payload: payload.as_sealable(),
    };
    let json = serde_json::to_string(&dto).map_err(|err| {
        format!(
            "failed to serialize opened standalone item ({:?})",
            err.classify()
        )
    })?;
    drop(payload);
    Ok(json)
}

/// Enforce Private Base's M22 passkey PRF acceptance gate across two independent WebAuthn
/// ceremonies and verify that a companion non-passkey recovery factor is configured.
///
/// Zeroizes all intermediate PRF outputs on drop and returns a secret-free verification
/// receipt containing only a domain-separated BLAKE3 fingerprint (never raw PRF bytes).
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_verify_passkey_prf_json(
    first_prf_hex: &str,
    second_prf_hex: &str,
    companion_factor_configured: bool,
) -> Result<String, String> {
    let first = decode_hex_32(first_prf_hex, "first_prf_hex")?;
    let second = decode_hex_32(second_prf_hex, "second_prf_hex")?;

    let input = PasskeyPrfVerification {
        first_output: *first,
        second_output: *second,
        companion_factor_configured,
    };
    let mut verified_secret = verify_m22_passkey_prf(&input).map_err(|err| err.to_string())?;
    let fingerprint = blake3::derive_key(PRF_FINGERPRINT_CONTEXT, &verified_secret);
    verified_secret.zeroize();

    let receipt = PasskeyPrfVerificationReceipt {
        verified: true,
        mode: BrowserKeyModeKind::PasskeyPrf,
        prf_fingerprint_hex: hex::encode(&fingerprint[..16]),
    };

    serde_json::to_string(&receipt)
        .map_err(|err| format!("failed to serialize PRF verification receipt: {err}"))
}

/// Validate a JSON-encoded [`BrowserKeyMode`] configuration by constructing its
/// [`BrowserKeyProvider`] via [`build_browser_key_provider`].
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn standalone_validate_key_mode_json(key_mode_json: &str) -> Result<String, String> {
    let mode: BrowserKeyMode = serde_json::from_str(key_mode_json)
        .map_err(|err| format!("invalid BrowserKeyMode JSON ({:?})", err.classify()))?;
    let provider = build_browser_key_provider(&mode).map_err(|err| err.to_string())?;
    let out = KeyModeValidationResult {
        valid: true,
        mode: provider.mode(),
    };
    serde_json::to_string(&out)
        .map_err(|err| format!("failed to serialize key mode validation result: {err}"))
}
