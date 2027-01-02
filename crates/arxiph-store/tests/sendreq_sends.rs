// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration tests for Arxiph Sends (BP-17) over `link-core` and the narrow
//! `VdShareLinkBackend` seam (SQ-321).
//!
//! Proves all BP-17 Done-When criteria without requiring a live Virtual Device server or
//! setting any client-side offline-share entitlement flag:
//! 1. Text, credential, and file attachment Sends copy only explicitly selected fields into
//!    ephemeral `send_payloads` (and sealed `BlobRef` for files) and decrypt cleanly through
//!    `link-core` (`LinkClient` / `OpenedLink`), including password-protected Sends.
//! 2. VD-backed `max_opens = 1` enforces burn-after-first-open (`E7806` `LINK_MAX_OPENS_REACHED`)
//!    while the sender is offline via `LINK_HINT_COUNTED_STORE` and `verify_link_request_proof`.
//! 3. Unpaid VD refusal (`E6012`) maps to `StoreError::SendPlanRequired` and hard-deletes the
//!    ephemeral `send_payloads` row so no plaintext lingers.
//! 4. Raw S3 / non-counting stores automatically fall back to `LinkReach::Devices` when
//!    `max_opens` is set.
//! 5. Revoking a Send hard-deletes `send_payloads`, marks `sends.status = 'revoked'`, and
//!    deletes remote store objects.
//! 6. `cleanup_expired` marks expired Sends as `Expired` and hard-deletes expired `send_payloads`.
//! 7. Secret fields, URL fragments, and generated passphrases are redacted in `Debug`.

use std::collections::{HashMap, HashSet};
use std::io::Read as _;
use std::sync::{Arc, Mutex};

use arxiph_crypto::secret::{ExposeSecret, REDACTED, secret_bytes, secret_string};
use arxiph_store::sends::{
    CreateSendRequest, DEFAULT_SEND_LINK_BASE, PrivateBaseVdShareLinkBackend, SendKind,
    SendService, SendStatus, VD_PLAN_REQUIRED_ERROR_CODE, VdShareLinkBackend,
    decode_send_payload_json, map_vd_link_error,
};
use arxiph_store::{
    ArxiphVault, DEFAULT_PRIVATEBASE_APP_ID, StoreError, VaultOpenOptions, VaultProfile,
};
use link_core::{
    LINK_FLAG_PASSWORD, LINK_ROWS_FORMAT, LINK_ROWS_MIME, LinkCell, LinkContentKind, LinkError,
    LinkFetch, LinkFragmentV1, LinkHint, LinkKeys, LinkLocator, LinkManifestV1, LinkRequest,
    LinkRequestEnvelope, LinkResponse, LinkRowsDocument, LinkRowsTable, LinkSecret, StoreHint,
    build_link_entry, content_fingerprint, encode_link_url, encode_rows_document,
    generate_link_passphrase, generate_link_signing_seed, link_key_fingerprint,
    link_signing_key_from_seed, seal_link_chunk, seal_link_manifest, store_object_path,
    stretch_link_password, validate_custom_link_password, verify_link_request_proof,
};
use privatebase::sync_engine::links::open::open_link_with_fetch;
use privatebase::{
    Expiry, LinkAvailability, LinkConfig, LinkMode, LinkOptions, LinkPassword, LinkReach,
    LinkS3StoreConfig, LinkStoreConfig, LinkTarget, OpenBlobOptions, OpenLinkOptions, OpenedLink,
    QueryRowExt as _, RevokeLinkOptions, RevokeLinkReport, ShareLink, SqlValue,
    blob_ref_from_sql_value,
};
use tempfile::TempDir;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const MOCK_VD_STORE_URL: &str = "https://vd.mock.arxiph.test/l/v1";

fn arxiph_app_id_bytes() -> [u8; 16] {
    let mut app_id = [0u8; 16];
    hex::decode_to_slice(DEFAULT_PRIVATEBASE_APP_ID, &mut app_id)
        .expect("DEFAULT_PRIVATEBASE_APP_ID must be 32 hex chars");
    app_id
}

async fn open_test_vault() -> (TempDir, ArxiphVault) {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("personal.db");

    let pb_opts = privatebase::Options {
        keystore: privatebase::QuickstartKeystore::InMemoryTest,
        network_enabled: false,
        lan_discovery: false,
        relay_presence_discovery: false,
        ephemeral: true,
        ..privatebase::Options::default()
    };

    let opts = VaultOpenOptions {
        profile: VaultProfile::Desktop,
        vault_name: "Personal".to_owned(),
        lock_config: privatebase::LockConfig::default(),
        privatebase_options: pb_opts,
        ..VaultOpenOptions::default()
    };
    let vault = ArxiphVault::open(&db_path, opts)
        .await
        .expect("open ArxiphVault");
    (dir, vault)
}

#[derive(Clone)]
struct StoredVdLink {
    locator: LinkLocator,
    store_open_key: [u8; 32],
    manifest_object: Vec<u8>,
    chunks: HashMap<[u8; 32], Vec<u8>>,
    max_opens: Option<u32>,
    opens_used: u32,
    valid_tokens: HashSet<[u8; 16]>,
    revoked: bool,
    store_objects_deleted: bool,
}

#[derive(Default)]
struct MockVdState {
    by_locator: HashMap<[u8; 16], StoredVdLink>,
    locator_by_link_id: HashMap<String, [u8; 16]>,
    observed_reaches: Vec<LinkReach>,
    next_id: u32,
}

#[derive(Clone, Copy)]
enum MockVdMode {
    PaidVirtualDevice,
    UnpaidPlanRequired,
    RejectAutoCountedWithE7805,
}

struct MockVdShareLinkBackend {
    pb: Arc<privatebase::PrivateBase>,
    mode: MockVdMode,
    now_ms: u64,
    state: Arc<Mutex<MockVdState>>,
}

impl MockVdShareLinkBackend {
    fn new(pb: Arc<privatebase::PrivateBase>, mode: MockVdMode, now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            pb,
            mode,
            now_ms,
            state: Arc::new(Mutex::new(MockVdState::default())),
        })
    }

    fn is_remote_deleted(&self, pb_link_id: &str) -> bool {
        let guard = self.state.lock().expect("lock mock vd state");
        guard
            .locator_by_link_id
            .get(pb_link_id)
            .and_then(|loc| guard.by_locator.get(loc))
            .is_some_and(|entry| entry.store_objects_deleted && entry.revoked)
    }

    fn observed_reaches(&self) -> Vec<LinkReach> {
        self.state
            .lock()
            .expect("lock mock vd state")
            .observed_reaches
            .clone()
    }
}

struct MockOfflineVdFetch {
    state: Arc<Mutex<MockVdState>>,
    now_ms: u64,
}

#[async_trait::async_trait]
impl LinkFetch for MockOfflineVdFetch {
    async fn device_request(
        &self,
        _hints: &[LinkHint],
        _envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        // Sender is strictly offline.
        Err(LinkError::Transport("sender device is offline".to_owned()))
    }

    async fn store_get(&self, _base_url: &str, path: &str) -> Result<Option<Vec<u8>>, LinkError> {
        let guard = self.state.lock().expect("lock state");
        for entry in guard.by_locator.values() {
            let is_manifest = store_object_path(entry.locator, None) == path;
            if entry.revoked && is_manifest {
                return Err(LinkError::Revoked("link was revoked".to_owned()));
            }
            if entry.store_objects_deleted || entry.revoked {
                continue;
            }
            if is_manifest {
                return Ok(Some(entry.manifest_object.clone()));
            }
            for (&cid, obj) in &entry.chunks {
                if store_object_path(entry.locator, Some(cid)) == path {
                    return Ok(Some(obj.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn store_request(
        &self,
        _base_url: &str,
        envelope: &LinkRequestEnvelope,
    ) -> Result<LinkResponse, LinkError> {
        let mut guard = self.state.lock().expect("lock state");
        let Some(entry) = guard.by_locator.get_mut(&envelope.locator) else {
            return Ok(LinkResponse::Error {
                code: 7815,
                message: "link not found".to_owned(),
            });
        };
        if entry.revoked || entry.store_objects_deleted {
            return Ok(LinkResponse::Error {
                code: 7801,
                message: "link was revoked".to_owned(),
            });
        }
        if verify_link_request_proof(&entry.store_open_key, envelope, self.now_ms).is_err() {
            return Ok(LinkResponse::Error {
                code: 7803,
                message: "invalid store open proof or wrong password".to_owned(),
            });
        }

        match envelope.request {
            LinkRequest::Open => {
                if let Some(max) = entry.max_opens
                    && entry.opens_used >= max
                {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "max opens reached".to_owned(),
                    });
                }
                entry.opens_used = entry.opens_used.saturating_add(1);
                let mut tok = [0u8; 16];
                tok[0..4].copy_from_slice(&entry.opens_used.to_le_bytes());
                entry.valid_tokens.insert(tok);
                let opens_left = entry
                    .max_opens
                    .map(|max| max.saturating_sub(entry.opens_used));
                Ok(LinkResponse::Opened {
                    open_token: tok,
                    opens_left,
                })
            }
            LinkRequest::GetManifest { open_token } => {
                let Some(tok) = open_token else {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "open token required".to_owned(),
                    });
                };
                if !entry.valid_tokens.contains(&tok) {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "invalid open token".to_owned(),
                    });
                }
                Ok(LinkResponse::Manifest {
                    object: entry.manifest_object.clone(),
                })
            }
            LinkRequest::GetChunk {
                chunk_id,
                open_token,
            } => {
                let Some(tok) = open_token else {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "open token required".to_owned(),
                    });
                };
                if !entry.valid_tokens.contains(&tok) {
                    return Ok(LinkResponse::Error {
                        code: 7806,
                        message: "invalid open token".to_owned(),
                    });
                }
                match entry.chunks.get(&chunk_id) {
                    Some(obj) => Ok(LinkResponse::Chunk {
                        object: obj.clone(),
                    }),
                    None => Ok(LinkResponse::Error {
                        code: 7815,
                        message: "chunk not found".to_owned(),
                    }),
                }
            }
            _ => Ok(LinkResponse::Error {
                code: 7812,
                message: "unsupported store request".to_owned(),
            }),
        }
    }

    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

#[async_trait::async_trait]
impl VdShareLinkBackend for MockVdShareLinkBackend {
    async fn create_vd_stored_link(
        &self,
        target: LinkTarget,
        options: LinkOptions,
    ) -> Result<ShareLink, StoreError> {
        {
            let mut guard = self.state.lock().expect("lock state");
            guard.observed_reaches.push(options.reach);
        }

        match self.mode {
            MockVdMode::UnpaidPlanRequired if options.reach == LinkReach::Auto => {
                return Err(StoreError::SendPlanRequired {
                    code: VD_PLAN_REQUIRED_ERROR_CODE,
                    message: "Virtual Device plan required for offline sends (E6012)".to_owned(),
                });
            }
            MockVdMode::RejectAutoCountedWithE7805
                if options.reach == LinkReach::Auto && options.max_opens.is_some() =>
            {
                return Err(StoreError::Link {
                    code: privatebase::error_codes::LINK_MAX_OPENS_NEEDS_DEVICE,
                    message: "store cannot count opens atomically".to_owned(),
                });
            }
            _ => {}
        }

        let payload_id = match &target {
            LinkTarget::Row {
                table,
                key: SqlValue::Text(id),
            } if table == "send_payloads" => id.clone(),
            _ => {
                return Err(StoreError::Validation(
                    "expected send_payloads row target".to_owned(),
                ));
            }
        };

        // Read the non-secret send_payloads row from SQLite just like Private Base share_link does.
        let qr = self
            .pb
            .query(
                "SELECT id, send_kind, title, payload_json, attachment_ref, hide_sender, created_at_ms \
                 FROM send_payloads WHERE id = ?1",
                [payload_id.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;
        let row = qr.rows.first().expect("send_payloads row must exist");

        let send_kind = row.as_str(1).unwrap_or("text").to_owned();
        let title = row.as_str(2).unwrap_or("").to_owned();
        let payload_json = row.as_str(3).unwrap_or("{}").to_owned();
        let attachment_ref = row.get(4).and_then(blob_ref_from_sql_value);
        let hide_sender = row.as_i64(5).unwrap_or(0);
        let created_at_ms = row.as_i64(6).unwrap_or(0);

        let secret = LinkSecret::generate();
        let locator = link_core::derive_locator(&secret);

        let (generated_password, stretched_pw) = match &options.password {
            LinkPassword::None => (None, None),
            LinkPassword::Generate => {
                let phrase = generate_link_passphrase();
                let stretched = stretch_link_password(&phrase, locator).expect("stretch");
                (Some(phrase), Some(stretched))
            }
            LinkPassword::Custom(pw) => {
                validate_custom_link_password(pw).map_err(|err| StoreError::Link {
                    code: u32::from(err.code()),
                    message: err.to_string(),
                })?;
                let stretched = stretch_link_password(pw, locator).expect("stretch");
                (None, Some(stretched))
            }
        };

        let keys = LinkKeys::derive(&secret, stretched_pw.as_ref());
        let signing_seed = generate_link_signing_seed();
        let signing_key = link_signing_key_from_seed(&signing_seed).expect("signing key");
        let link_fpr = link_key_fingerprint(signing_key.verifying_key());

        let mut all_entries = Vec::new();
        let mut sealed_chunks: HashMap<[u8; 32], Vec<u8>> = HashMap::new();

        let att_cell = if let Some(ref bref) = attachment_ref {
            let mut reader = self
                .pb
                .open_blob(bref, OpenBlobOptions::fail_fast())
                .map_err(StoreError::from_privatebase)?;
            let mut file_bytes = Vec::new();
            reader
                .read_to_end(&mut file_bytes)
                .map_err(StoreError::Io)?;

            let file_name = bref
                .name
                .clone()
                .unwrap_or_else(|| "attachment.bin".to_owned());
            let file_path = format!(
                "files/{}/{file_name}",
                privatebase::blob_id_hex(&bref.blob_id)
            );
            let file_mime = bref
                .media_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            let (file_entry, file_chunks) =
                build_link_entry(&keys, &file_path, &file_mime, &file_bytes);
            for (cid, plain) in file_chunks {
                let sealed = seal_link_chunk(&keys, cid, &plain).expect("seal file chunk");
                sealed_chunks.insert(cid, sealed);
            }
            all_entries.push(file_entry);
            LinkCell::File {
                path: file_path,
                name: bref.name.clone(),
                size: file_bytes.len() as u64,
                mime: bref.media_type.clone(),
            }
        } else {
            LinkCell::Null
        };

        let rows_doc = LinkRowsDocument {
            format: LINK_ROWS_FORMAT.to_owned(),
            database: "personal".to_owned(),
            root: Some("send_payloads".to_owned()),
            tables: vec![LinkRowsTable {
                name: "send_payloads".to_owned(),
                primary_key: vec!["id".to_owned()],
                columns: vec![
                    "id".to_owned(),
                    "send_kind".to_owned(),
                    "title".to_owned(),
                    "payload_json".to_owned(),
                    "attachment_ref".to_owned(),
                    "hide_sender".to_owned(),
                    "created_at_ms".to_owned(),
                ],
                withheld: Vec::new(),
                rows: vec![vec![
                    LinkCell::Text(payload_id),
                    LinkCell::Text(send_kind),
                    LinkCell::Text(title),
                    LinkCell::Text(payload_json),
                    att_cell,
                    LinkCell::Integer(hide_sender),
                    LinkCell::Integer(created_at_ms),
                ]],
            }],
        };

        let rows_bytes = encode_rows_document(&rows_doc).expect("encode rows.json");
        let (rows_entry, rows_chunks) =
            build_link_entry(&keys, "rows.json", LINK_ROWS_MIME, &rows_bytes);
        for (cid, plain) in rows_chunks {
            let sealed = seal_link_chunk(&keys, cid, &plain).expect("seal rows chunk");
            sealed_chunks.insert(cid, sealed);
        }
        all_entries.insert(0, rows_entry);

        let expires_at_ms = options
            .expires
            .resolve(self.now_ms)
            .map_err(StoreError::from_privatebase)?;

        let manifest = LinkManifestV1 {
            locator: locator.0,
            app_id: arxiph_app_id_bytes(),
            kind: LinkContentKind::Rows,
            title: options.title.clone(),
            live: options.live,
            edit: options.mode == LinkMode::Edit,
            version: 1,
            built_at_ms: self.now_ms,
            expires_at_ms: expires_at_ms.unwrap_or(0),
            content_fingerprint: content_fingerprint(&all_entries),
            entries: all_entries,
            join: None,
        };
        let manifest_object =
            seal_link_manifest(&keys, &manifest, &signing_key).expect("seal manifest");

        let hint = if options.max_opens.is_some() && options.reach == LinkReach::Auto {
            LinkHint::CountedStore(StoreHint {
                base_url: MOCK_VD_STORE_URL.to_owned(),
            })
        } else {
            LinkHint::Store(StoreHint {
                base_url: MOCK_VD_STORE_URL.to_owned(),
            })
        };

        let mut flags = 0u8;
        if !matches!(options.password, LinkPassword::None) {
            flags |= LINK_FLAG_PASSWORD;
        }
        let expires_min = expires_at_ms
            .map(|ms| u32::try_from(ms.div_ceil(60_000)).unwrap_or(u32::MAX))
            .unwrap_or(0);
        let fragment = LinkFragmentV1 {
            secret: *secret.as_bytes(),
            link_fpr,
            flags,
            expires_min,
            hints: vec![hint.to_raw().expect("raw hint")],
        };

        let base = options
            .link_base
            .as_deref()
            .unwrap_or(DEFAULT_SEND_LINK_BASE);
        let url = encode_link_url(base, &fragment).expect("encode link url");

        let pb_link_id = {
            let mut guard = self.state.lock().expect("lock state");
            guard.next_id = guard.next_id.saturating_add(1);
            let id = format!("lk_{:032x}", guard.next_id);
            guard.locator_by_link_id.insert(id.clone(), locator.0);
            guard.by_locator.insert(
                locator.0,
                StoredVdLink {
                    locator,
                    store_open_key: *keys.store_open_key(),
                    manifest_object,
                    chunks: sealed_chunks,
                    max_opens: options.max_opens,
                    opens_used: 0,
                    valid_tokens: HashSet::new(),
                    revoked: false,
                    store_objects_deleted: false,
                },
            );
            id
        };

        let availability = if options.reach == LinkReach::Devices {
            LinkAvailability::WhileYourDevicesAreOnline
        } else {
            LinkAvailability::Anytime
        };

        Ok(ShareLink {
            id: pb_link_id,
            url,
            lan_url: None,
            password: generated_password,
            target,
            mode: options.mode,
            live: options.live,
            expires_at_ms,
            max_opens: options.max_opens,
            opens: 0,
            availability,
            warnings: Vec::new(),
            created_at_ms: self.now_ms,
            revoked_at_ms: None,
            share_id: None,
            members_joined: 0,
        })
    }

    async fn resolve_vd_stored_link(
        &self,
        url: &str,
        options: OpenLinkOptions,
    ) -> Result<OpenedLink, StoreError> {
        let fetch = MockOfflineVdFetch {
            state: Arc::clone(&self.state),
            now_ms: self.now_ms,
        };
        open_link_with_fetch(fetch, url, &options)
            .await
            .map_err(StoreError::from_privatebase)
    }

    async fn revoke_vd_stored_link(
        &self,
        id_or_url: &str,
        _options: RevokeLinkOptions,
    ) -> Result<RevokeLinkReport, StoreError> {
        let mut guard = self.state.lock().expect("lock state");
        let Some(&loc) = guard.locator_by_link_id.get(id_or_url) else {
            return Err(StoreError::Link {
                code: privatebase::error_codes::LINK_NOT_FOUND,
                message: format!("unknown link {id_or_url}"),
            });
        };
        if let Some(entry) = guard.by_locator.get_mut(&loc) {
            entry.revoked = true;
            entry.store_objects_deleted = true;
            entry.manifest_object.clear();
            entry.chunks.clear();
            entry.valid_tokens.clear();
        }
        Ok(RevokeLinkReport {
            stopped_serving: true,
            store_copy_deleted: true,
            members_revoked: 0,
            note: privatebase::sync_engine::links::LINK_REVOKE_NOTE.to_owned(),
        })
    }
}

#[tokio::test]
async fn text_credential_and_file_sends_decrypt_cleanly_via_link_core() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend.clone());

    // 1. Text Send (with generated BIP-39 passphrase).
    let text_send = svc
        .create(
            CreateSendRequest {
                name: "Wifi Guest Note".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("guest-wifi-pass-9876".to_owned())),
                username: None,
                password: None,
                notes: Some(secret_string("Valid until Sunday".to_owned())),
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: true,
                expires: Expiry::days(3),
                password_mode: LinkPassword::Generate,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create text send");

    assert!(
        text_send
            .url
            .expose_secret()
            .starts_with(DEFAULT_SEND_LINK_BASE)
    );
    assert!(text_send.url.expose_secret().contains("#1"));
    let gen_pw = text_send
        .generated_password
        .as_ref()
        .expect("generated passphrase");

    // Opening without password must fail with E7804 (LINK_PASSWORD_REQUIRED).
    let missing_pw_err = backend
        .resolve_vd_stored_link(text_send.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect_err("password required");
    assert_eq!(
        missing_pw_err.privatebase_code(),
        Some(privatebase::error_codes::LINK_PASSWORD_REQUIRED)
    );

    // Opening with generated passphrase decrypts rows.json cleanly.
    let opened_text = backend
        .resolve_vd_stored_link(
            text_send.url.expose_secret(),
            OpenLinkOptions {
                password: Some(gen_pw.expose_secret().to_owned()),
                ..OpenLinkOptions::default()
            },
        )
        .await
        .expect("open text send");
    let rows = opened_text.rows().expect("rows doc");
    assert_eq!(rows.tables[0].name, "send_payloads");
    let LinkCell::Text(ref payload_json) = rows.tables[0].rows[0][3] else {
        panic!("expected payload_json text cell");
    };
    let decoded_text = decode_send_payload_json(payload_json).expect("decode text payload");
    assert_eq!(decoded_text.kind, SendKind::Text);
    assert!(decoded_text.hide_sender);
    assert_eq!(
        decoded_text.text.as_ref().map(ExposeSecret::expose_secret),
        Some("guest-wifi-pass-9876")
    );
    assert_eq!(
        decoded_text.notes.as_ref().map(ExposeSecret::expose_secret),
        Some("Valid until Sunday")
    );
    assert!(decoded_text.password.is_none());

    // 2. Credential Send (custom Argon2id password).
    let cred_send = svc
        .create(
            CreateSendRequest {
                name: "Staging DB Login".to_owned(),
                kind: SendKind::Credential,
                source_item_id: None,
                text: None,
                username: Some("staging_ro".to_owned()),
                password: Some(secret_string("s3cr3t-db-pw!#42".to_owned())),
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::hours(12),
                password_mode: LinkPassword::Custom("long-shared-passphrase-2026".to_owned()),
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create credential send");

    let opened_cred = backend
        .resolve_vd_stored_link(
            cred_send.url.expose_secret(),
            OpenLinkOptions {
                password: Some("long-shared-passphrase-2026".to_owned()),
                ..OpenLinkOptions::default()
            },
        )
        .await
        .expect("open credential send");
    let cred_rows = opened_cred.rows().expect("cred rows");
    let LinkCell::Text(ref cred_json) = cred_rows.tables[0].rows[0][3] else {
        panic!("expected payload_json text cell");
    };
    let decoded_cred = decode_send_payload_json(cred_json).expect("decode cred payload");
    assert_eq!(decoded_cred.kind, SendKind::Credential);
    assert_eq!(decoded_cred.username.as_deref(), Some("staging_ro"));
    assert_eq!(
        decoded_cred
            .password
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("s3cr3t-db-pw!#42")
    );

    // 3. File attachment Send (sealed BlobRef in send_payloads.attachment_ref).
    let file_content =
        b"-----BEGIN CERTIFICATE-----\nARXIPH-TEST-CERT\n-----END CERTIFICATE-----\n".to_vec();
    let file_send = svc
        .create(
            CreateSendRequest {
                name: "TLS Client Cert".to_owned(),
                kind: SendKind::File,
                source_item_id: None,
                text: None,
                username: None,
                password: None,
                notes: Some(secret_string("Install in staging proxy".to_owned())),
                file_name: Some("client.pem".to_owned()),
                file_mime: Some("application/x-pem-file".to_owned()),
                file_bytes: Some(secret_bytes(file_content.clone())),
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create file send");

    let opened_file = backend
        .resolve_vd_stored_link(file_send.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect("open file send");
    let file_rows = opened_file.rows().expect("file rows");
    let LinkCell::File {
        ref path,
        ref name,
        size,
        ref mime,
    } = file_rows.tables[0].rows[0][4]
    else {
        panic!("expected LinkCell::File in attachment_ref cell");
    };
    assert_eq!(name.as_deref(), Some("client.pem"));
    assert_eq!(mime.as_deref(), Some("application/x-pem-file"));
    assert_eq!(size, file_content.len() as u64);
    let decrypted_file = opened_file
        .read_entry(path)
        .await
        .expect("decrypt file attachment entry");
    assert_eq!(decrypted_file, file_content);

    let all_sends = svc.list().expect("list sends");
    assert_eq!(all_sends.len(), 3);
}

#[tokio::test]
async fn vd_max_opens_one_burns_after_first_open_while_sender_offline() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend.clone());

    let created = svc
        .create(
            CreateSendRequest {
                name: "One-Time Secret".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("burn-after-reading-token-xyz".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: true,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create one-time send");

    assert_eq!(created.record.max_opens, Some(1));
    assert_eq!(created.availability, LinkAvailability::Anytime);

    // Verify URL carries CountedStore hint (LINK_HINT_COUNTED_STORE = 4).
    let frag = link_core::decode_link_url(created.url.expose_secret()).expect("decode fragment");
    assert!(
        frag.hints()
            .iter()
            .any(|h| matches!(h, LinkHint::CountedStore(_))),
        "max_opens VD link must embed CountedStore hint"
    );

    // First offline open succeeds.
    let opened = backend
        .resolve_vd_stored_link(created.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect("first offline open must succeed");
    let rows = opened.rows().expect("rows");
    let LinkCell::Text(ref payload_json) = rows.tables[0].rows[0][3] else {
        panic!("expected payload_json");
    };
    let doc = decode_send_payload_json(payload_json).expect("decode payload");
    assert_eq!(
        doc.text.as_ref().map(ExposeSecret::expose_secret),
        Some("burn-after-reading-token-xyz")
    );

    // Second offline open MUST fail with E7806 (LINK_MAX_OPENS_REACHED).
    let second_err = backend
        .resolve_vd_stored_link(created.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect_err("second open must be refused with E7806");
    assert_eq!(
        second_err.privatebase_code(),
        Some(privatebase::error_codes::LINK_MAX_OPENS_REACHED)
    );
}

#[tokio::test]
async fn unpaid_vd_refusal_maps_to_send_plan_required_and_deletes_ephemeral_payload() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::UnpaidPlanRequired,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend.clone());

    let err = svc
        .create(
            CreateSendRequest {
                name: "Blocked Unpaid Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("must-not-linger-in-sqlite".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect_err("unpaid VD account must return SendPlanRequired");

    assert!(
        matches!(
            err,
            StoreError::SendPlanRequired {
                code: VD_PLAN_REQUIRED_ERROR_CODE,
                ..
            }
        ),
        "expected SendPlanRequired (E6012), got {err:?}"
    );

    // Neither sends nor send_payloads may retain any row after failure.
    assert!(svc.list().expect("list sends").is_empty());
    let lingering = vault
        .privatebase()
        .query("SELECT id FROM send_payloads", ())
        .expect("query send_payloads");
    assert!(
        lingering.rows.is_empty(),
        "ephemeral send_payloads row must be hard-deleted on create failure"
    );

    // Fallback to free peer-to-peer devices (`available_offline: false`) succeeds cleanly even
    // when the Virtual Device refuses unpaid offline storage.
    let fallback = svc
        .create(
            CreateSendRequest {
                name: "Fallback Free Device Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("served-from-my-devices".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: None,
                available_offline: false,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("fallback device Send must succeed without paid VD plan");
    assert_eq!(
        fallback.availability,
        LinkAvailability::WhileYourDevicesAreOnline
    );
    assert_eq!(fallback.record.max_opens, Some(1));
    assert_eq!(
        backend.observed_reaches(),
        vec![LinkReach::Auto, LinkReach::Devices]
    );
}

#[tokio::test]
async fn raw_s3_store_and_e7805_fall_back_to_devices_reach_when_max_opens_set() {
    let (_dir, vault) = open_test_vault().await;

    // Case 1: LinkConfig configured with S3 store triggers proactive LinkReach::Devices fallback.
    let s3_cfg = LinkConfig {
        store: LinkStoreConfig::S3(LinkS3StoreConfig {
            endpoint: "https://s3.example.test".to_owned(),
            region: "us-east-1".to_owned(),
            bucket: "arxiph-links".to_owned(),
            prefix: String::new(),
            public_base_url: "https://cdn.example.test".to_owned(),
            access_key_id: "AKIA_TEST".to_owned(),
            secret_access_key: "secret_test_key".to_owned(),
            session_token: None,
            force_path_style: true,
        }),
        ..LinkConfig::default()
    };
    vault
        .privatebase()
        .set_link_config(s3_cfg)
        .expect("set S3 link config");

    let backend_s3 = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc_s3 = SendService::with_backend(&vault, backend_s3.clone());
    let created_s3 = svc_s3
        .create(
            CreateSendRequest {
                name: "S3 Fallback Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("counted-over-devices".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(2),
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("S3 max_opens send should fall back to Devices");
    assert_eq!(backend_s3.observed_reaches(), vec![LinkReach::Devices]);
    assert!(!created_s3.warnings.is_empty());

    // Case 2: Auto store returns E7805 -> automatic retry with LinkReach::Devices.
    vault
        .privatebase()
        .set_link_config(LinkConfig::default())
        .expect("reset LinkConfig");
    let backend_7805 = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::RejectAutoCountedWithE7805,
        TEST_NOW_MS,
    );
    let svc_7805 = SendService::with_backend(&vault, backend_7805.clone());
    let _created_retry = svc_7805
        .create(
            CreateSendRequest {
                name: "E7805 Retry Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("retried-on-devices".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("E7805 must trigger automatic Devices retry");
    assert_eq!(
        backend_7805.observed_reaches(),
        vec![LinkReach::Auto, LinkReach::Devices]
    );
}

#[tokio::test]
async fn revoke_and_cleanup_expired_hard_delete_send_payloads_and_remote_objects() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend.clone());

    let to_revoke = svc
        .create(
            CreateSendRequest {
                name: "Revocable Send".to_owned(),
                kind: SendKind::Credential,
                source_item_id: None,
                text: None,
                username: Some("temp_user".to_owned()),
                password: Some(secret_string("temp-secret-pw".to_owned())),
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(7),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create revocable send");

    let short_lived = svc
        .create(
            CreateSendRequest {
                name: "Short-Lived Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("expires-in-one-hour".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::hours(1),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("create short-lived send");

    // Revoke first send: deletes both local send_payloads row and remote VD object.
    let revoke_time = TEST_NOW_MS + 10_000;
    let report = svc
        .revoke(to_revoke.record.id, revoke_time)
        .await
        .expect("revoke send");
    assert!(report.stopped_serving);
    assert!(report.store_copy_deleted);
    assert!(backend.is_remote_deleted(&to_revoke.record.pb_link_id));
    assert!(
        svc.read_ephemeral_payload(to_revoke.record.payload_id)
            .expect("read payload")
            .is_none(),
        "send_payloads row must be hard-deleted upon revocation"
    );

    let revoked_rec = svc.get(to_revoke.record.id).expect("get revoked send");
    assert_eq!(revoked_rec.status, SendStatus::Revoked);
    assert_eq!(revoked_rec.revoked_at_ms, Some(revoke_time));
    assert_eq!(revoked_rec.kind, SendKind::Credential);

    // Remote open after revoke must fail with E7801 (LINK_REVOKED).
    let open_after_revoke = backend
        .resolve_vd_stored_link(to_revoke.url.expose_secret(), OpenLinkOptions::default())
        .await
        .expect_err("revoked link must fail to open");
    assert_eq!(
        open_after_revoke.privatebase_code(),
        Some(privatebase::error_codes::LINK_REVOKED)
    );

    // Advance clock past 1 hour and run cleanup_expired.
    let after_expiry = TEST_NOW_MS + 2 * 3_600 * 1_000;
    let cleanup = svc
        .cleanup_expired(after_expiry)
        .await
        .expect("cleanup expired");
    assert_eq!(cleanup.expired_marked, 1);
    assert_eq!(cleanup.payloads_deleted, 1);

    let expired_rec = svc.get(short_lived.record.id).expect("get expired send");
    assert_eq!(expired_rec.status, SendStatus::Expired);
    assert!(
        svc.read_ephemeral_payload(short_lived.record.payload_id)
            .expect("read expired payload")
            .is_none()
    );
}

#[tokio::test]
async fn send_debug_output_redacts_all_secrets_and_url_fragments() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend);

    let req = CreateSendRequest {
        name: "Redaction Check".to_owned(),
        kind: SendKind::Credential,
        source_item_id: None,
        text: Some(secret_string("secret-text-sentinel-111".to_owned())),
        username: Some("alice".to_owned()),
        password: Some(secret_string("secret-pw-sentinel-222".to_owned())),
        notes: Some(secret_string("secret-note-sentinel-333".to_owned())),
        file_name: None,
        file_mime: None,
        file_bytes: Some(secret_bytes(b"secret-file-sentinel-444".to_vec())),
        hide_sender: false,
        expires: Expiry::days(1),
        password_mode: LinkPassword::Generate,
        max_opens: None,
        link_base: None,
        available_offline: false,
    };
    let req_dbg = format!("{req:?}");
    for sentinel in [
        "secret-text-sentinel-111",
        "secret-pw-sentinel-222",
        "secret-note-sentinel-333",
        "secret-file-sentinel-444",
    ] {
        assert!(
            !req_dbg.contains(sentinel),
            "CreateSendRequest leaked {sentinel}"
        );
    }
    assert!(req_dbg.contains(REDACTED));

    let created = svc.create(req, TEST_NOW_MS).await.expect("create send");
    let created_dbg = format!("{created:?}");
    let url_frag = created
        .url
        .expose_secret()
        .split_once('#')
        .expect("fragment")
        .1;
    assert!(
        !created_dbg.contains(url_frag),
        "CreatedSend leaked URL fragment"
    );
    if let Some(ref pw) = created.generated_password {
        assert!(
            !created_dbg.contains(pw.expose_secret()),
            "CreatedSend leaked generated password"
        );
    }
    assert!(created_dbg.contains(REDACTED));
}

#[tokio::test]
async fn concrete_privatebase_vd_backend_maps_sq321_e6012_and_e7817_cleanly() {
    // 1. Direct SQ-321 error mapping: VD unpaid refusal (E6012) -> StoreError::SendPlanRequired,
    //    and non-entitlement VD store failure (E7817) -> StoreError::Link { code: 7817, .. }.
    let unpaid = map_vd_link_error(privatebase::SyncEngineError::ShareOfflineEntitlementRequired(
        "The virtual device refused to store this link because the account has no active paid virtual-device storage.".to_owned(),
    ));
    assert!(
        matches!(
            unpaid,
            StoreError::SendPlanRequired {
                code: VD_PLAN_REQUIRED_ERROR_CODE,
                ..
            }
        ),
        "expected StoreError::SendPlanRequired (E6012), got {unpaid:?}"
    );

    let store_failed = map_vd_link_error(privatebase::SyncEngineError::LinkStoreFailed(
        "no virtual device is configured".to_owned(),
    ));
    assert!(
        matches!(
            store_failed,
            StoreError::Link {
                code: privatebase::error_codes::LINK_STORE_FAILED,
                ..
            }
        ),
        "expected StoreError::Link (E7817), got {store_failed:?}"
    );

    // 2. Concrete PrivateBaseVdShareLinkBackend against real privatebase@e8e67b90 with no VD
    //    attached: forces LinkStoreConfig::VirtualDevice and surfaces E7817 (LINK_STORE_FAILED).
    let (_dir, vault) = open_test_vault().await;
    let backend = PrivateBaseVdShareLinkBackend::new(vault.privatebase());
    let err = backend
        .create_vd_stored_link(
            LinkTarget::row("send_payloads", "nonexistent-row-id"),
            LinkOptions {
                mode: LinkMode::View,
                expires: Expiry::days(1),
                password: LinkPassword::None,
                max_opens: Some(1),
                live: false,
                allow_join: Some(false),
                reach: LinkReach::Auto,
                title: Some("Concrete VD Backend Test".to_owned()),
                link_base: Some(DEFAULT_SEND_LINK_BASE.to_owned()),
            },
        )
        .await
        .expect_err("VD-backed link without an attached VD must return E7817");
    assert!(
        matches!(
            err,
            StoreError::Link {
                code: privatebase::error_codes::LINK_STORE_FAILED,
                ..
            }
        ),
        "expected StoreError::Link (E7817), got {err:?}"
    );

    // Confirm the backend configured LinkStoreConfig::VirtualDevice without any client plan flag.
    let link_cfg = vault
        .privatebase()
        .link_config()
        .expect("read updated link_config");
    assert!(matches!(link_cfg.store, LinkStoreConfig::VirtualDevice));

    // 3. Opt-in offline Send (`available_offline: true`) via SendService::new without VD
    //    propagates E7817 and hard-deletes send_payloads.
    let svc = SendService::new(&vault);
    let svc_err = svc
        .create(
            CreateSendRequest {
                name: "Offline VD Backend Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("ephemeral-must-be-deleted".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: true,
            },
            TEST_NOW_MS,
        )
        .await
        .expect_err("offline SendService::new without VD must return E7817");
    assert!(
        matches!(
            svc_err,
            StoreError::Link {
                code: privatebase::error_codes::LINK_STORE_FAILED,
                ..
            }
        ),
        "expected StoreError::Link (E7817), got {svc_err:?}"
    );
    let lingering = vault
        .privatebase()
        .query("SELECT id FROM send_payloads", ())
        .expect("query send_payloads");
    assert!(
        lingering.rows.is_empty(),
        "ephemeral send_payloads row must be hard-deleted when concrete VD backend fails"
    );
}

#[tokio::test]
async fn default_send_uses_devices_with_no_vd_configured_and_preserves_max_opens() {
    let (_dir, vault) = open_test_vault().await;

    // Configure a relay WebSocket URL with NO Virtual Device attached and default Auto store.
    vault
        .privatebase()
        .set_link_config(LinkConfig {
            relay_ws_url: Some("wss://relay.arxiph.test/ws".to_owned()),
            store: LinkStoreConfig::Auto,
            ..LinkConfig::default()
        })
        .expect("set device-served link config");
    assert!(
        vault.privatebase().virtual_device_endpoint().is_none(),
        "test vault must have no Virtual Device configured"
    );

    // Real concrete SendService::new(&vault) with default `available_offline: false` MUST succeed
    // using LinkReach::Devices (both with and without max_opens) without mutating link_config.
    let svc = SendService::new(&vault);
    let free_send = svc
        .create(
            CreateSendRequest {
                name: "Free Peer-to-Peer Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("free-p2p-secret-123".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: None,
                available_offline: false,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("default free Send must succeed with no Virtual Device configured");

    assert_eq!(
        free_send.availability,
        LinkAvailability::WhileYourDevicesAreOnline
    );
    assert_eq!(free_send.record.max_opens, Some(1));
    assert!(
        free_send
            .url
            .expose_secret()
            .starts_with(DEFAULT_SEND_LINK_BASE)
    );
    let frag = link_core::decode_link_url(free_send.url.expose_secret()).expect("decode fragment");
    assert!(
        frag.hints()
            .iter()
            .all(|h| !matches!(h, LinkHint::Store(_) | LinkHint::CountedStore(_))),
        "default free Send must not embed offline store hints"
    );

    // Confirm LinkStoreConfig::Auto was NOT mutated to LinkStoreConfig::VirtualDevice.
    let cfg = vault.privatebase().link_config().expect("read link_config");
    assert!(
        matches!(cfg.store, LinkStoreConfig::Auto),
        "default free Send must not force LinkStoreConfig::VirtualDevice"
    );
}

#[test]
fn sends_never_set_any_client_offline_entitlement_flag() {
    let sends_mod = include_str!("../src/sends/mod.rs");
    let sends_backend = include_str!("../src/sends/backend.rs");
    let sends_payload = include_str!("../src/sends/payload.rs");
    for (name, src) in [
        ("sends/mod.rs", sends_mod),
        ("sends/backend.rs", sends_backend),
        ("sends/payload.rs", sends_payload),
    ] {
        assert!(
            !src.contains("offline_shares_entitled"),
            "{name} must never reference or set offline_shares_entitled"
        );
    }
}

/// Regression (owner report): a default Send on an account with no Virtual Device came back
/// "Same Network Only" with a `http://<lan-ip>:47474/` URL because Arxiph never gave Private
/// Base a relay WebSocket URL. Opening the vault with the hosted relay configured must yield a
/// relay-reachable `https://link.arxiph.com/s/` link, and the text the app displays must be that
/// same URL with only the key masked.
#[tokio::test]
async fn send_with_hosted_relay_configured_is_not_same_network_only() {
    let dir = TempDir::new().expect("tempdir");
    let pb_opts = privatebase::Options {
        keystore: privatebase::QuickstartKeystore::InMemoryTest,
        network_enabled: false,
        lan_discovery: false,
        relay_presence_discovery: false,
        ephemeral: true,
        relay_endpoint: Some(arxiph_store::DEFAULT_PRIVATEBASE_RELAY_URL.to_owned()),
        ..privatebase::Options::default()
    };
    let vault = ArxiphVault::open(
        dir.path().join("personal.db"),
        VaultOpenOptions {
            profile: VaultProfile::Desktop,
            vault_name: "Personal".to_owned(),
            lock_config: privatebase::LockConfig::default(),
            privatebase_options: pb_opts,
            ..VaultOpenOptions::default()
        },
    )
    .await
    .expect("open vault");
    assert!(vault.privatebase().virtual_device_endpoint().is_none());

    let created = SendService::new(&vault)
        .create(
            CreateSendRequest {
                name: "Relay Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("relay-send-secret".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(1),
                password_mode: LinkPassword::None,
                max_opens: None,
                link_base: None,
                available_offline: false,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("default Send without a Virtual Device");

    assert_eq!(
        created.availability,
        LinkAvailability::WhileYourDevicesAreOnline
    );
    let url = created.url.expose_secret();
    // Branded viewer pin: Arxiph's app ID and registered viewer signing key ID in the path.
    assert!(
        url.starts_with(&format!(
            "https://link.arxiph.com/s/b/{}/{}/#1",
            arxiph_core::DEFAULT_PRIVATEBASE_APP_ID,
            arxiph_core::DEFAULT_VIEWER_KEY_ID
        )),
        "not the Arxiph branded link base"
    );
    let frag = link_core::decode_link_url(url).expect("decode fragment");
    assert!(
        frag.hints().iter().any(|h| matches!(
            h,
            LinkHint::Relay(r) if r.ws_url == "wss://ws-0.fra1.relay.privatebase.io/relay"
        )),
        "link must carry the hosted relay hint"
    );

    // Displayed text == copied URL except for the masked key.
    let shown = created.display_url();
    let (copied_base, copied_key) = url.split_once('#').expect("fragment");
    assert!(!copied_key.is_empty());
    assert_eq!(shown, format!("{copied_base}#••••••••"));
    assert!(!shown.contains(copied_key));
}

#[test]
fn link_display_text_keeps_host_and_path_and_masks_only_the_key() {
    use arxiph_store::sends::link_display_text;
    assert_eq!(
        link_display_text("https://link.arxiph.com/s/#1SECRETKEY"),
        "https://link.arxiph.com/s/#••••••••"
    );
    assert_eq!(
        link_display_text("http://192.168.8.11:47474/#1SECRETKEY"),
        "http://192.168.8.11:47474/#••••••••"
    );
    assert_eq!(
        link_display_text("https://link.arxiph.com/s/"),
        "https://link.arxiph.com/s/"
    );
}

#[tokio::test]
async fn send_rejects_non_loopback_http_link_base_and_purges_payload_on_max_opens_exhaustion() {
    let (_dir, vault) = open_test_vault().await;
    let backend = MockVdShareLinkBackend::new(
        Arc::clone(vault.privatebase()),
        MockVdMode::PaidVirtualDevice,
        TEST_NOW_MS,
    );
    let svc = SendService::with_backend(&vault, backend);

    // 1. Non-loopback http:// and authority-confusion link_base URLs MUST fail closed.
    for bad_base in [
        "http://evil.example.com/s/",
        "http://192.168.1.50:8080/s/",
        "http://0.0.0.0:8080/s/",
        "http://127.0.0.1@evil.example.com/s/",
        "http://localhost.evil.example.com/s/",
        "ftp://link.arxiph.com/s/",
        "https://link.arxiph.com/s/#fragment",
    ] {
        let err = svc
            .create(
                CreateSendRequest {
                    name: "Insecure Base".to_owned(),
                    kind: SendKind::Text,
                    source_item_id: None,
                    text: Some(secret_string("must-not-be-sent".to_owned())),
                    username: None,
                    password: None,
                    notes: None,
                    file_name: None,
                    file_mime: None,
                    file_bytes: None,
                    hide_sender: false,
                    expires: Expiry::days(1),
                    password_mode: LinkPassword::None,
                    max_opens: Some(1),
                    link_base: Some(bad_base.to_owned()),
                    available_offline: false,
                },
                TEST_NOW_MS,
            )
            .await
            .expect_err("non-loopback http:// or invalid link_base must fail closed");
        assert!(
            matches!(err, StoreError::Validation(_)),
            "expected Validation for {bad_base:?}, got {err:?}"
        );
    }

    // Loopback http:// (local dev/tests) remains permitted.
    let one_time = svc
        .create(
            CreateSendRequest {
                name: "Loopback One-Time Send".to_owned(),
                kind: SendKind::Text,
                source_item_id: None,
                text: Some(secret_string("burn-after-one-open-payload".to_owned())),
                username: None,
                password: None,
                notes: None,
                file_name: None,
                file_mime: None,
                file_bytes: None,
                hide_sender: false,
                expires: Expiry::days(7),
                password_mode: LinkPassword::None,
                max_opens: Some(1),
                link_base: Some("http://127.0.0.1:8080/s/".to_owned()),
                available_offline: false,
            },
            TEST_NOW_MS,
        )
        .await
        .expect("loopback http:// link_base must succeed");

    // 2. Exhaust max_opens = 1 BEFORE expires_at_ms (7 days away) and run cleanup_expired.
    let send_id_str = one_time.record.id.to_string();
    vault
        .privatebase()
        .execute(
            "UPDATE sends SET opens = 1 WHERE id = ?1",
            [send_id_str.as_str()],
        )
        .expect("simulate send reaching max_opens");

    let cleanup = svc
        .cleanup_expired(TEST_NOW_MS + 1_000)
        .await
        .expect("cleanup after max_opens exhaustion");
    assert_eq!(cleanup.expired_marked, 1);
    assert_eq!(cleanup.payloads_deleted, 1);

    let rec = svc.get(one_time.record.id).expect("get exhausted send");
    assert_eq!(rec.status, SendStatus::Expired);
    assert!(
        svc.read_ephemeral_payload(one_time.record.payload_id)
            .expect("read ephemeral payload")
            .is_none(),
        "send_payloads row must be hard-deleted as soon as max_opens is exhausted"
    );
}
