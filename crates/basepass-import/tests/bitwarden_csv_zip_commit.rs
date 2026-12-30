// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration fixture tests for Bitwarden CSV, Bitwarden ZIP (with attachments & security
//! caps), generic CSV, and the `commit_import` preview-before-write engine.

use std::io::{Cursor, Write as _};
use std::sync::Mutex;

use aes::Aes256;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use basepass_core::ItemType;
use basepass_core::ids::{AttachmentId, FolderId, ItemId, VaultId};
use basepass_core::item::{
    AttachmentMeta, CustomFieldValue, Folder, ItemContent, ItemMetadata, VaultItem,
};
use basepass_core::passkey::StoredPasskey;
use basepass_core::uri::MatchMode;
use basepass_crypto::secret::{ExposeSecret, SecretBytes, SecretString};
use basepass_store::activity::ActivityEvent;
use basepass_store::history::PasswordHistorySnapshot;
use basepass_store::search::{SearchHit, SearchQuery};
use basepass_store::tags::TagRecord;
use basepass_store::traits::ItemFilter;
use basepass_store::trash::TrashPurgeReport;
use basepass_store::{StoreError, VaultStore};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use basepass_import::bitwarden::{parse_bitwarden_csv, parse_bitwarden_zip};
use basepass_import::csv_generic::parse_generic_csv;
use basepass_import::{
    BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportCommitOptions, ImportError, ImportFormat,
    commit_import,
};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const TEST_NOW_MS: u64 = 1_767_052_800_000;

fn test_vault_id() -> VaultId {
    VaultId::new_v7(TEST_NOW_MS, [0x22; 10])
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).expect("start zip file");
            writer.write_all(data).expect("write zip data");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn encrypt_bw_json_pbkdf2(inner_json: &str, password: &str) -> Vec<u8> {
    let salt = "emlwLXNhbHQtMTIzNDU=";
    let iterations = 1_000u32;
    let mut master_key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut master_key,
    );
    let hkdf = Hkdf::<Sha256>::from_prk(&master_key).expect("prk");
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hkdf.expand(b"enc", &mut enc_key).expect("enc");
    hkdf.expand(b"mac", &mut mac_key).expect("mac");

    let seal = |pt: &[u8], iv: [u8; 16]| {
        let ct = Aes256CbcEnc::new_from_slices(&enc_key, &iv)
            .expect("enc")
            .encrypt_padded_vec::<Pkcs7>(pt);
        let mut mac = HmacSha256::new_from_slice(&mac_key).expect("mac");
        mac.update(&iv);
        mac.update(&ct);
        let tag = mac.finalize().into_bytes();
        format!(
            "2.{}|{}|{}",
            STANDARD.encode(iv),
            STANDARD.encode(&ct),
            STANDARD.encode(tag)
        )
    };

    serde_json::to_vec(&serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfType": 0,
        "encKeyValidation_DO_NOT_EDIT": seal(b"zip-canary-guid", [0x10; 16]),
        "data": seal(inner_json.as_bytes(), [0x20; 16]),
    }))
    .expect("json")
}

#[test]
fn bitwarden_personal_and_org_csv_import() {
    // Personal CSV with UTF-8 BOM, multiline custom fields, multiple URIs, TOTP, and note.
    let personal_csv = "\u{FEFF}folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work/Dev,1,login,GitLab,\"Primary git host\",\"Team: Platform\nRegion: us-west\",1,\"https://gitlab.com,https://git.internal\",alice,gitlab-secret-pw,JBSWY3DPEHPK3PXP\n\
Personal,0,note,WiFi Codes,\"Guest WiFi: hunter2\",\"\",0,,,,\n\
Personal,0,card,Unsupported CSV Card,\"\",\"\",0,,,,\n";

    let bundle =
        parse_bitwarden_csv(personal_csv.as_bytes(), test_vault_id(), TEST_NOW_MS).expect("csv");
    assert_eq!(bundle.format, ImportFormat::BitwardenCsv);
    assert_eq!(bundle.folders.len(), 2);
    assert_eq!(bundle.folders[0].name, "Work/Dev");
    assert_eq!(bundle.folders[0].parent_name.as_deref(), Some("Work"));
    assert_eq!(bundle.items.len(), 2);
    assert_eq!(bundle.skipped.len(), 1);

    let login_item = &bundle.items[0];
    assert!(login_item.item.metadata.favorite);
    assert!(login_item.item.metadata.reprompt);
    assert_eq!(login_item.item.payload.custom_fields.len(), 2);
    match &login_item.item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice"));
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("gitlab-secret-pw")
            );
            assert_eq!(l.uris.len(), 2);
            assert!(l.totp.is_some());
        }
        other => panic!("expected Login, got {other:?}"),
    }

    match &bundle.items[1].item.payload.content {
        ItemContent::SecureNote(n) => {
            assert_eq!(n.body.expose_secret(), "Guest WiFi: hunter2");
        }
        other => panic!("expected SecureNote, got {other:?}"),
    }

    // Organization CSV with `collections`
    let org_csv = "collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
\"Engineering, SRE\",login,Datadog,Monitoring,,0,https://app.datadoghq.com,sre@company.example,dd-secret-pw,\n";
    let org_bundle =
        parse_bitwarden_csv(org_csv.as_bytes(), test_vault_id(), TEST_NOW_MS).expect("org csv");
    assert_eq!(org_bundle.collections.len(), 2);
    assert_eq!(
        org_bundle.items[0].collection_names,
        vec!["Engineering".to_owned(), "SRE".to_owned()]
    );
}

#[test]
fn bitwarden_zip_unencrypted_and_encrypted_with_attachments_and_guards() {
    let data_json = serde_json::json!({
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "Servers" }],
        "items": [
            {
                "id": "bw-item-42",
                "folderId": "f1",
                "type": 1,
                "name": "Production VPN",
                "login": {
                    "username": "vpn-admin",
                    "password": "vpn-secret-password!"
                }
            }
        ]
    })
    .to_string();

    // 1. Unencrypted ZIP with two attachment layouts + one orphan attachment
    let zip_bytes = build_zip(&[
        ("data.json", data_json.as_bytes()),
        ("attachments/bw-item-42/recovery.txt", b"recovery-code-999"),
        ("attachments/bw-item-42/att-9/client.pem", b"PEM-BYTES"),
        ("attachments/nonexistent-id/orphan.txt", b"orphan"),
    ]);

    let bundle =
        parse_bitwarden_zip(&zip_bytes, None, test_vault_id(), TEST_NOW_MS).expect("zip import");
    assert_eq!(bundle.format, ImportFormat::BitwardenZip);
    assert_eq!(bundle.items.len(), 1);
    assert_eq!(bundle.items[0].attachments.len(), 2);
    assert_eq!(bundle.items[0].attachments[0].file_name, "recovery.txt");
    assert_eq!(
        bundle.items[0].attachments[0].mime_type.as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        bundle.items[0].attachments[0].bytes.expose_secret(),
        b"recovery-code-999"
    );
    assert_eq!(bundle.items[0].attachments[1].file_name, "client.pem");
    assert_eq!(
        bundle.items[0].attachments[1].mime_type.as_deref(),
        Some("application/x-pem-file")
    );
    assert_eq!(bundle.preview().attachment_count, 2);
    assert!(
        bundle
            .warnings
            .iter()
            .any(|w| w.code == "orphan_attachment")
    );

    // Attachment debug output must never leak plaintext attachment bytes
    let att_dbg = format!("{:?}", bundle.items[0].attachments[0]);
    assert!(!att_dbg.contains("recovery-code-999"));
    assert!(att_dbg.contains("[REDACTED]"));

    // 2. Password-protected data.json inside ZIP
    let enc_data_json = encrypt_bw_json_pbkdf2(&data_json, "zip-export-pass!");
    let enc_zip = build_zip(&[
        ("data.json", &enc_data_json),
        ("attachments/bw-item-42/cert.pdf", b"%PDF-1.7-secret"),
    ]);

    let need_pw = parse_bitwarden_zip(&enc_zip, None, test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(
        need_pw,
        ImportError::PasswordRequired {
            format: ImportFormat::BitwardenZip
        }
    ));

    let decrypted_zip = parse_bitwarden_zip(
        &enc_zip,
        Some(&SecretString::from("zip-export-pass!")),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .expect("encrypted zip succeeds");
    assert_eq!(decrypted_zip.format, ImportFormat::BitwardenZip);
    assert_eq!(decrypted_zip.items.len(), 1);
    assert_eq!(decrypted_zip.items[0].attachments.len(), 1);
    assert_eq!(
        decrypted_zip.items[0].attachments[0].bytes.expose_secret(),
        b"%PDF-1.7-secret"
    );

    // 3. Account-restricted data.json inside ZIP
    let restricted_zip = build_zip(&[(
        "data.json",
        br#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","items":[]}"#,
    )]);
    let restricted_err =
        parse_bitwarden_zip(&restricted_zip, None, test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(
        restricted_err,
        ImportError::BitwardenAccountRestricted
    ));
    assert_eq!(
        restricted_err.to_string(),
        BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE
    );

    // 4. Truncated/malformed ZIP, missing data.json, and path traversal
    assert!(matches!(
        parse_bitwarden_zip(b"PK\x03\x04truncated", None, test_vault_id(), TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenZip,
            ..
        })
    ));

    let no_data_zip = build_zip(&[("readme.txt", b"hello")]);
    assert!(matches!(
        parse_bitwarden_zip(&no_data_zip, None, test_vault_id(), TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenZip,
            ..
        })
    ));

    let traversal_zip = build_zip(&[("data.json", data_json.as_bytes()), ("../evil.txt", b"pwn")]);
    assert!(matches!(
        parse_bitwarden_zip(&traversal_zip, None, test_vault_id(), TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::BitwardenZip,
            ..
        })
    ));
}

#[test]
fn generic_csv_synonym_headers_delimiters_and_extra_columns() {
    let csv_data = "Site,Website,Email,Pwd,2FA,Comments,Group,Labels,Starred,Customer ID\n\
Acme Cloud,https://console.acme.example,alice@acme.example,acme-pw-99,JBSWY3DPEHPK3PXP,Primary account,Work,\"cloud, prod\",yes,CUST-42\n\
Safe Combination,,,,,\"Left 12, Right 34\",Home,,false,\n";

    let bundle =
        parse_generic_csv(csv_data.as_bytes(), test_vault_id(), TEST_NOW_MS).expect("generic csv");
    assert_eq!(bundle.format, ImportFormat::GenericCsv);
    assert_eq!(bundle.items.len(), 2);
    assert_eq!(bundle.folders.len(), 2);

    let login = &bundle.items[0];
    assert_eq!(login.item.metadata.title, "Acme Cloud");
    assert!(login.item.metadata.favorite);
    assert_eq!(login.item.metadata.tags, vec!["cloud", "prod"]);
    assert_eq!(login.folder_name.as_deref(), Some("Work"));
    assert_eq!(login.item.payload.custom_fields.len(), 1);
    assert_eq!(login.item.payload.custom_fields[0].name, "Customer ID");
    assert!(matches!(
        &login.item.payload.custom_fields[0].value,
        CustomFieldValue::Text(v) if v == "CUST-42"
    ));

    // Notes-only row becomes SecureNote
    assert_eq!(bundle.items[1].item.item_type(), ItemType::SecureNote);

    // Semicolon delimiter auto-detection
    let semi_csv = "name;url;username;password\nSemicolon App;https://semi.example;bob;semi-pw\n";
    let semi =
        parse_generic_csv(semi_csv.as_bytes(), test_vault_id(), TEST_NOW_MS).expect("semicolon");
    assert_eq!(semi.items.len(), 1);
    assert_eq!(semi.items[0].item.metadata.title, "Semicolon App");

    // Unrecognized headers return MalformedInput
    let bad = parse_generic_csv(b"foo,bar,baz\n1,2,3\n", test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(
        bad,
        ImportError::MalformedInput {
            format: ImportFormat::GenericCsv,
            ..
        }
    ));
}

#[derive(Default)]
struct MockStoreState {
    folders: Vec<Folder>,
    tags: Vec<TagRecord>,
    items: Vec<VaultItem>,
    item_tags: Vec<(ItemId, Vec<Uuid>)>,
    attachments: Vec<(ItemId, String, Option<String>, Vec<u8>)>,
    passkeys: Vec<(ItemId, StoredPasskey)>,
}

struct MockVaultStore {
    vault_id: VaultId,
    locked: bool,
    state: Mutex<MockStoreState>,
}

impl MockVaultStore {
    fn new(vault_id: VaultId, locked: bool) -> Self {
        Self {
            vault_id,
            locked,
            state: Mutex::new(MockStoreState::default()),
        }
    }
}

#[async_trait::async_trait]
impl VaultStore for MockVaultStore {
    fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    fn is_locked(&self) -> bool {
        self.locked
    }

    async fn list_items(&self, _filter: &ItemFilter) -> Result<Vec<ItemMetadata>, StoreError> {
        let guard = self.state.lock().expect("lock");
        Ok(guard.items.iter().map(|i| i.metadata.clone()).collect())
    }

    async fn get_item(&self, id: ItemId) -> Result<VaultItem, StoreError> {
        let guard = self.state.lock().expect("lock");
        guard
            .items
            .iter()
            .find(|i| i.metadata.id == id)
            .cloned()
            .ok_or_else(|| StoreError::NotFound {
                kind: "item",
                id: id.to_string(),
            })
    }

    async fn put_item(&self, item: &VaultItem, _now_ms: u64) -> Result<ItemMetadata, StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        guard.items.push(item.clone());
        Ok(item.metadata.clone())
    }

    async fn trash_item(&self, _id: ItemId, _now_ms: u64) -> Result<(), StoreError> {
        Ok(())
    }

    async fn restore_item(&self, _id: ItemId, _now_ms: u64) -> Result<(), StoreError> {
        Ok(())
    }

    async fn purge_item(&self, _id: ItemId) -> Result<(), StoreError> {
        Ok(())
    }

    async fn purge_expired_trash(&self, _now_ms: u64) -> Result<TrashPurgeReport, StoreError> {
        Ok(TrashPurgeReport {
            purged_items: 0,
            purged_folders: 0,
        })
    }

    async fn search(&self, _query: &SearchQuery) -> Result<Vec<SearchHit>, StoreError> {
        Ok(Vec::new())
    }

    async fn match_uri(
        &self,
        _target_uri: &str,
        _default_mode: MatchMode,
    ) -> Result<Vec<ItemMetadata>, StoreError> {
        Ok(Vec::new())
    }

    async fn list_folders(&self) -> Result<Vec<Folder>, StoreError> {
        let guard = self.state.lock().expect("lock");
        Ok(guard.folders.clone())
    }

    async fn upsert_folder(&self, folder: &Folder) -> Result<(), StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        guard.folders.push(folder.clone());
        Ok(())
    }

    async fn delete_folder(&self, _id: FolderId, _now_ms: u64) -> Result<(), StoreError> {
        Ok(())
    }

    async fn list_tags(&self) -> Result<Vec<TagRecord>, StoreError> {
        let guard = self.state.lock().expect("lock");
        Ok(guard.tags.clone())
    }

    async fn upsert_tag(&self, tag: &TagRecord) -> Result<(), StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        guard.tags.push(tag.clone());
        Ok(())
    }

    async fn set_item_tags(&self, item_id: ItemId, tag_ids: &[Uuid]) -> Result<(), StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        guard.item_tags.push((item_id, tag_ids.to_vec()));
        Ok(())
    }

    async fn put_attachment(
        &self,
        item_id: ItemId,
        file_name: &str,
        mime_type: Option<&str>,
        data: &SecretBytes,
        now_ms: u64,
    ) -> Result<AttachmentMeta, StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        let bytes = data.expose_secret().to_vec();
        let size_bytes = bytes.len() as u64;
        guard.attachments.push((
            item_id,
            file_name.to_owned(),
            mime_type.map(str::to_owned),
            bytes,
        ));
        Ok(AttachmentMeta {
            id: AttachmentId::new_v7(now_ms, [0x55; 10]),
            file_name: file_name.to_owned(),
            mime_type: mime_type.map(str::to_owned),
            size_bytes,
            key_ref: "mock-blob-ref".to_owned(),
        })
    }

    async fn read_attachment(
        &self,
        _item_id: ItemId,
        attachment_id: AttachmentId,
    ) -> Result<SecretBytes, StoreError> {
        Err(StoreError::NotFound {
            kind: "attachment",
            id: attachment_id.to_string(),
        })
    }

    async fn delete_attachment(
        &self,
        _item_id: ItemId,
        _attachment_id: AttachmentId,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn list_password_history(
        &self,
        _item_id: ItemId,
        _limit: Option<u32>,
    ) -> Result<Vec<PasswordHistorySnapshot>, StoreError> {
        Ok(Vec::new())
    }

    async fn restore_password_history(
        &self,
        _item_id: ItemId,
        _entry_id: &str,
        _now_ms: u64,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn list_passkeys_for_rp(&self, rp_id: &str) -> Result<Vec<StoredPasskey>, StoreError> {
        let guard = self.state.lock().expect("lock");
        Ok(guard
            .passkeys
            .iter()
            .filter(|(_, pk)| pk.rp_id == rp_id)
            .map(|(_, pk)| pk.clone())
            .collect())
    }

    async fn save_passkey(
        &self,
        item_id: ItemId,
        passkey: &StoredPasskey,
        _now_ms: u64,
    ) -> Result<(), StoreError> {
        if self.locked {
            return Err(StoreError::Locked);
        }
        let mut guard = self.state.lock().expect("lock");
        guard.passkeys.push((item_id, passkey.clone()));
        Ok(())
    }

    async fn update_passkey(
        &self,
        _passkey: &StoredPasskey,
        _now_ms: u64,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn record_activity(&self, _event: &ActivityEvent) -> Result<(), StoreError> {
        Ok(())
    }

    async fn list_activity(&self, _limit: usize) -> Result<Vec<ActivityEvent>, StoreError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn commit_import_folders_tags_attachments_collections_and_locked_store() {
    let vault_id = test_vault_id();
    let data_json = serde_json::json!({
        "encrypted": false,
        "folders": [{ "id": "f-work", "name": "Work" }],
        "collections": [{ "id": "c-eng", "organizationId": "org-1", "name": "Engineering" }],
        "items": [
            {
                "id": "zip-item-1",
                "folderId": "f-work",
                "collectionIds": ["c-eng"],
                "type": 1,
                "name": "CI Deploy",
                "login": {
                    "username": "ci-bot",
                    "password": "ci-secret-password!"
                }
            }
        ]
    })
    .to_string();

    let zip_bytes = build_zip(&[
        ("data.json", data_json.as_bytes()),
        ("attachments/zip-item-1/token.txt", b"secret-token-file"),
    ]);

    // 1. Locked store rejects before mutating anything
    let locked_store = MockVaultStore::new(vault_id, true);
    let locked_bundle =
        parse_bitwarden_zip(&zip_bytes, None, vault_id, TEST_NOW_MS).expect("parse zip");
    let locked_err = commit_import(
        &locked_store,
        locked_bundle,
        &ImportCommitOptions::default(),
        TEST_NOW_MS,
    )
    .await
    .unwrap_err();
    assert!(matches!(locked_err, ImportError::Store(StoreError::Locked)));
    assert!(locked_store.state.lock().expect("lock").items.is_empty());

    // 2. Default mode (`folders_as_tags = false`) creates Folders + attaches files + reports collections
    let store = MockVaultStore::new(vault_id, false);
    let bundle = parse_bitwarden_zip(&zip_bytes, None, vault_id, TEST_NOW_MS).expect("parse zip");
    let report = commit_import(&store, bundle, &ImportCommitOptions::default(), TEST_NOW_MS)
        .await
        .expect("commit succeeds");

    assert_eq!(report.format, ImportFormat::BitwardenZip);
    assert_eq!(report.imported_items, 1);
    assert_eq!(report.imported_folders, 1);
    assert_eq!(report.imported_attachments, 1);
    assert_eq!(
        report.collections_requiring_shared_vaults,
        vec!["Engineering".to_owned()]
    );

    {
        let st = store.state.lock().expect("lock");
        assert_eq!(st.folders.len(), 1);
        assert_eq!(st.folders[0].name, "Work");
        assert_eq!(st.items.len(), 1);
        assert_eq!(st.items[0].metadata.folder_id, Some(st.folders[0].id));
        assert_eq!(st.attachments.len(), 1);
        assert_eq!(st.attachments[0].1, "token.txt");
        assert_eq!(st.attachments[0].3, b"secret-token-file");
    }

    // 3. `folders_as_tags = true` + `target_folder_id` converts folders to tags and places items in target folder
    let tag_store = MockVaultStore::new(vault_id, false);
    let target_fid = FolderId::new_v7(TEST_NOW_MS, [0x99; 10]);
    let bundle2 = parse_bitwarden_zip(&zip_bytes, None, vault_id, TEST_NOW_MS).expect("parse zip");
    let opts = ImportCommitOptions {
        folders_as_tags: true,
        target_folder_id: Some(target_fid),
    };
    let report2 = commit_import(&tag_store, bundle2, &opts, TEST_NOW_MS)
        .await
        .expect("commit folders_as_tags succeeds");

    assert_eq!(report2.imported_folders, 0);
    assert_eq!(report2.imported_items, 1);
    let st2 = tag_store.state.lock().expect("lock");
    assert!(st2.folders.is_empty());
    assert_eq!(st2.tags.len(), 1);
    assert_eq!(st2.tags[0].name, "Work");
    assert_eq!(st2.items[0].metadata.folder_id, Some(target_fid));
    assert_eq!(st2.item_tags.len(), 1);
    assert_eq!(st2.item_tags[0].1, vec![st2.tags[0].id]);
}
