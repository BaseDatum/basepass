// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! End-to-end CRUD, attachments, passkeys, trash auto-purge, in-memory search, URI
//! matching, activity log, and reactive watch tests for `arxiph-store`.

use std::fs;
use std::sync::Arc;

use arxiph_core::ids::{FolderId, ItemId};
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, Folder, IdentityItem, ItemContent, ItemMetadata,
    ItemPayload, LinkedFieldTarget, LoginItem, LoginUri, NoteFormat, PasskeyItem, SecureNoteItem,
    SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_core::passkey::{
    BackupFlags, PasskeyAlgorithm, PasskeyError, PasskeyStorage, PrfSeeds, StoredPasskey,
};
use arxiph_core::totp::TotpSecret;
use arxiph_core::uri::MatchMode;
use arxiph_crypto::secret::{ExposeSecret, SecretString, secret_bytes};
use arxiph_store::{
    ActivityAction, ActivityEvent, ArxiphVault, ItemChangeEvent, ItemFilter, ItemType, SearchQuery,
    StoreError, TRASH_RETENTION_MS, TagRecord, VaultOpenOptions, VaultPasskeyStorage, VaultProfile,
    VaultStore,
};
use privatebase::{LockConfig, Options, QuickstartKeystore};
use tempfile::TempDir;
use uuid::Builder as UuidBuilder;

// RFC 6979 §A.2.5 P-256 test vector keypair encoded as a canonical CBOR COSE_Key.
const RFC6979_P256_X: [u8; 32] = [
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
];
const RFC6979_P256_Y: [u8; 32] = [
    0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
    0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];
const RFC6979_P256_D: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];

fn sample_es256_cose_key_cbor() -> Vec<u8> {
    let mut cbor = Vec::with_capacity(112);
    cbor.push(0xa6); // map(6)
    cbor.extend_from_slice(&[0x01, 0x02]); // 1 (kty) => 2 (EC2)
    cbor.extend_from_slice(&[0x03, 0x26]); // 3 (alg) => -7 (ES256)
    cbor.extend_from_slice(&[0x20, 0x01]); // -1 (crv) => 1 (P-256)
    cbor.extend_from_slice(&[0x21, 0x58, 0x20]); // -2 (x) => bstr(32)
    cbor.extend_from_slice(&RFC6979_P256_X);
    cbor.extend_from_slice(&[0x22, 0x58, 0x20]); // -3 (y) => bstr(32)
    cbor.extend_from_slice(&RFC6979_P256_Y);
    cbor.extend_from_slice(&[0x23, 0x58, 0x20]); // -4 (d) => bstr(32)
    cbor.extend_from_slice(&RFC6979_P256_D);
    cbor
}

fn sample_stored_passkey(cred_id: &[u8], rp_id: &str, sign_count: u32) -> StoredPasskey {
    StoredPasskey {
        credential_id: cred_id.to_vec(),
        rp_id: rp_id.to_owned(),
        rp_name: Some("Example Corp".to_owned()),
        user_handle: Some(b"user-handle-alice".to_vec()),
        user_name: Some("alice@example.com".to_owned()),
        display_name: Some("Alice".to_owned()),
        algorithm: PasskeyAlgorithm::Es256,
        private_key: secret_bytes(sample_es256_cose_key_cbor()),
        sign_count,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: 1_767_052_800_000,
        prf_seeds: Some(
            PrfSeeds::new(
                secret_bytes(vec![0x42; 32]),
                Some(secret_bytes(vec![0x24; 32])),
            )
            .expect("valid prf seeds"),
        ),
    }
}

async fn open_offline_vault(tmp: &TempDir, name: &str) -> ArxiphVault {
    let pb_opts = Options::new()
        .keystore(QuickstartKeystore::InMemoryTest)
        .network_enabled(false)
        .lan_discovery(false)
        .ephemeral(true);
    let opts = VaultOpenOptions::new("Personal")
        .with_profile(VaultProfile::Desktop)
        .with_lock_config(LockConfig::off())
        .with_privatebase_options(pb_opts);
    ArxiphVault::open(tmp.path().join(name), opts)
        .await
        .expect("open offline vault")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_seven_item_types_roundtrip_and_no_plaintext_on_disk() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("personal.db");
    let vault = open_offline_vault(&tmp, "personal.db").await;
    let vault_id = vault.vault_id();
    let t0 = 1_767_052_800_000_u64;

    let mut changes = vault.subscribe_changes().expect("subscribe changes");
    let watch = vault.watch_items_query().expect("watch items query");
    drop(watch);

    let secret_pw = "ultra-secret-login-password-9988!";
    let secret_note_body = "top-secret-markdown-note-content-7766";
    let secret_pan = "4111-2222-3333-4444";
    let secret_ssn = "999-00-1234";
    let secret_ssh =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_SSH\n-----END OPENSSH PRIVATE KEY-----";
    let secret_api = "sk_live_arxiph_secret_api_token_5544";

    let totp = TotpSecret::from_otpauth_uri(
        "otpauth://totp/Arxiph:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Arxiph",
    )
    .expect("valid totp");

    // 1. Login
    let login_id = ItemId::new_v7(t0, [1; 10]);
    let mut login_payload = ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
        username: Some("alice@example.com".to_owned()),
        password: Some(SecretString::from(secret_pw)),
        uris: vec![
            LoginUri::new("https://login.bbc.co.uk/auth", Some(MatchMode::Domain)),
            LoginUri::new("https://admin.example.com/v2", Some(MatchMode::StartsWith)),
        ],
        totp: Some(totp),
        passkeys: Vec::new(),
        password_history: Vec::new(),
    })));
    login_payload.notes = Some(SecretString::from("login-recovery-notes-hidden"));
    login_payload.custom_fields = vec![
        CustomField::text("Region", "eu-west-1"),
        CustomField::hidden("Support PIN", "hidden-pin-8241"),
        CustomField::boolean("Hardware Key", true),
        CustomField::linked("Email", LinkedFieldTarget::LoginUsername),
    ];
    let mut login_meta = ItemMetadata::new(login_id, vault_id, ItemType::Login, "BBC Login", t0);
    login_meta.favorite = true;
    login_meta.reprompt = true;
    login_meta.tags = vec!["work".to_owned(), "uk".to_owned()];
    let saved_login = vault
        .put_item(
            &VaultItem::new(login_meta, login_payload).expect("valid login"),
            t0,
        )
        .await
        .expect("put login");
    assert_eq!(saved_login.primary_domain.as_deref(), Some("bbc.co.uk"));
    assert_eq!(saved_login.tags, vec!["uk".to_owned(), "work".to_owned()]);

    // Verify change event fired.
    let ev = changes.try_recv().expect("ItemsChanged event");
    assert!(matches!(
        ev,
        ItemChangeEvent::ItemsChanged { .. } | ItemChangeEvent::TagsChanged
    ));

    // 2. SecureNote
    let note_id = ItemId::new_v7(t0 + 1, [2; 10]);
    let note_item = VaultItem::new(
        ItemMetadata::new(
            note_id,
            vault_id,
            ItemType::SecureNote,
            "Recovery Notes",
            t0 + 1,
        ),
        ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
            body: SecretString::from(secret_note_body),
            format: NoteFormat::Markdown,
        })),
    )
    .expect("valid note");
    vault.put_item(&note_item, t0 + 1).await.expect("put note");

    // 3. Card
    let card_id = ItemId::new_v7(t0 + 2, [3; 10]);
    let card_item = VaultItem::new(
        ItemMetadata::new(card_id, vault_id, ItemType::Card, "Corporate Visa", t0 + 2),
        ItemPayload::new(ItemContent::Card(Box::new(CardItem {
            cardholder_name: Some("Alice Example".to_owned()),
            brand: Some("Visa".to_owned()),
            number: Some(SecretString::from(secret_pan)),
            last_four: None,
            exp_month: Some(11),
            exp_year: Some(2030),
            security_code: Some(SecretString::from("777")),
            pin: Some(SecretString::from("1357")),
            billing_address: Some("10 Downing St".to_owned()),
        }))),
    )
    .expect("valid card");
    vault.put_item(&card_item, t0 + 2).await.expect("put card");

    // 4. Identity
    let ident_id = ItemId::new_v7(t0 + 3, [4; 10]);
    let ident_item = VaultItem::new(
        ItemMetadata::new(ident_id, vault_id, ItemType::Identity, "Alice ID", t0 + 3),
        ItemPayload::new(ItemContent::Identity(Box::new(IdentityItem {
            first_name: Some("Alice".to_owned()),
            last_name: Some("Example".to_owned()),
            email: Some("alice@example.com".to_owned()),
            ssn: Some(SecretString::from(secret_ssn)),
            ..IdentityItem::default()
        }))),
    )
    .expect("valid identity");
    vault
        .put_item(&ident_item, t0 + 3)
        .await
        .expect("put identity");

    // 5. SshKey
    let ssh_id = ItemId::new_v7(t0 + 4, [5; 10]);
    let ssh_item = VaultItem::new(
        ItemMetadata::new(ssh_id, vault_id, ItemType::SshKey, "Prod Bastion", t0 + 4),
        ItemPayload::new(ItemContent::SshKey(SshKeyItem {
            private_key: SecretString::from(secret_ssh),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@prod".to_owned(),
            fingerprint: "SHA256:testfp123".to_owned(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: Some(SecretString::from("ssh-pass-secret")),
            comment: Some("alice@prod".to_owned()),
        })),
    )
    .expect("valid ssh key");
    vault
        .put_item(&ssh_item, t0 + 4)
        .await
        .expect("put ssh key");

    // 6. ApiCredential
    let api_id = ItemId::new_v7(t0 + 5, [6; 10]);
    let api_item = VaultItem::new(
        ItemMetadata::new(
            api_id,
            vault_id,
            ItemType::ApiCredential,
            "Stripe Prod",
            t0 + 5,
        ),
        ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
            service: Some("Stripe".to_owned()),
            endpoint: Some("https://api.stripe.com".to_owned()),
            key_id: Some("pk_live_abc".to_owned()),
            secret: SecretString::from(secret_api),
            secondary_secret: Some(SecretString::from("whsec_live_xyz")),
            scopes: vec!["read".to_owned(), "write".to_owned()],
            expires_at_ms: None,
            uris: vec![LoginUri::new(
                "https://dashboard.stripe.com",
                Some(MatchMode::Domain),
            )],
        })),
    )
    .expect("valid api credential");
    vault
        .put_item(&api_item, t0 + 5)
        .await
        .expect("put api credential");

    // 7. Passkey
    let pk_id = ItemId::new_v7(t0 + 6, [7; 10]);
    let pk_item = VaultItem::new(
        ItemMetadata::new(
            pk_id,
            vault_id,
            ItemType::Passkey,
            "Example Passkey",
            t0 + 6,
        ),
        ItemPayload::new(ItemContent::Passkey(Box::new(PasskeyItem {
            passkey: sample_stored_passkey(b"cred-01", "example.com", 0),
            uris: vec![LoginUri::new(
                "https://example.com",
                Some(MatchMode::Domain),
            )],
        }))),
    )
    .expect("valid passkey item");
    vault
        .put_item(&pk_item, t0 + 6)
        .await
        .expect("put passkey item");

    // Verify all 7 list and decrypt cleanly.
    let listed = vault
        .list_items(&ItemFilter::default())
        .await
        .expect("list all 7 items");
    assert_eq!(listed.len(), 7);

    let loaded_login = vault.get_item(login_id).await.expect("get login");
    match &loaded_login.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some(secret_pw)
            );
            assert!(l.totp.is_some());
        }
        other => panic!("expected Login, got {other:?}"),
    }
    assert_eq!(loaded_login.payload.custom_fields.len(), 4);

    // URI matching across Domain and StartsWith.
    let bbc_matches = vault
        .match_uri("https://news.bbc.co.uk/world", MatchMode::Domain)
        .await
        .expect("match_uri domain");
    assert_eq!(bbc_matches.len(), 1);
    assert_eq!(bbc_matches[0].id, login_id);

    let admin_matches = vault
        .match_uri("https://admin.example.com/v2/users", MatchMode::Domain)
        .await
        .expect("match_uri starts_with");
    assert!(admin_matches.iter().any(|m| m.id == login_id));

    // In-memory search ranking + filter.
    let hits = vault
        .search(&SearchQuery {
            text: "bbc".to_owned(),
            filter: ItemFilter {
                favorites_only: true,
                ..ItemFilter::default()
            },
            limit: Some(5),
        })
        .await
        .expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].metadata.id, login_id);
    assert!(hits[0].score > 0);

    // Verify ZERO plaintext secret bytes appear in the encrypted SQLite file on disk.
    let raw_db = fs::read(&db_path).expect("read db file");
    for needle in [
        secret_pw,
        secret_note_body,
        secret_pan,
        secret_ssn,
        "SUPER_SECRET_SSH",
        secret_api,
        "hidden-pin-8241",
    ] {
        assert!(
            !raw_db.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "plaintext secret '{needle}' must never appear in encrypted SQLite file"
        );
    }

    vault.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn folders_tags_attachments_trash_passkeys_and_activity_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let vault = Arc::new(open_offline_vault(&tmp, "lifecycle.db").await);
    let vault_id = vault.vault_id();
    let t0 = 1_767_052_800_000_u64;

    // 1. Folders CRUD + delete detaches items.
    let folder_id = FolderId::new_v7(t0, [0x10; 10]);
    let folder = Folder {
        id: folder_id,
        vault_id,
        name: "Finance".to_owned(),
        created_at_ms: t0,
        updated_at_ms: t0,
    };
    vault.upsert_folder(&folder).await.expect("upsert folder");
    let folders = vault.list_folders().await.expect("list folders");
    assert_eq!(folders.len(), 1);
    assert_eq!(folders[0].name, "Finance");

    let item_id = ItemId::new_v7(t0 + 1, [0x11; 10]);
    let mut meta = ItemMetadata::new(item_id, vault_id, ItemType::Login, "Bank Account", t0 + 1);
    meta.folder_id = Some(folder_id);
    let item = VaultItem::new(
        meta,
        ItemPayload::new(ItemContent::Login(Box::new(LoginItem {
            username: Some("alice".to_owned()),
            password: Some(SecretString::from("bank-pw-1")),
            ..LoginItem::default()
        }))),
    )
    .expect("valid bank item");
    vault.put_item(&item, t0 + 1).await.expect("put bank item");

    // Filter by folder.
    let in_folder = vault
        .list_items(&ItemFilter {
            folder_id: Some(folder_id),
            ..ItemFilter::default()
        })
        .await
        .expect("list by folder");
    assert_eq!(in_folder.len(), 1);

    vault
        .delete_folder(folder_id, t0 + 2)
        .await
        .expect("delete folder");
    assert!(
        vault
            .list_folders()
            .await
            .expect("list folders after delete")
            .is_empty()
    );
    let reloaded = vault.get_item(item_id).await.expect("item still exists");
    assert_eq!(reloaded.metadata.folder_id, None);

    // 2. Tags CRUD + set_item_tags.
    let tag_id = UuidBuilder::from_unix_timestamp_millis(t0 + 3, &[0x21; 10]).into_uuid();
    let tag = TagRecord {
        id: tag_id,
        name: "critical".to_owned(),
        color: Some("faience".to_owned()),
        created_at_ms: t0 + 3,
    };
    vault.upsert_tag(&tag).await.expect("upsert tag");
    assert_eq!(vault.list_tags().await.expect("list tags").len(), 1);
    vault
        .set_item_tags(item_id, &[tag_id])
        .await
        .expect("set item tags");
    let tagged = vault
        .list_items(&ItemFilter {
            tag: Some("CRITICAL".to_owned()),
            ..ItemFilter::default()
        })
        .await
        .expect("list by tag");
    assert_eq!(tagged.len(), 1);

    // 3. Sealed Blob Attachments roundtrip + delete.
    let att_payload = secret_bytes(b"confidential-recovery-pdf-bytes-9999".to_vec());
    let att_meta = vault
        .put_attachment(
            item_id,
            "recovery.pdf",
            Some("application/pdf"),
            &att_payload,
            t0 + 4,
        )
        .await
        .expect("put attachment");
    assert_eq!(att_meta.file_name, "recovery.pdf");
    assert_eq!(
        att_meta.size_bytes,
        att_payload.expose_secret().len() as u64
    );

    let read_back = vault
        .read_attachment(item_id, att_meta.id)
        .await
        .expect("read attachment");
    assert_eq!(read_back.expose_secret(), att_payload.expose_secret());

    vault
        .delete_attachment(item_id, att_meta.id)
        .await
        .expect("delete attachment");
    assert!(matches!(
        vault.read_attachment(item_id, att_meta.id).await,
        Err(StoreError::NotFound {
            kind: "attachment",
            ..
        })
    ));

    // 4. Passkey storage + VaultPasskeyStorage + monotone sign_count guard.
    let mut pk_store = VaultPasskeyStorage::with_item(Arc::clone(&vault), item_id, t0 + 5);
    let pk1 = sample_stored_passkey(b"cred-bank-01", "bank.example.com", 1);
    pk_store.save(pk1.clone()).await.expect("save passkey");

    let found_pks = pk_store
        .list_for_rp("BANK.EXAMPLE.COM")
        .await
        .expect("list passkeys");
    assert_eq!(found_pks.len(), 1);
    assert_eq!(found_pks[0].sign_count, 1);
    assert!(found_pks[0].has_prf());

    let mut pk_updated = found_pks[0].clone();
    pk_updated.sign_count = 5;
    pk_store
        .update(&pk_updated)
        .await
        .expect("advance sign_count");

    let mut pk_regressed = pk_updated.clone();
    pk_regressed.sign_count = 3;
    let reg_err = pk_store
        .update(&pk_regressed)
        .await
        .expect_err("sign_count regression must fail");
    assert!(matches!(
        reg_err,
        PasskeyError::SignCountRegression {
            current: 5,
            attempted: 3
        }
    ));

    // 5. Trash & 30-day auto-purge boundary.
    vault
        .trash_item(item_id, t0 + 10)
        .await
        .expect("trash item");
    assert!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .expect("active list excludes trashed")
            .is_empty()
    );
    assert_eq!(
        vault
            .list_items(&ItemFilter {
                trashed_only: true,
                ..ItemFilter::default()
            })
            .await
            .expect("trashed_only list")
            .len(),
        1
    );

    // Restore and re-trash.
    vault
        .restore_item(item_id, t0 + 11)
        .await
        .expect("restore item");
    assert_eq!(
        vault
            .list_items(&ItemFilter::default())
            .await
            .expect("restored")
            .len(),
        1
    );
    vault
        .trash_item(item_id, t0 + 100)
        .await
        .expect("re-trash item");

    // 1 ms before 30-day retention: item must survive (folder trashed at t0+2 is also < 30d).
    let before_expiry = vault
        .purge_expired_trash(t0 + 100 + TRASH_RETENTION_MS - 1)
        .await
        .expect("purge before expiry");
    assert_eq!(before_expiry.purged_items, 0);
    // The folder deleted at t0+2 was removed right away (a replicated delete), nothing to purge.
    assert_eq!(before_expiry.purged_folders, 0);

    // At exactly 30 days after item trash: item is permanently purged.
    let at_expiry = vault
        .purge_expired_trash(t0 + 100 + TRASH_RETENTION_MS)
        .await
        .expect("purge at expiry");
    assert_eq!(at_expiry.purged_items, 1);
    assert!(matches!(
        vault.get_item(item_id).await,
        Err(StoreError::NotFound { kind: "item", .. })
    ));

    // 6. Metadata-only activity log.
    let ev_id = UuidBuilder::from_unix_timestamp_millis(t0 + 200, &[0x31; 10]).into_uuid();
    vault
        .record_activity(&ActivityEvent {
            id: ev_id,
            item_id: Some(item_id),
            action: ActivityAction::PasswordCopied,
            actor_device_id: String::new(), // auto-populated with local device ID hex
            detail_json: r#"{"surface":"desktop"}"#.to_owned(),
            occurred_at_ms: t0 + 200,
        })
        .await
        .expect("record activity");
    let activity = vault.list_activity(10).await.expect("list activity");
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0].id, ev_id);
    assert_eq!(activity[0].action, ActivityAction::PasswordCopied);
    assert!(!activity[0].actor_device_id.is_empty());

    // Invalid JSON detail is rejected.
    let bad_act = vault
        .record_activity(&ActivityEvent {
            id: UuidBuilder::from_unix_timestamp_millis(t0 + 201, &[0x32; 10]).into_uuid(),
            item_id: None,
            action: ActivityAction::VaultUnlocked,
            actor_device_id: "dev".to_owned(),
            detail_json: "{not-json".to_owned(),
            occurred_at_ms: t0 + 201,
        })
        .await;
    assert!(matches!(bad_act, Err(StoreError::Validation(_))));

    drop(pk_store);
    if let Ok(owned) = Arc::try_unwrap(vault) {
        owned.close().await;
    }
}
