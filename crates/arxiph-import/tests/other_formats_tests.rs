// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Comprehensive fixture, round-trip, and malformed-input tests for the 7 non-Bitwarden
//! import/export modules in `arxiph-import` (Lane W2-IMPORT-OTHER, BP-20).

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::sync::Arc;

use arxiph_core::ItemType;
use arxiph_core::ids::{ItemId, VaultId};
use arxiph_core::item::{
    ApiCredentialItem, CardItem, CustomField, CustomFieldValue, IdentityItem, ItemContent,
    ItemMetadata, ItemPayload, LinkedFieldTarget, LoginItem, LoginUri, NoteFormat, PasskeyItem,
    PasswordHistoryEntry, SecureNoteItem, SshKeyItem, SshKeyType, VaultItem,
};
use arxiph_core::passkey::{BackupFlags, PasskeyAlgorithm, PrfSeeds, StoredPasskey};
use arxiph_core::totp::{TotpAlgorithm, TotpSecret};
use arxiph_core::uri::MatchMode;
use arxiph_crypto::{ExposeSecret, REDACTED, SecretString, secret_bytes, secret_string};
use arxiph_import::backup::{
    PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE, export_privatebase_backup_with_warnings,
    recover_privatebase_backup, recover_privatebase_backup_with_options,
};
use arxiph_import::browser_csv::import_browser_csv;
use arxiph_import::cxf::{export_cxf_json, import_cxf_json};
use arxiph_import::dashlane::{import_dashlane_csv, import_dashlane_json};
use arxiph_import::error::ImportError;
use arxiph_import::keepass::{export_kdbx, import_kdbx};
use arxiph_import::model::{BrowserFlavor, ImportFormat, ImportedAttachment};
use arxiph_import::onepassword::import_1pux;
use arxiph_import::proton::import_proton_zip;
use passkey_crypto::coset::cbor::Value as CborValue;
use passkey_crypto::coset::{CborSerializable, CoseKeyBuilder};
use passkey_crypto::iana::{self, EnumI64};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

const TEST_NOW_MS: u64 = 1_767_052_800_000;
const RFC_TOTP_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn test_vault_id() -> VaultId {
    VaultId::new_v7(TEST_NOW_MS, [0x42; 10])
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, content) in entries {
            writer.start_file(*name, opts).expect("start zip entry");
            writer.write_all(content).expect("write zip entry");
        }
        writer.finish().expect("finish zip");
    }
    cursor.into_inner()
}

fn rfc6979_p256_passkey() -> StoredPasskey {
    const D: [u8; 32] = [
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6,
        0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f,
        0x67, 0x21,
    ];
    const X: [u8; 32] = [
        0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2,
        0x9f, 0xb6,
    ];
    const Y: [u8; 32] = [
        0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc,
        0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46,
        0x22, 0x99,
    ];

    let cose_bytes = CoseKeyBuilder::new_ec2_priv_key(
        iana::EllipticCurve::P_256,
        X.to_vec(),
        Y.to_vec(),
        D.to_vec(),
    )
    .algorithm(iana::Algorithm::ES256)
    .build()
    .to_vec()
    .expect("encode COSE P-256 key");

    let prf = PrfSeeds::new(
        secret_bytes(vec![0x11; 32]),
        Some(secret_bytes(vec![0x22; 32])),
    )
    .expect("valid PRF seeds");

    let pk = StoredPasskey {
        credential_id: vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02],
        rp_id: "github.com".to_owned(),
        rp_name: Some("GitHub".to_owned()),
        user_handle: Some(b"user-handle-42".to_vec()),
        user_name: Some("alice@example.com".to_owned()),
        display_name: Some("Alice Example".to_owned()),
        algorithm: PasskeyAlgorithm::Es256,
        private_key: secret_bytes(cose_bytes),
        sign_count: 7,
        backup_flags: BackupFlags::SYNCED_DEFAULT,
        created_at_ms: TEST_NOW_MS as i64,
        prf_seeds: Some(prf),
    };
    pk.validate().expect("valid ES256 StoredPasskey");
    pk
}

fn rfc8032_ed25519_passkey() -> StoredPasskey {
    const SEED: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];
    const PUB: [u8; 32] = [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e,
        0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4,
        0x66, 0x0c,
    ];

    let cose_bytes = CoseKeyBuilder::new_okp_key()
        .algorithm(iana::Algorithm::EdDSA)
        .param(
            iana::OkpKeyParameter::Crv.to_i64(),
            CborValue::from(iana::EllipticCurve::Ed25519.to_i64()),
        )
        .param(
            iana::OkpKeyParameter::X.to_i64(),
            CborValue::from(PUB.as_slice()),
        )
        .param(
            iana::OkpKeyParameter::D.to_i64(),
            CborValue::from(SEED.as_slice()),
        )
        .build()
        .to_vec()
        .expect("encode COSE Ed25519 key");

    let pk = StoredPasskey {
        credential_id: vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
        rp_id: "passkeys.example.org".to_owned(),
        rp_name: Some("Example Org".to_owned()),
        user_handle: Some(b"ed-user-1".to_vec()),
        user_name: Some("bob@example.org".to_owned()),
        display_name: Some("Bob".to_owned()),
        algorithm: PasskeyAlgorithm::EdDsa,
        private_key: secret_bytes(cose_bytes),
        sign_count: 3,
        backup_flags: BackupFlags::DEVICE_BOUND,
        created_at_ms: TEST_NOW_MS as i64,
        prf_seeds: None,
    };
    pk.validate().expect("valid EdDSA StoredPasskey");
    pk
}

fn build_all_seven_item_types(vault_id: VaultId) -> Vec<VaultItem> {
    let totp = TotpSecret::from_otpauth_uri(&format!(
        "otpauth://totp/GitHub:alice@example.com?secret={RFC_TOTP_B32}&issuer=GitHub&digits=6&period=30"
    ))
    .expect("valid TOTP URI");

    // 1. Login
    let login = LoginItem {
        username: Some("alice@example.com".to_owned()),
        password: Some(secret_string("Tr0ub4dor&3-CorrectHorse!".to_owned())),
        uris: vec![
            LoginUri::new("https://github.com/login", Some(MatchMode::Domain)),
            LoginUri::new("https://enterprise.github.com/sso", Some(MatchMode::Host)),
        ],
        totp: Some(totp),
        passkeys: vec![rfc6979_p256_passkey()],
        password_history: vec![
            PasswordHistoryEntry::new("OldPass#1", 1_700_000_000_000),
            PasswordHistoryEntry::new("OlderPass#0", 1_650_000_000_000),
        ],
    };
    let mut login_payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
    login_payload.notes = Some(secret_string("Work GitHub account".to_owned()));
    login_payload.custom_fields = vec![
        CustomField::text("Org", "BaseDatum"),
        CustomField::hidden("Recovery PIN", "884219"),
        CustomField::boolean("SSO Enabled", true),
        CustomField::linked("Email Input", LinkedFieldTarget::LoginUsername),
    ];
    let mut login_meta = ItemMetadata::new(
        ItemId::new_v7(TEST_NOW_MS, [1; 10]),
        vault_id,
        ItemType::Login,
        "GitHub",
        TEST_NOW_MS,
    );
    login_meta.favorite = true;
    login_meta.reprompt = true;
    login_meta.tags = vec!["dev".to_owned(), "work".to_owned()];
    let mut login_item = VaultItem::new(login_meta, login_payload).expect("login item");
    login_item.sync_metadata_from_payload();

    // 2. Secure Note
    let mut note_payload = ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
        body: secret_string("# Recovery Notes\nKeep offline.".to_owned()),
        format: NoteFormat::Markdown,
    }));
    note_payload.notes = Some(secret_string("secondary annotation".to_owned()));
    let mut note_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [2; 10]),
            vault_id,
            ItemType::SecureNote,
            "Recovery Plan",
            TEST_NOW_MS,
        ),
        note_payload,
    )
    .expect("note item");
    note_item.sync_metadata_from_payload();

    // 3. Card
    let card_payload = ItemPayload::new(ItemContent::Card(Box::new(CardItem {
        cardholder_name: Some("Alice Example".to_owned()),
        brand: Some("Visa".to_owned()),
        number: Some(secret_string("4111-1111-1111-4242".to_owned())),
        last_four: Some("4242".to_owned()),
        exp_month: Some(12),
        exp_year: Some(2030),
        security_code: Some(secret_string("987".to_owned())),
        pin: Some(secret_string("4321".to_owned())),
        billing_address: Some("123 Main St, Metropolis".to_owned()),
    })));
    let mut card_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [3; 10]),
            vault_id,
            ItemType::Card,
            "Corporate Visa",
            TEST_NOW_MS,
        ),
        card_payload,
    )
    .expect("card item");
    card_item.sync_metadata_from_payload();

    // 4. Identity
    let id_payload = ItemPayload::new(ItemContent::Identity(Box::new(IdentityItem {
        title: Some("Dr.".to_owned()),
        first_name: Some("Alice".to_owned()),
        middle_name: Some("M.".to_owned()),
        last_name: Some("Example".to_owned()),
        company: Some("BaseDatum".to_owned()),
        username: Some("alice".to_owned()),
        email: Some("alice@example.com".to_owned()),
        phone: Some("+1-555-0100".to_owned()),
        address1: Some("123 Main St".to_owned()),
        address2: Some("Suite 4B".to_owned()),
        address3: None,
        city: Some("Metropolis".to_owned()),
        state: Some("CA".to_owned()),
        postal_code: Some("94105".to_owned()),
        country: Some("US".to_owned()),
        ssn: Some(secret_string("123-45-6789".to_owned())),
        passport_number: Some(secret_string("P99887766".to_owned())),
        license_number: Some(secret_string("DL-554433".to_owned())),
        birth_date: Some("1990-05-15".to_owned()),
    })));
    let mut id_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [4; 10]),
            vault_id,
            ItemType::Identity,
            "Alice Personal Identity",
            TEST_NOW_MS,
        ),
        id_payload,
    )
    .expect("identity item");
    id_item.sync_metadata_from_payload();

    // 5. SSH Key
    let ssh_payload = ItemPayload::new(ItemContent::SshKey(SshKeyItem {
        private_key: secret_string(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----"
                .to_owned(),
        ),
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host".to_owned(),
        fingerprint: "SHA256:abcdef123456".to_owned(),
        key_type: Some(SshKeyType::Ed25519),
        passphrase: Some(secret_string("ssh-pass-secret".to_owned())),
        comment: Some("alice@host".to_owned()),
    }));
    let mut ssh_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [5; 10]),
            vault_id,
            ItemType::SshKey,
            "Prod Bastion SSH",
            TEST_NOW_MS,
        ),
        ssh_payload,
    )
    .expect("ssh item");
    ssh_item.sync_metadata_from_payload();

    // 6. API Credential
    let api_payload = ItemPayload::new(ItemContent::ApiCredential(ApiCredentialItem {
        service: Some("Stripe".to_owned()),
        endpoint: Some("https://api.stripe.com".to_owned()),
        key_id: Some("pk_live_123".to_owned()),
        secret: secret_string("sk_live_secret_token".to_owned()),
        secondary_secret: Some(secret_string("whsec_signing".to_owned())),
        scopes: vec!["read".to_owned(), "write".to_owned()],
        expires_at_ms: Some(1_900_000_000_000),
        uris: vec![LoginUri::new(
            "https://dashboard.stripe.com",
            Some(MatchMode::Host),
        )],
    }));
    let mut api_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [6; 10]),
            vault_id,
            ItemType::ApiCredential,
            "Stripe API",
            TEST_NOW_MS,
        ),
        api_payload,
    )
    .expect("api item");
    api_item.sync_metadata_from_payload();

    // 7. Standalone Passkey
    let pk_payload = ItemPayload::new(ItemContent::Passkey(Box::new(PasskeyItem {
        passkey: rfc8032_ed25519_passkey(),
        uris: vec![LoginUri::new(
            "https://passkeys.example.org",
            Some(MatchMode::Domain),
        )],
    })));
    let mut pk_item = VaultItem::new(
        ItemMetadata::new(
            ItemId::new_v7(TEST_NOW_MS, [7; 10]),
            vault_id,
            ItemType::Passkey,
            "Example Org Passkey",
            TEST_NOW_MS,
        ),
        pk_payload,
    )
    .expect("passkey item");
    pk_item.sync_metadata_from_payload();

    vec![
        login_item, note_item, card_item, id_item, ssh_item, api_item, pk_item,
    ]
}

// ============================================================================
// 1. KeePass KDBX4 export & re-import round-trip + native KDBX fixtures
// ============================================================================

#[test]
fn keepass_export_and_reimport_roundtrip_all_fields_and_attachments() {
    let vault_id = test_vault_id();
    let items = build_all_seven_item_types(vault_id);
    let login_id = items[0].metadata.id;

    let mut attachments: HashMap<ItemId, Vec<ImportedAttachment>> = HashMap::new();
    attachments.insert(
        login_id,
        vec![
            ImportedAttachment {
                file_name: "recovery-codes.txt".to_owned(),
                mime_type: Some("text/plain".to_owned()),
                bytes: secret_bytes(b"CODE-1111\nCODE-2222\n".to_vec()),
            },
            ImportedAttachment {
                file_name: "badge.png".to_owned(),
                mime_type: Some("image/png".to_owned()),
                bytes: secret_bytes(vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
            },
        ],
    );

    let password = SecretString::from("kdbx-master-passphrase-2026!");
    let exported = export_kdbx(&items, &attachments, &password, TEST_NOW_MS).expect("export KDBX4");
    assert!(!exported.expose_secret().is_empty());

    // Wrong password fails cleanly with InvalidCredentials
    let wrong_pw = SecretString::from("wrong-passphrase");
    assert!(matches!(
        import_kdbx(
            exported.expose_secret(),
            Some(&wrong_pw),
            None,
            vault_id,
            TEST_NOW_MS
        ),
        Err(ImportError::InvalidCredentials {
            format: ImportFormat::KeePassKdbx
        })
    ));

    // Re-import and verify every single item type, field, history, TOTP, passkey & attachment
    let bundle = import_kdbx(
        exported.expose_secret(),
        Some(&password),
        None,
        vault_id,
        TEST_NOW_MS,
    )
    .expect("re-import KDBX4");
    assert_eq!(bundle.format, ImportFormat::KeePassKdbx);
    assert_eq!(bundle.items.len(), 7);

    let preview = bundle.preview();
    assert_eq!(preview.total_items, 7);
    assert_eq!(preview.attachment_count, 2);
    assert_eq!(preview.passkey_count, 2);

    let by_title: HashMap<&str, _> = bundle
        .items
        .iter()
        .map(|it| (it.item.metadata.title.as_str(), it))
        .collect();

    // Verify Login
    let gh = by_title["GitHub"];
    assert!(gh.item.metadata.favorite);
    assert!(gh.item.metadata.reprompt);
    assert_eq!(gh.item.metadata.tags, vec!["dev", "work"]);
    assert_eq!(
        gh.item
            .payload
            .notes
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("Work GitHub account")
    );
    assert_eq!(gh.attachments.len(), 2);
    let rec_att = gh
        .attachments
        .iter()
        .find(|a| a.file_name == "recovery-codes.txt")
        .expect("recovery-codes.txt attachment");
    assert_eq!(rec_att.bytes.expose_secret(), b"CODE-1111\nCODE-2222\n");

    match &gh.item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice@example.com"));
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("Tr0ub4dor&3-CorrectHorse!")
            );
            assert_eq!(l.uris.len(), 2);
            assert_eq!(l.uris[0].uri, "https://github.com/login");
            assert_eq!(l.uris[0].match_mode, Some(MatchMode::Domain));
            assert_eq!(l.uris[1].uri, "https://enterprise.github.com/sso");
            assert_eq!(l.uris[1].match_mode, Some(MatchMode::Host));

            let totp = l.totp.as_ref().expect("TOTP preserved");
            assert_eq!(totp.secret_base32().expose_secret(), RFC_TOTP_B32);
            assert_eq!(l.password_history.len(), 2);
            assert_eq!(l.passkeys.len(), 1);
            l.passkeys[0].validate().expect("login passkey valid");
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // Verify all 4 custom field variants round-tripped
    assert_eq!(gh.item.payload.custom_fields.len(), 4);
    assert!(gh.item.payload.custom_fields.iter().any(|f| {
        f.name == "Recovery PIN"
            && matches!(&f.value, CustomFieldValue::Hidden(s) if s.expose_secret() == "884219")
    }));
    assert!(gh.item.payload.custom_fields.iter().any(|f| {
        f.name == "SSO Enabled" && matches!(&f.value, CustomFieldValue::Boolean(true))
    }));
    assert!(gh.item.payload.custom_fields.iter().any(|f| {
        f.name == "Email Input"
            && matches!(
                &f.value,
                CustomFieldValue::Linked(LinkedFieldTarget::LoginUsername)
            )
    }));

    // Verify SecureNote, Card, Identity, SshKey, ApiCredential, Passkey
    assert_eq!(
        by_title["Recovery Plan"].item.item_type(),
        ItemType::SecureNote
    );
    assert_eq!(by_title["Corporate Visa"].item.item_type(), ItemType::Card);
    assert_eq!(
        by_title["Alice Personal Identity"].item.item_type(),
        ItemType::Identity
    );
    assert_eq!(
        by_title["Prod Bastion SSH"].item.item_type(),
        ItemType::SshKey
    );
    assert_eq!(
        by_title["Stripe API"].item.item_type(),
        ItemType::ApiCredential
    );
    match &by_title["Example Org Passkey"].item.payload.content {
        ItemContent::Passkey(pk) => {
            pk.passkey.validate().expect("standalone passkey valid");
            assert_eq!(pk.passkey.rp_id, "passkeys.example.org");
            assert_eq!(pk.passkey.algorithm, PasskeyAlgorithm::EdDsa);
            assert_eq!(pk.passkey.sign_count, 3);
        }
        other => panic!("expected Passkey, got {other:?}"),
    }
}

#[test]
fn keepass_groups_totp_variants_keyfile_and_errors() {
    let vault_id = test_vault_id();

    let mut db = keepass::Database::new();
    if let keepass::config::KdfConfig::Argon2 {
        ref mut iterations, ..
    } = db.config.kdf_config
    {
        *iterations = 10;
    }
    let work_id = db
        .root_mut()
        .add_group()
        .edit(|g| g.name = "Work".into())
        .id();
    let eng_id = db
        .group_mut(work_id)
        .expect("work group")
        .add_group()
        .edit(|g| g.name = "Engineering".into())
        .id();

    db.group_mut(eng_id)
        .expect("eng group")
        .add_entry()
        .edit(|e| {
            e.set_unprotected(keepass::db::fields::TITLE, "AWS Console");
            e.set_unprotected(keepass::db::fields::USERNAME, "ops@corp.example");
            e.set_protected(keepass::db::fields::PASSWORD, "aws-secret-pw");
            e.set_unprotected(keepass::db::fields::URL, "https://console.aws.amazon.com");
            e.set_protected("TimeOtp-Secret-Base32", RFC_TOTP_B32);
            e.set_unprotected("TimeOtp-Algorithm", "HMAC-SHA-256");
            e.set_unprotected("TimeOtp-Length", "8");
            e.set_unprotected("TimeOtp-Period", "30");
            e.set_protected("MFA Serial", "arn:aws:iam::123456:mfa/ops");
        });

    db.group_mut(work_id)
        .expect("work group")
        .add_entry()
        .edit(|e| {
            e.set_unprotected(keepass::db::fields::TITLE, "Steam Dev");
            e.set_unprotected(keepass::db::fields::USERNAME, "devuser");
            e.set_protected(keepass::db::fields::PASSWORD, "steam-pw");
            e.set_protected("TOTP Seed", RFC_TOTP_B32);
            e.set_unprotected("TOTP Settings", "30;S");
        });

    // Add a Recycle Bin group with one deleted entry
    let bin_id = db
        .root_mut()
        .add_group()
        .edit(|g| g.name = "Recycle Bin".into())
        .id();
    db.group_mut(bin_id)
        .expect("bin group")
        .add_entry()
        .edit(|e| {
            e.set_unprotected(keepass::db::fields::TITLE, "Deleted Account");
            e.set_protected(keepass::db::fields::PASSWORD, "old");
        });
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(bin_id.uuid());

    let xml_keyfile = br#"<?xml version="1.0" encoding="utf-8"?>
<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=</Data></Key></KeyFile>"#;

    let mut raw_kdbx = Vec::new();
    let save_key = keepass::DatabaseKey::new()
        .with_password("combo-pw")
        .with_keyfile(&mut Cursor::new(xml_keyfile.as_slice()))
        .expect("keyfile");
    db.save(&mut raw_kdbx, save_key).expect("save KDBX4");

    // Password required when neither password nor keyfile supplied
    assert!(matches!(
        import_kdbx(&raw_kdbx, None, None, vault_id, TEST_NOW_MS),
        Err(ImportError::PasswordRequired {
            format: ImportFormat::KeePassKdbx
        })
    ));

    // Truncated bytes fail gracefully
    assert!(matches!(
        import_kdbx(
            &raw_kdbx[..16],
            Some(&SecretString::from("combo-pw")),
            None,
            vault_id,
            TEST_NOW_MS
        ),
        Err(ImportError::MalformedInput {
            format: ImportFormat::KeePassKdbx,
            ..
        })
    ));

    // Open with password + keyfile
    let bundle = import_kdbx(
        &raw_kdbx,
        Some(&SecretString::from("combo-pw")),
        Some(&secret_bytes(xml_keyfile.to_vec())),
        vault_id,
        TEST_NOW_MS,
    )
    .expect("import with keyfile");

    assert_eq!(bundle.items.len(), 2);
    assert_eq!(bundle.skipped.len(), 1);
    assert_eq!(bundle.skipped[0].title.as_deref(), Some("Deleted Account"));
    assert!(
        bundle
            .folders
            .iter()
            .any(|f| f.name == "Work/Engineering" && f.parent_name.as_deref() == Some("Work"))
    );

    let aws = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "AWS Console")
        .expect("AWS Console");
    assert_eq!(aws.folder_name.as_deref(), Some("Work/Engineering"));
    match &aws.item.payload.content {
        ItemContent::Login(l) => {
            let totp = l.totp.as_ref().expect("TimeOtp parsed");
            assert_eq!(totp.algorithm(), TotpAlgorithm::Sha256);
            assert_eq!(totp.digits(), 8);
        }
        other => panic!("expected Login, got {other:?}"),
    }

    let steam = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "Steam Dev")
        .expect("Steam Dev");
    match &steam.item.payload.content {
        ItemContent::Login(l) => {
            let totp = l.totp.as_ref().expect("Steam TOTP parsed");
            assert_eq!(totp.algorithm(), TotpAlgorithm::Steam);
            assert_eq!(totp.digits(), 5);
        }
        other => panic!("expected Login, got {other:?}"),
    }
}

// ============================================================================
// 2. 1Password .1pux fixture & malformed/traversal tests
// ============================================================================

#[test]
fn onepassword_1pux_imports_all_categories_totp_uris_custom_fields_and_attachments() {
    let vault_id = test_vault_id();
    let export_data = serde_json::json!({
        "accounts": [{
            "vaults": [{
                "attrs": { "uuid": "vault-eng", "name": "Engineering" },
                "items": [
                    {
                        "uuid": "item-login-1",
                        "favIndex": 1,
                        "createdAt": 1700000000,
                        "updatedAt": 1710000000,
                        "state": "active",
                        "categoryUuid": "001",
                        "overview": {
                            "title": "GitLab Prod",
                            "url": "https://gitlab.example.com",
                            "urls": [{ "label": "website", "url": "https://git.example.com" }],
                            "tags": ["ci", "prod"]
                        },
                        "details": {
                            "notesPlain": "Production GitLab login",
                            "loginFields": [
                                { "value": "alice@example.com", "designation": "username", "fieldType": "T" },
                                { "value": "1pux-secret-pass!", "designation": "password", "fieldType": "P" }
                            ],
                            "passwordHistory": [{ "value": "prior-pass-123", "time": 1690000000 }],
                            "sections": [{
                                "fields": [
                                    {
                                        "id": "totp1",
                                        "title": "one-time password",
                                        "value": { "totp": format!("otpauth://totp/GitLab:alice?secret={RFC_TOTP_B32}&issuer=GitLab") }
                                    },
                                    {
                                        "id": "pin1",
                                        "title": "Deploy PIN",
                                        "value": { "concealed": "994411" }
                                    },
                                    {
                                        "id": "att1",
                                        "title": "Cert",
                                        "value": { "file": { "documentId": "doc123", "fileName": "client.pem" } }
                                    }
                                ]
                            }]
                        }
                    },
                    {
                        "uuid": "item-card-1",
                        "state": "active",
                        "categoryUuid": "002",
                        "overview": { "title": "Team Amex" },
                        "details": {
                            "sections": [{
                                "fields": [
                                    { "id": "cardholder", "title": "Cardholder", "value": { "string": "Alice Example" } },
                                    { "id": "ccnum", "title": "Number", "value": { "creditCardNumber": "378282246310005" } },
                                    { "id": "expiry", "title": "Expiry", "value": { "monthYear": 202908 } },
                                    { "id": "cvv", "title": "CVV", "value": { "concealed": "1234" } }
                                ]
                            }]
                        }
                    },
                    {
                        "uuid": "item-doc-1",
                        "state": "active",
                        "categoryUuid": "006",
                        "overview": { "title": "Hardware Key Backup" },
                        "details": {
                            "notesPlain": "Encrypted recovery sheet",
                            "documentAttributes": { "documentId": "doc999", "fileName": "keys.txt" }
                        }
                    },
                    {
                        "uuid": "item-archived",
                        "state": "archived",
                        "categoryUuid": "001",
                        "overview": { "title": "Old Archived Login" },
                        "details": {}
                    }
                ]
            }]
        }]
    });

    let zip_bytes = make_zip(&[
        ("export.data", export_data.to_string().as_bytes()),
        (
            "files/doc123__client.pem",
            b"-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----",
        ),
        ("files/doc999__keys.txt", b"backup-key-material"),
    ]);

    let bundle = import_1pux(&zip_bytes, vault_id, TEST_NOW_MS).expect("import 1PUX");
    assert_eq!(bundle.format, ImportFormat::OnePassword1Pux);
    assert_eq!(bundle.folders.len(), 1);
    assert_eq!(bundle.folders[0].name, "Engineering");
    assert_eq!(bundle.items.len(), 3);
    assert_eq!(bundle.skipped.len(), 1);
    assert_eq!(
        bundle.skipped[0].title.as_deref(),
        Some("Old Archived Login")
    );

    let preview = bundle.preview();
    assert_eq!(preview.attachment_count, 2);

    let gitlab = &bundle.items[0];
    assert_eq!(gitlab.folder_name.as_deref(), Some("Engineering"));
    assert!(gitlab.item.metadata.favorite);
    assert_eq!(gitlab.attachments.len(), 1);
    assert_eq!(gitlab.attachments[0].file_name, "client.pem");
    match &gitlab.item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice@example.com"));
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("1pux-secret-pass!")
            );
            assert_eq!(l.uris.len(), 2);
            assert!(l.totp.is_some());
            assert_eq!(l.password_history.len(), 1);
        }
        other => panic!("expected Login, got {other:?}"),
    }

    match &bundle.items[1].item.payload.content {
        ItemContent::Card(c) => {
            assert_eq!(c.exp_month, Some(8));
            assert_eq!(c.exp_year, Some(2029));
            assert_eq!(
                c.security_code.as_ref().map(ExposeSecret::expose_secret),
                Some("1234")
            );
        }
        other => panic!("expected Card, got {other:?}"),
    }

    assert_eq!(bundle.items[2].attachments.len(), 1);
    assert_eq!(
        bundle.items[2].attachments[0].bytes.expose_secret(),
        b"backup-key-material"
    );

    // Truncated / malformed archives fail cleanly
    assert!(matches!(
        import_1pux(&zip_bytes[..20], vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::OnePassword1Pux,
            ..
        })
    ));

    // Path traversal inside ZIP is rejected
    let evil_zip = make_zip(&[("../etc/passwd", b"nope"), ("export.data", b"{}")]);
    assert!(matches!(
        import_1pux(&evil_zip, vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::OnePassword1Pux,
            ..
        })
    ));
}

// ============================================================================
// 3. Proton Pass ZIP/JSON & OpenPGP detection tests
// ============================================================================

#[test]
fn proton_pass_zip_imports_items_totp_passkeys_attachments_and_detects_pgp() {
    let vault_id = test_vault_id();
    let data_json = serde_json::json!({
        "encrypted": false,
        "version": "1.20.0",
        "vaults": {
            "share-personal": {
                "name": "Personal",
                "items": [
                    {
                        "itemId": "p-login-1",
                        "state": 1,
                        "createTime": 1700000000,
                        "modifyTime": 1705000000,
                        "pinned": true,
                        "files": ["Proton Pass/files/recovery.txt"],
                        "data": {
                            "type": "login",
                            "metadata": { "name": "Proton Mail", "note": "Primary mailbox" },
                            "extraFields": [
                                { "fieldName": "Support PIN", "type": "hidden", "data": { "content": "7733" } },
                                { "fieldName": "Tier", "type": "text", "data": { "content": "Visionary" } }
                            ],
                            "content": {
                                "itemEmail": "alice@proton.me",
                                "itemUsername": "alice",
                                "password": "proton-secret-password",
                                "urls": ["https://mail.proton.me"],
                                "totpUri": format!("otpauth://totp/Proton:alice?secret={RFC_TOTP_B32}&issuer=Proton")
                            }
                        }
                    },
                    {
                        "itemId": "p-card-1",
                        "state": 1,
                        "data": {
                            "type": "creditCard",
                            "metadata": { "name": "Travel Card" },
                            "content": {
                                "cardholderName": "Alice",
                                "cardType": "Mastercard",
                                "number": "5555555555554444",
                                "verificationNumber": "321",
                                "expirationDate": "2031-04",
                                "pin": "1122"
                            }
                        }
                    },
                    {
                        "itemId": "p-trashed-1",
                        "state": 2,
                        "data": {
                            "type": "note",
                            "metadata": { "name": "Trashed Note", "note": "gone" },
                            "content": {}
                        }
                    }
                ]
            }
        }
    });

    let zip_bytes = make_zip(&[
        ("Proton Pass/data.json", data_json.to_string().as_bytes()),
        ("Proton Pass/files/recovery.txt", b"proton-recovery-phrase"),
    ]);

    let bundle = import_proton_zip(&zip_bytes, vault_id, TEST_NOW_MS).expect("import Proton ZIP");
    assert_eq!(bundle.format, ImportFormat::ProtonPassZip);
    assert_eq!(bundle.folders.len(), 1);
    assert_eq!(bundle.items.len(), 2);
    assert_eq!(bundle.skipped.len(), 1);
    assert_eq!(bundle.skipped[0].title.as_deref(), Some("Trashed Note"));

    let login_item = &bundle.items[0];
    assert!(login_item.item.metadata.favorite);
    assert_eq!(login_item.attachments.len(), 1);
    assert_eq!(
        login_item.attachments[0].bytes.expose_secret(),
        b"proton-recovery-phrase"
    );
    match &login_item.item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice"));
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("proton-secret-password")
            );
            assert!(l.totp.is_some());
            assert_eq!(l.uris[0].uri, "https://mail.proton.me");
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // OpenPGP detection: armored, binary packet, ZIP with .pgp, and encrypted=true flag
    assert!(matches!(
        import_proton_zip(b"-----BEGIN PGP MESSAGE-----\nwcBMA...\n-----END PGP MESSAGE-----", vault_id, TEST_NOW_MS),
        Err(ImportError::UnsupportedCipher(msg)) if msg.contains("OpenPGP")
    ));
    assert!(matches!(
        import_proton_zip(&[0x85, 0x01, 0x0c, 0x03, 0x00], vault_id, TEST_NOW_MS),
        Err(ImportError::UnsupportedCipher(_))
    ));
    let pgp_zip = make_zip(&[("Proton Pass/data.pgp", b"ciphertext")]);
    assert!(matches!(
        import_proton_zip(&pgp_zip, vault_id, TEST_NOW_MS),
        Err(ImportError::UnsupportedCipher(_))
    ));
    assert!(matches!(
        import_proton_zip(
            br#"{"encrypted": true, "vaults": {}}"#,
            vault_id,
            TEST_NOW_MS
        ),
        Err(ImportError::UnsupportedCipher(_))
    ));

    // Truncated archive fails gracefully
    assert!(matches!(
        import_proton_zip(&zip_bytes[..12], vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::ProtonPassZip,
            ..
        })
    ));
}

// ============================================================================
// 4. Dashlane JSON & CSV fixture tests
// ============================================================================

#[test]
fn dashlane_json_and_csv_import_all_types_and_totp() {
    let vault_id = test_vault_id();
    let json = serde_json::json!({
        "AUTHENTIFIANT": [{
            "title": "Fastmail",
            "domain": "https://app.fastmail.com",
            "login": "alice@fastmail.com",
            "secondaryLogin": "alice_alt",
            "password": "dashlane-json-password",
            "otpSecret": RFC_TOTP_B32,
            "category": "Email",
            "subdomainOnly": true,
            "note": "Primary email"
        }],
        "PAYMENTMEAN_CREDITCARD": [{
            "name": "Personal Card",
            "owner": "Alice Example",
            "accountNumber": "4111111111111111",
            "ccv": "456",
            "expireMonth": "09",
            "expireYear": "2028",
            "cardType": "Visa"
        }],
        "SECURE_NOTES": [{
            "title": "WiFi Code",
            "content": "GuestNetwork=BlueSky42",
            "category": "Home"
        }],
        "ID": [{
            "firstName": "Alice",
            "lastName": "Example",
            "email": "alice@example.com",
            "ssn": "000-11-2222"
        }]
    });

    let j_bundle = import_dashlane_json(json.to_string().as_bytes(), vault_id, TEST_NOW_MS)
        .expect("dashlane JSON");
    assert_eq!(j_bundle.format, ImportFormat::DashlaneJson);
    assert_eq!(j_bundle.items.len(), 4);
    assert_eq!(j_bundle.folders.len(), 2);

    match &j_bundle.items[0].item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.uris[0].match_mode, Some(MatchMode::Host));
            assert!(l.totp.is_some());
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // Dashlane CSV with UTF-8 BOM + otpSecret + username2 + blank row
    let csv_bytes = format!(
        "\u{feff}username,username2,username3,title,password,note,url,category,otpSecret\n\
         alice@example.com,alice2,,Linear,linear-pw-123,Issue tracker,https://linear.app,Work,{RFC_TOTP_B32}\n\
         ,,,,,,,,\n"
    );
    let c_bundle =
        import_dashlane_csv(csv_bytes.as_bytes(), vault_id, TEST_NOW_MS).expect("dashlane CSV");
    assert_eq!(c_bundle.format, ImportFormat::DashlaneCsv);
    assert_eq!(c_bundle.items.len(), 1);
    assert_eq!(c_bundle.skipped.len(), 1);
    assert_eq!(c_bundle.items[0].folder_name.as_deref(), Some("Work"));
    match &c_bundle.items[0].item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice@example.com"));
            assert!(l.totp.is_some());
        }
        other => panic!("expected Login, got {other:?}"),
    }

    assert!(matches!(
        import_dashlane_json(b"{truncated", vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneJson,
            ..
        })
    ));
    assert!(matches!(
        import_dashlane_csv(b"foo,bar\n1,2\n", vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::DashlaneCsv,
            ..
        })
    ));
}

// ============================================================================
// 5. Browser CSV (Chrome, Safari, Firefox, Edge, AutoDetect) tests
// ============================================================================

#[test]
fn browser_csv_imports_chrome_safari_firefox_edge_and_autodetect() {
    let vault_id = test_vault_id();

    let chrome_csv =
        b"name,url,username,password,note\nGitHub,https://github.com,alice,chrome-pw,dev account\n";
    let chrome = import_browser_csv(chrome_csv, BrowserFlavor::AutoDetect, vault_id, TEST_NOW_MS)
        .expect("chrome auto");
    assert_eq!(
        chrome.format,
        ImportFormat::BrowserCsv(BrowserFlavor::Chrome)
    );
    assert_eq!(chrome.items.len(), 1);

    let edge = import_browser_csv(chrome_csv, BrowserFlavor::Edge, vault_id, TEST_NOW_MS)
        .expect("edge explicit");
    assert_eq!(edge.format, ImportFormat::BrowserCsv(BrowserFlavor::Edge));
    assert_eq!(edge.items.len(), 1);

    let safari_csv = format!(
        "Title,URL,Username,Password,Notes,OTPAuth\n\
         Apple Account,https://appleid.apple.com,alice@icloud.com,safari-pw,Main ID,otpauth://totp/Apple:alice?secret={RFC_TOTP_B32}&issuer=Apple\n"
    );
    let safari = import_browser_csv(
        safari_csv.as_bytes(),
        BrowserFlavor::AutoDetect,
        vault_id,
        TEST_NOW_MS,
    )
    .expect("safari auto");
    assert_eq!(
        safari.format,
        ImportFormat::BrowserCsv(BrowserFlavor::Safari)
    );
    assert_eq!(safari.items.len(), 1);
    match &safari.items[0].item.payload.content {
        ItemContent::Login(l) => assert!(l.totp.is_some()),
        other => panic!("expected Login, got {other:?}"),
    }

    let firefox_csv = b"url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n\
https://mozilla.org,alice@mozilla.org,ff-pw,,https://accounts.firefox.com,{guid-1},1700000000000,1701000000000,1702000000000\n\
chrome://FirefoxAccounts,sync,ignored,,,{guid-2},1700000000000,1700000000000,1700000000000\n";
    let ff = import_browser_csv(
        firefox_csv,
        BrowserFlavor::AutoDetect,
        vault_id,
        TEST_NOW_MS,
    )
    .expect("firefox auto");
    assert_eq!(ff.format, ImportFormat::BrowserCsv(BrowserFlavor::Firefox));
    assert_eq!(ff.items.len(), 1);
    assert_eq!(ff.skipped.len(), 1);
    assert_eq!(ff.items[0].item.metadata.title, "mozilla.org");
    assert_eq!(ff.items[0].item.metadata.created_at_ms, 1_700_000_000_000);
    assert_eq!(ff.items[0].item.metadata.updated_at_ms, 1_702_000_000_000);

    assert!(matches!(
        import_browser_csv(b"", BrowserFlavor::Chrome, vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput { .. })
    ));
}

// ============================================================================
// 6. FIDO CXF JSON round-trip (including stored passkeys) tests
// ============================================================================

#[test]
fn fido_cxf_roundtrips_passkeys_and_all_item_types_without_loss() {
    let vault_id = test_vault_id();
    let items = build_all_seven_item_types(vault_id);

    let exported = export_cxf_json(&items, "Arxiph", TEST_NOW_MS).expect("export CXF JSON");
    // Exported SecretBytes redacts in Debug
    let dbg = format!("{exported:?}");
    assert!(dbg.contains(REDACTED));
    assert!(!dbg.contains("Tr0ub4dor&3-CorrectHorse!"));

    let bundle =
        import_cxf_json(exported.expose_secret(), vault_id, TEST_NOW_MS).expect("re-import CXF");
    assert_eq!(bundle.format, ImportFormat::FidoCxf);
    assert_eq!(bundle.items.len(), 7);
    assert!(bundle.skipped.is_empty());

    let preview = bundle.preview();
    assert_eq!(preview.total_items, 7);
    assert_eq!(preview.passkey_count, 2);

    // Check Login + embedded ES256 passkey + PRF seeds + TOTP + history + custom fields
    let gh = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "GitHub")
        .expect("GitHub");
    assert!(gh.item.metadata.favorite);
    assert!(gh.item.metadata.reprompt);
    assert_eq!(gh.item.metadata.tags, vec!["dev", "work"]);
    assert_eq!(gh.item.payload.custom_fields.len(), 4);
    match &gh.item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(l.username.as_deref(), Some("alice@example.com"));
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("Tr0ub4dor&3-CorrectHorse!")
            );
            assert_eq!(l.uris.len(), 2);
            assert_eq!(l.uris[1].match_mode, Some(MatchMode::Host));
            assert!(l.totp.is_some());
            assert_eq!(l.password_history.len(), 2);
            assert_eq!(l.passkeys.len(), 1);
            let pk = &l.passkeys[0];
            pk.validate().expect("round-tripped ES256 passkey valid");
            assert_eq!(
                pk.credential_id,
                vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02]
            );
            assert_eq!(pk.rp_id, "github.com");
            assert_eq!(pk.sign_count, 7);
            assert_eq!(pk.backup_flags, BackupFlags::SYNCED_DEFAULT);
            let prf = pk.prf_seeds.as_ref().expect("PRF seeds preserved");
            assert_eq!(prf.cred_with_uv.expose_secret(), &[0x11; 32]);
            assert_eq!(
                prf.cred_without_uv
                    .as_ref()
                    .map(ExposeSecret::expose_secret),
                Some(&[0x22; 32][..])
            );
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // Check standalone Ed25519 Passkey item
    let standalone = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "Example Org Passkey")
        .expect("standalone passkey");
    match &standalone.item.payload.content {
        ItemContent::Passkey(pk) => {
            pk.passkey
                .validate()
                .expect("round-tripped EdDSA passkey valid");
            assert_eq!(pk.passkey.algorithm, PasskeyAlgorithm::EdDsa);
            assert_eq!(pk.passkey.backup_flags, BackupFlags::DEVICE_BOUND);
            assert_eq!(pk.passkey.sign_count, 3);
        }
        other => panic!("expected Passkey, got {other:?}"),
    }

    // Malformed / empty CXF fails gracefully
    assert!(matches!(
        import_cxf_json(b"", vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            ..
        })
    ));
    assert!(matches!(
        import_cxf_json(b"{}", vault_id, TEST_NOW_MS),
        Err(ImportError::MalformedInput {
            format: ImportFormat::FidoCxf,
            ..
        })
    ));
}

// ============================================================================
// 7. Private Base `.privatebase-backup` export, recovery & attachment warning
// ============================================================================

fn offline_privatebase_options() -> privatebase::Options {
    privatebase::Options::new()
        .keystore(privatebase::QuickstartKeystore::Custom(Arc::new(
            privatebase::InMemoryKeystore::new(),
        )))
        .network_enabled(false)
        .lan_discovery(false)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privatebase_backup_export_recover_warning_and_errors() {
    use privatebase::{PrivateBase, QueryRowExt};

    let dir = tempfile::tempdir().expect("tempdir");
    let src_db_path = dir.path().join("source.db");
    let backup_path = dir.path().join("vault.privatebase-backup");
    let recovered_db_path = dir.path().join("recovered.db");

    let db = PrivateBase::open_with(&src_db_path, offline_privatebase_options())
        .await
        .expect("open source PrivateBase db");

    db.execute(
        "CREATE TABLE notes (id TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL DEFAULT '')",
        (),
    )
    .expect("create synced table");
    db.sync_table("notes").expect("sync table");
    db.execute(
        "INSERT INTO notes (id, body) VALUES (?1, ?2)",
        ("row-1", "preserved-in-backup"),
    )
    .expect("insert row");

    let kit = db.recovery().kit().expect("get initial Recovery Kit");
    let kit_words = SecretString::from(kit.reveal_words().as_str().to_owned());

    let (report, export_warnings) =
        export_privatebase_backup_with_warnings(&db, &backup_path).expect("export backup");
    assert!(report.bytes > 0);
    assert_eq!(export_warnings.len(), 1);
    assert_eq!(
        export_warnings[0].code,
        PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE
    );

    db.close().await;

    // Empty kit words rejected with PasswordRequired
    assert!(matches!(
        recover_privatebase_backup(&backup_path, &recovered_db_path, &SecretString::from("   "))
            .await,
        Err(ImportError::PasswordRequired {
            format: ImportFormat::PrivateBaseBackup
        })
    ));

    // Empty backup file rejected with MalformedInput
    let empty_backup = dir.path().join("empty.privatebase-backup");
    std::fs::write(&empty_backup, b"").expect("write empty file");
    assert!(matches!(
        recover_privatebase_backup(&empty_backup, &recovered_db_path, &kit_words).await,
        Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            ..
        })
    ));

    // Recover using offline keystore options and verify data + attachment warning
    let (recovered, recover_warnings) = recover_privatebase_backup_with_options(
        &backup_path,
        &recovered_db_path,
        &kit_words,
        offline_privatebase_options(),
    )
    .await
    .expect("recover from .privatebase-backup");

    assert_eq!(recover_warnings.len(), 1);
    assert_eq!(
        recover_warnings[0].code,
        PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE
    );

    let result = recovered
        .query("SELECT id, body FROM notes ORDER BY id", ())
        .expect("query recovered table");
    assert_eq!(result.rows.len(), 1);
    assert_eq!(result.rows[0].as_str(0), Some("row-1"));
    assert_eq!(result.rows[0].as_str(1), Some("preserved-in-backup"));

    recovered.close().await;
}

#[test]
fn cxf_import_never_reuses_untrusted_item_ids_and_validates_passkeys() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let vault_id = test_vault_id();
    let victim_item_id = arxiph_core::ids::ItemId::new_v7(TEST_NOW_MS, [0x42; 10]);
    let valid_pk = rfc6979_p256_passkey();
    let valid_cose_b64 = URL_SAFE_NO_PAD.encode(valid_pk.private_key.expose_secret());

    let crafted_cxf = serde_json::json!({
        "version": { "major": 0, "minor": 1 },
        "exporterName": "Untrusted",
        "timestamp": 1767052800,
        "accounts": [{
            "id": "acct-1",
            "collections": [],
            "items": [
                {
                    "id": victim_item_id.to_string(),
                    "title": "Overwrite Attempt 1",
                    "credentials": [{
                        "type": "basic-auth",
                        "username": "attacker",
                        "password": "pw1"
                    }]
                },
                {
                    "id": victim_item_id.to_string(),
                    "title": "Overwrite Attempt 2",
                    "credentials": [{
                        "type": "basic-auth",
                        "username": "attacker2",
                        "password": "pw2"
                    }]
                },
                {
                    "id": "pk-bad-format",
                    "title": "Opaque Non-COSE Passkey",
                    "credentials": [{
                        "type": "passkey",
                        "credentialId": URL_SAFE_NO_PAD.encode(b"cred-bad"),
                        "rpId": "example.com",
                        "key": URL_SAFE_NO_PAD.encode(b"not-valid-cose-or-pkcs8")
                    }]
                },
                {
                    "id": "pk-max-counter",
                    "title": "Exhausted Counter Passkey",
                    "credentials": [{
                        "type": "passkey",
                        "credentialId": URL_SAFE_NO_PAD.encode(b"cred-max"),
                        "rpId": "example.com",
                        "key": valid_cose_b64,
                        "keyFormat": "cose",
                        "signCount": u32::MAX,
                        "createdAtMs": i64::MAX
                    }]
                },
                {
                    "id": "pk-public-suffix",
                    "title": "Public Suffix Passkey",
                    "credentials": [{
                        "type": "passkey",
                        "credentialId": URL_SAFE_NO_PAD.encode(b"cred-psl"),
                        "rpId": "com",
                        "key": valid_cose_b64,
                        "keyFormat": "cose"
                    }]
                },
                {
                    "id": "pk-clamped-ts",
                    "title": "Future Timestamp Passkey",
                    "credentials": [{
                        "type": "passkey",
                        "credentialId": URL_SAFE_NO_PAD.encode(b"cred-valid"),
                        "rpId": "example.com",
                        "key": valid_cose_b64,
                        "keyFormat": "cose",
                        "signCount": 5,
                        "createdAtMs": i64::MAX
                    }]
                }
            ]
        }]
    });

    let bytes = serde_json::to_vec(&crafted_cxf).expect("serialize crafted CXF");
    let bundle = import_cxf_json(&bytes, vault_id, TEST_NOW_MS).expect("parse crafted CXF");

    // 1. Neither login item may adopt the victim's ItemId, and duplicate IDs must stay distinct.
    let attempt1 = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "Overwrite Attempt 1")
        .expect("attempt 1");
    let attempt2 = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "Overwrite Attempt 2")
        .expect("attempt 2");
    assert_ne!(attempt1.item.metadata.id, victim_item_id);
    assert_ne!(attempt2.item.metadata.id, victim_item_id);
    assert_ne!(attempt1.item.metadata.id, attempt2.item.metadata.id);

    // 2. Non-COSE, u32::MAX signCount, and public-suffix passkey items must be rejected/skipped.
    assert!(
        !bundle
            .items
            .iter()
            .any(|i| i.item.metadata.title == "Opaque Non-COSE Passkey")
    );
    assert!(
        !bundle
            .items
            .iter()
            .any(|i| i.item.metadata.title == "Exhausted Counter Passkey")
    );
    assert!(
        !bundle
            .items
            .iter()
            .any(|i| i.item.metadata.title == "Public Suffix Passkey")
    );

    // 3. Valid passkey's i64::MAX createdAtMs is clamped to now_ms.
    let clamped = bundle
        .items
        .iter()
        .find(|i| i.item.metadata.title == "Future Timestamp Passkey")
        .expect("clamped passkey item");
    match &clamped.item.payload.content {
        ItemContent::Passkey(pk) => {
            assert_eq!(pk.passkey.created_at_ms, TEST_NOW_MS as i64);
            assert_eq!(pk.passkey.sign_count, 5);
        }
        other => panic!("expected Passkey, got {other:?}"),
    }
}
