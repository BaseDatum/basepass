// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Integration fixture tests for Bitwarden JSON importers (unencrypted personal & org,
//! password-protected PBKDF2-SHA256 & Argon2id, account-restricted detection, and error handling).

use aes::Aes256;
use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use basepass_core::ItemType;
use basepass_core::ids::VaultId;
use basepass_core::item::{CustomFieldValue, ItemContent, LinkedFieldTarget, SshKeyType};
use basepass_core::passkey::PasskeyAlgorithm;
use basepass_core::totp::TotpAlgorithm;
use basepass_core::uri::MatchMode;
use basepass_crypto::secret::{ExposeSecret, SecretString};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use passkey_crypto::rust_crypto::RustCryptoBackend;
use passkey_crypto::{CryptoBackend as _, Pkcs8 as _, iana};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};

use basepass_import::bitwarden::{parse_bitwarden_encrypted_json, parse_bitwarden_json};
use basepass_import::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportError, ImportFormat};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const TEST_NOW_MS: u64 = 1_767_052_800_000;

fn test_vault_id() -> VaultId {
    VaultId::new_v7(TEST_NOW_MS, [0x11; 10])
}

fn encrypt_bitwarden_enc_string(
    plaintext: &[u8],
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: [u8; 16],
) -> String {
    let ct = Aes256CbcEnc::new_from_slices(enc_key, &iv)
        .expect("valid key/iv")
        .encrypt_padded_vec::<Pkcs7>(plaintext);
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("valid mac key");
    mac.update(&iv);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    format!(
        "2.{}|{}|{}",
        STANDARD.encode(iv),
        STANDARD.encode(&ct),
        STANDARD.encode(tag)
    )
}

fn stretch_master_key(master_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hkdf = Hkdf::<Sha256>::from_prk(master_key).expect("valid PRK");
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hkdf.expand(b"enc", &mut enc_key).expect("expand enc");
    hkdf.expand(b"mac", &mut mac_key).expect("expand mac");
    (enc_key, mac_key)
}

fn build_password_protected_pbkdf2_export(
    inner_json: &str,
    password: &str,
    salt: &str,
    iterations: u32,
) -> Vec<u8> {
    let mut master_key = [0u8; 32];
    pbkdf2_hmac::<Sha256>(
        password.as_bytes(),
        salt.as_bytes(),
        iterations,
        &mut master_key,
    );
    let (enc_key, mac_key) = stretch_master_key(&master_key);
    let canary = encrypt_bitwarden_enc_string(
        b"3f2504e0-4f89-11d3-9a0c-0305e82c3301",
        &enc_key,
        &mac_key,
        [0x01; 16],
    );
    let data = encrypt_bitwarden_enc_string(inner_json.as_bytes(), &enc_key, &mac_key, [0x02; 16]);
    serde_json::to_vec(&serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfType": 0,
        "encKeyValidation_DO_NOT_EDIT": canary,
        "data": data,
    }))
    .expect("serialize envelope")
}

fn build_password_protected_argon2_export(
    inner_json: &str,
    password: &str,
    salt: &str,
    iterations: u32,
    memory_mib: u32,
    parallelism: u32,
) -> Vec<u8> {
    let salt_hash = Sha256::digest(salt.as_bytes());
    let params =
        Params::new(memory_mib * 1024, iterations, parallelism, Some(32)).expect("valid params");
    let mut master_key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt_hash, &mut master_key)
        .expect("argon2id");
    let (enc_key, mac_key) = stretch_master_key(&master_key);
    let canary = encrypt_bitwarden_enc_string(
        b"550e8400-e29b-41d4-a716-446655440000",
        &enc_key,
        &mac_key,
        [0x03; 16],
    );
    let data = encrypt_bitwarden_enc_string(inner_json.as_bytes(), &enc_key, &mac_key, [0x04; 16]);
    serde_json::to_vec(&serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfIterations": iterations,
        "kdfMemory": memory_mib,
        "kdfParallelism": parallelism,
        "kdfType": 1,
        "encKeyValidation_DO_NOT_EDIT": canary,
        "data": data,
    }))
    .expect("serialize envelope")
}

#[test]
fn personal_unencrypted_json_maps_all_five_types_totp_uris_fields_history_and_passkeys() {
    // Generate real P-256 (ES256) and Ed25519 (EdDSA) PKCS#8 DER private keys.
    let backend = RustCryptoBackend;
    let p256_sk = backend
        .generate_key(iana::Algorithm::ES256)
        .expect("generate P-256 key");
    let p256_pkcs8_b64 = URL_SAFE_NO_PAD.encode(p256_sk.to_pkcs8().expect("P-256 pkcs8"));

    let ed25519_sk = backend
        .generate_key(iana::Algorithm::EdDSA)
        .expect("generate Ed25519 key");
    let ed25519_pkcs8_b64 = URL_SAFE_NO_PAD.encode(ed25519_sk.to_pkcs8().expect("Ed25519 pkcs8"));

    let fixture = serde_json::json!({
        "encrypted": false,
        "folders": [
            { "id": "folder-1", "name": "Work/Cloud" },
            { "id": "folder-2", "name": "Finance" }
        ],
        "items": [
            {
                "id": "item-login-1",
                "folderId": "folder-1",
                "type": 1,
                "name": "GitHub Enterprise",
                "notes": "super-secret-login-note",
                "favorite": true,
                "reprompt": 1,
                "creationDate": "2024-05-01T10:00:00.000Z",
                "revisionDate": "2025-01-15T12:30:00.500Z",
                "fields": [
                    { "name": "Environment", "value": "prod", "type": 0 },
                    { "name": "Recovery PIN", "value": "hidden-pin-9911", "type": 1 },
                    { "name": "SSO Enforced", "value": "true", "type": 2 },
                    { "name": "Username Autofill", "value": null, "type": 3, "linkedId": 100 }
                ],
                "passwordHistory": [
                    { "password": "old-password-2023!", "lastUsedDate": "2023-11-01T08:00:00Z" },
                    { "password": "older-password-2022!", "lastUsedDate": "2022-06-15T09:15:00Z" }
                ],
                "login": {
                    "username": "alice@example.com",
                    "password": "current-super-password-2026!",
                    "totp": "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                    "uris": [
                        { "uri": "https://github.com/login", "match": 0 },
                        { "uri": "https://api.github.com:443", "match": 1 },
                        { "uri": "https://github.com/orgs/", "match": 2 },
                        { "uri": "https://github.com/settings/security", "match": 3 },
                        { "uri": "^https://[a-z]+\\.github\\.com$", "match": 4 },
                        { "uri": "https://status.github.com", "match": 5 },
                        { "uri": "https://gist.github.com", "match": null }
                    ],
                    "fido2Credentials": [
                        {
                            "credentialId": "550e8400-e29b-41d4-a716-446655440000",
                            "keyType": "public-key",
                            "keyAlgorithm": "ECDSA",
                            "keyCurve": "P-256",
                            "keyValue": p256_pkcs8_b64,
                            "rpId": "github.com",
                            "rpName": "GitHub",
                            "userHandle": "YWxpY2UtaGFuZGxl",
                            "userName": "alice@example.com",
                            "userDisplayName": "Alice Example",
                            "counter": "7",
                            "discoverable": "true",
                            "creationDate": "2024-10-20T19:45:35.536Z"
                        },
                        {
                            "credentialId": "Y3JlZC1lZDI1NTE5LTAx",
                            "keyType": "public-key",
                            "keyAlgorithm": "EdDSA",
                            "keyCurve": "Ed25519",
                            "keyValue": ed25519_pkcs8_b64,
                            "rpId": "enterprise.github.com",
                            "rpName": "GitHub Enterprise",
                            "userHandle": "ZW50ZXJwcmlzZS11c2Vy",
                            "userName": "alice-ent",
                            "userDisplayName": "Alice Enterprise",
                            "counter": 3,
                            "discoverable": true,
                            "creationDate": "2025-02-01T00:00:00Z"
                        }
                    ]
                }
            },
            {
                "id": "item-login-steam",
                "type": 1,
                "name": "Steam Gaming",
                "login": {
                    "username": "gamer_alice",
                    "password": "steam-login-secret",
                    "totp": "steam://JBSWY3DPEHPK3PXP"
                }
            },
            {
                "id": "item-note-1",
                "folderId": "folder-1",
                "type": 2,
                "name": "Cluster Runbook",
                "notes": "secret-runbook-body-line1\nline2",
                "secureNote": { "type": 0 }
            },
            {
                "id": "item-card-1",
                "folderId": "folder-2",
                "type": 3,
                "name": "Corporate Visa",
                "notes": "card-secret-note",
                "card": {
                    "cardholderName": "Alice Example",
                    "brand": "Visa",
                    "number": "4111-1111-1111-4242",
                    "expMonth": "09",
                    "expYear": "29",
                    "code": "876"
                }
            },
            {
                "id": "item-identity-1",
                "type": 4,
                "name": "Alice Passport Identity",
                "identity": {
                    "title": "Dr",
                    "firstName": "Alice",
                    "middleName": "Q",
                    "lastName": "Example",
                    "company": "BaseDatum",
                    "username": "alice",
                    "email": "alice@example.com",
                    "phone": "+1-555-0100",
                    "address1": "100 Main St",
                    "address2": "Suite 400",
                    "address3": "Building B",
                    "city": "Portland",
                    "state": "OR",
                    "postalCode": "97201",
                    "country": "US",
                    "ssn": "123-45-6789",
                    "passportNumber": "P99887766",
                    "licenseNumber": "DL-445566"
                }
            },
            {
                "id": "item-ssh-1",
                "folderId": "folder-1",
                "type": 5,
                "name": "Prod Bastion SSH Key",
                "sshKey": {
                    "privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-SSH-MATERIAL\n-----END OPENSSH PRIVATE KEY-----",
                    "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBlob alice@prod",
                    "keyFingerprint": "SHA256:abcdef1234567890"
                }
            },
            {
                "id": "item-unknown-99",
                "type": 99,
                "name": "Future Unknown Type"
            }
        ]
    });

    let bytes = serde_json::to_vec(&fixture).expect("serialize fixture");
    let bundle = parse_bitwarden_json(&bytes, test_vault_id(), TEST_NOW_MS)
        .expect("parse personal Bitwarden JSON");

    assert_eq!(bundle.format, ImportFormat::BitwardenJson);
    assert_eq!(bundle.folders.len(), 2);
    assert_eq!(bundle.folders[0].name, "Work/Cloud");
    assert_eq!(bundle.folders[0].parent_name.as_deref(), Some("Work"));
    assert_eq!(bundle.folders[1].parent_name, None);

    let preview = bundle.preview();
    assert_eq!(preview.format, ImportFormat::BitwardenJson);
    assert_eq!(preview.total_items, 6);
    assert_eq!(preview.counts_by_type.get(&ItemType::Login), Some(&2));
    assert_eq!(preview.counts_by_type.get(&ItemType::SecureNote), Some(&1));
    assert_eq!(preview.counts_by_type.get(&ItemType::Card), Some(&1));
    assert_eq!(preview.counts_by_type.get(&ItemType::Identity), Some(&1));
    assert_eq!(preview.counts_by_type.get(&ItemType::SshKey), Some(&1));
    assert_eq!(preview.folder_count, 2);
    assert_eq!(preview.collection_count, 0);
    assert_eq!(preview.passkey_count, 2);
    assert_eq!(preview.skipped.len(), 1);
    assert_eq!(
        preview.skipped[0].source_id.as_deref(),
        Some("item-unknown-99")
    );

    // Verify Login item details
    let login_imp = &bundle.items[0];
    assert_eq!(login_imp.folder_name.as_deref(), Some("Work/Cloud"));
    assert!(login_imp.item.metadata.favorite);
    assert!(login_imp.item.metadata.reprompt);
    assert_eq!(
        login_imp.item.metadata.primary_domain.as_deref(),
        Some("github.com")
    );
    assert_eq!(
        login_imp
            .item
            .payload
            .notes
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some("super-secret-login-note")
    );
    assert_eq!(login_imp.item.payload.custom_fields.len(), 4);
    assert!(matches!(
        &login_imp.item.payload.custom_fields[0].value,
        CustomFieldValue::Text(v) if v == "prod"
    ));
    assert!(matches!(
        &login_imp.item.payload.custom_fields[1].value,
        CustomFieldValue::Hidden(s) if s.expose_secret() == "hidden-pin-9911"
    ));
    assert!(matches!(
        &login_imp.item.payload.custom_fields[2].value,
        CustomFieldValue::Boolean(true)
    ));
    assert!(matches!(
        &login_imp.item.payload.custom_fields[3].value,
        CustomFieldValue::Linked(LinkedFieldTarget::LoginUsername)
    ));

    match &login_imp.item.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.username.as_deref(), Some("alice@example.com"));
            assert_eq!(
                login.password.as_ref().map(ExposeSecret::expose_secret),
                Some("current-super-password-2026!")
            );
            assert!(login.totp.is_some());
            assert_eq!(login.uris.len(), 7);
            assert_eq!(login.uris[0].match_mode, Some(MatchMode::Domain));
            assert_eq!(login.uris[1].match_mode, Some(MatchMode::Host));
            assert_eq!(login.uris[2].match_mode, Some(MatchMode::StartsWith));
            assert_eq!(login.uris[3].match_mode, Some(MatchMode::Exact));
            assert_eq!(login.uris[4].match_mode, Some(MatchMode::RegularExpression));
            assert_eq!(login.uris[5].match_mode, Some(MatchMode::Never));
            assert_eq!(login.uris[6].match_mode, None);
            assert_eq!(login.password_history.len(), 2);
            assert_eq!(
                login.password_history[0].password.expose_secret(),
                "old-password-2023!"
            );
            assert_eq!(login.passkeys.len(), 2);
            assert_eq!(login.passkeys[0].rp_id, "github.com");
            assert_eq!(login.passkeys[0].algorithm, PasskeyAlgorithm::Es256);
            assert_eq!(login.passkeys[0].sign_count, 7);
            assert_eq!(login.passkeys[0].credential_id.len(), 16);
            assert_eq!(login.passkeys[1].rp_id, "enterprise.github.com");
            assert_eq!(login.passkeys[1].algorithm, PasskeyAlgorithm::EdDsa);
            assert_eq!(login.passkeys[1].sign_count, 3);
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // Verify Steam TOTP login
    match &bundle.items[1].item.payload.content {
        ItemContent::Login(login) => {
            let totp = login.totp.as_ref().expect("steam TOTP parsed");
            assert_eq!(totp.algorithm(), TotpAlgorithm::Steam);
            assert_eq!(totp.digits(), 5);
        }
        other => panic!("expected Login, got {other:?}"),
    }

    // Verify SecureNote
    match &bundle.items[2].item.payload.content {
        ItemContent::SecureNote(note) => {
            assert_eq!(
                note.body.expose_secret(),
                "secret-runbook-body-line1\nline2"
            );
            assert!(bundle.items[2].item.payload.notes.is_none());
        }
        other => panic!("expected SecureNote, got {other:?}"),
    }

    // Verify Card
    match &bundle.items[3].item.payload.content {
        ItemContent::Card(card) => {
            assert_eq!(card.cardholder_name.as_deref(), Some("Alice Example"));
            assert_eq!(card.brand.as_deref(), Some("Visa"));
            assert_eq!(
                card.number.as_ref().map(ExposeSecret::expose_secret),
                Some("4111-1111-1111-4242")
            );
            assert_eq!(card.last_four.as_deref(), Some("4242"));
            assert_eq!(card.exp_month, Some(9));
            assert_eq!(card.exp_year, Some(2029));
            assert_eq!(
                card.security_code.as_ref().map(ExposeSecret::expose_secret),
                Some("876")
            );
        }
        other => panic!("expected Card, got {other:?}"),
    }

    // Verify Identity
    match &bundle.items[4].item.payload.content {
        ItemContent::Identity(id) => {
            assert_eq!(id.first_name.as_deref(), Some("Alice"));
            assert_eq!(id.last_name.as_deref(), Some("Example"));
            assert_eq!(id.company.as_deref(), Some("BaseDatum"));
            assert_eq!(
                id.ssn.as_ref().map(ExposeSecret::expose_secret),
                Some("123-45-6789")
            );
            assert_eq!(
                id.passport_number.as_ref().map(ExposeSecret::expose_secret),
                Some("P99887766")
            );
            assert_eq!(
                id.license_number.as_ref().map(ExposeSecret::expose_secret),
                Some("DL-445566")
            );
        }
        other => panic!("expected Identity, got {other:?}"),
    }

    // Verify SSH Key
    match &bundle.items[5].item.payload.content {
        ItemContent::SshKey(ssh) => {
            assert!(
                ssh.private_key
                    .expose_secret()
                    .contains("SECRET-SSH-MATERIAL")
            );
            assert_eq!(ssh.key_type, Some(SshKeyType::Ed25519));
            assert_eq!(ssh.fingerprint, "SHA256:abcdef1234567890");
            assert_eq!(ssh.comment.as_deref(), Some("alice@prod"));
        }
        other => panic!("expected SshKey, got {other:?}"),
    }

    // Debug output must NEVER leak any secret value.
    let debug_dump = format!("{bundle:?}");
    for secret in [
        "current-super-password-2026!",
        "old-password-2023!",
        "older-password-2022!",
        "super-secret-login-note",
        "hidden-pin-9911",
        "JBSWY3DPEHPK3PXP",
        "secret-runbook-body-line1",
        "4111-1111-1111-4242",
        "876",
        "123-45-6789",
        "P99887766",
        "DL-445566",
        "SECRET-SSH-MATERIAL",
    ] {
        assert!(
            !debug_dump.contains(secret),
            "Debug output leaked secret: {secret}"
        );
    }
}

#[test]
fn organization_unencrypted_json_maps_collections() {
    let fixture = serde_json::json!({
        "encrypted": false,
        "collections": [
            { "id": "col-eng", "organizationId": "org-1", "name": "Engineering" },
            { "id": "col-ops", "organizationId": "org-1", "name": "Operations" }
        ],
        "items": [
            {
                "id": "org-item-1",
                "organizationId": "org-1",
                "collectionIds": ["col-eng", "col-ops"],
                "type": 1,
                "name": "AWS Root",
                "login": {
                    "username": "ops@company.example",
                    "password": "org-aws-password!"
                }
            }
        ]
    });

    let bytes = serde_json::to_vec(&fixture).expect("serialize org fixture");
    let bundle =
        parse_bitwarden_json(&bytes, test_vault_id(), TEST_NOW_MS).expect("parse org JSON");

    assert_eq!(bundle.collections.len(), 2);
    assert_eq!(bundle.collections[0].name, "Engineering");
    assert_eq!(
        bundle.collections[0].organization_id.as_deref(),
        Some("org-1")
    );
    assert_eq!(bundle.items.len(), 1);
    assert_eq!(
        bundle.items[0].collection_names,
        vec!["Engineering".to_owned(), "Operations".to_owned()]
    );
    assert_eq!(bundle.preview().collection_count, 2);
}

#[test]
fn password_protected_json_pbkdf2_and_argon2id_roundtrip_and_errors() {
    let inner = serde_json::json!({
        "encrypted": false,
        "folders": [{ "id": "f1", "name": "EncryptedFolder" }],
        "items": [
            {
                "id": "enc-item-1",
                "folderId": "f1",
                "type": 1,
                "name": "Bank Login",
                "login": {
                    "username": "bank_user",
                    "password": "bank-secret-password!",
                    "totp": "JBSWY3DPEHPK3PXP"
                }
            }
        ]
    })
    .to_string();

    // 1. PBKDF2-SHA256 (kdfType = 0)
    let pbkdf2_bytes = build_password_protected_pbkdf2_export(
        &inner,
        "correct-horse-1",
        "c2FsdC1wYmtkZjI=",
        1_000,
    );

    // Calling unencrypted parser must signal PasswordRequired
    let req_err = parse_bitwarden_json(&pbkdf2_bytes, test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(
        req_err,
        ImportError::PasswordRequired {
            format: ImportFormat::BitwardenEncryptedJson
        }
    ));

    // Correct password succeeds
    let bundle = parse_bitwarden_encrypted_json(
        &pbkdf2_bytes,
        &SecretString::from("correct-horse-1"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .expect("PBKDF2 encrypted JSON decrypts");
    assert_eq!(bundle.format, ImportFormat::BitwardenEncryptedJson);
    assert_eq!(bundle.items.len(), 1);
    assert_eq!(bundle.items[0].item.metadata.title, "Bank Login");
    assert_eq!(
        bundle.items[0].folder_name.as_deref(),
        Some("EncryptedFolder")
    );

    // Wrong password returns InvalidCredentials
    let bad_pw = parse_bitwarden_encrypted_json(
        &pbkdf2_bytes,
        &SecretString::from("wrong-password"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(
        bad_pw,
        ImportError::InvalidCredentials {
            format: ImportFormat::BitwardenEncryptedJson
        }
    ));

    // 2. Argon2id (kdfType = 1)
    let argon2_bytes = build_password_protected_argon2_export(
        &inner,
        "correct-argon2-pass!",
        "c2FsdC1hcmdvbjJpZA==",
        1,
        1,
        1,
    );

    let bundle_a2 = parse_bitwarden_encrypted_json(
        &argon2_bytes,
        &SecretString::from("correct-argon2-pass!"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .expect("Argon2id encrypted JSON decrypts");
    assert_eq!(bundle_a2.format, ImportFormat::BitwardenEncryptedJson);
    assert_eq!(bundle_a2.items.len(), 1);
    match &bundle_a2.items[0].item.payload.content {
        ItemContent::Login(l) => {
            assert_eq!(
                l.password.as_ref().map(ExposeSecret::expose_secret),
                Some("bank-secret-password!")
            );
            assert!(l.totp.is_some());
        }
        other => panic!("expected Login, got {other:?}"),
    }

    let bad_a2 = parse_bitwarden_encrypted_json(
        &argon2_bytes,
        &SecretString::from("wrong-argon2-pass"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(
        bad_a2,
        ImportError::InvalidCredentials {
            format: ImportFormat::BitwardenEncryptedJson
        }
    ));
}

#[test]
fn account_restricted_json_returns_exact_reexport_message() {
    let account_restricted = br#"{
        "encrypted": true,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "folders": [],
        "items": []
    }"#;

    let err_plain =
        parse_bitwarden_json(account_restricted, test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(err_plain, ImportError::BitwardenAccountRestricted));
    assert_eq!(err_plain.to_string(), BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE);

    let err_enc = parse_bitwarden_encrypted_json(
        account_restricted,
        &SecretString::from("any-password"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(err_enc, ImportError::BitwardenAccountRestricted));
    assert_eq!(err_enc.to_string(), BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE);
}

#[test]
fn malformed_and_truncated_json_fail_gracefully() {
    let err = parse_bitwarden_json(b"{truncated", test_vault_id(), TEST_NOW_MS).unwrap_err();
    assert!(matches!(
        err,
        ImportError::MalformedInput {
            format: ImportFormat::BitwardenJson,
            ..
        }
    ));

    let unsupported_kdf = br#"{
        "encrypted": true,
        "passwordProtected": true,
        "salt": "abcd",
        "kdfType": 7,
        "kdfIterations": 1000,
        "data": "2.AAAA|BBBB|CCCC"
    }"#;
    let err = parse_bitwarden_encrypted_json(
        unsupported_kdf,
        &SecretString::from("pw"),
        test_vault_id(),
        TEST_NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(err, ImportError::UnsupportedCipher(_)));
}
