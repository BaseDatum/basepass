// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Public-API hardening tests for Wave 7 Seam `W7-S5` (`FUZZ-02`..`FUZZ-06`).
//!
//! Verifies frozen public constants in `arxiph_import::limits` and
//! `arxiph_import::bitwarden`, pre-KDF rejection of adversarial KeePass/Bitwarden
//! headers, Proton Pass passkey PKCS#8 -> COSE conversion and validation, and zero
//! secret leakage in error messages.

use arxiph_core::ids::VaultId;
use arxiph_core::item::ItemContent;
use arxiph_core::passkey::PasskeyAlgorithm;
use arxiph_crypto::{ExposeSecret, SecretString};
use arxiph_import::bitwarden::{
    MAX_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_MIB, MAX_ARGON2_PARALLELISM, MAX_PBKDF2_ITERATIONS,
    parse_bitwarden_encrypted_json,
};
use arxiph_import::keepass::import_kdbx;
use arxiph_import::proton::import_proton_zip;
use arxiph_import::{
    ImportError, ImportFormat, ImportLimits, MAX_GROUP_DEPTH, MAX_IMPORT_ENTRIES,
    MAX_IMPORT_GROUPS, MAX_IMPORT_INPUT_BYTES, MAX_KDBX_AES_ROUNDS, MAX_KDBX_ARGON2_ITERATIONS,
    MAX_KDBX_ARGON2_MEMORY_BYTES, MAX_KDBX_ARGON2_PARALLELISM, MAX_KDBX_DECOMPRESSED_BYTES,
    MAX_KDBX_HEADER_FIELD_BYTES, MAX_KDBX_HEADER_TOTAL_BYTES, MAX_SINGLE_ATTACHMENT_BYTES,
    MAX_TOTAL_ATTACHMENT_BYTES,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passkey_crypto::coset::{CborSerializable as _, CoseKey};
use passkey_crypto::rust_crypto::RustCryptoBackend;
use passkey_crypto::{CryptoBackend as _, Pkcs8 as _, iana};

const TEST_NOW_MS: u64 = 1_767_052_800_000;

fn test_vault_id() -> VaultId {
    VaultId::new_v7(TEST_NOW_MS, [0x99; 10])
}

#[test]
fn frozen_limits_and_bitwarden_kdf_constants_match_contract() {
    assert_eq!(MAX_IMPORT_INPUT_BYTES, 256 * 1024 * 1024);
    assert_eq!(MAX_IMPORT_ENTRIES, 50_000);
    assert_eq!(MAX_IMPORT_GROUPS, 5_000);
    assert_eq!(MAX_GROUP_DEPTH, 64);
    assert_eq!(MAX_SINGLE_ATTACHMENT_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_TOTAL_ATTACHMENT_BYTES, 256 * 1024 * 1024);
    assert_eq!(MAX_KDBX_DECOMPRESSED_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_KDBX_HEADER_FIELD_BYTES, 1024 * 1024);
    assert_eq!(MAX_KDBX_HEADER_TOTAL_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_KDBX_AES_ROUNDS, 2_000_000);
    assert_eq!(MAX_KDBX_ARGON2_MEMORY_BYTES, 256 * 1024 * 1024);
    assert_eq!(MAX_KDBX_ARGON2_ITERATIONS, 32);
    assert_eq!(MAX_KDBX_ARGON2_PARALLELISM, 16);

    assert_eq!(MAX_PBKDF2_ITERATIONS, 2_000_000);
    assert_eq!(MAX_ARGON2_MEMORY_MIB, 256);
    assert_eq!(MAX_ARGON2_ITERATIONS, 16);
    assert_eq!(MAX_ARGON2_PARALLELISM, 16);

    let defaults = ImportLimits::default();
    assert_eq!(defaults.max_input_bytes, MAX_IMPORT_INPUT_BYTES);
    assert_eq!(defaults.max_entries, MAX_IMPORT_ENTRIES);
    assert_eq!(defaults.max_groups, MAX_IMPORT_GROUPS);
    assert_eq!(defaults.max_group_depth, MAX_GROUP_DEPTH);
    assert_eq!(
        defaults.max_single_attachment_bytes,
        MAX_SINGLE_ATTACHMENT_BYTES
    );
    assert_eq!(
        defaults.max_total_attachment_bytes,
        MAX_TOTAL_ATTACHMENT_BYTES
    );
    assert_eq!(
        defaults.max_kdbx_decompressed_bytes,
        MAX_KDBX_DECOMPRESSED_BYTES
    );
    assert_eq!(defaults.max_kdbx_aes_rounds, MAX_KDBX_AES_ROUNDS);
    assert_eq!(
        defaults.max_kdbx_argon2_memory_bytes,
        MAX_KDBX_ARGON2_MEMORY_BYTES
    );
    assert_eq!(
        defaults.max_kdbx_argon2_iterations,
        MAX_KDBX_ARGON2_ITERATIONS
    );
    assert_eq!(
        defaults.max_kdbx_argon2_parallelism,
        MAX_KDBX_ARGON2_PARALLELISM
    );
}

#[test]
fn public_bitwarden_encrypted_json_rejects_excessive_kdf_without_running_kdf_or_leaking_pw() {
    let vault_id = test_vault_id();
    let canary_pw = "CANARY-SUPER-SECRET-PW-99182";
    let pw = SecretString::from(canary_pw);

    let pbkdf2_over = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "salt-value",
        "kdfType": 0,
        "kdfIterations": MAX_PBKDF2_ITERATIONS + 1,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "data": "2.AAAA|BBBB|CCCC"
    });
    let err = parse_bitwarden_encrypted_json(
        pbkdf2_over.to_string().as_bytes(),
        &pw,
        vault_id,
        TEST_NOW_MS,
    )
    .expect_err("PBKDF2 above cap must be rejected immediately");
    assert!(matches!(
        err,
        ImportError::ResourceLimitExceeded {
            format: ImportFormat::BitwardenEncryptedJson,
            ..
        }
    ));
    assert!(!err.to_string().contains(canary_pw));

    let argon2_mem_over = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "salt-value",
        "kdfType": 1,
        "kdfIterations": 3,
        "kdfMemory": MAX_ARGON2_MEMORY_MIB + 1,
        "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "data": "2.AAAA|BBBB|CCCC"
    });
    let err = parse_bitwarden_encrypted_json(
        argon2_mem_over.to_string().as_bytes(),
        &pw,
        vault_id,
        TEST_NOW_MS,
    )
    .expect_err("Argon2id memory above 256 MiB must be rejected immediately");
    assert!(matches!(
        err,
        ImportError::ResourceLimitExceeded {
            format: ImportFormat::BitwardenEncryptedJson,
            ..
        }
    ));
    assert!(!err.to_string().contains(canary_pw));

    let argon2_iter_over = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "salt-value",
        "kdfType": 1,
        "kdfIterations": MAX_ARGON2_ITERATIONS + 1,
        "kdfMemory": 64,
        "kdfParallelism": 4,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "data": "2.AAAA|BBBB|CCCC"
    });
    assert!(matches!(
        parse_bitwarden_encrypted_json(
            argon2_iter_over.to_string().as_bytes(),
            &pw,
            vault_id,
            TEST_NOW_MS,
        ),
        Err(ImportError::ResourceLimitExceeded {
            format: ImportFormat::BitwardenEncryptedJson,
            ..
        })
    ));

    let argon2_par_over = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": "salt-value",
        "kdfType": 1,
        "kdfIterations": 3,
        "kdfMemory": 64,
        "kdfParallelism": MAX_ARGON2_PARALLELISM + 1,
        "encKeyValidation_DO_NOT_EDIT": "2.AAAA|BBBB|CCCC",
        "data": "2.AAAA|BBBB|CCCC"
    });
    assert!(matches!(
        parse_bitwarden_encrypted_json(
            argon2_par_over.to_string().as_bytes(),
            &pw,
            vault_id,
            TEST_NOW_MS,
        ),
        Err(ImportError::ResourceLimitExceeded {
            format: ImportFormat::BitwardenEncryptedJson,
            ..
        })
    ));
}

#[test]
fn public_import_kdbx_rejects_crafted_kdb1_kdbx3_kdbx4_dos_headers_immediately() {
    let vault_id = test_vault_id();
    let canary_pw = "CANARY-KDBX-PW-77213";
    let pw = SecretString::from(canary_pw);

    // 1. KDB1 with excessive rounds
    let mut kdb1 = vec![0u8; 124];
    kdb1[0..4].copy_from_slice(&0x9aa2_d903u32.to_le_bytes());
    kdb1[4..8].copy_from_slice(&0xb54b_fb65u32.to_le_bytes());
    kdb1[120..124].copy_from_slice(&((MAX_KDBX_AES_ROUNDS as u32) + 1).to_le_bytes());
    let err = import_kdbx(&kdb1, Some(&pw), None, vault_id, TEST_NOW_MS)
        .expect_err("KDB1 excessive rounds must be rejected");
    assert!(matches!(
        err,
        ImportError::ResourceLimitExceeded {
            format: ImportFormat::KeePassKdbx,
            ..
        }
    ));
    assert!(!err.to_string().contains(canary_pw));

    // 2. KDBX3 with TransformRounds = u64::MAX
    let mut kdbx3 = Vec::new();
    kdbx3.extend_from_slice(&0x9aa2_d903u32.to_le_bytes());
    kdbx3.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
    kdbx3.extend_from_slice(&1u16.to_le_bytes());
    kdbx3.extend_from_slice(&3u16.to_le_bytes());
    // TLV id=6 (TransformRounds), len=8, val=u64::MAX
    kdbx3.push(6);
    kdbx3.extend_from_slice(&8u16.to_le_bytes());
    kdbx3.extend_from_slice(&u64::MAX.to_le_bytes());
    // TLV id=0 (EndOfHeader)
    kdbx3.push(0);
    kdbx3.extend_from_slice(&0u16.to_le_bytes());
    let err = import_kdbx(&kdbx3, Some(&pw), None, vault_id, TEST_NOW_MS)
        .expect_err("KDBX3 TransformRounds = u64::MAX must be rejected before AES-KDF");
    assert!(matches!(
        err,
        ImportError::ResourceLimitExceeded {
            format: ImportFormat::KeePassKdbx,
            ..
        }
    ));

    // 3. KDBX4 with Argon2id memory = 512 MiB (> MAX_KDBX_ARGON2_MEMORY_BYTES = 256 MiB)
    let mut vardict = Vec::new();
    vardict.extend_from_slice(&0x0100u16.to_le_bytes());
    // $UUID = Argon2id (9e298b19-56db-4773-b23d-fc3ec6f0a1e6)
    let argon2id_uuid: [u8; 16] = [
        0x9e, 0x29, 0x8b, 0x19, 0x56, 0xdb, 0x47, 0x73, 0xb2, 0x3d, 0xfc, 0x3e, 0xc6, 0xf0, 0xa1,
        0xe6,
    ];
    vardict.push(0x42);
    vardict.extend_from_slice(&5u32.to_le_bytes());
    vardict.extend_from_slice(b"$UUID");
    vardict.extend_from_slice(&16u32.to_le_bytes());
    vardict.extend_from_slice(&argon2id_uuid);
    // M = 512 MiB
    vardict.push(0x05);
    vardict.extend_from_slice(&1u32.to_le_bytes());
    vardict.extend_from_slice(b"M");
    vardict.extend_from_slice(&8u32.to_le_bytes());
    vardict.extend_from_slice(&(512u64 * 1024 * 1024).to_le_bytes());
    // I = 4
    vardict.push(0x05);
    vardict.extend_from_slice(&1u32.to_le_bytes());
    vardict.extend_from_slice(b"I");
    vardict.extend_from_slice(&8u32.to_le_bytes());
    vardict.extend_from_slice(&4u64.to_le_bytes());
    // P = 2
    vardict.push(0x04);
    vardict.extend_from_slice(&1u32.to_le_bytes());
    vardict.extend_from_slice(b"P");
    vardict.extend_from_slice(&4u32.to_le_bytes());
    vardict.extend_from_slice(&2u32.to_le_bytes());
    // V = 0x13
    vardict.push(0x04);
    vardict.extend_from_slice(&1u32.to_le_bytes());
    vardict.extend_from_slice(b"V");
    vardict.extend_from_slice(&4u32.to_le_bytes());
    vardict.extend_from_slice(&0x13u32.to_le_bytes());
    // S = 32-byte salt
    vardict.push(0x42);
    vardict.extend_from_slice(&1u32.to_le_bytes());
    vardict.extend_from_slice(b"S");
    vardict.extend_from_slice(&32u32.to_le_bytes());
    vardict.extend_from_slice(&[0x33u8; 32]);
    // End of VariantDictionary
    vardict.push(0x00);

    let mut kdbx4 = Vec::new();
    kdbx4.extend_from_slice(&0x9aa2_d903u32.to_le_bytes());
    kdbx4.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
    kdbx4.extend_from_slice(&0u16.to_le_bytes());
    kdbx4.extend_from_slice(&4u16.to_le_bytes());
    // TLV id=11 (KdfParameters)
    kdbx4.push(11);
    kdbx4.extend_from_slice(&(vardict.len() as u32).to_le_bytes());
    kdbx4.extend_from_slice(&vardict);
    // TLV id=0 (EndOfHeader)
    kdbx4.push(0);
    kdbx4.extend_from_slice(&0u32.to_le_bytes());

    let err = import_kdbx(&kdbx4, Some(&pw), None, vault_id, TEST_NOW_MS)
        .expect_err("KDBX4 Argon2id 512 MiB must be rejected before Argon2");
    assert!(matches!(
        err,
        ImportError::ResourceLimitExceeded {
            format: ImportFormat::KeePassKdbx,
            ..
        }
    ));

    // 4. KDBX4 oversized TLV header field (> 1 MiB) rejected before reading field body
    let mut kdbx4_big_field = Vec::new();
    kdbx4_big_field.extend_from_slice(&0x9aa2_d903u32.to_le_bytes());
    kdbx4_big_field.extend_from_slice(&0xb54b_fb67u32.to_le_bytes());
    kdbx4_big_field.extend_from_slice(&0u16.to_le_bytes());
    kdbx4_big_field.extend_from_slice(&4u16.to_le_bytes());
    kdbx4_big_field.push(11);
    kdbx4_big_field.extend_from_slice(&((MAX_KDBX_HEADER_FIELD_BYTES as u32) + 1).to_le_bytes());
    assert!(matches!(
        import_kdbx(&kdbx4_big_field, Some(&pw), None, vault_id, TEST_NOW_MS),
        Err(ImportError::ResourceLimitExceeded {
            format: ImportFormat::KeePassKdbx,
            ..
        })
    ));
}

#[test]
fn public_proton_pass_imports_ed25519_pkcs8_and_warns_on_malformed_passkey() {
    let vault_id = test_vault_id();
    let backend = RustCryptoBackend;
    let ed_sk = backend
        .generate_key(iana::Algorithm::EdDSA)
        .expect("generate Ed25519 key");
    let ed_pkcs8_b64 = URL_SAFE_NO_PAD.encode(ed_sk.to_pkcs8().expect("Ed25519 pkcs8"));

    let data_json = serde_json::json!({
        "encrypted": false,
        "vaults": {
            "share-main": {
                "name": "Main",
                "items": [{
                    "itemId": "login-ed",
                    "state": 1,
                    "data": {
                        "type": "login",
                        "metadata": { "name": "Example Passkey" },
                        "content": {
                            "itemUsername": "bob",
                            "passkeys": [
                                {
                                    "credentialId": URL_SAFE_NO_PAD.encode([0x11u8; 16]),
                                    "rpId": "example.org",
                                    "userName": "bob",
                                    "key": ed_pkcs8_b64
                                },
                                {
                                    "credentialId": URL_SAFE_NO_PAD.encode([0x22u8; 16]),
                                    "rpId": "example.org",
                                    "key": URL_SAFE_NO_PAD.encode(b"corrupt")
                                }
                            ]
                        }
                    }
                }]
            }
        }
    });

    let bundle = import_proton_zip(data_json.to_string().as_bytes(), vault_id, TEST_NOW_MS)
        .expect("import Proton Pass JSON");
    assert!(
        bundle
            .warnings
            .iter()
            .any(|w| w.code == "proton_invalid_passkey")
    );
    match &bundle.items[0].item.payload.content {
        ItemContent::Login(login) => {
            assert_eq!(login.passkeys.len(), 1);
            let pk = &login.passkeys[0];
            assert_eq!(pk.algorithm, PasskeyAlgorithm::EdDsa);
            pk.validate().expect("EdDSA passkey must validate");
            CoseKey::from_slice(pk.private_key.expose_secret())
                .expect("private_key must be valid CBOR COSE_Key");
        }
        other => panic!("expected Login, got {other:?}"),
    }
}

#[test]
fn detect_import_format_inspects_zip_central_directory_without_inflating_attachments() {
    use arxiph_import::detect_import_format;
    use std::io::{Cursor, Write as _};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    // Build a 1PUX ZIP containing `export.data` plus a 128 KiB all-zero bomb attachment.
    // `SafeZipContents::read_all` rejects the bomb, whereas `detect_import_format` inspects only
    // central-directory names and identifies OnePassword1Pux without inflating the attachment.
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("export.data", opts).unwrap();
        writer.write_all(br#"{"accounts":[]}"#).unwrap();
        writer.start_file("files/bomb.bin", opts).unwrap();
        writer.write_all(&vec![0u8; 128 * 1024]).unwrap();
        writer.finish().unwrap();
    }
    let zip_bytes = cursor.into_inner();
    assert_eq!(
        detect_import_format(&zip_bytes, Some("export.zip")),
        Some(ImportFormat::OnePassword1Pux)
    );
}
