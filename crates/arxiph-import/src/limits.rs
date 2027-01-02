// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared resource-exhaustion and KDF ceilings enforced across all Arxiph importers.

use crate::error::ImportError;
use crate::model::ImportFormat;

/// Maximum raw input payload size accepted by any in-memory importer (`256 MiB`).
pub const MAX_IMPORT_INPUT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum JSON text size accepted before DOM deserialization (`32 MiB`) to prevent
/// 10–30x heap amplification from parsing 256 MiB JSON blobs into `serde_json::Value` trees.
pub const MAX_JSON_IMPORT_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of vault items/entries accepted in a single import bundle (`50_000`).
pub const MAX_IMPORT_ENTRIES: usize = 50_000;

/// Maximum number of folders/groups/collections accepted in a single import bundle (`5_000`).
pub const MAX_IMPORT_GROUPS: usize = 5_000;

/// Maximum folder/group nesting depth before rejecting cyclic or stack-exhausting trees (`64`).
pub const MAX_GROUP_DEPTH: usize = 64;

/// Maximum uncompressed size of any single imported attachment (`64 MiB`).
pub const MAX_SINGLE_ATTACHMENT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum cumulative attachment bytes held in memory across a single import (`256 MiB`).
/// Enforced across cloned/re-referenced attachments (remediates FUZZ-04).
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;

/// Maximum decompressed KDBX inner XML/stream payload size (`64 MiB`; remediates FUZZ-02).
pub const MAX_KDBX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Maximum single KDBX outer TLV header field size (`1 MiB`).
pub const MAX_KDBX_HEADER_FIELD_BYTES: usize = 1024 * 1024;

/// Maximum total KDBX outer header size (`2 MiB`).
pub const MAX_KDBX_HEADER_TOTAL_BYTES: usize = 2 * 1024 * 1024;

/// Maximum KeePass KDB/KDBX AES-KDF rounds (`2_000_000`; KeePass defaults are 60k–600k).
pub const MAX_KDBX_AES_ROUNDS: u64 = 2_000_000;

/// Maximum KeePass KDBX4 Argon2d/Argon2id memory (`256 MiB`; KeePassXC default is 64 MiB).
pub const MAX_KDBX_ARGON2_MEMORY_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum KeePass KDBX4 Argon2d/Argon2id iterations (`32`).
pub const MAX_KDBX_ARGON2_ITERATIONS: u64 = 32;

/// Maximum KeePass KDBX4 Argon2d/Argon2id parallelism lanes (`16`).
pub const MAX_KDBX_ARGON2_PARALLELISM: u32 = 16;

/// Configurable import resource caps (defaults to the canonical constants above;
/// overridable in unit tests so cap rejections run fast without allocating 64+ MiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportLimits {
    pub max_input_bytes: usize,
    pub max_entries: usize,
    pub max_groups: usize,
    pub max_group_depth: usize,
    pub max_single_attachment_bytes: usize,
    pub max_total_attachment_bytes: usize,
    pub max_kdbx_decompressed_bytes: usize,
    pub max_kdbx_aes_rounds: u64,
    pub max_kdbx_argon2_memory_bytes: u64,
    pub max_kdbx_argon2_iterations: u64,
    pub max_kdbx_argon2_parallelism: u32,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_IMPORT_INPUT_BYTES,
            max_entries: MAX_IMPORT_ENTRIES,
            max_groups: MAX_IMPORT_GROUPS,
            max_group_depth: MAX_GROUP_DEPTH,
            max_single_attachment_bytes: MAX_SINGLE_ATTACHMENT_BYTES,
            max_total_attachment_bytes: MAX_TOTAL_ATTACHMENT_BYTES,
            max_kdbx_decompressed_bytes: MAX_KDBX_DECOMPRESSED_BYTES,
            max_kdbx_aes_rounds: MAX_KDBX_AES_ROUNDS,
            max_kdbx_argon2_memory_bytes: MAX_KDBX_ARGON2_MEMORY_BYTES,
            max_kdbx_argon2_iterations: MAX_KDBX_ARGON2_ITERATIONS,
            max_kdbx_argon2_parallelism: MAX_KDBX_ARGON2_PARALLELISM,
        }
    }
}

impl ImportLimits {
    /// Reject raw or decrypted input payloads exceeding [`Self::max_input_bytes`].
    pub(crate) fn check_input_len(
        &self,
        len: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        if len > self.max_input_bytes {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "input payload size {len} bytes exceeds maximum of {} bytes",
                    self.max_input_bytes
                ),
            });
        }
        Ok(())
    }

    /// Reject raw or decrypted JSON text exceeding [`MAX_JSON_IMPORT_BYTES`] (or a tighter
    /// [`Self::max_input_bytes`]) before `serde_json` allocates a DOM tree.
    pub(crate) fn check_json_len(
        &self,
        len: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        let cap = self.max_input_bytes.min(MAX_JSON_IMPORT_BYTES);
        if len > cap {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!("JSON payload size {len} bytes exceeds maximum of {cap} bytes"),
            });
        }
        Ok(())
    }

    /// Reject import bundles whose entry count exceeds [`Self::max_entries`].
    pub(crate) fn check_entry_count(
        &self,
        count: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        if count > self.max_entries {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "entry count {count} exceeds maximum of {} entries",
                    self.max_entries
                ),
            });
        }
        Ok(())
    }

    /// Reject import bundles whose folder/group/collection count exceeds [`Self::max_groups`].
    pub(crate) fn check_group_count(
        &self,
        count: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        if count > self.max_groups {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "group/folder count {count} exceeds maximum of {} groups",
                    self.max_groups
                ),
            });
        }
        Ok(())
    }

    /// Reject folder/group nesting deeper than [`Self::max_group_depth`].
    pub(crate) fn check_group_depth(
        &self,
        depth: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        if depth > self.max_group_depth {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "group nesting depth {depth} exceeds maximum of {}",
                    self.max_group_depth
                ),
            });
        }
        Ok(())
    }

    /// Account for a single attachment of `attachment_len` bytes against both
    /// [`Self::max_single_attachment_bytes`] and cumulative [`Self::max_total_attachment_bytes`].
    pub(crate) fn track_attachment(
        &self,
        total_attachment_bytes: &mut usize,
        attachment_len: usize,
        format: ImportFormat,
    ) -> Result<(), ImportError> {
        if attachment_len > self.max_single_attachment_bytes {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "attachment size {attachment_len} bytes exceeds single-attachment limit of {} bytes",
                    self.max_single_attachment_bytes
                ),
            });
        }
        let next_total = total_attachment_bytes
            .checked_add(attachment_len)
            .ok_or_else(|| ImportError::ResourceLimitExceeded {
                format,
                detail: "cumulative attachment byte count overflowed".to_owned(),
            })?;
        if next_total > self.max_total_attachment_bytes {
            return Err(ImportError::ResourceLimitExceeded {
                format,
                detail: format!(
                    "cumulative attachment bytes {next_total} exceeds maximum of {} bytes",
                    self.max_total_attachment_bytes
                ),
            });
        }
        *total_attachment_bytes = next_total;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use arxiph_core::ids::VaultId;
    use arxiph_core::item::ItemContent;
    use arxiph_core::passkey::PasskeyAlgorithm;
    use arxiph_crypto::{ExposeSecret, SecretString};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use passkey_crypto::coset::{CborSerializable as _, CoseKey};
    use passkey_crypto::rust_crypto::RustCryptoBackend;
    use passkey_crypto::{CryptoBackend as _, Pkcs8 as _, iana};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;
    use crate::bitwarden::crypto::{
        BITWARDEN_KDF_ARGON2ID, BITWARDEN_KDF_PBKDF2, BitwardenKdfConfig, MAX_ARGON2_ITERATIONS,
        MAX_ARGON2_MEMORY_MIB, MAX_ARGON2_PARALLELISM, MAX_PBKDF2_ITERATIONS,
    };
    use crate::bitwarden::{
        parse_bitwarden_csv_with_limits, parse_bitwarden_encrypted_json_with_source_map_and_limits,
        parse_bitwarden_json_with_source_map_and_limits, parse_bitwarden_zip_with_import_limits,
    };
    use crate::browser_csv::import_browser_csv_with_limits;
    use crate::csv_generic::parse_generic_csv_with_limits;
    use crate::cxf::import_cxf_json_with_limits;
    use crate::dashlane::{import_dashlane_csv_with_limits, import_dashlane_json_with_limits};
    use crate::model::BrowserFlavor;
    use crate::onepassword::import_1pux_with_limits;
    use crate::proton::import_proton_zip_with_limits;

    const TEST_NOW_MS: u64 = 1_767_052_800_000;

    fn test_vault_id() -> VaultId {
        VaultId::new_v7(TEST_NOW_MS, [0x77; 10])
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

    #[test]
    fn bitwarden_kdf_caps_enforce_tightened_fuzz03_ceilings() {
        // Bitwarden defaults stay well below ceilings.
        assert!(
            BitwardenKdfConfig::from_header(BITWARDEN_KDF_PBKDF2, Some(600_000), None, None)
                .is_ok()
        );
        assert!(
            BitwardenKdfConfig::from_header(BITWARDEN_KDF_ARGON2ID, Some(3), Some(64), Some(4),)
                .is_ok()
        );

        // One above each tightened ceiling returns ResourceLimitExceeded.
        assert!(matches!(
            BitwardenKdfConfig::from_header(
                BITWARDEN_KDF_PBKDF2,
                Some(MAX_PBKDF2_ITERATIONS + 1),
                None,
                None,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenEncryptedJson,
                ..
            })
        ));
        assert!(matches!(
            BitwardenKdfConfig::from_header(
                BITWARDEN_KDF_ARGON2ID,
                Some(MAX_ARGON2_ITERATIONS + 1),
                Some(64),
                Some(4),
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenEncryptedJson,
                ..
            })
        ));
        assert!(matches!(
            BitwardenKdfConfig::from_header(
                BITWARDEN_KDF_ARGON2ID,
                Some(3),
                Some(MAX_ARGON2_MEMORY_MIB + 1),
                Some(4),
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenEncryptedJson,
                ..
            })
        ));
        assert!(matches!(
            BitwardenKdfConfig::from_header(
                BITWARDEN_KDF_ARGON2ID,
                Some(3),
                Some(64),
                Some(MAX_ARGON2_PARALLELISM + 1),
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenEncryptedJson,
                ..
            })
        ));
    }

    #[test]
    fn bitwarden_json_csv_zip_enforce_input_entry_group_and_attachment_caps() {
        let vault_id = test_vault_id();
        let json = br#"{
            "encrypted": false,
            "folders": [
                {"id": "f1", "name": "Alpha"},
                {"id": "f2", "name": "Beta"}
            ],
            "items": [
                {"id": "i1", "type": 1, "name": "One", "login": {"username": "a", "password": "p"}},
                {"id": "i2", "type": 1, "name": "Two", "login": {"username": "b", "password": "p"}}
            ]
        }"#;

        let tiny_input = ImportLimits {
            max_input_bytes: 32,
            ..ImportLimits::default()
        };
        assert!(matches!(
            parse_bitwarden_json_with_source_map_and_limits(
                json,
                vault_id,
                TEST_NOW_MS,
                tiny_input,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenJson,
                ..
            })
        ));

        let pw = SecretString::from("pw");
        assert!(matches!(
            parse_bitwarden_encrypted_json_with_source_map_and_limits(
                json,
                &pw,
                vault_id,
                TEST_NOW_MS,
                tiny_input,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenEncryptedJson,
                ..
            })
        ));

        let tiny_groups = ImportLimits {
            max_groups: 1,
            ..ImportLimits::default()
        };
        assert!(matches!(
            parse_bitwarden_json_with_source_map_and_limits(
                json,
                vault_id,
                TEST_NOW_MS,
                tiny_groups,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenJson,
                ..
            })
        ));

        let tiny_entries = ImportLimits {
            max_entries: 1,
            ..ImportLimits::default()
        };
        assert!(matches!(
            parse_bitwarden_json_with_source_map_and_limits(
                json,
                vault_id,
                TEST_NOW_MS,
                tiny_entries,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenJson,
                ..
            })
        ));

        // Bitwarden CSV caps (input, groups, entries)
        let csv_bytes = b"folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,0,login,A,,,0,https://a.example,u,p,\nHome,0,login,B,,,0,https://b.example,u,p,\n";
        assert!(matches!(
            parse_bitwarden_csv_with_limits(csv_bytes, vault_id, TEST_NOW_MS, tiny_input),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenCsv,
                ..
            })
        ));
        assert!(matches!(
            parse_bitwarden_csv_with_limits(csv_bytes, vault_id, TEST_NOW_MS, tiny_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenCsv,
                ..
            })
        ));
        assert!(matches!(
            parse_bitwarden_csv_with_limits(csv_bytes, vault_id, TEST_NOW_MS, tiny_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenCsv,
                ..
            })
        ));

        // Bitwarden ZIP attachment cap
        let att_payload = vec![0xABu8; 2048];
        let bw_zip = make_zip(&[
            ("data.json", json),
            ("attachments/i1/a.bin", &att_payload),
            ("attachments/i2/b.bin", &att_payload),
        ]);
        let tight_att = ImportLimits {
            max_total_attachment_bytes: 3000,
            ..ImportLimits::default()
        };
        assert!(matches!(
            parse_bitwarden_zip_with_import_limits(&bw_zip, None, vault_id, TEST_NOW_MS, tight_att,),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BitwardenZip,
                ..
            })
        ));
    }

    #[test]
    fn onepassword_1pux_enforces_cumulative_shared_attachment_and_count_caps() {
        let vault_id = test_vault_id();
        // Single 1 KiB file referenced 5 times across items -> 5 KiB cloned RAM (FUZZ-04).
        let shared_blob = vec![0xCDu8; 1024];
        let make_item = |n: usize| {
            serde_json::json!({
                "uuid": format!("item-{n}"),
                "categoryUuid": "006",
                "state": "active",
                "overview": { "title": format!("Doc {n}") },
                "details": {
                    "documentAttributes": {
                        "documentId": "shared-doc",
                        "fileName": "shared.bin"
                    }
                }
            })
        };
        let export_data = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "attrs": { "uuid": "v1", "name": "Vault 1" },
                    "items": [
                        make_item(1),
                        make_item(2),
                        make_item(3),
                        make_item(4),
                        make_item(5)
                    ]
                }, {
                    "attrs": { "uuid": "v2", "name": "Vault 2" },
                    "items": []
                }]
            }]
        });
        let zip_bytes = make_zip(&[
            ("export.data", export_data.to_string().as_bytes()),
            ("files/shared-doc__shared.bin", &shared_blob),
        ]);

        // Cumulative cloned attachment cap trips at 5 * 1024 > 4096 even though ZIP entry is 1 KiB.
        let tight_total_att = ImportLimits {
            max_total_attachment_bytes: 4096,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_1pux_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_total_att),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::OnePassword1Pux,
                ..
            })
        ));

        let tight_groups = ImportLimits {
            max_groups: 1,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_1pux_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::OnePassword1Pux,
                ..
            })
        ));

        let tight_entries = ImportLimits {
            max_entries: 3,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_1pux_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::OnePassword1Pux,
                ..
            })
        ));

        // Succeeds cleanly when within limits.
        let ok_limits = ImportLimits {
            max_total_attachment_bytes: 6144,
            ..ImportLimits::default()
        };
        let bundle =
            import_1pux_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, ok_limits).expect("ok");
        assert_eq!(bundle.items.len(), 5);
    }

    #[test]
    fn proton_pass_enforces_cumulative_shared_attachment_and_count_caps() {
        let vault_id = test_vault_id();
        let shared_blob = vec![0xEFu8; 1024];
        let make_item = |n: usize| {
            serde_json::json!({
                "itemId": format!("p-{n}"),
                "state": 1,
                "files": ["Proton Pass/files/shared.bin"],
                "data": {
                    "type": "note",
                    "metadata": { "name": format!("Note {n}"), "note": "body" },
                    "content": {}
                }
            })
        };
        let data_json = serde_json::json!({
            "encrypted": false,
            "vaults": {
                "share-1": {
                    "name": "Vault A",
                    "items": [
                        make_item(1),
                        make_item(2),
                        make_item(3),
                        make_item(4),
                        make_item(5)
                    ]
                },
                "share-2": {
                    "name": "Vault B",
                    "items": []
                }
            }
        });
        let zip_bytes = make_zip(&[
            ("Proton Pass/data.json", data_json.to_string().as_bytes()),
            ("Proton Pass/files/shared.bin", &shared_blob),
        ]);

        // Cumulative cloned attachment cap trips at 5 * 1024 > 4096 (FUZZ-04).
        let tight_total_att = ImportLimits {
            max_total_attachment_bytes: 4096,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_proton_zip_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_total_att),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::ProtonPassZip,
                ..
            })
        ));

        let tight_groups = ImportLimits {
            max_groups: 1,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_proton_zip_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::ProtonPassZip,
                ..
            })
        ));

        let tight_entries = ImportLimits {
            max_entries: 2,
            ..ImportLimits::default()
        };
        assert!(matches!(
            import_proton_zip_with_limits(&zip_bytes, vault_id, TEST_NOW_MS, tight_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::ProtonPassZip,
                ..
            })
        ));
    }

    #[test]
    fn proton_pass_validates_passkeys_and_converts_pkcs8_to_cose() {
        let vault_id = test_vault_id();
        let backend = RustCryptoBackend;
        let p256_sk = backend
            .generate_key(iana::Algorithm::ES256)
            .expect("generate P-256 key");
        let p256_pkcs8_b64 = URL_SAFE_NO_PAD.encode(p256_sk.to_pkcs8().expect("P-256 pkcs8"));

        let oversized_cred_id = URL_SAFE_NO_PAD.encode(vec![0x55u8; 2048]);
        let data_json = serde_json::json!({
            "encrypted": false,
            "vaults": {
                "share-1": {
                    "name": "Passkeys",
                    "items": [{
                        "itemId": "pk-login",
                        "state": 1,
                        "data": {
                            "type": "login",
                            "metadata": { "name": "GitHub" },
                            "content": {
                                "itemUsername": "alice",
                                "passkeys": [
                                    {
                                        "credentialId": URL_SAFE_NO_PAD.encode([1u8, 2, 3, 4, 5, 6, 7, 8]),
                                        "rpId": "github.com",
                                        "rpName": "GitHub",
                                        "userName": "alice",
                                        "userHandle": URL_SAFE_NO_PAD.encode(b"uid-1"),
                                        "key": p256_pkcs8_b64
                                    },
                                    {
                                        "credentialId": URL_SAFE_NO_PAD.encode([9u8; 8]),
                                        "rpId": "github.com",
                                        "key": URL_SAFE_NO_PAD.encode(b"not-a-valid-pkcs8-or-cose-key")
                                    },
                                    {
                                        "credentialId": URL_SAFE_NO_PAD.encode([10u8; 8]),
                                        "rpId": "bad..rpid",
                                        "key": p256_pkcs8_b64
                                    },
                                    {
                                        "credentialId": oversized_cred_id,
                                        "rpId": "example.com",
                                        "key": p256_pkcs8_b64
                                    }
                                ]
                            }
                        }
                    }]
                }
            }
        });

        let bundle = import_proton_zip_with_limits(
            data_json.to_string().as_bytes(),
            vault_id,
            TEST_NOW_MS,
            ImportLimits::default(),
        )
        .expect("valid passkey kept, invalid ones warned");

        assert_eq!(bundle.items.len(), 1);
        let invalid_warnings: Vec<_> = bundle
            .warnings
            .iter()
            .filter(|w| w.code == "proton_invalid_passkey")
            .collect();
        assert_eq!(invalid_warnings.len(), 3);

        match &bundle.items[0].item.payload.content {
            ItemContent::Login(login) => {
                assert_eq!(login.passkeys.len(), 1);
                let pk = &login.passkeys[0];
                assert_eq!(pk.rp_id, "github.com");
                assert_eq!(pk.algorithm, PasskeyAlgorithm::Es256);
                pk.validate()
                    .expect("converted Proton passkey must validate");
                CoseKey::from_slice(pk.private_key.expose_secret())
                    .expect("private_key must be canonical CBOR COSE_Key");
            }
            other => panic!("expected Login, got {other:?}"),
        }
    }

    #[test]
    fn dashlane_cxf_browser_csv_and_generic_csv_enforce_caps() {
        let vault_id = test_vault_id();
        let tiny_input = ImportLimits {
            max_input_bytes: 16,
            ..ImportLimits::default()
        };
        let tiny_entries = ImportLimits {
            max_entries: 1,
            ..ImportLimits::default()
        };
        let tiny_groups = ImportLimits {
            max_groups: 1,
            ..ImportLimits::default()
        };

        // Dashlane JSON
        let dl_json = br#"{
            "AUTHENTIFIANT": [
                {"title": "A", "login": "a", "password": "p", "category": "Cat1"},
                {"title": "B", "login": "b", "password": "p", "category": "Cat2"}
            ]
        }"#;
        assert!(matches!(
            import_dashlane_json_with_limits(dl_json, vault_id, TEST_NOW_MS, tiny_input),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneJson,
                ..
            })
        ));
        assert!(matches!(
            import_dashlane_json_with_limits(dl_json, vault_id, TEST_NOW_MS, tiny_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneJson,
                ..
            })
        ));
        assert!(matches!(
            import_dashlane_json_with_limits(dl_json, vault_id, TEST_NOW_MS, tiny_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneJson,
                ..
            })
        ));

        // Dashlane CSV
        let dl_csv = b"username,password,title,url,category\na,p,One,https://a.example,Cat1\nb,p,Two,https://b.example,Cat2\n";
        assert!(matches!(
            import_dashlane_csv_with_limits(dl_csv, vault_id, TEST_NOW_MS, tiny_input),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneCsv,
                ..
            })
        ));
        assert!(matches!(
            import_dashlane_csv_with_limits(dl_csv, vault_id, TEST_NOW_MS, tiny_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneCsv,
                ..
            })
        ));
        assert!(matches!(
            import_dashlane_csv_with_limits(dl_csv, vault_id, TEST_NOW_MS, tiny_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::DashlaneCsv,
                ..
            })
        ));

        // FIDO CXF JSON
        let cxf_json = br#"{
            "version": {"major": 0, "minor": 1},
            "accounts": [{
                "id": "acct-1",
                "collections": [
                    {"id": "c1", "title": "Col1"},
                    {"id": "c2", "title": "Col2"}
                ],
                "items": [
                    {"id": "x1", "title": "Note1", "credentials": [{"type": "note", "content": {"fieldType": "string", "value": "hi"}}]},
                    {"id": "x2", "title": "Note2", "credentials": [{"type": "note", "content": {"fieldType": "string", "value": "hi"}}]}
                ]
            }]
        }"#;
        assert!(matches!(
            import_cxf_json_with_limits(cxf_json, vault_id, TEST_NOW_MS, tiny_input),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::FidoCxf,
                ..
            })
        ));
        assert!(matches!(
            import_cxf_json_with_limits(cxf_json, vault_id, TEST_NOW_MS, tiny_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::FidoCxf,
                ..
            })
        ));
        assert!(matches!(
            import_cxf_json_with_limits(cxf_json, vault_id, TEST_NOW_MS, tiny_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::FidoCxf,
                ..
            })
        ));

        // Browser CSV
        let browser_csv = b"name,url,username,password\nOne,https://a.example,u1,p1\nTwo,https://b.example,u2,p2\n";
        assert!(matches!(
            import_browser_csv_with_limits(
                browser_csv,
                BrowserFlavor::Chrome,
                vault_id,
                TEST_NOW_MS,
                tiny_input,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BrowserCsv(BrowserFlavor::Chrome),
                ..
            })
        ));
        assert!(matches!(
            import_browser_csv_with_limits(
                browser_csv,
                BrowserFlavor::Chrome,
                vault_id,
                TEST_NOW_MS,
                tiny_entries,
            ),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::BrowserCsv(BrowserFlavor::Chrome),
                ..
            })
        ));

        // Generic CSV
        let generic_csv = b"title,username,password,url,folder\nOne,u1,p1,https://a.example,F1\nTwo,u2,p2,https://b.example,F2\n";
        assert!(matches!(
            parse_generic_csv_with_limits(generic_csv, vault_id, TEST_NOW_MS, tiny_input),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::GenericCsv,
                ..
            })
        ));
        assert!(matches!(
            parse_generic_csv_with_limits(generic_csv, vault_id, TEST_NOW_MS, tiny_groups),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::GenericCsv,
                ..
            })
        ));
        assert!(matches!(
            parse_generic_csv_with_limits(generic_csv, vault_id, TEST_NOW_MS, tiny_entries),
            Err(ImportError::ResourceLimitExceeded {
                format: ImportFormat::GenericCsv,
                ..
            })
        ));
    }
}
