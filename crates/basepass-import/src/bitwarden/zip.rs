// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bitwarden `.zip` export importer (`data.json` + `attachments/<item_id>/<file>`).
//!
//! Operates strictly in RAM over [`std::io::Cursor`] — never extracts or writes decrypted
//! files to disk — and enforces strict zip-bomb and path-traversal limits.

use basepass_core::ids::VaultId;
use basepass_crypto::secret::{ExposeSecret as _, SecretBytes, SecretString};

use crate::error::ImportError;
use crate::limits::ImportLimits;
use crate::model::{ImportFormat, ImportWarning, ImportedAttachment, ImportedVaultBundle};
use crate::util::infer_mime_type;
use crate::zip_guard::{
    MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES, SafeZipContents, ZipLimits,
};

use super::json::{
    BitwardenJsonKind, parse_bitwarden_encrypted_json_with_source_map_and_limits,
    parse_bitwarden_json_with_source_map_and_limits, probe_json_kind,
};

/// Parse a Bitwarden `.zip` export (`data.json` + `attachments/<item_id>/<file>`) in memory.
///
/// Supports both unencrypted and password-protected `data.json` inside the archive:
/// - If `data.json` is password-protected and `password` is `None`, returns
///   [`ImportError::PasswordRequired`].
/// - If `data.json` is account-restricted, returns [`ImportError::BitwardenAccountRestricted`].
/// - Enforces zip-bomb caps ([`MAX_ZIP_ENTRIES`], [`MAX_ZIP_ENTRY_BYTES`],
///   [`MAX_ZIP_TOTAL_BYTES`]), skips symlinks, and rejects path-traversal entries.
pub fn parse_bitwarden_zip(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_bitwarden_zip_with_import_limits(
        bytes,
        password,
        vault_id,
        now_ms,
        ImportLimits::default(),
    )
}

pub(crate) fn parse_bitwarden_zip_with_import_limits(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    limits.check_input_len(bytes.len(), ImportFormat::BitwardenZip)?;
    parse_bitwarden_zip_inner(
        bytes,
        password,
        vault_id,
        now_ms,
        ZipLimits {
            max_entries: MAX_ZIP_ENTRIES,
            max_entry_bytes: MAX_ZIP_ENTRY_BYTES,
            max_total_bytes: MAX_ZIP_TOTAL_BYTES,
        },
        limits,
    )
}

#[cfg(test)]
pub(crate) fn parse_bitwarden_zip_with_limits(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let limits = ImportLimits::default();
    limits.check_input_len(bytes.len(), ImportFormat::BitwardenZip)?;
    parse_bitwarden_zip_inner(
        bytes,
        password,
        vault_id,
        now_ms,
        ZipLimits {
            max_entries,
            max_entry_bytes,
            max_total_bytes,
        },
        limits,
    )
}

fn parse_bitwarden_zip_inner(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
    zip_limits: ZipLimits,
    limits: ImportLimits,
) -> Result<ImportedVaultBundle, ImportError> {
    let zip_contents =
        SafeZipContents::read_all_with_limits(bytes, ImportFormat::BitwardenZip, zip_limits)?;

    let mut data_json_bytes: Option<SecretBytes> = None;
    let mut raw_attachments: Vec<(String, ImportedAttachment)> = Vec::new();

    for (path, entry_bytes) in zip_contents.into_ordered_entries() {
        let components: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if components.len() == 1 && components[0].eq_ignore_ascii_case("data.json") {
            data_json_bytes = Some(entry_bytes);
            continue;
        }

        // Bitwarden ZIP attachment paths:
        // - `attachments/<item_id>/<file_name>`
        // - `attachments/<item_id>/<attachment_id>/<file_name>`
        if components.len() >= 3 && components[0].eq_ignore_ascii_case("attachments") {
            let item_source_id = components[1].to_owned();
            let file_name = components[components.len() - 1].to_owned();
            if !item_source_id.is_empty() && !file_name.is_empty() {
                let mime_type = infer_mime_type(&file_name).map(str::to_owned);
                raw_attachments.push((
                    item_source_id,
                    ImportedAttachment {
                        file_name,
                        mime_type,
                        bytes: entry_bytes,
                    },
                ));
            }
        }
    }

    let data_json = data_json_bytes.ok_or_else(|| ImportError::MalformedInput {
        format: ImportFormat::BitwardenZip,
        detail: "Bitwarden ZIP archive is missing required data.json".to_owned(),
    })?;
    let data_json_slice = data_json.expose_secret();

    let (mut bundle, source_map) =
        match probe_json_kind(data_json_slice, ImportFormat::BitwardenZip)? {
            BitwardenJsonKind::Unencrypted => parse_bitwarden_json_with_source_map_and_limits(
                data_json_slice,
                vault_id,
                now_ms,
                limits,
            )?,
            BitwardenJsonKind::PasswordProtected => match password {
                Some(pw) => parse_bitwarden_encrypted_json_with_source_map_and_limits(
                    data_json_slice,
                    pw,
                    vault_id,
                    now_ms,
                    limits,
                )?,
                None => {
                    return Err(ImportError::PasswordRequired {
                        format: ImportFormat::BitwardenZip,
                    });
                }
            },
            BitwardenJsonKind::AccountRestricted => {
                return Err(ImportError::BitwardenAccountRestricted);
            }
        };

    bundle.format = ImportFormat::BitwardenZip;

    let mut total_attachment_bytes = 0usize;
    for (item_source_id, attachment) in raw_attachments {
        if let Some(&item_idx) = source_map.get(&item_source_id) {
            limits.track_attachment(
                &mut total_attachment_bytes,
                attachment.bytes.expose_secret().len(),
                ImportFormat::BitwardenZip,
            )?;
            bundle.items[item_idx].attachments.push(attachment);
        } else {
            bundle.warnings.push(ImportWarning {
                code: "orphan_attachment".to_owned(),
                message: format!(
                    "attachment '{}' references unknown Bitwarden item id '{item_source_id}'; skipped",
                    attachment.file_name
                ),
            });
        }
    }

    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use basepass_core::ids::VaultId;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::parse_bitwarden_zip_with_limits;
    use crate::error::ImportError;

    #[test]
    fn enforces_decompressed_size_cap_against_zip_bombs() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file("data.json", opts).unwrap();
            writer
                .write_all(b"{\"encrypted\":false,\"items\":[]}")
                .unwrap();
            writer
                .start_file("attachments/item-1/huge.bin", opts)
                .unwrap();
            writer.write_all(&vec![b'A'; 4096]).unwrap();
            writer.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();
        let vault_id = VaultId::new_v7(1_700_000_000_000, [1; 10]);

        let err = parse_bitwarden_zip_with_limits(
            &zip_bytes,
            None,
            vault_id,
            1_700_000_000_000,
            100,
            1024, // 1 KiB cap trips on 4 KiB entry
            8192,
        )
        .unwrap_err();
        assert!(matches!(err, ImportError::ArchiveLimitExceeded(_)));
    }
}
