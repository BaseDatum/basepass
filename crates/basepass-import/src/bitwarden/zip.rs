// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Bitwarden `.zip` export importer (`data.json` + `attachments/<item_id>/<file>`).
//!
//! Operates strictly in RAM over [`std::io::Cursor`] — never extracts or writes decrypted
//! files to disk — and enforces strict zip-bomb and path-traversal limits.

use std::io::{Cursor, Read as _};
use std::path::{Component, Path};

use basepass_core::ids::VaultId;
use basepass_crypto::secret::{SecretString, secret_bytes};
use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning, ImportedAttachment, ImportedVaultBundle};

use super::json::{
    BitwardenJsonKind, parse_bitwarden_encrypted_json_with_source_map,
    parse_bitwarden_json_with_source_map, probe_json_kind,
};

/// Maximum number of entries allowed in a Bitwarden ZIP archive.
pub(crate) const MAX_ZIP_ENTRIES: usize = 10_000;

/// Maximum uncompressed byte size allowed for any single ZIP entry (64 MiB).
pub(crate) const MAX_ZIP_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum total uncompressed bytes allowed across the entire ZIP archive (256 MiB).
pub(crate) const MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Parse a Bitwarden `.zip` export (`data.json` + `attachments/<item_id>/<file>`) in memory.
///
/// Supports both unencrypted and password-protected `data.json` inside the archive:
/// - If `data.json` is password-protected and `password` is `None`, returns
///   [`ImportError::PasswordRequired`].
/// - If `data.json` is account-restricted, returns [`ImportError::BitwardenAccountRestricted`].
/// - Enforces zip-bomb caps ([`MAX_ZIP_ENTRIES`], [`MAX_ZIP_ENTRY_BYTES`],
///   [`MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES`]) and rejects path-traversal entries.
pub fn parse_bitwarden_zip(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    parse_bitwarden_zip_with_limits(
        bytes,
        password,
        vault_id,
        now_ms,
        MAX_ZIP_ENTRIES,
        MAX_ZIP_ENTRY_BYTES,
        MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES,
    )
}

pub(crate) fn parse_bitwarden_zip_with_limits(
    bytes: &[u8],
    password: Option<&SecretString>,
    vault_id: VaultId,
    now_ms: u64,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<ImportedVaultBundle, ImportError> {
    let cursor = Cursor::new(bytes);
    let mut archive = ZipArchive::new(cursor).map_err(|err| ImportError::MalformedInput {
        format: ImportFormat::BitwardenZip,
        detail: format!("invalid or truncated ZIP archive: {err}"),
    })?;

    if archive.len() > max_entries {
        return Err(ImportError::ArchiveLimitExceeded(format!(
            "Bitwarden ZIP contains {} entries (limit {max_entries})",
            archive.len()
        )));
    }

    let mut data_json_bytes: Option<Zeroizing<Vec<u8>>> = None;
    let mut raw_attachments: Vec<(String, ImportedAttachment)> = Vec::new();
    let mut total_uncompressed: u64 = 0;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|err| ImportError::MalformedInput {
                format: ImportFormat::BitwardenZip,
                detail: format!("failed to read ZIP entry #{idx}: {err}"),
            })?;

        let enclosed = entry
            .enclosed_name()
            .ok_or_else(|| ImportError::MalformedInput {
                format: ImportFormat::BitwardenZip,
                detail: format!("ZIP entry #{idx} contains unsafe or traversal path"),
            })?;

        if entry.is_dir() || entry.is_symlink() {
            continue;
        }

        if entry.size() > max_entry_bytes {
            return Err(ImportError::ArchiveLimitExceeded(format!(
                "ZIP entry '{}' declared uncompressed size {} exceeds limit {} bytes",
                enclosed.display(),
                entry.size(),
                max_entry_bytes
            )));
        }

        // Read with an explicit upper cap (+1 byte sentinel) so spoofed ZIP headers cannot
        // exhaust memory during decompression.
        let cap_plus_one = max_entry_bytes.saturating_add(1);
        let mut buf = Zeroizing::new(Vec::new());
        let mut limited = (&mut entry).take(cap_plus_one);
        limited
            .read_to_end(&mut buf)
            .map_err(|err| ImportError::MalformedInput {
                format: ImportFormat::BitwardenZip,
                detail: format!(
                    "corrupted or truncated ZIP entry '{}': {err}",
                    enclosed.display()
                ),
            })?;

        let actual_len = buf.len() as u64;
        if actual_len > max_entry_bytes {
            return Err(ImportError::ArchiveLimitExceeded(format!(
                "ZIP entry '{}' decompressed size exceeds limit {} bytes",
                enclosed.display(),
                max_entry_bytes
            )));
        }

        total_uncompressed = total_uncompressed.saturating_add(actual_len);
        if total_uncompressed > max_total_bytes {
            return Err(ImportError::ArchiveLimitExceeded(format!(
                "total uncompressed Bitwarden ZIP size exceeds limit {} bytes",
                max_total_bytes
            )));
        }

        let components = normal_path_components(&enclosed);
        if components.len() == 1 && components[0].eq_ignore_ascii_case("data.json") {
            data_json_bytes = Some(buf);
            continue;
        }

        // Bitwarden ZIP attachment paths:
        // - `attachments/<item_id>/<file_name>`
        // - `attachments/<item_id>/<attachment_id>/<file_name>`
        if components.len() >= 3 && components[0].eq_ignore_ascii_case("attachments") {
            let item_source_id = components[1].clone();
            let file_name = components[components.len() - 1].clone();
            if !item_source_id.is_empty() && !file_name.is_empty() {
                let mime_type = infer_mime_type(&file_name).map(str::to_owned);
                raw_attachments.push((
                    item_source_id,
                    ImportedAttachment {
                        file_name,
                        mime_type,
                        bytes: secret_bytes(std::mem::take(&mut *buf)),
                    },
                ));
            }
        }
    }

    let data_json = data_json_bytes.ok_or_else(|| ImportError::MalformedInput {
        format: ImportFormat::BitwardenZip,
        detail: "Bitwarden ZIP archive is missing required data.json".to_owned(),
    })?;

    let (mut bundle, source_map) = match probe_json_kind(&data_json, ImportFormat::BitwardenZip)? {
        BitwardenJsonKind::Unencrypted => {
            parse_bitwarden_json_with_source_map(&data_json, vault_id, now_ms)?
        }
        BitwardenJsonKind::PasswordProtected => match password {
            Some(pw) => {
                parse_bitwarden_encrypted_json_with_source_map(&data_json, pw, vault_id, now_ms)?
            }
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

    for (item_source_id, attachment) in raw_attachments {
        if let Some(&item_idx) = source_map.get(&item_source_id) {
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

fn normal_path_components(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(str::to_owned),
            _ => None,
        })
        .collect()
}

fn infer_mime_type(file_name: &str) -> Option<&'static str> {
    let (_, ext) = file_name.rsplit_once('.')?;
    match ext.to_ascii_lowercase().as_str() {
        "txt" | "log" => Some("text/plain"),
        "md" => Some("text/markdown"),
        "csv" => Some("text/csv"),
        "json" => Some("application/json"),
        "pdf" => Some("application/pdf"),
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "webp" => Some("image/webp"),
        "gif" => Some("image/gif"),
        "svg" => Some("image/svg+xml"),
        "pem" | "crt" | "cer" => Some("application/x-pem-file"),
        "key" => Some("application/octet-stream"),
        "zip" => Some("application/zip"),
        _ => None,
    }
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
