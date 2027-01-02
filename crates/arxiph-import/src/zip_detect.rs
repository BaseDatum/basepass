// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Lightweight central-directory ZIP inspection used by [`crate::registry::detect_import_format`]
//! so format detection never inflates entire archives or attachments into RAM.

use std::io::{Cursor, Read as _};
use std::path::Component;

use arxiph_crypto::{SecretBytes, secret_bytes};
use zeroize::Zeroize as _;
use zip::ZipArchive;

use crate::error::ImportError;
use crate::limits::{MAX_IMPORT_INPUT_BYTES, MAX_JSON_IMPORT_BYTES};
use crate::model::ImportFormat;
use crate::zip_guard::{MAX_ZIP_COMPRESSION_RATIO, MAX_ZIP_ENTRIES, MIN_ZIP_RATIO_CHECK_BYTES};

/// Lightweight central-directory inspection result used by format auto-detection without
/// decompressing the entire ZIP archive into RAM.
pub(crate) struct ZipDetectionInfo {
    pub(crate) has_export_data: bool,
    pub(crate) has_proton_hint: bool,
    pub(crate) data_json_probe: Option<SecretBytes>,
}

/// Inspect ZIP central-directory entry names without inflating attachments, reading at most
/// one bounded `data.json` entry if needed to distinguish Proton Pass vs Bitwarden exports.
pub(crate) fn inspect_zip_for_detection(bytes: &[u8]) -> Result<ZipDetectionInfo, ImportError> {
    let format = ImportFormat::BitwardenZip;
    if bytes.is_empty() || bytes.len() > MAX_IMPORT_INPUT_BYTES {
        return Err(ImportError::MalformedInput {
            format,
            detail: "ZIP archive input is empty or exceeds input cap".to_owned(),
        });
    }
    let mut archive =
        ZipArchive::new(Cursor::new(bytes)).map_err(|err| ImportError::MalformedInput {
            format,
            detail: format!("invalid or truncated ZIP archive: {err}"),
        })?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(ImportError::ArchiveLimitExceeded(format!(
            "ZIP archive contains {} entries (limit {MAX_ZIP_ENTRIES})",
            archive.len()
        )));
    }

    let mut has_export_data = false;
    let mut has_proton_hint = false;
    let mut data_json_idx: Option<usize> = None;

    for idx in 0..archive.len() {
        let file = archive
            .by_index(idx)
            .map_err(|err| ImportError::MalformedInput {
                format,
                detail: format!("corrupted ZIP entry at index {idx}: {err}"),
            })?;
        let Some(enclosed) = file.enclosed_name() else {
            return Err(ImportError::MalformedInput {
                format,
                detail: format!("ZIP entry #{idx} contains unsafe or traversal path"),
            });
        };
        if file.is_dir() || file.is_symlink() {
            continue;
        }
        let normalized_key = enclosed
            .components()
            .filter_map(|c| match c {
                Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        let lower = normalized_key.to_ascii_lowercase();
        if lower == "export.data" || lower.ends_with("/export.data") {
            has_export_data = true;
        }
        if lower.contains("proton") {
            has_proton_hint = true;
        }
        if (lower == "data.json" || lower.ends_with("/data.json"))
            && (data_json_idx.is_none() || lower == "proton pass/data.json")
        {
            data_json_idx = Some(idx);
        }
    }

    let mut data_json_probe = None;
    if !has_export_data
        && !has_proton_hint
        && let Some(idx) = data_json_idx
    {
        let mut file = archive
            .by_index(idx)
            .map_err(|err| ImportError::MalformedInput {
                format,
                detail: format!("corrupted ZIP entry at index {idx}: {err}"),
            })?;
        let max_probe = MAX_JSON_IMPORT_BYTES as u64;
        let declared_size = file.size();
        let compressed_size = file.compressed_size();
        if declared_size <= max_probe {
            let mut buf =
                Vec::with_capacity(usize::try_from(declared_size.min(1024 * 1024)).unwrap_or(0));
            let mut limited = (&mut file).take(max_probe.saturating_add(1));
            if limited.read_to_end(&mut buf).is_ok() {
                let actual_len = buf.len() as u64;
                let ratio_ok = (actual_len == 0 || compressed_size > 0)
                    && (actual_len <= MIN_ZIP_RATIO_CHECK_BYTES
                        || actual_len
                            <= compressed_size.saturating_mul(MAX_ZIP_COMPRESSION_RATIO));
                if actual_len <= max_probe && ratio_ok {
                    data_json_probe = Some(secret_bytes(buf));
                } else {
                    buf.zeroize();
                }
            } else {
                buf.zeroize();
            }
        }
    }

    Ok(ZipDetectionInfo {
        has_export_data,
        has_proton_hint,
        data_json_probe,
    })
}
