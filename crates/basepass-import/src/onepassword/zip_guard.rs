// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hardened in-memory ZIP reader with ZIP-bomb, entry-count, and path-traversal guards.
//!
//! Shared internally by ZIP-based importers (`onepassword`, `proton`). Never writes extracted
//! archive entries to disk.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use basepass_crypto::{SecretBytes, secret_bytes};
use zeroize::Zeroize;
use zip::ZipArchive;

use crate::error::ImportError;
use crate::model::ImportFormat;

/// Maximum number of entries permitted in a single imported ZIP archive.
pub(crate) const MAX_ZIP_ENTRIES: usize = 10_000;

/// Maximum uncompressed byte size permitted for a single entry (64 MiB).
pub(crate) const MAX_ZIP_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum cumulative uncompressed byte size across an entire archive (256 MiB).
pub(crate) const MAX_ZIP_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

/// An extracted in-memory ZIP archive keyed by sanitized forward-slash relative path.
pub(crate) struct SafeZipContents {
    pub(crate) entries: HashMap<String, SecretBytes>,
}

impl SafeZipContents {
    /// Read and validate all non-directory entries of `bytes` strictly into memory.
    pub(crate) fn read_all(bytes: &[u8], format: ImportFormat) -> Result<Self, ImportError> {
        if bytes.is_empty() {
            return Err(ImportError::MalformedInput {
                format,
                detail: "ZIP archive input is empty".to_owned(),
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

        let mut entries = HashMap::with_capacity(archive.len());
        let mut total_bytes: u64 = 0;

        for idx in 0..archive.len() {
            let mut file = archive
                .by_index(idx)
                .map_err(|err| ImportError::MalformedInput {
                    format,
                    detail: format!("corrupted ZIP entry at index {idx}: {err}"),
                })?;

            if file.is_dir() {
                continue;
            }

            let raw_name = file.name().map_err(|err| ImportError::MalformedInput {
                format,
                detail: format!("invalid ZIP entry filename at index {idx}: {err}"),
            })?;

            // Reject path traversal (`../`), absolute paths, or NUL bytes.
            let enclosed = file
                .enclosed_name()
                .ok_or_else(|| ImportError::MalformedInput {
                    format,
                    detail: format!("unsafe ZIP entry path rejected: '{raw_name}'"),
                })?;

            let declared_size = file.size();
            if declared_size > MAX_ZIP_ENTRY_BYTES {
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{}' declares {declared_size} bytes (limit {MAX_ZIP_ENTRY_BYTES})",
                    enclosed.display()
                )));
            }

            let normalized_key = enclosed
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");

            // Enforce decompression limit strictly on actual bytes read (protects against forged headers).
            let mut buf =
                Vec::with_capacity(usize::try_from(declared_size.min(1024 * 1024)).unwrap_or(0));
            let mut limited = (&mut file).take(MAX_ZIP_ENTRY_BYTES + 1);
            if let Err(err) = limited.read_to_end(&mut buf) {
                buf.zeroize();
                return Err(ImportError::MalformedInput {
                    format,
                    detail: format!("failed to decompress ZIP entry '{normalized_key}': {err}"),
                });
            }

            if (buf.len() as u64) > MAX_ZIP_ENTRY_BYTES {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{normalized_key}' exceeded uncompressed limit of {MAX_ZIP_ENTRY_BYTES} bytes"
                )));
            }

            total_bytes = total_bytes.checked_add(buf.len() as u64).ok_or_else(|| {
                buf.zeroize();
                ImportError::ArchiveLimitExceeded("ZIP archive total size overflowed".to_owned())
            })?;
            if total_bytes > MAX_ZIP_TOTAL_BYTES {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP archive exceeded total uncompressed limit of {MAX_ZIP_TOTAL_BYTES} bytes"
                )));
            }

            entries.insert(normalized_key, secret_bytes(buf));
        }

        Ok(Self { entries })
    }

    /// Find an entry by exact path or case-insensitive suffix match.
    pub(crate) fn get(&self, path: &str) -> Option<&SecretBytes> {
        self.entries.get(path)
    }

    /// Find the first entry whose normalized path ends with `suffix` (case-insensitive).
    pub(crate) fn find_by_suffix(&self, suffix: &str) -> Option<(&str, &SecretBytes)> {
        let lower_suffix = suffix.to_ascii_lowercase();
        let mut keys: Vec<&String> = self.entries.keys().collect();
        keys.sort();
        for key in keys {
            if key.to_ascii_lowercase().ends_with(&lower_suffix)
                && let Some(val) = self.entries.get(key.as_str())
            {
                return Some((key.as_str(), val));
            }
        }
        None
    }
}
