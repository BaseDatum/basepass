// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Hardened in-memory ZIP reader with ZIP-bomb, entry-count, symlink, and path-traversal guards.
//!
//! Shared internally by all ZIP-based importers (`bitwarden::zip`, `onepassword`, `proton`).
//! Operates strictly over [`std::io::Cursor`] in RAM, never writes extracted archive entries to
//! disk, skips directory and symlink entries, enforces streaming [`Read::take`] decompression
//! caps, and zeroizes partial buffers on error or limit violations.

use std::collections::HashMap;
use std::io::{Cursor, Read as _};
use std::path::Component;

use arxiph_crypto::{SecretBytes, secret_bytes};
use zeroize::Zeroize as _;
use zip::ZipArchive;

use crate::error::ImportError;
use crate::limits::{MAX_SINGLE_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENT_BYTES};
use crate::model::ImportFormat;

/// Maximum number of entries permitted in a single imported ZIP archive.
pub(crate) const MAX_ZIP_ENTRIES: usize = 10_000;

/// Maximum uncompressed byte size permitted for a single entry (64 MiB).
pub(crate) const MAX_ZIP_ENTRY_BYTES: u64 = MAX_SINGLE_ATTACHMENT_BYTES as u64;

/// Maximum cumulative uncompressed byte size across an entire archive (256 MiB).
pub(crate) const MAX_ZIP_TOTAL_BYTES: u64 = MAX_TOTAL_ATTACHMENT_BYTES as u64;

/// Maximum compression expansion ratio (`100:1`) enforced for entries larger than
/// [`MIN_ZIP_RATIO_CHECK_BYTES`] to stop ZIP decompression bombs early.
pub(crate) const MAX_ZIP_COMPRESSION_RATIO: u64 = 100;

/// Minimum uncompressed entry size (`64 KiB`) before applying [`MAX_ZIP_COMPRESSION_RATIO`]
/// so small legitimate JSON/text exports never false-positive.
pub(crate) const MIN_ZIP_RATIO_CHECK_BYTES: u64 = 64 * 1024;

/// Configurable upper bounds enforced while reading a ZIP archive into RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZipLimits {
    pub(crate) max_entries: usize,
    pub(crate) max_entry_bytes: u64,
    pub(crate) max_total_bytes: u64,
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self {
            max_entries: MAX_ZIP_ENTRIES,
            max_entry_bytes: MAX_ZIP_ENTRY_BYTES,
            max_total_bytes: MAX_ZIP_TOTAL_BYTES,
        }
    }
}

/// An extracted in-memory ZIP archive keyed by sanitized forward-slash relative path while
/// preserving original archive entry ordering.
pub(crate) struct SafeZipContents {
    pub(crate) entries: HashMap<String, SecretBytes>,
    ordered_keys: Vec<String>,
}

impl SafeZipContents {
    /// Read and validate all regular-file entries of `bytes` strictly into memory using
    /// [`ZipLimits::default`].
    pub(crate) fn read_all(bytes: &[u8], format: ImportFormat) -> Result<Self, ImportError> {
        Self::read_all_with_limits(bytes, format, ZipLimits::default())
    }

    /// Read and validate all regular-file entries of `bytes` strictly into memory under `limits`.
    pub(crate) fn read_all_with_limits(
        bytes: &[u8],
        format: ImportFormat,
        limits: ZipLimits,
    ) -> Result<Self, ImportError> {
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

        if archive.len() > limits.max_entries {
            return Err(ImportError::ArchiveLimitExceeded(format!(
                "ZIP archive contains {} entries (limit {})",
                archive.len(),
                limits.max_entries
            )));
        }

        let mut entries = HashMap::with_capacity(archive.len());
        let mut ordered_keys = Vec::with_capacity(archive.len());
        let mut total_bytes: u64 = 0;
        let mut total_compressed_bytes: u64 = 0;

        for idx in 0..archive.len() {
            let mut file = archive
                .by_index(idx)
                .map_err(|err| ImportError::MalformedInput {
                    format,
                    detail: format!("corrupted ZIP entry at index {idx}: {err}"),
                })?;

            // Reject path traversal (`../`), absolute paths, or NUL bytes before inspecting kind.
            let enclosed = file
                .enclosed_name()
                .ok_or_else(|| ImportError::MalformedInput {
                    format,
                    detail: format!("ZIP entry #{idx} contains unsafe or traversal path"),
                })?;

            if file.is_dir() || file.is_symlink() {
                continue;
            }

            let declared_size = file.size();
            let compressed_size = file.compressed_size();
            if declared_size > limits.max_entry_bytes {
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{}' declares {declared_size} bytes (limit {})",
                    enclosed.display(),
                    limits.max_entry_bytes
                )));
            }

            let normalized_key = enclosed
                .components()
                .filter_map(|c| match c {
                    Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("/");
            if normalized_key.is_empty() {
                continue;
            }

            // Enforce decompression limit strictly on actual bytes read (+1 byte sentinel) so
            // forged ZIP headers cannot exhaust memory during inflation.
            let prealloc = declared_size.min(limits.max_entry_bytes).min(1024 * 1024);
            let mut buf = Vec::with_capacity(usize::try_from(prealloc).unwrap_or(0));
            let cap_plus_one = limits.max_entry_bytes.saturating_add(1);
            let mut limited = (&mut file).take(cap_plus_one);
            if let Err(err) = limited.read_to_end(&mut buf) {
                buf.zeroize();
                return Err(ImportError::MalformedInput {
                    format,
                    detail: format!("failed to decompress ZIP entry '{normalized_key}': {err}"),
                });
            }

            let actual_len = buf.len() as u64;
            if actual_len > limits.max_entry_bytes {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{normalized_key}' exceeded uncompressed limit of {} bytes",
                    limits.max_entry_bytes
                )));
            }

            if actual_len > 0 && compressed_size == 0 {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{normalized_key}' has non-zero uncompressed length ({actual_len}) with zero compressed_size"
                )));
            }

            if actual_len > MIN_ZIP_RATIO_CHECK_BYTES
                && actual_len > compressed_size.saturating_mul(MAX_ZIP_COMPRESSION_RATIO)
            {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP entry '{normalized_key}' exceeded maximum compression ratio ({MAX_ZIP_COMPRESSION_RATIO}:1)"
                )));
            }

            total_bytes = total_bytes.checked_add(actual_len).ok_or_else(|| {
                buf.zeroize();
                ImportError::ArchiveLimitExceeded("ZIP archive total size overflowed".to_owned())
            })?;
            total_compressed_bytes = total_compressed_bytes
                .checked_add(compressed_size)
                .ok_or_else(|| {
                    buf.zeroize();
                    ImportError::ArchiveLimitExceeded(
                        "ZIP archive compressed size overflowed".to_owned(),
                    )
                })?;
            if total_bytes > MIN_ZIP_RATIO_CHECK_BYTES
                && total_bytes > total_compressed_bytes.saturating_mul(MAX_ZIP_COMPRESSION_RATIO)
            {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP archive cumulative compression ratio exceeded maximum ({MAX_ZIP_COMPRESSION_RATIO}:1)"
                )));
            }
            if total_bytes > limits.max_total_bytes {
                buf.zeroize();
                return Err(ImportError::ArchiveLimitExceeded(format!(
                    "ZIP archive exceeded total uncompressed limit of {} bytes",
                    limits.max_total_bytes
                )));
            }

            if !entries.contains_key(&normalized_key) {
                ordered_keys.push(normalized_key.clone());
            }
            entries.insert(normalized_key, secret_bytes(buf));
        }

        Ok(Self {
            entries,
            ordered_keys,
        })
    }

    /// Look up an extracted entry by exact normalized forward-slash path.
    pub(crate) fn get(&self, path: &str) -> Option<&SecretBytes> {
        self.entries.get(path)
    }

    /// Find the first entry (sorted deterministically by key) whose normalized path ends with
    /// `suffix` (case-insensitive).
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

    /// Consume the extracted archive, yielding `(normalized_path, SecretBytes)` pairs in
    /// original ZIP archive order.
    pub(crate) fn into_ordered_entries(mut self) -> Vec<(String, SecretBytes)> {
        let mut out = Vec::with_capacity(self.ordered_keys.len());
        for key in self.ordered_keys {
            if let Some(val) = self.entries.remove(&key) {
                out.push((key, val));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write as _};

    use arxiph_crypto::ExposeSecret as _;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;

    fn build_zip(entries: &[(&str, &[u8], Option<u32>)]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            for &(name, data, unix_mode) in entries {
                let mut opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                if let Some(mode) = unix_mode {
                    opts = opts.unix_permissions(mode);
                }
                writer.start_file(name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn enforces_entry_count_entry_size_and_total_size_limits() {
        let zip_bytes = build_zip(&[("a.txt", &[b'A'; 128], None), ("b.txt", &[b'B'; 128], None)]);

        let err_count = SafeZipContents::read_all_with_limits(
            &zip_bytes,
            ImportFormat::BitwardenZip,
            ZipLimits {
                max_entries: 1,
                max_entry_bytes: 1024,
                max_total_bytes: 4096,
            },
        );
        assert!(matches!(
            err_count,
            Err(ImportError::ArchiveLimitExceeded(_))
        ));

        let err_entry = SafeZipContents::read_all_with_limits(
            &zip_bytes,
            ImportFormat::BitwardenZip,
            ZipLimits {
                max_entries: 10,
                max_entry_bytes: 64,
                max_total_bytes: 4096,
            },
        );
        assert!(matches!(
            err_entry,
            Err(ImportError::ArchiveLimitExceeded(_))
        ));

        let err_total = SafeZipContents::read_all_with_limits(
            &zip_bytes,
            ImportFormat::BitwardenZip,
            ZipLimits {
                max_entries: 10,
                max_entry_bytes: 200,
                max_total_bytes: 200,
            },
        );
        assert!(matches!(
            err_total,
            Err(ImportError::ArchiveLimitExceeded(_))
        ));
    }

    #[test]
    fn rejects_path_traversal_and_skips_symlinks_while_preserving_order() {
        let bad_zip = build_zip(&[("../escape.txt", b"nope", None)]);
        let err = SafeZipContents::read_all(&bad_zip, ImportFormat::OnePassword1Pux);
        assert!(matches!(err, Err(ImportError::MalformedInput { .. })));

        // Real POSIX symlink entry (S_IFLNK = 0o120000 via `add_symlink`) must be skipped safely.
        let mixed_zip = {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut writer = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                writer.start_file("second.txt", opts).unwrap();
                writer.write_all(b"two").unwrap();
                writer
                    .add_symlink("link.txt", "/etc/passwd", SimpleFileOptions::default())
                    .unwrap();
                writer.start_file("first.txt", opts).unwrap();
                writer.write_all(b"one").unwrap();
                writer.finish().unwrap();
            }
            cursor.into_inner()
        };
        let contents = SafeZipContents::read_all(&mixed_zip, ImportFormat::BitwardenZip).unwrap();
        assert!(contents.get("link.txt").is_none());
        let ordered = contents.into_ordered_entries();
        assert_eq!(ordered.len(), 2);
        assert_eq!(ordered[0].0, "second.txt");
        assert_eq!(ordered[0].1.expose_secret(), b"two");
        assert_eq!(ordered[1].0, "first.txt");
        assert_eq!(ordered[1].1.expose_secret(), b"one");
    }

    #[test]
    fn rejects_zip_bomb_exceeding_compression_ratio_threshold() {
        // 128 KiB of zeros compresses to < 300 bytes (> 400:1 ratio, exceeding 100:1 cap).
        let bomb_zip = build_zip(&[("zeros.bin", &vec![0u8; 128 * 1024], None)]);
        let err = SafeZipContents::read_all(&bomb_zip, ImportFormat::OnePassword1Pux);
        assert!(matches!(err, Err(ImportError::ArchiveLimitExceeded(_))));

        // Multi-entry ratio bypass: 4 x 64 KiB zero-filled entries each stay at or below the
        // 64 KiB per-entry threshold, but cumulative expansion (> 100:1) MUST still fail closed.
        let chunk = vec![0u8; 64 * 1024];
        let multi_bomb = build_zip(&[
            ("z1.bin", &chunk, None),
            ("z2.bin", &chunk, None),
            ("z3.bin", &chunk, None),
            ("z4.bin", &chunk, None),
        ]);
        let multi_err = SafeZipContents::read_all(&multi_bomb, ImportFormat::BitwardenZip);
        assert!(matches!(
            multi_err,
            Err(ImportError::ArchiveLimitExceeded(_))
        ));
    }
}
