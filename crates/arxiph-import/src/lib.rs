// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-memory vault importers and exporters for Arxiph (Frozen Seam W2-S5).
//!
//! All parsing and decryption occur strictly in RAM from caller-supplied byte slices
//! into zeroizing [`arxiph_crypto::SecretString`] / [`arxiph_crypto::SecretBytes`]
//! containers. Decrypted export data is never written to disk.
//!
//! This crate is `#![forbid(unsafe_code)]` and 100% Rune-free.

#![forbid(unsafe_code)]

pub mod backup;
pub mod bitwarden;
pub mod browser_csv;
pub mod commit;
pub mod csv_generic;
pub mod cxf;
pub mod dashlane;
pub mod error;
pub mod export;
pub mod keepass;
pub mod limits;
pub mod model;
pub mod onepassword;
pub mod proton;
pub mod registry;
pub(crate) mod util;
pub(crate) mod zeroize_util;
pub(crate) mod zip_detect;
pub(crate) mod zip_guard;

pub use commit::commit_import;
pub use csv_generic::{
    CSV_PREVIEW_SECRET_MASK, CsvColumnKind, CsvColumnMappingPreview, inspect_generic_csv,
    inspect_generic_csv_with_mapping, parse_generic_csv_with_mapping,
};
pub use error::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportError};
pub use limits::{
    ImportLimits, MAX_GROUP_DEPTH, MAX_IMPORT_ENTRIES, MAX_IMPORT_GROUPS, MAX_IMPORT_INPUT_BYTES,
    MAX_JSON_IMPORT_BYTES, MAX_KDBX_AES_ROUNDS, MAX_KDBX_ARGON2_ITERATIONS,
    MAX_KDBX_ARGON2_MEMORY_BYTES, MAX_KDBX_ARGON2_PARALLELISM, MAX_KDBX_DECOMPRESSED_BYTES,
    MAX_KDBX_HEADER_FIELD_BYTES, MAX_KDBX_HEADER_TOTAL_BYTES, MAX_SINGLE_ATTACHMENT_BYTES,
    MAX_TOTAL_ATTACHMENT_BYTES,
};
pub use model::{
    BrowserFlavor, ExportFormat, ImportCommitOptions, ImportFormat, ImportPreview, ImportReport,
    ImportWarning, ImportedAttachment, ImportedCollection, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};
pub use registry::{
    IMPORTER_SOURCES, ImporterCategory, ImporterSourceDescriptor, all_importer_sources,
    detect_import_format, find_importer_source, parse_with_registry,
};
