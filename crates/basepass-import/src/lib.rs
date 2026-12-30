// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-memory vault importers and exporters for BasePass (Frozen Seam W2-S5).
//!
//! All parsing and decryption occur strictly in RAM from caller-supplied byte slices
//! into zeroizing [`basepass_crypto::SecretString`] / [`basepass_crypto::SecretBytes`]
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
pub mod keepass;
pub mod model;
pub mod onepassword;
pub mod proton;
pub(crate) mod util;
pub(crate) mod zip_guard;

pub use commit::commit_import;
pub use error::{BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE, ImportError};
pub use model::{
    BrowserFlavor, ExportFormat, ImportCommitOptions, ImportFormat, ImportPreview, ImportReport,
    ImportWarning, ImportedAttachment, ImportedCollection, ImportedFolder, ImportedItem,
    ImportedVaultBundle, SkippedItem,
};
