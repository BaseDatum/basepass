// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared import/export domain model and preview types (Frozen Seam W2-S5).
//!
//! Secret-bearing structures ([`ImportedAttachment`], [`ImportedItem`],
//! [`ImportedVaultBundle`]) redact all secret material in [`fmt::Debug`] and hold
//! sensitive bytes strictly inside [`cipharx_crypto::SecretBytes`] /
//! [`cipharx_core::item::VaultItem`].

use std::collections::BTreeMap;
use std::fmt;

use cipharx_core::ItemType;
use cipharx_core::ids::{FolderId, ItemId};
use cipharx_core::item::{ItemContent, VaultItem};
use cipharx_crypto::secret::{ExposeSecret, REDACTED, SecretBytes};
use serde::{Deserialize, Serialize};
use uuid::{Builder, Uuid};

pub use crate::error::BITWARDEN_ACCOUNT_RESTRICTED_MESSAGE;
use crate::error::ImportError;

/// Browser CSV dialect for [`ImportFormat::BrowserCsv`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserFlavor {
    Chrome,
    Safari,
    Firefox,
    Edge,
    AutoDetect,
}

impl fmt::Display for BrowserFlavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chrome => f.write_str("chrome"),
            Self::Safari => f.write_str("safari"),
            Self::Firefox => f.write_str("firefox"),
            Self::Edge => f.write_str("edge"),
            Self::AutoDetect => f.write_str("auto"),
        }
    }
}

/// Supported inbound vault import formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenEncryptedJson,
    BitwardenCsv,
    BitwardenZip,
    GenericCsv,
    KeePassKdbx,
    OnePassword1Pux,
    ProtonPassZip,
    DashlaneJson,
    DashlaneCsv,
    BrowserCsv(BrowserFlavor),
    PrivateBaseBackup,
    FidoCxf,
}

impl fmt::Display for ImportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BitwardenJson => f.write_str("BitwardenJson"),
            Self::BitwardenEncryptedJson => f.write_str("BitwardenEncryptedJson"),
            Self::BitwardenCsv => f.write_str("BitwardenCsv"),
            Self::BitwardenZip => f.write_str("BitwardenZip"),
            Self::GenericCsv => f.write_str("GenericCsv"),
            Self::KeePassKdbx => f.write_str("KeePassKdbx"),
            Self::OnePassword1Pux => f.write_str("OnePassword1Pux"),
            Self::ProtonPassZip => f.write_str("ProtonPassZip"),
            Self::DashlaneJson => f.write_str("DashlaneJson"),
            Self::DashlaneCsv => f.write_str("DashlaneCsv"),
            Self::BrowserCsv(flavor) => write!(f, "BrowserCsv({flavor})"),
            Self::PrivateBaseBackup => f.write_str("PrivateBaseBackup"),
            Self::FidoCxf => f.write_str("FidoCxf"),
        }
    }
}

/// Supported outbound vault export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    KeePassKdbx4,
    FidoCxf,
    PrivateBaseBackup,
    BitwardenJson,
    BitwardenCsv,
    GenericCsv,
}

/// Folder descriptor parsed from an external vault export.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedFolder {
    pub source_id: Option<String>,
    pub name: String,
    pub parent_name: Option<String>,
}

/// Bitwarden organization collections become CiphArx shared vault descriptors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedCollection {
    pub source_id: Option<String>,
    pub name: String,
    pub organization_id: Option<String>,
}

/// Decrypted in-memory file attachment ready to be sealed into a CiphArx vault.
#[derive(Clone)]
pub struct ImportedAttachment {
    pub file_name: String,
    pub mime_type: Option<String>,
    pub bytes: SecretBytes,
}

impl fmt::Debug for ImportedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedAttachment")
            .field("file_name", &self.file_name)
            .field("mime_type", &self.mime_type)
            .field("size_bytes", &self.bytes.expose_secret().len())
            .field("bytes", &REDACTED)
            .finish()
    }
}

/// Single parsed vault item together with its source folder, collections, and attachments.
#[derive(Clone)]
pub struct ImportedItem {
    pub item: VaultItem,
    pub folder_name: Option<String>,
    pub collection_names: Vec<String>,
    pub attachments: Vec<ImportedAttachment>,
}

impl fmt::Debug for ImportedItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedItem")
            .field("item", &self.item)
            .field("folder_name", &self.folder_name)
            .field("collection_names", &self.collection_names)
            .field("attachments", &self.attachments)
            .finish()
    }
}

/// Record describing an input entry that could not be imported and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedItem {
    pub index: usize,
    pub source_id: Option<String>,
    pub title: Option<String>,
    pub reason: String,
}

/// Non-fatal diagnostic emitted during parsing or commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportWarning {
    pub code: String,
    pub message: String,
}

/// Dry-run preview summary computed from an [`ImportedVaultBundle`] before any write occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub total_items: usize,
    pub counts_by_type: BTreeMap<ItemType, usize>,
    pub folder_count: usize,
    pub collection_count: usize,
    pub attachment_count: usize,
    pub passkey_count: usize,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}

/// Complete parsed in-memory bundle returned by every importer prior to committing.
#[derive(Clone)]
pub struct ImportedVaultBundle {
    pub format: ImportFormat,
    pub folders: Vec<ImportedFolder>,
    pub collections: Vec<ImportedCollection>,
    pub items: Vec<ImportedItem>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}

impl ImportedVaultBundle {
    /// Build a non-secret [`ImportPreview`] summarizing counts, skipped items, and warnings
    /// before anything is written to the vault store.
    #[must_use]
    pub fn preview(&self) -> ImportPreview {
        let mut counts_by_type: BTreeMap<ItemType, usize> = BTreeMap::new();
        let mut attachment_count = 0usize;
        let mut passkey_count = 0usize;

        for imported in &self.items {
            *counts_by_type.entry(imported.item.item_type()).or_insert(0) += 1;
            attachment_count += imported.attachments.len();

            match &imported.item.payload.content {
                ItemContent::Login(login) => {
                    passkey_count += login.passkeys.len();
                }
                ItemContent::Passkey(_) => {
                    passkey_count += 1;
                }
                ItemContent::SecureNote(_)
                | ItemContent::Card(_)
                | ItemContent::Identity(_)
                | ItemContent::SshKey(_)
                | ItemContent::ApiCredential(_) => {}
            }
        }

        ImportPreview {
            format: self.format,
            total_items: self.items.len(),
            counts_by_type,
            folder_count: self.folders.len(),
            collection_count: self.collections.len(),
            attachment_count,
            passkey_count,
            skipped: self.skipped.clone(),
            warnings: self.warnings.clone(),
        }
    }
}

impl fmt::Debug for ImportedVaultBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportedVaultBundle")
            .field("format", &self.format)
            .field("folders", &self.folders)
            .field("collections", &self.collections)
            .field("items", &self.items)
            .field("skipped", &self.skipped)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Summary report returned after [`crate::commit::commit_import`] writes a bundle into a store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub format: ImportFormat,
    pub imported_items: usize,
    pub imported_folders: usize,
    pub imported_attachments: usize,
    pub collections_requiring_shared_vaults: Vec<String>,
    pub skipped: Vec<SkippedItem>,
    pub warnings: Vec<ImportWarning>,
}

/// Options controlling how [`crate::commit::commit_import`] maps folders and destination placement.
#[derive(Debug, Clone, Default)]
pub struct ImportCommitOptions {
    /// When `false` (default), imported folders are created as CiphArx folders.
    /// When `true`, folder names are attached to items as CiphArx tags instead.
    pub folders_as_tags: bool,
    /// Optional destination folder for items without a source folder (or for all items when
    /// `folders_as_tags` is `true`).
    pub target_folder_id: Option<FolderId>,
}

/// Generate a fresh RFC 9562 UUIDv7 using caller-supplied `now_ms` and OS CSPRNG entropy.
pub(crate) fn new_uuid_v7(now_ms: u64) -> Result<Uuid, ImportError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand).map_err(|_| {
        ImportError::Io(std::io::Error::other(
            "OS CSPRNG unavailable while generating UUIDv7",
        ))
    })?;
    Ok(Builder::from_unix_timestamp_millis(now_ms, &rand).into_uuid())
}

/// Generate a fresh [`ItemId`] (UUIDv7) at `now_ms`.
pub(crate) fn new_item_id(now_ms: u64) -> Result<ItemId, ImportError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand).map_err(|_| {
        ImportError::Io(std::io::Error::other(
            "OS CSPRNG unavailable while generating ItemId",
        ))
    })?;
    Ok(ItemId::new_v7(now_ms, rand))
}

/// Generate a fresh [`FolderId`] (UUIDv7) at `now_ms`.
pub(crate) fn new_folder_id(now_ms: u64) -> Result<FolderId, ImportError> {
    let mut rand = [0u8; 10];
    getrandom::fill(&mut rand).map_err(|_| {
        ImportError::Io(std::io::Error::other(
            "OS CSPRNG unavailable while generating FolderId",
        ))
    })?;
    Ok(FolderId::new_v7(now_ms, rand))
}
