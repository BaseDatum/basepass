// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Portable `.privatebase-backup` export and Recovery Kit restoration helpers.
//!
//! Delegates directly to Private Base's post-quantum signed and encrypted backup API
//! (`PrivateBase::recovery().export_backup(...)` and `PrivateBase::recover(...)`).
//!
//! # Attachment Caveat (v1)
//! Portable `.privatebase-backup` v1 archives capture the encrypted CRDT SQLite vault state and
//! recovery metadata, but **exclude binary file attachments**. Callers and UI wizards should
//! surface [`privatebase_backup_v1_warning()`] (or use the `*_with_warnings` helpers below) before
//! or alongside export and recovery.

use std::path::Path;

use basepass_crypto::{ExposeSecret, SecretString};
use basepass_store::StoreError;

use crate::error::ImportError;
use crate::model::{ImportFormat, ImportWarning};

/// Warning code emitted whenever exporting or recovering a `.privatebase-backup` v1 file.
pub const PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE: &str =
    "privatebase_backup_v1_excludes_attachments";

/// Human-readable warning explaining that `.privatebase-backup` v1 excludes binary attachments.
pub const PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING: &str = "Private Base .privatebase-backup v1 archives exclude binary file attachments. Export or sync vault attachments separately.";

/// Construct the standard [`ImportWarning`] noting that `.privatebase-backup` v1 excludes
/// binary file attachments.
#[must_use]
pub fn privatebase_backup_v1_warning() -> ImportWarning {
    ImportWarning {
        code: PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING_CODE.to_owned(),
        message: PRIVATEBASE_BACKUP_V1_ATTACHMENTS_WARNING.to_owned(),
    }
}

/// Export a signed, encrypted portable `.privatebase-backup` archive from an open Private Base
/// database to `dest`.
///
/// Note: `.privatebase-backup` v1 excludes binary file attachments; surface
/// [`privatebase_backup_v1_warning()`] in user-facing flows (or call
/// [`export_privatebase_backup_with_warnings`]).
pub fn export_privatebase_backup(
    pb: &privatebase::PrivateBase,
    dest: &Path,
) -> Result<privatebase::BackupExportReport, ImportError> {
    if dest.as_os_str().is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: "destination backup path must not be empty".to_owned(),
        });
    }

    pb.recovery()
        .export_backup(dest)
        .map_err(map_privatebase_error)
}

/// Export a `.privatebase-backup` archive and return both the [`privatebase::BackupExportReport`]
/// and the mandatory v1 attachment-exclusion [`ImportWarning`].
pub fn export_privatebase_backup_with_warnings(
    pb: &privatebase::PrivateBase,
    dest: &Path,
) -> Result<(privatebase::BackupExportReport, Vec<ImportWarning>), ImportError> {
    let report = export_privatebase_backup(pb, dest)?;
    Ok((report, vec![privatebase_backup_v1_warning()]))
}

/// Recover a Private Base vault from a portable `.privatebase-backup` file into `target_db_path`
/// using the user's 24-word Recovery Kit phrase (or `privatebase-kit:v1:` QR text).
///
/// Note: `.privatebase-backup` v1 excludes binary file attachments; surface
/// [`privatebase_backup_v1_warning()`] in user-facing flows (or call
/// [`recover_privatebase_backup_with_warnings`]).
pub async fn recover_privatebase_backup(
    backup_path: &Path,
    target_db_path: &Path,
    kit_words: &SecretString,
) -> Result<privatebase::PrivateBase, ImportError> {
    let recover = prepare_backup_recover(backup_path, target_db_path, kit_words)?;
    privatebase::PrivateBase::recover(target_db_path, recover)
        .await
        .map_err(map_privatebase_error)
}

/// Recover a `.privatebase-backup` archive using explicit [`privatebase::Options`] (for example,
/// offline/headless keystore configuration in tests or custom sync profiles).
pub async fn recover_privatebase_backup_with_options(
    backup_path: &Path,
    target_db_path: &Path,
    kit_words: &SecretString,
    options: privatebase::Options,
) -> Result<(privatebase::PrivateBase, Vec<ImportWarning>), ImportError> {
    let recover = prepare_backup_recover(backup_path, target_db_path, kit_words)?;
    let db = privatebase::PrivateBase::recover_with(target_db_path, recover, options)
        .await
        .map_err(map_privatebase_error)?;
    Ok((db, vec![privatebase_backup_v1_warning()]))
}

/// Recover a `.privatebase-backup` archive and return both the opened [`privatebase::PrivateBase`]
/// handle and the mandatory v1 attachment-exclusion [`ImportWarning`].
pub async fn recover_privatebase_backup_with_warnings(
    backup_path: &Path,
    target_db_path: &Path,
    kit_words: &SecretString,
) -> Result<(privatebase::PrivateBase, Vec<ImportWarning>), ImportError> {
    let db = recover_privatebase_backup(backup_path, target_db_path, kit_words).await?;
    Ok((db, vec![privatebase_backup_v1_warning()]))
}

fn prepare_backup_recover(
    backup_path: &Path,
    target_db_path: &Path,
    kit_words: &SecretString,
) -> Result<privatebase::Recover, ImportError> {
    if backup_path.as_os_str().is_empty() || target_db_path.as_os_str().is_empty() {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: "backup path and target database path must not be empty".to_owned(),
        });
    }

    let trimmed_kit = kit_words.expose_secret().trim();
    if trimmed_kit.is_empty() {
        return Err(ImportError::PasswordRequired {
            format: ImportFormat::PrivateBaseBackup,
        });
    }

    let metadata = std::fs::metadata(backup_path)?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: format!(
                "backup file '{}' is empty or not a regular file",
                backup_path.display()
            ),
        });
    }

    Ok(privatebase::Recover::kit(trimmed_kit).backup(backup_path))
}

fn map_privatebase_error(err: privatebase::Error) -> ImportError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("wrong")
        || lower.contains("invalid kit")
        || lower.contains("checksum")
        || lower.contains("decrypt")
        || lower.contains("authentication tag")
    {
        return ImportError::InvalidCredentials {
            format: ImportFormat::PrivateBaseBackup,
        };
    }
    if lower.contains("truncated")
        || lower.contains("corrupt")
        || lower.contains("malformed")
        || lower.contains("invalid backup")
    {
        return ImportError::MalformedInput {
            format: ImportFormat::PrivateBaseBackup,
            detail: msg,
        };
    }
    ImportError::Store(StoreError::from_privatebase(err))
}
