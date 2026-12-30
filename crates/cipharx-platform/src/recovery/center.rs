// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Private Base Recovery Center facade for CiphArx (`G14`, Seam §4.6).
//!
//! Exposes status inspection, enrolled device and recovery-factor listing, Recovery Kit rotation
//! with rendered artifact output, and portable `.privatebase-backup` export directly through
//! `PrivateBase::recovery()`.

use std::path::Path;

use cipharx_crypto::{ExposeSecret, SecretString, secret_string};
use privatebase::{
    BackupExportReport, PrivateBase, RecoveryDevice, RecoveryFactorInfo, RecoveryKit,
    RecoveryStatus,
};

use crate::recovery::RecoveryKitArtifact;
use crate::unlock::UnlockError;

/// Alias for Private Base's [`RecoveryFactorInfo`] matching Seam §4.6 naming.
pub type RecoveryFactor = RecoveryFactorInfo;

/// Compute and return the current offline [`RecoveryStatus`] snapshot for `pb`.
pub fn recovery_status(pb: &PrivateBase) -> Result<RecoveryStatus, UnlockError> {
    pb.recovery()
        .status()
        .map_err(UnlockError::from_privatebase)
}

/// List every device recorded in `pb`'s verified account membership log (including pending removals).
pub fn list_recovery_devices(pb: &PrivateBase) -> Result<Vec<RecoveryDevice>, UnlockError> {
    pb.recovery()
        .devices()
        .map_err(UnlockError::from_privatebase)
}

/// List every active recovery factor enrolled on `pb`'s account.
pub fn list_recovery_factors(pb: &PrivateBase) -> Result<Vec<RecoveryFactor>, UnlockError> {
    pb.recovery()
        .factors()
        .map_err(UnlockError::from_privatebase)
}

/// Rotate the account Recovery Kit using `current_words`, returning the new pending
/// [`RecoveryKit`] handle together with a rendered [`RecoveryKitArtifact`] (24-word phrase,
/// `privatebase-kit:v1:` QR payload, confirmation challenge positions, and single-page A4 PDF).
pub fn replace_recovery_kit(
    pb: &PrivateBase,
    current_words: &SecretString,
) -> Result<(RecoveryKit, RecoveryKitArtifact), UnlockError> {
    let kit = pb
        .recovery()
        .replace_kit(current_words.expose_secret())
        .map_err(UnlockError::from_privatebase)?;
    let pdf_bytes = kit.pdf().map_err(UnlockError::from_privatebase)?;
    let raw_words = kit.reveal_words();
    let raw_qr = kit.qr_text();

    let artifact = RecoveryKitArtifact {
        fingerprint: kit.fingerprint(),
        created_at_unix_secs: kit.created_at_unix_secs(),
        confirmation_positions: kit.confirmation_positions(),
        words: secret_string(raw_words.as_str().to_owned()),
        qr_text: secret_string(raw_qr.as_str().to_owned()),
        pdf_bytes,
    };

    Ok((kit, artifact))
}

/// Export a signed, encrypted portable `.privatebase-backup` file to `path`.
pub fn export_recovery_backup(
    pb: &PrivateBase,
    path: &Path,
) -> Result<BackupExportReport, UnlockError> {
    pb.recovery()
        .export_backup(path)
        .map_err(UnlockError::from_privatebase)
}
