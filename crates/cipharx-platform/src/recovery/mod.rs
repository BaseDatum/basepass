// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Private Base Recovery Kit onboarding, 3-word confirmation, offline lock reset,
//! and 72-hour delayed device removal (Seam W2-S2).

pub mod center;

use std::fmt;

pub use center::{
    RecoveryFactor, export_recovery_backup, list_recovery_devices, list_recovery_factors,
    recovery_status, replace_recovery_kit,
};

use cipharx_crypto::{ExposeSecret, REDACTED, SecretString, secret_string};
use privatebase::{DeviceRemovalOutcome, PrivateBase, RecoveryKit};
use zeroize::Zeroize;

use crate::unlock::UnlockError;

/// Rendered Recovery Kit onboarding artifact containing the 24-word BIP-39 phrase,
/// `privatebase-kit:v1:` QR text, confirmation word positions, and deterministic A4 PDF bytes.
///
/// [`fmt::Debug`] always redacts `words`, `qr_text`, and `pdf_bytes` so sensitive recovery
/// material is never emitted to logs or panic messages.
#[derive(Clone)]
pub struct RecoveryKitArtifact {
    /// Four-word public account fingerprint (space-separated).
    pub fingerprint: String,
    /// Creation timestamp of the Recovery Kit in Unix seconds.
    pub created_at_unix_secs: u64,
    /// Three distinct 1-based word positions (`1..=24`) challenged during kit confirmation.
    pub confirmation_positions: [u8; 3],
    /// Canonical lowercase single-spaced 24-word BIP-39 recovery phrase (zeroized on drop).
    pub words: SecretString,
    /// QR payload string prefixed with `privatebase-kit:v1:` (zeroized on drop).
    pub qr_text: SecretString,
    /// Deterministic single-page A4 PDF bytes with embedded QR code.
    /// Call [`Self::zeroize_pdf_bytes`] after handing the buffer to a print/export sink.
    pub pdf_bytes: Vec<u8>,
}

impl RecoveryKitArtifact {
    /// Explicitly wipe and clear the rendered PDF byte buffer in place.
    pub fn zeroize_pdf_bytes(&mut self) {
        self.pdf_bytes.zeroize();
        self.pdf_bytes.clear();
    }
}

impl fmt::Debug for RecoveryKitArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryKitArtifact")
            .field("fingerprint", &self.fingerprint)
            .field("created_at_unix_secs", &self.created_at_unix_secs)
            .field("confirmation_positions", &self.confirmation_positions)
            .field("words", &REDACTED)
            .field("qr_text", &REDACTED)
            .field("pdf_bytes", &REDACTED)
            .field("pdf_bytes_len", &self.pdf_bytes.len())
            .finish()
    }
}

/// Stateless coordinator for Private Base Recovery Kit and delayed device-removal operations.
pub struct RecoveryService;

impl RecoveryService {
    /// Load this device's unconfirmed [`RecoveryKit`] and render its [`RecoveryKitArtifact`]
    /// (24-word phrase, `privatebase-kit:v1:` QR string, confirmation positions, and A4 PDF).
    pub fn prepare_kit(
        pb: &PrivateBase,
    ) -> Result<(RecoveryKit, RecoveryKitArtifact), UnlockError> {
        let kit = pb.recovery().kit().map_err(UnlockError::from_privatebase)?;
        let pdf_bytes = kit.pdf().map_err(UnlockError::from_privatebase)?;

        // Both `reveal_words()` and `qr_text()` return `Zeroizing<String>`; moving an owned copy
        // into `SecretString` ensures the temporary `Zeroizing` buffers are wiped on drop here.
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

    /// Confirm that the user recorded `kit` by checking the three `(1-based position, word)`
    /// answers against Private Base's Recovery Center.
    pub fn confirm_kit(
        pb: &PrivateBase,
        kit: &RecoveryKit,
        answers: &[(u8, &str)],
    ) -> Result<(), UnlockError> {
        pb.recovery()
            .confirm_kit(kit, answers)
            .map_err(UnlockError::from_privatebase)
    }

    /// Reset a forgotten app-lock password completely offline using the 24-word Recovery Kit.
    pub fn reset_lock_with_kit(
        pb: &PrivateBase,
        kit_words: &SecretString,
    ) -> Result<(), UnlockError> {
        pb.recovery()
            .reset_lock_with_kit(kit_words.expose_secret())
            .map_err(UnlockError::from_privatebase)
    }

    /// Remove another device immediately (when `authorizing_kit` is `Some(...)`) or schedule a
    /// 72-hour delayed removal (when `authorizing_kit` is `None`).
    pub fn remove_device_delayed(
        pb: &PrivateBase,
        device_id_hex: &str,
        authorizing_kit: Option<&SecretString>,
    ) -> Result<DeviceRemovalOutcome, UnlockError> {
        pb.recovery()
            .remove_device(
                device_id_hex,
                authorizing_kit.map(ExposeSecret::expose_secret),
            )
            .map_err(UnlockError::from_privatebase)
    }

    /// Object to a pending 72-hour delayed device-removal request by its 64-hex request ID.
    pub fn object_to_device_removal(
        pb: &PrivateBase,
        request_id_hex: &str,
    ) -> Result<(), UnlockError> {
        pb.recovery()
            .object_to_removal(request_id_hex)
            .map_err(UnlockError::from_privatebase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_kit_artifact_debug_redacts_all_secret_fields() {
        let mut artifact = RecoveryKitArtifact {
            fingerprint: "alpha bravo charlie delta".to_owned(),
            created_at_unix_secs: 1_770_000_000,
            confirmation_positions: [3, 11, 22],
            words: secret_string(
                "abandon ability able about above absent absorb abstract".to_owned(),
            ),
            qr_text: secret_string("privatebase-kit:v1:abandon-ability-able".to_owned()),
            pdf_bytes: b"%PDF-1.4 SECRET_PDF_SENTINEL_99".to_vec(),
        };

        let dbg = format!("{artifact:?}");
        assert!(dbg.contains("alpha bravo charlie delta"));
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("abandon"));
        assert!(!dbg.contains("privatebase-kit:v1:"));
        assert!(!dbg.contains("SECRET_PDF_SENTINEL_99"));

        artifact.zeroize_pdf_bytes();
        assert!(artifact.pdf_bytes.is_empty());
    }
}
