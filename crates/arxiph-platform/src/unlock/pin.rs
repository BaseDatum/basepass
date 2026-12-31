// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Opt-in device PIN unlock as a Private Base composable [`KeyGate`].
//!
//! The PIN is stretched with Argon2id (audited `argon2` crate, platform KDF cost) into the
//! 32-byte gate secret. Private Base combines that secret with the device-bound keystore
//! binding (`kSecAttrAccessible…ThisDeviceOnly` on Apple platforms) to derive the slot KEK, so
//! an offline guess needs both the copied envelope and this device's keystore secret.
//!
//! On-device guessing is bounded by [`PinAttemptTracker`]: after [`MAX_PIN_ATTEMPTS`] wrong
//! PINs the PIN is refused until the master password unlocks the vault (which removes the PIN
//! gate). The master password always remains a working unlock method.

use std::fs;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use arxiph_crypto::{ExposeSecret, SecretString};
use device_keys::DeviceKeysError;
use device_keys::{
    ARGON2ID_MOBILE_MEMORY_KIB, ARGON2ID_MOBILE_PARALLELISM, ARGON2ID_MOBILE_TIME_COST,
    ARGON2ID_STANDARD_MEMORY_KIB, ARGON2ID_STANDARD_PARALLELISM, ARGON2ID_STANDARD_TIME_COST,
};
use privatebase::{KeyGate, KeyGateEnrollment, KeyGateKind};
use zeroize::Zeroizing;

/// Stable gate identifier of the PIN unlock slot in `.privatebase-lock`.
pub const PIN_GATE_ID: &str = "arxiph-pin";
/// Wrong PIN entries allowed before the PIN is disabled until a master-password unlock.
pub const MAX_PIN_ATTEMPTS: u32 = 5;
/// Minimum PIN length (digits).
pub const MIN_PIN_DIGITS: usize = 6;
/// Maximum PIN length (digits).
pub const MAX_PIN_DIGITS: usize = 16;

const PIN_METADATA_VERSION_V1: u8 = 1;
const PIN_SALT_LEN: usize = 16;
const PIN_METADATA_LEN: usize = 1 + 4 * 3 + PIN_SALT_LEN;

/// Validate a PIN: [`MIN_PIN_DIGITS`]..=[`MAX_PIN_DIGITS`] ASCII digits.
pub fn validate_pin(pin: &SecretString) -> Result<(), String> {
    let raw = pin.expose_secret();
    if raw.len() < MIN_PIN_DIGITS || raw.len() > MAX_PIN_DIGITS {
        return Err(format!(
            "PIN must be {MIN_PIN_DIGITS} to {MAX_PIN_DIGITS} digits."
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("PIN must contain digits only.".to_owned());
    }
    Ok(())
}

/// Argon2id-stretched PIN [`KeyGate`] (`KeyGateKind::Custom("pin")`).
pub struct PinKeyGate {
    pin: SecretString,
}

impl std::fmt::Debug for PinKeyGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinKeyGate").finish_non_exhaustive()
    }
}

impl PinKeyGate {
    /// Wrap a validated PIN.
    pub fn new(pin: SecretString) -> Result<Self, String> {
        validate_pin(&pin)?;
        Ok(Self { pin })
    }

    const fn platform_cost() -> (u32, u32, u32) {
        if cfg!(any(target_os = "ios", target_os = "android")) {
            (
                ARGON2ID_MOBILE_MEMORY_KIB,
                ARGON2ID_MOBILE_TIME_COST,
                ARGON2ID_MOBILE_PARALLELISM,
            )
        } else {
            (
                ARGON2ID_STANDARD_MEMORY_KIB,
                ARGON2ID_STANDARD_TIME_COST,
                ARGON2ID_STANDARD_PARALLELISM,
            )
        }
    }

    fn stretch(
        &self,
        m_kib: u32,
        t: u32,
        p: u32,
        salt: &[u8; PIN_SALT_LEN],
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        let params = Params::new(m_kib, t, p, Some(32))
            .map_err(|e| DeviceKeysError::InvalidFactorMaterial(format!("PIN KDF params: {e}")))?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(self.pin.expose_secret().as_bytes(), salt, out.as_mut())
            .map_err(|e| DeviceKeysError::InvalidFactorMaterial(format!("PIN KDF: {e}")))?;
        Ok(out)
    }
}

impl KeyGate for PinKeyGate {
    fn gate_id(&self) -> &str {
        PIN_GATE_ID
    }

    fn gate_kind(&self) -> KeyGateKind {
        KeyGateKind::Custom("pin".to_owned())
    }

    fn display_name(&self) -> &str {
        "PIN"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn enroll_secret(&self, _slot: &str) -> Result<KeyGateEnrollment, DeviceKeysError> {
        let mut salt = [0u8; PIN_SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|_| DeviceKeysError::Rng("failed to generate PIN salt".to_owned()))?;
        let (m, t, p) = Self::platform_cost();
        let secret = self.stretch(m, t, p, &salt)?;
        let mut metadata = Vec::with_capacity(PIN_METADATA_LEN);
        metadata.push(PIN_METADATA_VERSION_V1);
        metadata.extend_from_slice(&m.to_le_bytes());
        metadata.extend_from_slice(&t.to_le_bytes());
        metadata.extend_from_slice(&p.to_le_bytes());
        metadata.extend_from_slice(&salt);
        Ok(KeyGateEnrollment { secret, metadata })
    }

    fn unlock_secret(
        &self,
        _slot: &str,
        metadata: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, DeviceKeysError> {
        if metadata.len() != PIN_METADATA_LEN || metadata[0] != PIN_METADATA_VERSION_V1 {
            return Err(DeviceKeysError::InvalidFactorMaterial(
                "unsupported PIN gate metadata".to_owned(),
            ));
        }
        let word = |i: usize| {
            let mut b = [0u8; 4];
            b.copy_from_slice(&metadata[1 + 4 * i..5 + 4 * i]);
            u32::from_le_bytes(b)
        };
        let mut salt = [0u8; PIN_SALT_LEN];
        salt.copy_from_slice(&metadata[13..]);
        self.stretch(word(0), word(1), word(2), &salt)
    }

    fn revoke_secret(&self, _slot: &str) -> Result<(), DeviceKeysError> {
        Ok(())
    }
}

/// Persistent wrong-PIN counter stored next to the vault (`<db>.arxiph-pin-attempts`).
#[derive(Debug, Clone)]
pub struct PinAttemptTracker {
    path: PathBuf,
}

impl PinAttemptTracker {
    /// Tracker for the vault database at `db_path`.
    #[must_use]
    pub fn for_vault(db_path: &Path) -> Self {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(".arxiph-pin-attempts");
        Self { path: os.into() }
    }

    /// Consecutive wrong PIN entries recorded so far.
    #[must_use]
    pub fn failed_attempts(&self) -> u32 {
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// `true` once [`MAX_PIN_ATTEMPTS`] wrong PINs were entered.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.failed_attempts() >= MAX_PIN_ATTEMPTS
    }

    /// Record one wrong PIN; returns the remaining attempts.
    pub fn record_failure(&self) -> std::io::Result<u32> {
        let next = self.failed_attempts().saturating_add(1);
        fs::write(&self.path, next.to_string())?;
        Ok(MAX_PIN_ATTEMPTS.saturating_sub(next))
    }

    /// Clear the counter after a successful unlock or PIN re-enrollment.
    pub fn reset(&self) -> std::io::Result<()> {
        match fs::remove_file(&self.path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_validation_requires_six_to_sixteen_digits() {
        assert!(validate_pin(&SecretString::from("12345")).is_err());
        assert!(validate_pin(&SecretString::from("12345a")).is_err());
        assert!(validate_pin(&SecretString::from("123456")).is_ok());
        assert!(validate_pin(&SecretString::from("1".repeat(17))).is_err());
    }

    #[test]
    fn pin_gate_secret_reproduces_only_for_the_same_pin() {
        let gate = PinKeyGate::new(SecretString::from("246810")).expect("pin");
        let enrolled = gate.enroll_secret("slot").expect("enroll");
        let again = gate
            .unlock_secret("slot", &enrolled.metadata)
            .expect("unlock");
        assert_eq!(*again, *enrolled.secret);
        let wrong = PinKeyGate::new(SecretString::from("246811")).expect("pin");
        let other = wrong
            .unlock_secret("slot", &enrolled.metadata)
            .expect("derive");
        assert_ne!(*other, *enrolled.secret);
    }

    #[test]
    fn attempt_tracker_exhausts_after_max_failures_and_resets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tracker = PinAttemptTracker::for_vault(&dir.path().join("v.db"));
        for i in 1..=MAX_PIN_ATTEMPTS {
            assert!(!tracker.is_exhausted());
            assert_eq!(
                tracker.record_failure().expect("record"),
                MAX_PIN_ATTEMPTS - i
            );
        }
        assert!(tracker.is_exhausted());
        tracker.reset().expect("reset");
        assert_eq!(tracker.failed_attempts(), 0);
    }
}
