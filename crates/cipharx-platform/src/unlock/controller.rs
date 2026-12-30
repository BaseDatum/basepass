// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Multi-method [`UnlockController`] enforcing KDF profiles, biometric/passkey unlock,
//! M22 sole-factor refusal (`E2007`), double-ceremony reproducibility (`E2006`), and
//! 90-day periodic passkey self-tests.

use cipharx_crypto::{ExposeSecret, SecretString};
use device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS;
use privatebase::sync_engine::app_lock::passkey_gate_wire::{
    PASSKEY_GATE_MAX_CREDENTIAL_ID_LEN, PASSKEY_GATE_METADATA_VERSION_V1, PasskeyPrfGateMetadataV1,
    encode_gate_metadata,
};
use privatebase::{
    BiometricPromptOptions, BiometricProvider, KeyGate, KeyGateKind, KeyGateSummary,
    LockStateEvent, PasskeyPrfKeyGate, PrivateBase,
};
use subtle::ConstantTimeEq;

use super::adapters::KdfTargetProfile;
use super::error::UnlockError;

/// Internal domain-separated slot name used during live M22 passkey PRF self-tests.
const PASSKEY_SELF_TEST_SLOT: &str = "cipharx.v1.passkey.self-test";

/// Status of an enrolled passkey PRF factor's 90-day M22 periodic self-test schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasskeySelfTestStatus {
    /// Unix timestamp (seconds) of the last successful self-test, or `None` if never tested.
    pub last_tested_unix_secs: Option<u64>,
    /// Unix timestamp (seconds) at which the next self-test is due.
    pub next_due_unix_secs: u64,
    /// `true` when `now_unix_secs >= next_due_unix_secs` (90-day interval from
    /// [`device_keys::passkey_factor::DEFAULT_RECOVERY_TEST_INTERVAL_SECS`]).
    pub is_due: bool,
}

/// Stateless coordinator for CiphArx multi-method vault unlock over [`PrivateBase`].
pub struct UnlockController;

impl UnlockController {
    /// Configure a master password unlock slot using the selected Argon2id [`KdfTargetProfile`].
    pub fn configure_master_password(
        pb: &PrivateBase,
        password: &SecretString,
        profile: KdfTargetProfile,
    ) -> Result<(), UnlockError> {
        pb.configure_master_password_with(password.expose_secret(), profile.to_privatebase())
            .map_err(UnlockError::from_privatebase)
    }

    /// Change the configured master password after verifying `current_password`, applying the
    /// selected Argon2id [`KdfTargetProfile`] while preserving all other enrolled unlock gates.
    pub fn change_master_password(
        pb: &PrivateBase,
        current_password: &SecretString,
        new_password: &SecretString,
        profile: KdfTargetProfile,
    ) -> Result<(), UnlockError> {
        pb.change_master_password_with(
            current_password.expose_secret(),
            new_password.expose_secret(),
            profile.to_privatebase(),
        )
        .map_err(UnlockError::from_privatebase)
    }

    /// Unlock a locked [`PrivateBase`] handle using the master password.
    pub fn unlock_with_password(
        pb: &PrivateBase,
        password: &SecretString,
    ) -> Result<LockStateEvent, UnlockError> {
        pb.unlock_with_password(password.expose_secret())
            .map_err(UnlockError::from_privatebase)
    }

    /// Enroll a platform biometric unlock slot alongside the master password.
    pub fn configure_biometric(
        pb: &PrivateBase,
        current_password: &SecretString,
        prompt: &BiometricPromptOptions,
        provider: &dyn BiometricProvider,
    ) -> Result<(), UnlockError> {
        pb.configure_biometric_unlock(current_password.expose_secret(), prompt, provider)
            .map_err(UnlockError::from_privatebase)
    }

    /// Remove the configured platform biometric unlock slot.
    pub fn remove_biometric(
        pb: &PrivateBase,
        provider: &dyn BiometricProvider,
    ) -> Result<(), UnlockError> {
        pb.remove_biometric_unlock(provider)
            .map_err(UnlockError::from_privatebase)
    }

    /// Unlock a locked [`PrivateBase`] handle using platform biometric user presence.
    pub fn unlock_with_biometric(
        pb: &PrivateBase,
        prompt: &BiometricPromptOptions,
        provider: &dyn BiometricProvider,
    ) -> Result<LockStateEvent, UnlockError> {
        pb.unlock_with_biometric(prompt, provider)
            .map_err(UnlockError::from_privatebase)
    }

    /// Enroll a [`PasskeyPrfKeyGate`] with M22 double-ceremony (`E2006`) and sole-factor
    /// refusal (`E2007`).
    ///
    /// Refuses enrollment with [`UnlockError::PasskeySoleFactorForbidden`] if no non-passkey
    /// unlock gate (such as a master password) is currently enrolled on `pb`.
    pub fn enroll_passkey_prf(
        pb: &PrivateBase,
        gate: &PasskeyPrfKeyGate,
        current_password: Option<&SecretString>,
    ) -> Result<KeyGateSummary, UnlockError> {
        if !pb.is_locked() {
            let gates = pb.list_key_gates().map_err(UnlockError::from_privatebase)?;
            let has_non_passkey_gate = gates.iter().any(|g| g.kind != KeyGateKind::PasskeyPrf);
            if !has_non_passkey_gate {
                return Err(UnlockError::PasskeySoleFactorForbidden);
            }
        }

        pb.enroll_key_gate(gate, current_password.map(ExposeSecret::expose_secret))
            .map_err(UnlockError::from_privatebase)
    }

    /// Unlock a locked [`PrivateBase`] handle using an enrolled [`PasskeyPrfKeyGate`].
    pub fn unlock_with_passkey_prf(
        pb: &PrivateBase,
        gate: &PasskeyPrfKeyGate,
    ) -> Result<LockStateEvent, UnlockError> {
        pb.unlock_with_key_gate(gate)
            .map_err(UnlockError::from_privatebase)
    }

    /// Remove an enrolled key gate by `gate_id`.
    ///
    /// Explicitly refuses removing the last non-passkey gate when one or more
    /// [`KeyGateKind::PasskeyPrf`] gates would remain, returning
    /// [`UnlockError::PasskeySoleFactorForbidden`] (`E2007`) before calling Private Base.
    pub fn remove_key_gate(
        pb: &PrivateBase,
        gate_id: &str,
        gate: Option<&dyn KeyGate>,
    ) -> Result<(), UnlockError> {
        let gates = pb.list_key_gates().map_err(UnlockError::from_privatebase)?;
        if gates.iter().any(|g| g.gate_id == gate_id) {
            let mut remaining_count = 0usize;
            let mut remaining_non_passkey = false;
            for summary in &gates {
                if summary.gate_id != gate_id {
                    remaining_count += 1;
                    if summary.kind != KeyGateKind::PasskeyPrf {
                        remaining_non_passkey = true;
                    }
                }
            }
            if remaining_count > 0 && !remaining_non_passkey {
                return Err(UnlockError::PasskeySoleFactorForbidden);
            }
        }

        pb.remove_key_gate(gate_id, gate)
            .map_err(UnlockError::from_privatebase)
    }

    /// Compute whether an enrolled passkey factor is due for its 90-day M22 periodic self-test.
    ///
    /// If `last_tested_unix_secs` is `None`, the self-test is immediately due (`next_due_unix_secs
    /// == now_unix_secs`, `is_due == true`). Otherwise it becomes due at
    /// `last.saturating_add(DEFAULT_RECOVERY_TEST_INTERVAL_SECS)`.
    #[must_use]
    pub fn passkey_self_test_status(
        last_tested_unix_secs: Option<u64>,
        now_unix_secs: u64,
    ) -> PasskeySelfTestStatus {
        match last_tested_unix_secs {
            Some(last) => {
                let next_due_unix_secs = last.saturating_add(DEFAULT_RECOVERY_TEST_INTERVAL_SECS);
                PasskeySelfTestStatus {
                    last_tested_unix_secs: Some(last),
                    next_due_unix_secs,
                    is_due: now_unix_secs >= next_due_unix_secs,
                }
            }
            None => PasskeySelfTestStatus {
                last_tested_unix_secs: None,
                next_due_unix_secs: now_unix_secs,
                is_due: true,
            },
        }
    }

    /// Execute a live M22 passkey PRF self-test against `gate` pinned to `expected_credential_id`.
    ///
    /// Runs two independent WebAuthn PRF ceremonies over a fresh CSPRNG salt nonce, verifies the
    /// authenticator returns `expected_credential_id` on both ceremonies, and verifies in constant
    /// time that both ceremonies reproduce the identical non-zero 32-byte derived gate secret.
    /// Derived secrets are zeroized on drop.
    pub fn run_passkey_self_test(
        gate: &PasskeyPrfKeyGate,
        expected_credential_id: &[u8],
    ) -> Result<(), UnlockError> {
        if expected_credential_id.is_empty()
            || expected_credential_id.len() > PASSKEY_GATE_MAX_CREDENTIAL_ID_LEN
        {
            return Err(UnlockError::PasskeyPrfMismatch);
        }

        if !gate.is_available() {
            return Err(UnlockError::BiometricUnavailable(
                "passkey PRF authenticator is not available".to_owned(),
            ));
        }

        let mut salt_nonce = [0u8; 32];
        getrandom::fill(&mut salt_nonce).map_err(|err| {
            UnlockError::from_device_keys(device_keys::DeviceKeysError::Rng(err.to_string()))
        })?;

        let meta = PasskeyPrfGateMetadataV1 {
            version: PASSKEY_GATE_METADATA_VERSION_V1,
            rp_id: gate.rp_id().to_owned(),
            credential_id: expected_credential_id.to_vec(),
            salt_nonce,
        };
        let encoded_meta = encode_gate_metadata(&meta).map_err(UnlockError::from_device_keys)?;

        let first = gate
            .unlock_secret(PASSKEY_SELF_TEST_SLOT, &encoded_meta)
            .map_err(UnlockError::from_device_keys)?;
        let second = gate
            .unlock_secret(PASSKEY_SELF_TEST_SLOT, &encoded_meta)
            .map_err(UnlockError::from_device_keys)?;

        let secrets_match = bool::from(first.as_slice().ct_eq(second.as_slice()));
        let non_zero = first.iter().any(|&b| b != 0);
        if !secrets_match || !non_zero {
            return Err(UnlockError::PasskeyPrfMismatch);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkey_self_test_schedule_uses_90_day_interval() {
        const NINETY_DAYS: u64 = 90 * 24 * 60 * 60;
        assert_eq!(DEFAULT_RECOVERY_TEST_INTERVAL_SECS, NINETY_DAYS);

        let never_tested = UnlockController::passkey_self_test_status(None, 1_770_000_000);
        assert_eq!(never_tested.last_tested_unix_secs, None);
        assert_eq!(never_tested.next_due_unix_secs, 1_770_000_000);
        assert!(never_tested.is_due);

        let baseline = 1_770_000_000u64;
        let before_due =
            UnlockController::passkey_self_test_status(Some(baseline), baseline + NINETY_DAYS - 1);
        assert_eq!(before_due.next_due_unix_secs, baseline + NINETY_DAYS);
        assert!(!before_due.is_due);

        let at_due =
            UnlockController::passkey_self_test_status(Some(baseline), baseline + NINETY_DAYS);
        assert_eq!(at_due.next_due_unix_secs, baseline + NINETY_DAYS);
        assert!(at_due.is_due);

        let overdue =
            UnlockController::passkey_self_test_status(Some(baseline), baseline + NINETY_DAYS + 60);
        assert!(overdue.is_due);
    }
}
