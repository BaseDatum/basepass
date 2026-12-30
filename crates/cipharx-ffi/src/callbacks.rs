// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Foreign-implemented UniFFI callback interfaces for mobile OS biometric, passkey, and
//! platform recovery key store integration.
//!
//! All foreign callbacks are bridged to core Private Base traits through
//! `ffi_bindings::host_adapters::{biometric_provider_from_foreign, passkey_authenticator_from_foreign,
//! platform_key_store_from_foreign}` (`G06`).

// UniFFI 0.31 `#[derive(uniffi::Enum)]` and `#[uniffi::export(callback_interface)]` expand to
// `#[unsafe(no_mangle)]` vtable registration and `unsafe impl Lift`; this module contains zero
// handwritten `unsafe` code.
#![allow(unsafe_code)]

use crate::error::FfiError;

/// Backing platform key store kind for restore-only platform recovery keys (mirrors
/// `ffi_bindings::recovery_platform::FfiPlatformKeyKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPlatformKeyKind {
    /// Apple synchronizable iCloud Keychain item.
    AppleKeychain,
    /// Android Google Play Services Block Store (only when end-to-end encrypted).
    AndroidBlockStore,
    /// In-memory test store (unit tests and conformance only).
    Test,
}

/// Availability of the host platform's end-to-end encrypted key store (mirrors
/// `ffi_bindings::recovery_platform::FfiPlatformKeyAvailability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPlatformKeyAvailability {
    /// Store is available and end-to-end encrypted.
    Available,
    /// Platform store exists but end-to-end encryption is not enabled; items are not stored.
    NotEndToEndEncrypted,
    /// Platform store is unavailable on this device or OS version.
    Unavailable,
}

/// Host-implemented biometric sealing provider (iOS Face ID/Touch ID Secure Enclave or
/// Android `BiometricPrompt` + `AndroidKeyStore`).
#[uniffi::export(callback_interface)]
pub trait FfiBiometricProvider: Send + Sync {
    /// Return `true` when hardware biometrics are enrolled and currently available.
    fn is_available(&self) -> bool;
    /// Seal a 32-byte key-wrapping secret under OS biometric access control for `label`.
    fn seal_secret(
        &self,
        label: String,
        prompt: String,
        secret: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError>;
    /// Prompt the user for biometric presence and unseal the 32-byte wrapping secret for `label`.
    fn unseal_secret(
        &self,
        label: String,
        prompt: String,
        sealed: Vec<u8>,
    ) -> Result<Vec<u8>, FfiError>;
    /// Delete any biometric-protected key material stored under `label` (idempotent).
    fn delete_secret(&self, label: String) -> Result<(), FfiError>;
}

/// Host-implemented WebAuthn passkey authenticator callback (iOS `ASAuthorization` or
/// Android `CredentialManager`) used for Private Base passkey PRF unlock/recovery ceremonies.
#[uniffi::export(callback_interface)]
pub trait FfiPasskeyAuthenticator: Send + Sync {
    /// Return `true` if the host platform authenticator supports the WebAuthn PRF extension.
    fn supports_prf(&self) -> bool;
    /// Execute a WebAuthn registration ceremony from `PublicKeyCredentialCreationOptionsJSON`
    /// and return `RegistrationResponseJSON`.
    fn create_credential_json(&self, request_json: String) -> Result<String, FfiError>;
    /// Execute a WebAuthn assertion ceremony from `PublicKeyCredentialRequestOptionsJSON`
    /// and return `AuthenticationResponseJSON`.
    fn get_assertion_json(&self, request_json: String) -> Result<String, FfiError>;
}

/// Host-implemented end-to-end encrypted platform key store callback (iOS iCloud Keychain or
/// Android Google Play Services Block Store) for restore-only recovery keys (`G06`).
#[uniffi::export(callback_interface)]
pub trait FfiPlatformKeyStore: Send + Sync {
    /// Return the platform store kind (`AppleKeychain`, `AndroidBlockStore`, or `Test`).
    fn kind(&self) -> FfiPlatformKeyKind;
    /// Return whether the platform store is available and end-to-end encrypted.
    fn availability(&self) -> FfiPlatformKeyAvailability;
    /// Persist opaque platform recovery key bytes under `label`.
    fn store_item(&self, label: String, value: Vec<u8>) -> Result<(), FfiError>;
    /// Load opaque platform recovery key bytes stored under `label`, or `None` if absent.
    fn load_item(&self, label: String) -> Result<Option<Vec<u8>>, FfiError>;
    /// Enumerate all stored item labels visible to this app (survives process restarts).
    fn list_labels(&self) -> Result<Vec<String>, FfiError>;
    /// Delete any stored platform recovery key item under `label` (idempotent).
    fn delete_item(&self, label: String) -> Result<(), FfiError>;
    /// Return `true` if the host OS supports encrypted device backups for this app container.
    fn os_backup_eligible(&self) -> bool;
}
