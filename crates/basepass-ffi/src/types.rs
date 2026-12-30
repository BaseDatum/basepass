// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI data transfer records for autofill lookup, credential reveal, TOTP, and passkeys.
//!
//! Secret-bearing records ([`FfiCredentialSecret`], [`FfiTotpCode`]) implement custom redacted
//! [`fmt::Debug`] formatting that always substitutes [`basepass_crypto::secret::REDACTED`] for
//! passwords and OTP codes.

// UniFFI 0.31 `#[derive(uniffi::Record)]` expands to sibling `unsafe impl FfiConverter` items;
// this module contains zero handwritten `unsafe` code.
#![allow(unsafe_code)]

use std::fmt;

use basepass_crypto::secret::{REDACTED, redacted_opt};

/// Non-secret autofill candidate returned by [`crate::FfiVaultHandle::lookup_for_uri`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCredentialMatch {
    /// Hyphenated UUIDv7 string identifying the vault item.
    pub item_id: String,
    /// Hyphenated UUIDv7 string identifying the owning vault.
    pub vault_id: String,
    /// Human-readable item title.
    pub title: String,
    /// Optional non-secret username or account label.
    pub username: Option<String>,
    /// Optional normalized registrable domain (eTLD+1).
    pub primary_domain: Option<String>,
    /// Whether this item has a configured TOTP generator.
    pub has_totp: bool,
    /// Whether this item carries one or more stored WebAuthn passkeys.
    pub has_passkey: bool,
}

/// Revealed autofill credential payload returned by [`crate::FfiVaultHandle::reveal_credential`].
///
/// `Debug` output strictly redacts `password` and `totp_code`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCredentialSecret {
    /// Hyphenated UUIDv7 string identifying the vault item.
    pub item_id: String,
    /// Optional non-secret username or API key identifier.
    pub username: Option<String>,
    /// Revealed password or primary API secret for immediate autofill injection.
    pub password: Option<String>,
    /// Current TOTP code if configured on this item.
    pub totp_code: Option<String>,
    /// Remaining validity seconds for `totp_code` in the current period.
    pub totp_remaining_secs: Option<u32>,
}

impl fmt::Debug for FfiCredentialSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiCredentialSecret")
            .field("item_id", &self.item_id)
            .field("username", &self.username)
            .field("password", &redacted_opt(&self.password))
            .field("totp_code", &redacted_opt(&self.totp_code))
            .field("totp_remaining_secs", &self.totp_remaining_secs)
            .finish()
    }
}

/// Generated TOTP code returned by [`crate::FfiVaultHandle::generate_totp`].
///
/// `Debug` output strictly redacts `code`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiTotpCode {
    /// Formatted TOTP code (e.g., 6-digit RFC 6238 code or 5-char Steam Guard code).
    pub code: String,
    /// Seconds remaining until the next time step (`1..=period_secs`).
    pub remaining_secs: u32,
    /// Configured TOTP time-step duration in seconds (typically 30).
    pub period_secs: u32,
}

impl fmt::Debug for FfiTotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiTotpCode")
            .field("code", &REDACTED)
            .field("remaining_secs", &self.remaining_secs)
            .field("period_secs", &self.period_secs)
            .finish()
    }
}

/// WebAuthn credential creation request passed to [`crate::FfiVaultHandle::passkey_make_credential`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyCreateRequest {
    /// Full requesting origin URL (e.g., `"https://login.example.com"`).
    pub origin: String,
    /// Relying Party ID (validated against `origin` and the Public Suffix List).
    pub rp_id: String,
    /// Optional human-readable Relying Party display name.
    pub rp_name: Option<String>,
    /// Opaque RP user handle (`1..=64` bytes).
    pub user_id: Vec<u8>,
    /// Human-readable account identifier (`user.name`).
    pub user_name: String,
    /// Human-friendly display name (`user.displayName`).
    pub user_display_name: String,
    /// Raw WebAuthn challenge bytes supplied by the Relying Party.
    pub challenge: Vec<u8>,
    /// Preferred COSE algorithm IDs in RP preference order (e.g., `-49` ML-DSA-65, `-7` ES256, `-8` EdDSA).
    pub pub_key_cred_params: Vec<i32>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
}

/// WebAuthn credential creation response returned by [`crate::FfiVaultHandle::passkey_make_credential`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyCreateResponse {
    /// Newly created credential identifier bytes.
    pub credential_id: Vec<u8>,
    /// CBOR-encoded WebAuthn attestation object (`"none"` format with `authData`).
    pub attestation_object: Vec<u8>,
    /// Canonical UTF-8 JSON bytes of `CollectedClientData` hashed during registration.
    pub client_data_json: Vec<u8>,
    /// IANA COSE algorithm identifier selected for the generated key pair.
    pub algorithm: i32,
}

/// WebAuthn assertion request passed to [`crate::FfiVaultHandle::passkey_get_assertion`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyAssertionRequest {
    /// Full requesting origin URL (e.g., `"https://login.example.com"`).
    pub origin: String,
    /// Relying Party ID (validated against `origin` and the Public Suffix List).
    pub rp_id: String,
    /// Raw WebAuthn challenge bytes supplied by the Relying Party.
    pub challenge: Vec<u8>,
    /// Optional allow-list of acceptable credential IDs (empty means discoverable lookup).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
}

/// WebAuthn credential creation request when the OS/browser already hashed `clientDataJSON`
/// into a 32-byte SHA-256 `client_data_hash` (Apple AutoFill, Android CredMan privileged browsers).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyCreateWithHashRequest {
    /// Full requesting origin URL (e.g., `"https://login.example.com"` or `"android:apk-key-hash:..."`).
    pub origin: String,
    /// Relying Party ID (validated against `origin` and the Public Suffix List).
    pub rp_id: String,
    /// Optional human-readable Relying Party display name.
    pub rp_name: Option<String>,
    /// Opaque RP user handle (`1..=64` bytes).
    pub user_id: Vec<u8>,
    /// Human-readable account identifier (`user.name`).
    pub user_name: String,
    /// Human-friendly display name (`user.displayName`).
    pub user_display_name: String,
    /// Exact 32-byte SHA-256 digest of the caller's `clientDataJSON`.
    pub client_data_hash: Vec<u8>,
    /// Preferred COSE algorithm IDs in RP preference order (e.g., `-49` ML-DSA-65, `-7` ES256, `-8` EdDSA).
    pub pub_key_cred_params: Vec<i32>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
}

/// WebAuthn assertion request when the OS/browser already hashed `clientDataJSON`
/// into a 32-byte SHA-256 `client_data_hash` (Apple AutoFill, Android CredMan privileged browsers).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyAssertionWithHashRequest {
    /// Full requesting origin URL (e.g., `"https://login.example.com"` or `"android:apk-key-hash:..."`).
    pub origin: String,
    /// Relying Party ID (validated against `origin` and the Public Suffix List).
    pub rp_id: String,
    /// Exact 32-byte SHA-256 digest of the caller's `clientDataJSON`.
    pub client_data_hash: Vec<u8>,
    /// Optional allow-list of acceptable credential IDs (empty means discoverable lookup).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
}

/// WebAuthn assertion response returned by [`crate::FfiVaultHandle::passkey_get_assertion`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyAssertionResponse {
    /// Credential identifier that signed this assertion.
    pub credential_id: Vec<u8>,
    /// Raw CTAP2 `authenticatorData` bytes signed over.
    pub authenticator_data: Vec<u8>,
    /// Canonical UTF-8 JSON bytes of `CollectedClientData` hashed into the signature.
    pub client_data_json: Vec<u8>,
    /// Cryptographic assertion signature over `authenticator_data || SHA-256(client_data_json)`.
    pub signature: Vec<u8>,
    /// Optional user handle (`user.id`) stored on the asserted discoverable credential.
    pub user_handle: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_secret_debug_redacts_password_and_totp() {
        let secret = FfiCredentialSecret {
            item_id: "01940000-0000-7000-8000-000000000001".to_owned(),
            username: Some("alice@example.com".to_owned()),
            password: Some("super-secret-password-99!".to_owned()),
            totp_code: Some("654321".to_owned()),
            totp_remaining_secs: Some(17),
        };
        let rendered = format!("{secret:?}");
        assert!(rendered.contains(REDACTED));
        assert!(!rendered.contains("super-secret-password-99!"));
        assert!(!rendered.contains("654321"));
        assert!(rendered.contains("alice@example.com"));
    }

    #[test]
    fn totp_code_debug_redacts_code() {
        let totp = FfiTotpCode {
            code: "987654".to_owned(),
            remaining_secs: 12,
            period_secs: 30,
        };
        let rendered = format!("{totp:?}");
        assert!(rendered.contains(REDACTED));
        assert!(!rendered.contains("987654"));
        assert!(rendered.contains("remaining_secs: 12"));
        assert!(rendered.contains("period_secs: 30"));
    }
}
