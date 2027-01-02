// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UniFFI data transfer records for autofill lookup, credential reveal, TOTP, and passkeys.
//!
//! Secret-bearing records ([`FfiCredentialSecret`], [`FfiTotpCode`]) implement custom redacted
//! [`fmt::Debug`] formatting that always substitutes [`arxiph_crypto::secret::REDACTED`] for
//! passwords and OTP codes.

// UniFFI 0.31 `#[derive(uniffi::Record)]` expands to sibling `unsafe impl FfiConverter` items;
// this module contains zero handwritten `unsafe` code.
#![allow(unsafe_code)]

use std::fmt;

use arxiph_crypto::secret::{REDACTED, redacted_opt};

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
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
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
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
}

/// WebAuthn credential creation request when the OS/browser already hashed `clientDataJSON`
/// into a 32-byte SHA-256 `client_data_hash` (Apple AutoFill, Android CredMan privileged browsers).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyCreateWithHashRequest {
    /// Full requesting web origin URL (e.g., `"https://login.example.com"`).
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
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
}

/// WebAuthn assertion request when the OS/browser already hashed `clientDataJSON`
/// into a 32-byte SHA-256 `client_data_hash` (Apple AutoFill, Android CredMan privileged browsers).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyAssertionWithHashRequest {
    /// Full requesting web origin URL (e.g., `"https://login.example.com"`).
    pub origin: String,
    /// Relying Party ID (validated against `origin` and the Public Suffix List).
    pub rp_id: String,
    /// Exact 32-byte SHA-256 digest of the caller's `clientDataJSON`.
    pub client_data_hash: Vec<u8>,
    /// Optional allow-list of acceptable credential IDs (empty means discoverable lookup).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
}

/// Digital Asset Links proof binding a native Android app (`package_name` + signing certificate
/// SHA-256 digest) to `https://<rp_id>/.well-known/assetlinks.json`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAndroidAssetLinkProof {
    /// Calling Android application package name (e.g., `"com.example.app"`).
    pub package_name: String,
    /// Exact 32-byte SHA-256 digest of the calling APK's signing certificate.
    pub signing_cert_sha256: Vec<u8>,
    /// Raw JSON document fetched directly over HTTPS from `https://<rp_id>/.well-known/assetlinks.json`.
    pub asset_links_json: String,
}

/// WebAuthn credential creation request for a native Android app authorized via Digital Asset Links.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyCreateAndroidNativeRequest {
    /// Relying Party ID (validated against PSL and [`Self::asset_link_proof`]).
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
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
    /// Digital Asset Links proof authorizing the calling Android app for `rp_id`.
    pub asset_link_proof: FfiAndroidAssetLinkProof,
}

/// WebAuthn assertion request for a native Android app authorized via Digital Asset Links.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPasskeyAssertionAndroidNativeRequest {
    /// Relying Party ID (validated against PSL and [`Self::asset_link_proof`]).
    pub rp_id: String,
    /// Raw WebAuthn challenge bytes supplied by the Relying Party.
    pub challenge: Vec<u8>,
    /// Optional allow-list of acceptable credential IDs (empty means discoverable lookup).
    pub allow_credential_ids: Vec<Vec<u8>>,
    /// Whether the Relying Party requires user verification (`UV = 1`).
    pub user_verification_required: bool,
    /// Whether the host performed fresh biometric or master-password user verification for this
    /// ceremony (`true` sets `UV = 1`; `false` restricts to `UP = 1, UV = 0` and fails closed if
    /// `user_verification_required` is `true`).
    pub user_verified: bool,
    /// Digital Asset Links proof authorizing the calling Android app for `rp_id`.
    pub asset_link_proof: FfiAndroidAssetLinkProof,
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

/// Non-secret vault item list/search summary (Seam §4.7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiItemSummary {
    /// Hyphenated UUIDv7 string identifying the vault item.
    pub item_id: String,
    /// Hyphenated UUIDv7 string identifying the owning vault.
    pub vault_id: String,
    /// Canonical snake_case item type (`"login"`, `"secure_note"`, `"card"`, `"identity"`,
    /// `"ssh_key"`, `"api_credential"`, `"passkey"`).
    pub item_type: String,
    /// Human-readable item title.
    pub title: String,
    /// Optional non-secret display subtitle (e.g., username, card last-4).
    pub subtitle: Option<String>,
    /// Optional normalized registrable domain (eTLD+1).
    pub primary_domain: Option<String>,
    /// Whether this item is starred as a favorite.
    pub favorite: bool,
    /// Whether this item carries a configured TOTP generator.
    pub has_totp: bool,
    /// Whether this item carries one or more stored WebAuthn passkeys.
    pub has_passkey: bool,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at_ms: u64,
    /// Soft-deletion timestamp in Unix milliseconds (`None` if active).
    pub deleted_at_ms: Option<u64>,
}

/// Full editable item draft for mobile create/read/update flows (Seam §4.7).
///
/// `Debug` output strictly redacts `password`, `totp_uri`, and `notes`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiItemDraft {
    /// Existing item UUIDv7 when editing, or `None` when creating a new item.
    pub item_id: Option<String>,
    /// Canonical item type (`"login"` or `"secure_note"`, etc.).
    pub item_type: String,
    /// Human-readable item title.
    pub title: String,
    /// Optional non-secret username or account identifier.
    pub username: Option<String>,
    /// Optional concealed password or primary secret.
    pub password: Option<String>,
    /// Associated website or app URIs.
    pub urls: Vec<String>,
    /// Optional `otpauth://` TOTP URI (or raw Base32 seed on write).
    pub totp_uri: Option<String>,
    /// Optional concealed notes or secure-note body.
    pub notes: Option<String>,
    /// Associated tag names.
    pub tags: Vec<String>,
    /// Whether this item is marked as a favorite.
    pub favorite: bool,
}

impl fmt::Debug for FfiItemDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiItemDraft")
            .field("item_id", &self.item_id)
            .field("item_type", &self.item_type)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &redacted_opt(&self.password))
            .field("urls_len", &self.urls.len())
            .field("totp_uri", &redacted_opt(&self.totp_uri))
            .field("notes", &redacted_opt(&self.notes))
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .finish()
    }
}

/// What [`crate::FfiVaultHandle::save_login`] did with a login captured by the platform's
/// save-password prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSaveLoginAction {
    /// No login for this site and username existed; a new login item was created.
    Created,
    /// An existing login for this site and username got the new password (the previous one
    /// moved into its password history).
    Updated,
    /// An existing login for this site and username already stored this exact password.
    Unchanged,
    /// The vault was locked; the login was encrypted under the vault's post-quantum public key
    /// and queued durably for background ingestion after the next unlock.
    Queued,
}

/// Non-secret result of [`crate::FfiVaultHandle::save_login`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSaveLoginResult {
    /// Hyphenated UUIDv7 string of the created or updated login item.
    pub item_id: String,
    /// Whether the login was created, updated, or already current.
    pub action: FfiSaveLoginAction,
    /// Human-readable item title.
    pub title: String,
    /// Stored username (`None` when the form had no username).
    pub username: Option<String>,
    /// Normalized registrable domain (eTLD+1) of the saved URI, when it has one.
    pub primary_domain: Option<String>,
}

/// Point-in-time sync observability snapshot for mobile UI badges (Seam §4.7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncStatus {
    /// Count of currently connected / synced peers.
    pub connected_peers: u32,
    /// `true` when any unresolved sync condition prevents normal progress.
    pub is_stuck: bool,
    /// `true` when not stuck and all live eager blobs are present locally.
    pub fully_synced: bool,
    /// Number of parked changes awaiting replay or consensus.
    pub parked_changes: u64,
    /// Number of active unresolved sync conditions.
    pub active_conditions: u32,
}

/// Summary returned by bounded background catch-up (`sync_for_at_most_ms`, Seam §4.7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncWindowReport {
    /// `true` iff every configured sync target converged within the wake budget.
    pub completed: bool,
    /// `true` iff execution stopped cleanly because the time budget elapsed.
    pub budget_exhausted: bool,
    /// `true` iff this wake resumed from a persisted local catch-up checkpoint.
    pub resumed: bool,
    /// Total records sent to peers during this wake window.
    pub records_sent: u64,
    /// Total records received and applied during this wake window.
    pub records_received: u64,
    /// Wall-clock milliseconds spent in this wake pass.
    pub elapsed_ms: u64,
    /// Optional non-fatal error from an unreachable peer or virtual device.
    pub last_error: Option<String>,
}

/// Push wake-up registration configuration for APNs, FCM, UnifiedPush, or Off (Seam §4.7).
///
/// `Debug` output strictly redacts `token`.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiWakeConfig {
    /// Push channel selector: `"apns"`, `"fcm"`, `"unified_push"`, or `"off"`.
    pub channel: String,
    /// Hex-encoded APNs device token, FCM registration token, or `<p256dh_hex>:<auth_hex>`.
    pub token: String,
    /// Apple bundle ID, Android package name, or UnifiedPush HTTPS endpoint URL.
    pub bundle_or_package: String,
    /// `true` for Apple APNs sandbox (`development`), `false` for APNs production.
    pub apns_sandbox: bool,
}

impl fmt::Debug for FfiWakeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiWakeConfig")
            .field("channel", &self.channel)
            .field("token", &REDACTED)
            .field("bundle_or_package", &self.bundle_or_package)
            .field("apns_sandbox", &self.apns_sandbox)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_draft_and_wake_config_debug_redact_secrets() {
        let draft = FfiItemDraft {
            item_id: None,
            item_type: "login".to_owned(),
            title: "Example".to_owned(),
            username: Some("alice@example.com".to_owned()),
            password: Some("ultra-secret-pass-42".to_owned()),
            urls: vec!["https://example.com".to_owned()],
            totp_uri: Some("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP".to_owned()),
            notes: Some("private recovery note".to_owned()),
            tags: vec!["work".to_owned()],
            favorite: true,
        };
        let rendered_draft = format!("{draft:?}");
        assert!(rendered_draft.contains(REDACTED));
        assert!(!rendered_draft.contains("ultra-secret-pass-42"));
        assert!(!rendered_draft.contains("JBSWY3DPEHPK3PXP"));
        assert!(!rendered_draft.contains("private recovery note"));

        let wake = FfiWakeConfig {
            channel: "fcm".to_owned(),
            token: "secret-fcm-device-token-999".to_owned(),
            bundle_or_package: "com.basedatum.arxiph".to_owned(),
            apns_sandbox: false,
        };
        let rendered_wake = format!("{wake:?}");
        assert!(rendered_wake.contains(REDACTED));
        assert!(!rendered_wake.contains("secret-fcm-device-token-999"));
    }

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
