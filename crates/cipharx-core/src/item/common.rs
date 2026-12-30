// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Shared item metadata, folders, login URIs, attachments, custom fields, and history types.

use std::fmt;

use cipharx_crypto::ItemType;
use cipharx_crypto::secret::{REDACTED, SecretString, serde_helpers as secret_serde};
use serde::{Deserialize, Serialize};

use crate::ids::{AttachmentId, FolderId, ItemId, VaultId};
use crate::uri::{MatchMode, UriError, matches as uri_matches};

/// A URI associated with a login, API credential, or passkey item.
///
/// Stored as non-secret metadata so autofill matching can run without decrypting item
/// passwords or private keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LoginUri {
    /// Target URL, domain, mobile app URI (`androidapp://...`), or regex pattern.
    pub uri: String,
    /// Optional per-URI match mode override; `None` inherits the user/vault default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_mode: Option<MatchMode>,
}

impl LoginUri {
    /// Create a new [`LoginUri`].
    #[must_use]
    pub fn new(uri: impl Into<String>, match_mode: Option<MatchMode>) -> Self {
        Self {
            uri: uri.into(),
            match_mode,
        }
    }

    /// Return this URI's effective [`MatchMode`], falling back to `default_mode`.
    #[must_use]
    pub const fn effective_mode(&self, default_mode: MatchMode) -> MatchMode {
        match self.match_mode {
            Some(mode) => mode,
            None => default_mode,
        }
    }

    /// Test whether this stored URI matches `target_uri` using its effective match mode.
    pub fn matches(&self, target_uri: &str, default_mode: MatchMode) -> Result<bool, UriError> {
        uri_matches(&self.uri, target_uri, self.effective_mode(default_mode))
    }
}

/// Historical password entry preserved when a login password is rotated or imported
/// (e.g. from Bitwarden `passwordHistory`).
#[derive(Clone, Deserialize)]
pub struct PasswordHistoryEntry {
    /// Previous password value (zeroized on drop, redacted in `Debug`).
    #[serde(deserialize_with = "secret_serde::secret_string::deserialize")]
    pub password: SecretString,
    /// Unix timestamp in milliseconds when this password was last used.
    pub last_used_at_ms: u64,
}

impl PasswordHistoryEntry {
    /// Construct a new password history entry.
    #[must_use]
    pub fn new(password: impl Into<SecretString>, last_used_at_ms: u64) -> Self {
        Self {
            password: password.into(),
            last_used_at_ms,
        }
    }
}

impl fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &REDACTED)
            .field("last_used_at_ms", &self.last_used_at_ms)
            .finish()
    }
}

/// Built-in field target referenced by a [`CustomFieldValue::Linked`] custom field.
///
/// Maps 1:1 onto Bitwarden's `LinkedIdType` codes (`100..=101`, `300..=305`, `400..=418`)
/// so Bitwarden imports roundtrip losslessly, plus [`Self::Other`] for forward compatibility.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkedFieldTarget {
    LoginUsername,
    LoginPassword,
    CardCardholderName,
    CardExpMonth,
    CardExpYear,
    CardSecurityCode,
    CardBrand,
    CardNumber,
    IdentityTitle,
    IdentityMiddleName,
    IdentityAddress1,
    IdentityAddress2,
    IdentityAddress3,
    IdentityCity,
    IdentityState,
    IdentityPostalCode,
    IdentityCountry,
    IdentityCompany,
    IdentityEmail,
    IdentityPhone,
    IdentitySsn,
    IdentityUsername,
    IdentityPassportNumber,
    IdentityLicenseNumber,
    IdentityFirstName,
    IdentityLastName,
    IdentityFullName,
    /// Custom or future linked-field target identifier.
    Other(String),
}

impl LinkedFieldTarget {
    /// Convert a Bitwarden `linkedId` integer into a [`LinkedFieldTarget`].
    #[must_use]
    pub fn from_bitwarden_linked_id(id: u32) -> Option<Self> {
        match id {
            100 => Some(Self::LoginUsername),
            101 => Some(Self::LoginPassword),
            300 => Some(Self::CardCardholderName),
            301 => Some(Self::CardExpMonth),
            302 => Some(Self::CardExpYear),
            303 => Some(Self::CardSecurityCode),
            304 => Some(Self::CardBrand),
            305 => Some(Self::CardNumber),
            400 => Some(Self::IdentityTitle),
            401 => Some(Self::IdentityMiddleName),
            402 => Some(Self::IdentityAddress1),
            403 => Some(Self::IdentityAddress2),
            404 => Some(Self::IdentityAddress3),
            405 => Some(Self::IdentityCity),
            406 => Some(Self::IdentityState),
            407 => Some(Self::IdentityPostalCode),
            408 => Some(Self::IdentityCountry),
            409 => Some(Self::IdentityCompany),
            410 => Some(Self::IdentityEmail),
            411 => Some(Self::IdentityPhone),
            412 => Some(Self::IdentitySsn),
            413 => Some(Self::IdentityUsername),
            414 => Some(Self::IdentityPassportNumber),
            415 => Some(Self::IdentityLicenseNumber),
            416 => Some(Self::IdentityFirstName),
            417 => Some(Self::IdentityLastName),
            418 => Some(Self::IdentityFullName),
            _ => None,
        }
    }

    /// Convert this [`LinkedFieldTarget`] back to its Bitwarden `linkedId` code, if standard.
    #[must_use]
    pub const fn to_bitwarden_linked_id(&self) -> Option<u32> {
        match self {
            Self::LoginUsername => Some(100),
            Self::LoginPassword => Some(101),
            Self::CardCardholderName => Some(300),
            Self::CardExpMonth => Some(301),
            Self::CardExpYear => Some(302),
            Self::CardSecurityCode => Some(303),
            Self::CardBrand => Some(304),
            Self::CardNumber => Some(305),
            Self::IdentityTitle => Some(400),
            Self::IdentityMiddleName => Some(401),
            Self::IdentityAddress1 => Some(402),
            Self::IdentityAddress2 => Some(403),
            Self::IdentityAddress3 => Some(404),
            Self::IdentityCity => Some(405),
            Self::IdentityState => Some(406),
            Self::IdentityPostalCode => Some(407),
            Self::IdentityCountry => Some(408),
            Self::IdentityCompany => Some(409),
            Self::IdentityEmail => Some(410),
            Self::IdentityPhone => Some(411),
            Self::IdentitySsn => Some(412),
            Self::IdentityUsername => Some(413),
            Self::IdentityPassportNumber => Some(414),
            Self::IdentityLicenseNumber => Some(415),
            Self::IdentityFirstName => Some(416),
            Self::IdentityLastName => Some(417),
            Self::IdentityFullName => Some(418),
            Self::Other(_) => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum CustomFieldValueDe {
    Text(String),
    Hidden(String),
    Boolean(bool),
    Linked(LinkedFieldTarget),
}

impl From<CustomFieldValueDe> for CustomFieldValue {
    fn from(value: CustomFieldValueDe) -> Self {
        match value {
            CustomFieldValueDe::Text(s) => Self::Text(s),
            CustomFieldValueDe::Hidden(s) => Self::Hidden(SecretString::from(s)),
            CustomFieldValueDe::Boolean(b) => Self::Boolean(b),
            CustomFieldValueDe::Linked(t) => Self::Linked(t),
        }
    }
}

/// Typed value of a user-defined [`CustomField`].
#[derive(Clone, Deserialize)]
#[serde(from = "CustomFieldValueDe")]
pub enum CustomFieldValue {
    /// Non-concealed text value.
    Text(String),
    /// Concealed secret text value (zeroized on drop, redacted in `Debug`).
    Hidden(SecretString),
    /// Boolean flag value.
    Boolean(bool),
    /// Autofill link targeting a built-in field on the same item.
    Linked(LinkedFieldTarget),
}

impl fmt::Debug for CustomFieldValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(v) => f.debug_tuple("Text").field(v).finish(),
            Self::Hidden(_) => f.debug_tuple("Hidden").field(&REDACTED).finish(),
            Self::Boolean(v) => f.debug_tuple("Boolean").field(v).finish(),
            Self::Linked(t) => f.debug_tuple("Linked").field(t).finish(),
        }
    }
}

/// A named custom field attached to any vault item (Bitwarden / 1Password compatible).
#[derive(Debug, Clone, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: CustomFieldValue,
}

impl CustomField {
    /// Create a plain-text custom field.
    #[must_use]
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: CustomFieldValue::Text(value.into()),
        }
    }

    /// Create a concealed secret custom field.
    #[must_use]
    pub fn hidden(name: impl Into<String>, value: impl Into<SecretString>) -> Self {
        Self {
            name: name.into(),
            value: CustomFieldValue::Hidden(value.into()),
        }
    }

    /// Create a boolean custom field.
    #[must_use]
    pub fn boolean(name: impl Into<String>, value: bool) -> Self {
        Self {
            name: name.into(),
            value: CustomFieldValue::Boolean(value),
        }
    }

    /// Create a linked custom field pointing to a built-in item field.
    #[must_use]
    pub fn linked(name: impl Into<String>, target: LinkedFieldTarget) -> Self {
        Self {
            name: name.into(),
            value: CustomFieldValue::Linked(target),
        }
    }
}

/// Non-secret metadata describing an encrypted file attachment belonging to a vault item.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// Stable UUIDv7 attachment identifier (also used to derive the per-attachment key).
    pub id: AttachmentId,
    /// Original file name displayed to the user.
    pub file_name: String,
    /// Optional MIME content type (e.g. `application/pdf`, `image/png`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Unencrypted file size in bytes.
    pub size_bytes: u64,
    /// Opaque reference to the encrypted blob / key wrapper (e.g. Private Base `BlobRef`).
    pub key_ref: String,
}

/// Non-secret vault folder definition for organizing items.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub vault_id: VaultId,
    pub name: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Non-secret indexed metadata header for a vault item.
///
/// Safe to store in indexed SQLite metadata columns and display in list views or autofill
/// pickers without unwrapping the per-item [`cipharx_crypto::ItemKey`]. Never holds
/// passwords, CVVs, private keys, TOTP seeds, or encrypted notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemMetadata {
    pub id: ItemId,
    pub vault_id: VaultId,
    pub item_type: ItemType,
    pub title: String,
    /// Optional non-secret display subtitle (e.g., username, card last-4, SSH fingerprint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<FolderId>,
    #[serde(default)]
    pub favorite: bool,
    /// Whether viewing or autofilling secrets requires master-password / biometric re-prompt.
    #[serde(default)]
    pub reprompt: bool,
    /// Non-secret indicator that this login item has a TOTP authenticator configured.
    #[serde(default)]
    pub has_totp: bool,
    /// Non-secret indicator that this item is or holds one or more WebAuthn passkeys.
    #[serde(default)]
    pub has_passkey: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Normalized registrable domain (eTLD+1) derived from the primary URI for fast lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_domain: Option<String>,
    /// Associated URIs indexed for autofill matching.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<LoginUri>,
    /// Metadata for encrypted file attachments owned by this item.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentMeta>,
    /// Creation timestamp (Unix milliseconds, caller-supplied).
    pub created_at_ms: u64,
    /// Last modification timestamp (Unix milliseconds, caller-supplied).
    pub updated_at_ms: u64,
    /// Soft-deletion timestamp in Trash (`None` if active; Unix milliseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at_ms: Option<u64>,
    /// Monotonic payload revision bound into the AEAD AAD (`vault_id || item_id || item_type || rev`).
    #[serde(default)]
    pub rev: u64,
    /// Vault key version bound into the key-wrap AAD (`vault_id || item_id || key_ver`).
    #[serde(default)]
    pub key_version: u32,
}

impl ItemMetadata {
    /// Construct a new active [`ItemMetadata`] record with explicit timestamps.
    #[must_use]
    pub fn new(
        id: ItemId,
        vault_id: VaultId,
        item_type: ItemType,
        title: impl Into<String>,
        created_at_ms: u64,
    ) -> Self {
        Self {
            id,
            vault_id,
            item_type,
            title: title.into(),
            subtitle: None,
            folder_id: None,
            favorite: false,
            reprompt: false,
            has_totp: false,
            has_passkey: false,
            tags: Vec::new(),
            primary_domain: None,
            uris: Vec::new(),
            attachments: Vec::new(),
            created_at_ms,
            updated_at_ms: created_at_ms,
            deleted_at_ms: None,
            rev: 1,
            key_version: 1,
        }
    }

    /// Return `true` if this item is currently in Trash (soft-deleted).
    #[must_use]
    pub const fn is_deleted(&self) -> bool {
        self.deleted_at_ms.is_some()
    }

    /// Return `true` if any indexed URI on this item matches `target_uri`.
    ///
    /// Invalid regex patterns fail closed (`false`) so one malformed URI never breaks
    /// vault-wide autofill matching.
    #[must_use]
    pub fn matches_uri(&self, target_uri: &str, default_mode: MatchMode) -> bool {
        self.uris
            .iter()
            .any(|uri| uri.matches(target_uri, default_mode).unwrap_or(false))
    }
}
