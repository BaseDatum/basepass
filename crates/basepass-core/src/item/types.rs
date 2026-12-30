// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Typed item payload schemas corresponding 1:1 with [`basepass_crypto::ItemType`].
//!
//! Every secret field is held in a `secrecy` wrapper (`SecretString` / `SecretBox`) with
//! redacted [`fmt::Debug`] formatting. None of these structs implement [`serde::Serialize`]
//! directly — use [`super::ItemPayload::as_sealable`] or [`super::ItemPayload::to_sealable_json`]
//! immediately before AEAD sealing.

use std::fmt;

use basepass_crypto::ItemType;
use basepass_crypto::secret::{
    ExposeSecret, REDACTED, SecretString, redacted_opt, serde_helpers as secret_serde,
};
use serde::{Deserialize, Serialize};

use crate::passkey::StoredPasskey;
use crate::totp::TotpSecret;

use super::common::{LoginUri, PasswordHistoryEntry};

/// Website or application login credentials (Bitwarden + 1Password compatible).
#[derive(Clone, Default, Deserialize)]
pub struct LoginItem {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
    #[serde(default)]
    pub totp: Option<TotpSecret>,
    #[serde(default)]
    pub passkeys: Vec<StoredPasskey>,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
}

impl fmt::Debug for LoginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginItem")
            .field("username", &self.username)
            .field("password", &redacted_opt(&self.password))
            .field("uris", &self.uris)
            .field("totp", &self.totp)
            .field("passkeys", &self.passkeys)
            .field("password_history", &self.password_history)
            .finish()
    }
}

/// Text formatting mode for a [`SecureNoteItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteFormat {
    PlainText,
    #[default]
    Markdown,
}

/// Encrypted free-form secure note.
#[derive(Clone, Default, Deserialize)]
pub struct SecureNoteItem {
    #[serde(default, deserialize_with = "secret_serde::secret_string::deserialize")]
    pub body: SecretString,
    #[serde(default)]
    pub format: NoteFormat,
}

impl fmt::Debug for SecureNoteItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureNoteItem")
            .field("body", &REDACTED)
            .field("format", &self.format)
            .finish()
    }
}

/// Payment card credentials (Bitwarden + 1Password compatible).
#[derive(Clone, Default, Deserialize)]
pub struct CardItem {
    #[serde(default)]
    pub cardholder_name: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    /// Primary Account Number (PAN), concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub number: Option<SecretString>,
    /// Optional cached last-4 digits for non-secret subtitle display.
    #[serde(default)]
    pub last_four: Option<String>,
    /// Expiration month (`1..=12`).
    #[serde(default)]
    pub exp_month: Option<u8>,
    /// Four-digit expiration year (e.g. `2029`).
    #[serde(default)]
    pub exp_year: Option<u16>,
    /// Card verification value (CVV/CVC/CID), concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub security_code: Option<SecretString>,
    /// Optional card PIN, concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub pin: Option<SecretString>,
    #[serde(default)]
    pub billing_address: Option<String>,
}

impl CardItem {
    /// Return the non-secret last-4 digits, either from [`Self::last_four`] or derived
    /// from the ASCII digits of [`Self::number`].
    #[must_use]
    pub fn display_last_four(&self) -> Option<String> {
        if let Some(last_four) = &self.last_four
            && !last_four.is_empty()
        {
            return Some(last_four.clone());
        }
        let pan = self.number.as_ref()?.expose_secret();
        let mut rev_digits = ['\0'; 4];
        let mut count = 0usize;
        for ch in pan.chars().rev().filter(char::is_ascii_digit).take(4) {
            rev_digits[count] = ch;
            count += 1;
        }
        if count == 4 {
            Some(rev_digits.into_iter().rev().collect())
        } else {
            None
        }
    }

    /// Check that `exp_month`, if present, falls within `1..=12`.
    #[must_use]
    pub const fn has_valid_exp_month(&self) -> bool {
        matches!(self.exp_month, None | Some(1..=12))
    }
}

impl fmt::Debug for CardItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardItem")
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &redacted_opt(&self.number))
            .field("last_four", &self.last_four)
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("security_code", &redacted_opt(&self.security_code))
            .field("pin", &redacted_opt(&self.pin))
            .field("billing_address", &self.billing_address)
            .finish()
    }
}

/// Personal identity record (full Bitwarden `Identity` schema coverage).
#[derive(Clone, Default, Deserialize)]
pub struct IdentityItem {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub address1: Option<String>,
    #[serde(default)]
    pub address2: Option<String>,
    #[serde(default)]
    pub address3: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    /// Social Security Number or national ID, concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub ssn: Option<SecretString>,
    /// Passport number, concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub passport_number: Option<SecretString>,
    /// Driver's license number, concealed and zeroized on drop.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub license_number: Option<SecretString>,
    /// Optional birth date in ISO-8601 `YYYY-MM-DD` format.
    #[serde(default)]
    pub birth_date: Option<String>,
}

impl IdentityItem {
    /// Construct a non-secret display full name from populated name parts, if any.
    #[must_use]
    pub fn full_name(&self) -> Option<String> {
        let parts: Vec<&str> = [
            self.first_name.as_deref(),
            self.middle_name.as_deref(),
            self.last_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .collect();

        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

impl fmt::Debug for IdentityItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityItem")
            .field("title", &self.title)
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field("company", &self.company)
            .field("username", &self.username)
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("address1", &self.address1)
            .field("address2", &self.address2)
            .field("address3", &self.address3)
            .field("city", &self.city)
            .field("state", &self.state)
            .field("postal_code", &self.postal_code)
            .field("country", &self.country)
            .field("ssn", &redacted_opt(&self.ssn))
            .field("passport_number", &redacted_opt(&self.passport_number))
            .field("license_number", &redacted_opt(&self.license_number))
            .field("birth_date", &self.birth_date)
            .finish()
    }
}

/// SSH key algorithm family.
///
/// External SSH servers mandate classical key types today; [`Self::Other`] provides
/// forward-compatibility for future post-quantum OpenSSH key types (e.g., ML-DSA).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyType {
    Ed25519,
    Rsa,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    SkEd25519,
    SkEcdsaP256,
    Other(String),
}

/// SSH keypair stored in a BasePass vault (Bitwarden / 1Password compatible).
#[derive(Clone, Default, Deserialize)]
pub struct SshKeyItem {
    /// OpenSSH or PKCS#8 PEM private key material, concealed and zeroized on drop.
    #[serde(deserialize_with = "secret_serde::secret_string::deserialize")]
    pub private_key: SecretString,
    /// OpenSSH public key line (e.g. `ssh-ed25519 AAAA... comment`).
    pub public_key: String,
    /// Public key fingerprint (e.g. `SHA256:...`).
    pub fingerprint: String,
    #[serde(default)]
    pub key_type: Option<SshKeyType>,
    /// Optional passphrase if `private_key` is encrypted PEM.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub passphrase: Option<SecretString>,
    #[serde(default)]
    pub comment: Option<String>,
}

impl fmt::Debug for SshKeyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKeyItem")
            .field("private_key", &REDACTED)
            .field("public_key", &self.public_key)
            .field("fingerprint", &self.fingerprint)
            .field("key_type", &self.key_type)
            .field("passphrase", &redacted_opt(&self.passphrase))
            .field("comment", &self.comment)
            .finish()
    }
}

/// Developer API key, OAuth client credential, or service token.
#[derive(Clone, Default, Deserialize)]
pub struct ApiCredentialItem {
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Non-secret identifier (e.g., AWS Access Key ID, OAuth Client ID, or key prefix).
    #[serde(default)]
    pub key_id: Option<String>,
    /// Primary API secret / bearer token / client secret, concealed and zeroized on drop.
    #[serde(deserialize_with = "secret_serde::secret_string::deserialize")]
    pub secret: SecretString,
    /// Optional secondary secret (e.g., webhook signing secret or refresh token).
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub secondary_secret: Option<SecretString>,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional expiration timestamp (Unix milliseconds).
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
}

impl fmt::Debug for ApiCredentialItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiCredentialItem")
            .field("service", &self.service)
            .field("endpoint", &self.endpoint)
            .field("key_id", &self.key_id)
            .field("secret", &REDACTED)
            .field("secondary_secret", &redacted_opt(&self.secondary_secret))
            .field("scopes", &self.scopes)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("uris", &self.uris)
            .finish()
    }
}

/// Standalone WebAuthn / FIDO2 passkey item backed by [`crate::passkey::StoredPasskey`].
#[derive(Debug, Clone, Deserialize)]
pub struct PasskeyItem {
    pub passkey: StoredPasskey,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
}

/// Discriminated union of the seven canonical BasePass item payload types.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ItemContent {
    Login(Box<LoginItem>),
    SecureNote(SecureNoteItem),
    Card(Box<CardItem>),
    Identity(Box<IdentityItem>),
    SshKey(SshKeyItem),
    ApiCredential(ApiCredentialItem),
    Passkey(Box<PasskeyItem>),
}

impl ItemContent {
    /// Return the canonical [`ItemType`] tag for this item content.
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        match self {
            Self::Login(_) => ItemType::Login,
            Self::SecureNote(_) => ItemType::SecureNote,
            Self::Card(_) => ItemType::Card,
            Self::Identity(_) => ItemType::Identity,
            Self::SshKey(_) => ItemType::SshKey,
            Self::ApiCredential(_) => ItemType::ApiCredential,
            Self::Passkey(_) => ItemType::Passkey,
        }
    }
}
