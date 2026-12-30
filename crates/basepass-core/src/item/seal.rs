// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Explicit sealing serializer for [`ItemPayload`].
//!
//! Secret-bearing item types deliberately omit [`serde::Serialize`] so secrets cannot be
//! accidentally serialized into logs, IPC responses, or plaintext caches. Callers must
//! construct a [`SealablePayload`] via [`ItemPayload::as_sealable`] (or call
//! [`ItemPayload::to_sealable_json`]) right before passing bytes to
//! `basepass_crypto::seal_item`.

use std::fmt;

use basepass_crypto::secret::ExposeSecret;
use serde::{Serialize, Serializer};

use crate::passkey::StoredPasskey;
use crate::totp::TotpSecret;

use super::ItemPayload;
use super::common::{
    CustomField, CustomFieldValue, LinkedFieldTarget, LoginUri, PasswordHistoryEntry,
};
use super::types::{
    ApiCredentialItem, CardItem, IdentityItem, ItemContent, LoginItem, NoteFormat, PasskeyItem,
    SecureNoteItem, SshKeyItem, SshKeyType,
};

/// Explicit, auditable serialization view over an [`ItemPayload`] that is about to be
/// sealed under an `ItemKey`.
///
/// Implements [`Serialize`] while keeping [`fmt::Debug`] redacted.
pub struct SealablePayload<'a>(&'a ItemPayload);

impl<'a> SealablePayload<'a> {
    /// Wrap a reference to `payload` for immediate serialization into a sealing buffer.
    #[must_use]
    pub const fn new(payload: &'a ItemPayload) -> Self {
        Self(payload)
    }
}

impl fmt::Debug for SealablePayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SealablePayload").field(&self.0).finish()
    }
}

impl Serialize for SealablePayload<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        ItemPayloadSer::from(self.0).serialize(serializer)
    }
}

fn slice_is_empty<T>(slice: &&[T]) -> bool {
    slice.is_empty()
}

#[derive(Serialize)]
struct ItemPayloadSer<'a> {
    schema_version: u16,
    content: ItemContentSer<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notes: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    custom_fields: Vec<CustomFieldSer<'a>>,
}

impl<'a> From<&'a ItemPayload> for ItemPayloadSer<'a> {
    fn from(payload: &'a ItemPayload) -> Self {
        Self {
            schema_version: payload.schema_version,
            content: ItemContentSer::from(&payload.content),
            notes: payload.notes.as_ref().map(ExposeSecret::expose_secret),
            custom_fields: payload
                .custom_fields
                .iter()
                .map(CustomFieldSer::from)
                .collect(),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
enum ItemContentSer<'a> {
    Login(LoginItemSer<'a>),
    SecureNote(SecureNoteItemSer<'a>),
    Card(CardItemSer<'a>),
    Identity(IdentityItemSer<'a>),
    SshKey(SshKeyItemSer<'a>),
    ApiCredential(ApiCredentialItemSer<'a>),
    Passkey(PasskeyItemSer<'a>),
}

impl<'a> From<&'a ItemContent> for ItemContentSer<'a> {
    fn from(content: &'a ItemContent) -> Self {
        match content {
            ItemContent::Login(item) => Self::Login(LoginItemSer::from(item.as_ref())),
            ItemContent::SecureNote(item) => Self::SecureNote(SecureNoteItemSer::from(item)),
            ItemContent::Card(item) => Self::Card(CardItemSer::from(item.as_ref())),
            ItemContent::Identity(item) => Self::Identity(IdentityItemSer::from(item.as_ref())),
            ItemContent::SshKey(item) => Self::SshKey(SshKeyItemSer::from(item)),
            ItemContent::ApiCredential(item) => {
                Self::ApiCredential(ApiCredentialItemSer::from(item))
            }
            ItemContent::Passkey(item) => Self::Passkey(PasskeyItemSer::from(item.as_ref())),
        }
    }
}

#[derive(Serialize)]
struct PasswordHistoryEntrySer<'a> {
    password: &'a str,
    last_used_at_ms: u64,
}

impl<'a> From<&'a PasswordHistoryEntry> for PasswordHistoryEntrySer<'a> {
    fn from(entry: &'a PasswordHistoryEntry) -> Self {
        Self {
            password: entry.password.expose_secret(),
            last_used_at_ms: entry.last_used_at_ms,
        }
    }
}

#[derive(Serialize)]
struct CustomFieldSer<'a> {
    name: &'a str,
    value: CustomFieldValueSer<'a>,
}

impl<'a> From<&'a CustomField> for CustomFieldSer<'a> {
    fn from(field: &'a CustomField) -> Self {
        Self {
            name: field.name.as_str(),
            value: CustomFieldValueSer::from(&field.value),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
enum CustomFieldValueSer<'a> {
    Text(&'a str),
    Hidden(&'a str),
    Boolean(bool),
    Linked(&'a LinkedFieldTarget),
}

impl<'a> From<&'a CustomFieldValue> for CustomFieldValueSer<'a> {
    fn from(value: &'a CustomFieldValue) -> Self {
        match value {
            CustomFieldValue::Text(s) => Self::Text(s.as_str()),
            CustomFieldValue::Hidden(s) => Self::Hidden(s.expose_secret()),
            CustomFieldValue::Boolean(b) => Self::Boolean(*b),
            CustomFieldValue::Linked(t) => Self::Linked(t),
        }
    }
}

#[derive(Serialize)]
struct LoginItemSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    uris: &'a [LoginUri],
    #[serde(skip_serializing_if = "Option::is_none")]
    totp: Option<&'a TotpSecret>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    passkeys: &'a [StoredPasskey],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<PasswordHistoryEntrySer<'a>>,
}

impl<'a> From<&'a LoginItem> for LoginItemSer<'a> {
    fn from(item: &'a LoginItem) -> Self {
        Self {
            username: item.username.as_deref(),
            password: item.password.as_ref().map(ExposeSecret::expose_secret),
            uris: item.uris.as_slice(),
            totp: item.totp.as_ref(),
            passkeys: item.passkeys.as_slice(),
            password_history: item
                .password_history
                .iter()
                .map(PasswordHistoryEntrySer::from)
                .collect(),
        }
    }
}

#[derive(Serialize)]
struct SecureNoteItemSer<'a> {
    body: &'a str,
    format: NoteFormat,
}

impl<'a> From<&'a SecureNoteItem> for SecureNoteItemSer<'a> {
    fn from(item: &'a SecureNoteItem) -> Self {
        Self {
            body: item.body.expose_secret(),
            format: item.format,
        }
    }
}

#[derive(Serialize)]
struct CardItemSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    cardholder_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    number: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_four: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp_month: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp_year: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    billing_address: Option<&'a str>,
}

impl<'a> From<&'a CardItem> for CardItemSer<'a> {
    fn from(item: &'a CardItem) -> Self {
        Self {
            cardholder_name: item.cardholder_name.as_deref(),
            brand: item.brand.as_deref(),
            number: item.number.as_ref().map(ExposeSecret::expose_secret),
            last_four: item.last_four.as_deref(),
            exp_month: item.exp_month,
            exp_year: item.exp_year,
            security_code: item.security_code.as_ref().map(ExposeSecret::expose_secret),
            pin: item.pin.as_ref().map(ExposeSecret::expose_secret),
            billing_address: item.billing_address.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct IdentityItemSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    middle_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    company: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phone: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address1: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address2: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address3: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postal_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssn: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passport_number: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license_number: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    birth_date: Option<&'a str>,
}

impl<'a> From<&'a IdentityItem> for IdentityItemSer<'a> {
    fn from(item: &'a IdentityItem) -> Self {
        Self {
            title: item.title.as_deref(),
            first_name: item.first_name.as_deref(),
            middle_name: item.middle_name.as_deref(),
            last_name: item.last_name.as_deref(),
            company: item.company.as_deref(),
            username: item.username.as_deref(),
            email: item.email.as_deref(),
            phone: item.phone.as_deref(),
            address1: item.address1.as_deref(),
            address2: item.address2.as_deref(),
            address3: item.address3.as_deref(),
            city: item.city.as_deref(),
            state: item.state.as_deref(),
            postal_code: item.postal_code.as_deref(),
            country: item.country.as_deref(),
            ssn: item.ssn.as_ref().map(ExposeSecret::expose_secret),
            passport_number: item
                .passport_number
                .as_ref()
                .map(ExposeSecret::expose_secret),
            license_number: item
                .license_number
                .as_ref()
                .map(ExposeSecret::expose_secret),
            birth_date: item.birth_date.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct SshKeyItemSer<'a> {
    private_key: &'a str,
    public_key: &'a str,
    fingerprint: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_type: Option<&'a SshKeyType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passphrase: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
}

impl<'a> From<&'a SshKeyItem> for SshKeyItemSer<'a> {
    fn from(item: &'a SshKeyItem) -> Self {
        Self {
            private_key: item.private_key.expose_secret(),
            public_key: item.public_key.as_str(),
            fingerprint: item.fingerprint.as_str(),
            key_type: item.key_type.as_ref(),
            passphrase: item.passphrase.as_ref().map(ExposeSecret::expose_secret),
            comment: item.comment.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct ApiCredentialItemSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    secret: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    secondary_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    scopes: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "slice_is_empty")]
    uris: &'a [LoginUri],
}

impl<'a> From<&'a ApiCredentialItem> for ApiCredentialItemSer<'a> {
    fn from(item: &'a ApiCredentialItem) -> Self {
        Self {
            service: item.service.as_deref(),
            endpoint: item.endpoint.as_deref(),
            key_id: item.key_id.as_deref(),
            secret: item.secret.expose_secret(),
            secondary_secret: item
                .secondary_secret
                .as_ref()
                .map(ExposeSecret::expose_secret),
            scopes: item.scopes.as_slice(),
            expires_at_ms: item.expires_at_ms,
            uris: item.uris.as_slice(),
        }
    }
}

#[derive(Serialize)]
struct PasskeyItemSer<'a> {
    passkey: &'a StoredPasskey,
    #[serde(skip_serializing_if = "slice_is_empty")]
    uris: &'a [LoginUri],
}

impl<'a> From<&'a PasskeyItem> for PasskeyItemSer<'a> {
    fn from(item: &'a PasskeyItem) -> Self {
        Self {
            passkey: &item.passkey,
            uris: item.uris.as_slice(),
        }
    }
}
