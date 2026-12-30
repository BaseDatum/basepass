// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Typed vault item models, metadata headers, custom fields, attachments, and sealing
//! payload helpers.
//!
//! Splits every vault item into:
//! - [`ItemMetadata`]: non-secret indexed metadata (title, folder, tags, URIs, attachments,
//!   timestamps) safe to store in indexed SQLite columns and render in lists without
//!   decrypting secrets.
//! - [`ItemPayload`]: secret-bearing typed content (`Login`, `SecureNote`, `Card`,
//!   `Identity`, `SshKey`, `ApiCredential`, `Passkey`), encrypted notes, and custom fields,
//!   held in `secrecy` types with redacted `Debug` and explicit sealing serialization via
//!   [`SealablePayload`].

mod common;
mod seal;
mod types;

use std::fmt;

use cipharx_crypto::ItemType;
use cipharx_crypto::secret::{
    ExposeSecret, SecretBytes, SecretString, redacted_opt, secret_bytes,
    serde_helpers as secret_serde,
};
use serde::Deserialize;
use thiserror::Error;
use zeroize::Zeroize;

use crate::uri::extract_primary_domain;

pub use common::{
    AttachmentMeta, CustomField, CustomFieldValue, Folder, ItemMetadata, LinkedFieldTarget,
    LoginUri, PasswordHistoryEntry,
};
pub use seal::SealablePayload;
pub use types::{
    ApiCredentialItem, CardItem, IdentityItem, ItemContent, LoginItem, NoteFormat, PasskeyItem,
    SecureNoteItem, SshKeyItem, SshKeyType,
};

/// Current payload schema version written into newly sealed [`ItemPayload`] records.
pub const ITEM_PAYLOAD_SCHEMA_VERSION: u16 = 1;

/// Errors returned while validating, encoding, or decoding vault items.
///
/// Error messages never contain secret field values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ItemError {
    /// Item metadata `item_type` disagrees with the decrypted payload variant.
    #[error("item metadata type {metadata:?} does not match payload type {payload:?}")]
    TypeMismatch {
        metadata: ItemType,
        payload: ItemType,
    },
    /// Item title was empty or whitespace-only.
    #[error("item title must not be empty")]
    EmptyTitle,
    /// Card expiration month was outside `1..=12`.
    #[error("card expiration month {month} must be in 1..=12")]
    InvalidCardExpiryMonth { month: u8 },
    /// Payload schema version is unsupported by this reader.
    #[error("unsupported item payload schema version {version}")]
    UnsupportedSchemaVersion { version: u16 },
    /// Attachment metadata had an empty file name or key reference.
    #[error("invalid attachment metadata: {reason}")]
    InvalidAttachment { reason: &'static str },
    /// Failed to serialize a payload prior to AEAD sealing (redacted summary only).
    #[error("failed to encode sealable item payload ({category})")]
    Encode { category: &'static str },
    /// Failed to deserialize an opened payload (redacted summary only).
    #[error("failed to decode item payload ({category} at line {line}, col {column})")]
    Decode {
        category: &'static str,
        line: usize,
        column: usize,
    },
}

const fn default_schema_version() -> u16 {
    ITEM_PAYLOAD_SCHEMA_VERSION
}

/// Full secret-bearing payload of a vault item, intended to be sealed with
/// `cipharx_crypto::seal_item`.
///
/// Deliberately does **not** implement [`serde::Serialize`] directly so plaintext secrets
/// cannot be accidentally serialized to logs, telemetry, or unencrypted storage. Use
/// [`Self::as_sealable`] or [`Self::to_sealable_json`] immediately prior to encryption.
#[derive(Clone, Deserialize)]
pub struct ItemPayload {
    /// Payload format version for forward-compatible schema evolution.
    #[serde(default = "default_schema_version")]
    pub schema_version: u16,
    /// Type-specific encrypted item fields.
    pub content: ItemContent,
    /// Encrypted free-form notes attached to any item type.
    #[serde(
        default,
        deserialize_with = "secret_serde::opt_secret_string::deserialize"
    )]
    pub notes: Option<SecretString>,
    /// User-defined custom fields (text, hidden, boolean, or linked).
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
}

impl ItemPayload {
    /// Create a new [`ItemPayload`] at [`ITEM_PAYLOAD_SCHEMA_VERSION`].
    #[must_use]
    pub const fn new(content: ItemContent) -> Self {
        Self {
            schema_version: ITEM_PAYLOAD_SCHEMA_VERSION,
            content,
            notes: None,
            custom_fields: Vec::new(),
        }
    }

    /// Return the canonical [`ItemType`] matching [`Self::content`].
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        self.content.item_type()
    }

    /// Validate structural invariants of this payload.
    pub fn validate(&self) -> Result<(), ItemError> {
        if self.schema_version == 0 || self.schema_version > ITEM_PAYLOAD_SCHEMA_VERSION {
            return Err(ItemError::UnsupportedSchemaVersion {
                version: self.schema_version,
            });
        }
        if let ItemContent::Card(card) = &self.content
            && let Some(month) = card.exp_month
            && !(1..=12).contains(&month)
        {
            return Err(ItemError::InvalidCardExpiryMonth { month });
        }
        Ok(())
    }

    /// Obtain an explicit [`SealablePayload`] wrapper that implements [`serde::Serialize`]
    /// for encoding immediately prior to AEAD encryption.
    #[must_use]
    pub const fn as_sealable(&self) -> SealablePayload<'_> {
        SealablePayload::new(self)
    }

    /// Serialize this payload to JSON inside a zeroizing [`SecretBytes`] buffer ready to
    /// pass directly to `cipharx_crypto::seal_item`.
    pub fn to_sealable_json(&self) -> Result<SecretBytes, ItemError> {
        self.validate()?;
        let mut buf = Vec::with_capacity(512);
        if let Err(err) = serde_json::to_writer(&mut buf, &self.as_sealable()) {
            buf.zeroize();
            return Err(ItemError::Encode {
                category: classify_json_error(&err),
            });
        }
        Ok(secret_bytes(buf))
    }

    /// Deserialize an [`ItemPayload`] from a [`SecretBytes`] plaintext returned by
    /// `cipharx_crypto::open_item`.
    pub fn from_opened_json(plaintext: &SecretBytes) -> Result<Self, ItemError> {
        Self::from_opened_json_slice(plaintext.expose_secret())
    }

    /// Deserialize an [`ItemPayload`] from an opened UTF-8 JSON byte slice.
    pub fn from_opened_json_slice(bytes: &[u8]) -> Result<Self, ItemError> {
        let payload: Self = serde_json::from_slice(bytes).map_err(|err| ItemError::Decode {
            category: classify_json_error(&err),
            line: err.line(),
            column: err.column(),
        })?;
        payload.validate()?;
        Ok(payload)
    }
}

impl fmt::Debug for ItemPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemPayload")
            .field("schema_version", &self.schema_version)
            .field("content", &self.content)
            .field("notes", &redacted_opt(&self.notes))
            .field("custom_fields", &self.custom_fields)
            .finish()
    }
}

/// Complete in-memory vault item pairing non-secret [`ItemMetadata`] with its decrypted
/// [`ItemPayload`].
///
/// Deliberately does **not** implement [`serde::Serialize`]; persist [`Self::metadata`]
/// as non-secret indexed metadata and seal [`Self::as_sealable_payload`] /
/// [`Self::to_sealable_json`] via `cipharx_crypto::seal_item`.
#[derive(Debug, Clone)]
pub struct VaultItem {
    pub metadata: ItemMetadata,
    pub payload: ItemPayload,
}

impl VaultItem {
    /// Construct and validate a [`VaultItem`] from metadata and payload.
    pub fn new(metadata: ItemMetadata, payload: ItemPayload) -> Result<Self, ItemError> {
        let item = Self { metadata, payload };
        item.validate()?;
        Ok(item)
    }

    /// Return the canonical [`ItemType`] of this item.
    #[must_use]
    pub const fn item_type(&self) -> ItemType {
        self.payload.item_type()
    }

    /// Validate that metadata and payload agree and satisfy item invariants.
    pub fn validate(&self) -> Result<(), ItemError> {
        if self.metadata.title.trim().is_empty() {
            return Err(ItemError::EmptyTitle);
        }
        let payload_type = self.payload.item_type();
        if self.metadata.item_type != payload_type {
            return Err(ItemError::TypeMismatch {
                metadata: self.metadata.item_type,
                payload: payload_type,
            });
        }
        for attachment in &self.metadata.attachments {
            if attachment.file_name.trim().is_empty() {
                return Err(ItemError::InvalidAttachment {
                    reason: "file_name must not be empty",
                });
            }
            if attachment.key_ref.trim().is_empty() {
                return Err(ItemError::InvalidAttachment {
                    reason: "key_ref must not be empty",
                });
            }
        }
        self.payload.validate()
    }

    /// Obtain an explicit [`SealablePayload`] wrapper for encrypting this item's secrets.
    #[must_use]
    pub const fn as_sealable_payload(&self) -> SealablePayload<'_> {
        self.payload.as_sealable()
    }

    /// Encode this item's secret payload as zeroizing JSON bytes ready for AEAD sealing.
    pub fn to_sealable_json(&self) -> Result<SecretBytes, ItemError> {
        self.validate()?;
        self.payload.to_sealable_json()
    }

    /// Synchronize non-secret indexed fields on [`Self::metadata`] (`item_type`, `uris`,
    /// `primary_domain`, and default `subtitle`) from [`Self::payload`].
    ///
    /// Never copies any secret field into [`Self::metadata`].
    pub fn sync_metadata_from_payload(&mut self) {
        self.metadata.item_type = self.payload.item_type();
        self.metadata.has_totp = matches!(
            &self.payload.content,
            ItemContent::Login(login) if login.totp.is_some()
        );
        self.metadata.has_passkey = match &self.payload.content {
            ItemContent::Passkey(_) => true,
            ItemContent::Login(login) => !login.passkeys.is_empty(),
            _ => false,
        };

        let uris: &[LoginUri] = match &self.payload.content {
            ItemContent::Login(login) => &login.uris,
            ItemContent::ApiCredential(api) => &api.uris,
            ItemContent::Passkey(pk) => &pk.uris,
            ItemContent::SecureNote(_)
            | ItemContent::Card(_)
            | ItemContent::Identity(_)
            | ItemContent::SshKey(_) => &[],
        };

        self.metadata.uris = uris.to_vec();
        self.metadata.primary_domain = uris
            .iter()
            .find_map(|entry| extract_primary_domain(&entry.uri));

        if self.metadata.subtitle.is_none() {
            self.metadata.subtitle = match &self.payload.content {
                ItemContent::Login(login) => login.username.clone(),
                ItemContent::Card(card) => match (&card.brand, card.display_last_four()) {
                    (Some(brand), Some(last4)) => Some(format!("{brand} •••• {last4}")),
                    (None, Some(last4)) => Some(format!("•••• {last4}")),
                    (Some(brand), None) => Some(brand.clone()),
                    (None, None) => None,
                },
                ItemContent::Identity(id) => id.full_name().or_else(|| id.email.clone()),
                ItemContent::SshKey(ssh) if !ssh.fingerprint.is_empty() => {
                    Some(ssh.fingerprint.clone())
                }
                ItemContent::ApiCredential(api) => {
                    api.service.clone().or_else(|| api.key_id.clone())
                }
                ItemContent::SecureNote(_) | ItemContent::SshKey(_) | ItemContent::Passkey(_) => {
                    None
                }
            };
        }
    }
}

fn classify_json_error(err: &serde_json::Error) -> &'static str {
    match err.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "data",
        serde_json::error::Category::Eof => "eof",
    }
}

#[cfg(test)]
mod tests {
    use cipharx_crypto::ItemType;
    use cipharx_crypto::secret::{ExposeSecret, SecretString};

    use crate::ids::{AttachmentId, FolderId, ItemId, VaultId};
    use crate::totp::TotpSecret;
    use crate::uri::MatchMode;

    use super::{
        ApiCredentialItem, AttachmentMeta, CardItem, CustomField, CustomFieldValue,
        ITEM_PAYLOAD_SCHEMA_VERSION, IdentityItem, ItemContent, ItemError, ItemMetadata,
        ItemPayload, LinkedFieldTarget, LoginItem, LoginUri, NoteFormat, PasswordHistoryEntry,
        SecureNoteItem, SshKeyItem, SshKeyType, VaultItem,
    };

    fn sample_ids() -> (VaultId, ItemId, FolderId, AttachmentId) {
        let ts = 1_767_052_800_000;
        (
            VaultId::new_v7(ts, [1; 10]),
            ItemId::new_v7(ts, [2; 10]),
            FolderId::new_v7(ts, [3; 10]),
            AttachmentId::new_v7(ts, [4; 10]),
        )
    }

    #[test]
    fn login_item_sealable_roundtrip_and_redacted_debug() {
        let (vault_id, item_id, folder_id, attachment_id) = sample_ids();
        // 160-bit RFC 6238 SHA-1 test secret ("12345678901234567890" in Base32).
        let totp_secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let totp_uri = format!(
            "otpauth://totp/CiphArx:alice@example.com?secret={totp_secret_b32}&issuer=CiphArx"
        );
        let totp = TotpSecret::from_otpauth_uri(&totp_uri).unwrap();

        let login = LoginItem {
            username: Some("alice@example.com".to_owned()),
            password: Some(SecretString::from("super-secret-login-pw-99!")),
            uris: vec![
                LoginUri::new("https://login.bbc.co.uk/auth", Some(MatchMode::Domain)),
                LoginUri::new("https://exact.bbc.co.uk:8443/v2", Some(MatchMode::Host)),
            ],
            totp: Some(totp),
            passkeys: Vec::new(),
            password_history: vec![PasswordHistoryEntry::new(
                "previous-historical-pw-88!",
                1_700_000_000_000,
            )],
        };

        let mut payload = ItemPayload::new(ItemContent::Login(Box::new(login)));
        payload.notes = Some(SecretString::from("top-secret-recovery-note"));
        payload.custom_fields = vec![
            CustomField::text("Environment", "production"),
            CustomField::hidden("PIN", "secret-pin-4821"),
            CustomField::boolean("Hardware 2FA", true),
            CustomField::linked("Email Field", LinkedFieldTarget::LoginUsername),
        ];

        let mut meta = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::Login,
            "BBC Account",
            1_767_052_800_000,
        );
        meta.folder_id = Some(folder_id);
        meta.favorite = true;
        meta.reprompt = true;
        meta.tags = vec!["work".to_owned(), "uk".to_owned()];
        meta.attachments.push(AttachmentMeta {
            id: attachment_id,
            file_name: "recovery.txt".to_owned(),
            mime_type: Some("text/plain".to_owned()),
            size_bytes: 512,
            key_ref: "blob:v1:abc123".to_owned(),
        });

        let mut item = VaultItem::new(meta, payload).unwrap();
        item.sync_metadata_from_payload();

        assert_eq!(item.metadata.primary_domain.as_deref(), Some("bbc.co.uk"));
        assert_eq!(item.metadata.subtitle.as_deref(), Some("alice@example.com"));
        assert!(
            item.metadata
                .matches_uri("https://news.bbc.co.uk/", MatchMode::Domain)
        );
        assert!(!item.metadata.is_deleted());

        // Debug must redact EVERY secret value.
        let debug_str = format!("{item:?}");
        for secret in [
            "super-secret-login-pw-99!",
            "previous-historical-pw-88!",
            "top-secret-recovery-note",
            "secret-pin-4821",
            totp_secret_b32,
        ] {
            assert!(
                !debug_str.contains(secret),
                "debug output leaked secret: {secret}",
            );
        }
        assert!(debug_str.contains("[REDACTED]"));

        // Explicit sealing roundtrip preserves every field.
        let encoded = item.to_sealable_json().unwrap();
        let decoded = ItemPayload::from_opened_json(&encoded).unwrap();
        assert_eq!(decoded.schema_version, ITEM_PAYLOAD_SCHEMA_VERSION);
        assert_eq!(
            decoded.notes.as_ref().map(ExposeSecret::expose_secret),
            Some("top-secret-recovery-note"),
        );
        assert_eq!(decoded.custom_fields.len(), 4);
        match &decoded.custom_fields[1].value {
            CustomFieldValue::Hidden(secret) => {
                assert_eq!(secret.expose_secret(), "secret-pin-4821");
            }
            other => panic!("expected hidden custom field, got {other:?}"),
        }
        match decoded.content {
            ItemContent::Login(l) => {
                assert_eq!(l.username.as_deref(), Some("alice@example.com"));
                assert_eq!(
                    l.password.as_ref().map(ExposeSecret::expose_secret),
                    Some("super-secret-login-pw-99!"),
                );
                assert_eq!(l.uris.len(), 2);
                assert!(l.totp.is_some());
                assert_eq!(l.password_history.len(), 1);
                assert_eq!(
                    l.password_history[0].password.expose_secret(),
                    "previous-historical-pw-88!",
                );
                assert_eq!(l.password_history[0].last_used_at_ms, 1_700_000_000_000);
            }
            other => panic!("expected Login content, got {other:?}"),
        }

        // Metadata serializes cleanly on its own (non-secret).
        let meta_json = serde_json::to_string(&item.metadata).unwrap();
        let meta_decoded: ItemMetadata = serde_json::from_str(&meta_json).unwrap();
        assert_eq!(meta_decoded, item.metadata);
    }

    #[test]
    fn card_identity_ssh_api_note_roundtrip_and_redaction() {
        let (vault_id, item_id, _, _) = sample_ids();

        // 1. Secure Note
        let note_payload = ItemPayload::new(ItemContent::SecureNote(SecureNoteItem {
            body: SecretString::from("my-private-markdown-note"),
            format: NoteFormat::Markdown,
        }));
        assert!(!format!("{note_payload:?}").contains("my-private-markdown-note"));
        let note_bytes = note_payload.to_sealable_json().unwrap();
        let note_back = ItemPayload::from_opened_json(&note_bytes).unwrap();
        match note_back.content {
            ItemContent::SecureNote(n) => {
                assert_eq!(n.body.expose_secret(), "my-private-markdown-note");
                assert_eq!(n.format, NoteFormat::Markdown);
            }
            other => panic!("expected SecureNote, got {other:?}"),
        }

        // 2. Payment Card
        let card = CardItem {
            cardholder_name: Some("Alice Example".to_owned()),
            brand: Some("Visa".to_owned()),
            number: Some(SecretString::from("4111-1111-1111-4242")),
            last_four: None,
            exp_month: Some(12),
            exp_year: Some(2030),
            security_code: Some(SecretString::from("987")),
            pin: Some(SecretString::from("4321")),
            billing_address: Some("123 Main St".to_owned()),
        };
        assert_eq!(card.display_last_four().as_deref(), Some("4242"));
        let card_payload = ItemPayload::new(ItemContent::Card(Box::new(card)));
        let card_dbg = format!("{card_payload:?}");
        assert!(!card_dbg.contains("4111-1111-1111-4242"));
        assert!(!card_dbg.contains("987"));
        assert!(!card_dbg.contains("4321"));
        let card_bytes = card_payload.to_sealable_json().unwrap();
        let card_back = ItemPayload::from_opened_json(&card_bytes).unwrap();
        match card_back.content {
            ItemContent::Card(c) => {
                assert_eq!(
                    c.number.as_ref().map(ExposeSecret::expose_secret),
                    Some("4111-1111-1111-4242"),
                );
                assert_eq!(
                    c.security_code.as_ref().map(ExposeSecret::expose_secret),
                    Some("987")
                );
                assert_eq!(
                    c.pin.as_ref().map(ExposeSecret::expose_secret),
                    Some("4321")
                );
            }
            other => panic!("expected Card, got {other:?}"),
        }

        // 3. Identity
        let identity = IdentityItem {
            first_name: Some("Alice".to_owned()),
            last_name: Some("Example".to_owned()),
            email: Some("alice@example.com".to_owned()),
            ssn: Some(SecretString::from("123-45-6789")),
            passport_number: Some(SecretString::from("P99887766")),
            license_number: Some(SecretString::from("DL-554433")),
            ..IdentityItem::default()
        };
        assert_eq!(identity.full_name().as_deref(), Some("Alice Example"));
        let id_payload = ItemPayload::new(ItemContent::Identity(Box::new(identity)));
        let id_dbg = format!("{id_payload:?}");
        assert!(!id_dbg.contains("123-45-6789"));
        assert!(!id_dbg.contains("P99887766"));
        assert!(!id_dbg.contains("DL-554433"));
        let id_bytes = id_payload.to_sealable_json().unwrap();
        let id_back = ItemPayload::from_opened_json(&id_bytes).unwrap();
        match id_back.content {
            ItemContent::Identity(i) => {
                assert_eq!(
                    i.ssn.as_ref().map(ExposeSecret::expose_secret),
                    Some("123-45-6789")
                );
                assert_eq!(
                    i.passport_number.as_ref().map(ExposeSecret::expose_secret),
                    Some("P99887766"),
                );
            }
            other => panic!("expected Identity, got {other:?}"),
        }

        // 4. SSH Key
        let ssh_pem = concat!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "SECRET\n",
            "-----END OPENSSH PRIVATE KEY-----",
        );
        let ssh = SshKeyItem {
            private_key: SecretString::from(ssh_pem),
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@host".to_owned(),
            fingerprint: "SHA256:abcdef123456".to_owned(),
            key_type: Some(SshKeyType::Ed25519),
            passphrase: Some(SecretString::from("ssh-passphrase-secret")),
            comment: Some("alice@host".to_owned()),
        };
        let ssh_payload = ItemPayload::new(ItemContent::SshKey(ssh));
        let ssh_dbg = format!("{ssh_payload:?}");
        assert!(!ssh_dbg.contains("OPENSSH PRIVATE KEY"));
        assert!(!ssh_dbg.contains("ssh-passphrase-secret"));
        let ssh_bytes = ssh_payload.to_sealable_json().unwrap();
        let ssh_back = ItemPayload::from_opened_json(&ssh_bytes).unwrap();
        match ssh_back.content {
            ItemContent::SshKey(k) => {
                assert!(
                    k.private_key
                        .expose_secret()
                        .contains("OPENSSH PRIVATE KEY")
                );
                assert_eq!(k.fingerprint, "SHA256:abcdef123456");
                assert_eq!(k.key_type, Some(SshKeyType::Ed25519));
            }
            other => panic!("expected SshKey, got {other:?}"),
        }

        // 5. API Credential
        let api = ApiCredentialItem {
            service: Some("Stripe".to_owned()),
            endpoint: Some("https://api.stripe.com".to_owned()),
            key_id: Some("pk_live_123".to_owned()),
            secret: SecretString::from("sk_live_very_secret_token"),
            secondary_secret: Some(SecretString::from("whsec_signing_secret")),
            scopes: vec!["read".to_owned(), "write".to_owned()],
            expires_at_ms: Some(1_900_000_000_000),
            uris: vec![LoginUri::new("https://dashboard.stripe.com", None)],
        };
        let api_payload = ItemPayload::new(ItemContent::ApiCredential(api));
        let api_dbg = format!("{api_payload:?}");
        assert!(!api_dbg.contains("sk_live_very_secret_token"));
        assert!(!api_dbg.contains("whsec_signing_secret"));
        let meta = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::ApiCredential,
            "Stripe Prod",
            1_767_052_800_000,
        );
        let mut api_item = VaultItem::new(meta, api_payload).unwrap();
        api_item.sync_metadata_from_payload();
        assert_eq!(
            api_item.metadata.primary_domain.as_deref(),
            Some("stripe.com")
        );
        assert_eq!(api_item.metadata.subtitle.as_deref(), Some("Stripe"));
        let api_bytes = api_item.to_sealable_json().unwrap();
        let api_back = ItemPayload::from_opened_json(&api_bytes).unwrap();
        match api_back.content {
            ItemContent::ApiCredential(a) => {
                assert_eq!(a.secret.expose_secret(), "sk_live_very_secret_token");
                assert_eq!(
                    a.secondary_secret.as_ref().map(ExposeSecret::expose_secret),
                    Some("whsec_signing_secret"),
                );
            }
            other => panic!("expected ApiCredential, got {other:?}"),
        }
    }

    #[test]
    fn validation_catches_type_mismatch_empty_title_and_invalid_card_month() {
        let (vault_id, item_id, _, attachment_id) = sample_ids();

        let note_payload = ItemPayload::new(ItemContent::SecureNote(SecureNoteItem::default()));
        let wrong_meta = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::Login,
            "Wrong Type",
            1_767_052_800_000,
        );
        assert_eq!(
            VaultItem::new(wrong_meta, note_payload.clone()).unwrap_err(),
            ItemError::TypeMismatch {
                metadata: ItemType::Login,
                payload: ItemType::SecureNote,
            },
        );

        let empty_title = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::SecureNote,
            "   ",
            1_767_052_800_000,
        );
        assert_eq!(
            VaultItem::new(empty_title, note_payload).unwrap_err(),
            ItemError::EmptyTitle,
        );

        let mut bad_att_meta = ItemMetadata::new(
            item_id,
            vault_id,
            ItemType::SecureNote,
            "Valid Title",
            1_767_052_800_000,
        );
        bad_att_meta.attachments.push(AttachmentMeta {
            id: attachment_id,
            file_name: "doc.pdf".to_owned(),
            mime_type: None,
            size_bytes: 100,
            key_ref: String::new(),
        });
        assert!(matches!(
            VaultItem::new(
                bad_att_meta,
                ItemPayload::new(ItemContent::SecureNote(SecureNoteItem::default())),
            ),
            Err(ItemError::InvalidAttachment { .. }),
        ));

        let bad_card = ItemPayload::new(ItemContent::Card(Box::new(CardItem {
            exp_month: Some(13),
            ..CardItem::default()
        })));
        assert_eq!(
            bad_card.to_sealable_json().unwrap_err(),
            ItemError::InvalidCardExpiryMonth { month: 13 },
        );
    }

    #[test]
    fn linked_field_target_bitwarden_codes_roundtrip() {
        for code in [
            100, 101, 300, 301, 302, 303, 304, 305, 400, 401, 402, 403, 404, 405, 406, 407, 408,
            409, 410, 411, 412, 413, 414, 415, 416, 417, 418,
        ] {
            let target = LinkedFieldTarget::from_bitwarden_linked_id(code).unwrap();
            assert_eq!(target.to_bitwarden_linked_id(), Some(code));
        }
        assert_eq!(LinkedFieldTarget::from_bitwarden_linked_id(999), None);
        assert_eq!(
            LinkedFieldTarget::Other("custom".to_owned()).to_bitwarden_linked_id(),
            None
        );
    }
}
