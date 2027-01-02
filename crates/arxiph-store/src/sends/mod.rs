// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Sends (BP-17) over Private Base Share Links.
//!
//! Copies explicitly selected text, credential, or sealed-blob file fields into the ephemeral
//! `send_payloads` table (intentionally NOT declared as a secret column so `share_link` exports it
//! in `rows.json`), mints a `LinkMode::View` frozen snapshot link (`live: false`) with `#1`
//! fragment key and optional BIP-39 / Argon2id password, and hard-deletes the ephemeral
//! `send_payloads` row on revocation, expiry or `max_opens` exhaustion cleanup, or creation
//! failure.
//!
//! ## Free Peer-to-Peer Default & Private Base SQ-321 Virtual Device Opt-In
//! Arxiph is completely free peer-to-peer; the only paid tier is the Private Base Virtual Device
//! (offline/always-on storage):
//! - By default (`available_offline: false`), [`SendService::create`] uses `LinkReach::Devices`
//!   so Sends are served directly by the user's own devices with no Virtual Device required.
//! - When `available_offline: true`, [`SendService::create`] requests `LinkReach::Auto` through
//!   [`VdShareLinkBackend`], letting the Virtual Device act as the sole payment authority (SQ-321):
//!   this module never sets any client-side offline-share entitlement flag, maps VD payment
//!   refusals (`E6012` / `SHARE_OFFLINE_ENTITLEMENT_REQUIRED`) to [`StoreError::SendPlanRequired`],
//!   and maps store unavailability (`E7817` / `LINK_STORE_FAILED`) to [`StoreError::Link`].

pub mod backend;
mod create;
mod lifecycle;
pub mod payload;

use std::fmt;
use std::sync::Arc;

use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::{ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt};
use privatebase::{Expiry, LinkAvailability, LinkPassword, RevokeLinkReport};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ArxiphVault, StoreError, VaultStore as _};

pub use backend::{
    PrivateBaseVdShareLinkBackend, VD_PLAN_REQUIRED_ERROR_CODE, VdShareLinkBackend,
    map_vd_link_error,
};
pub use payload::{
    SEND_PAYLOAD_SCHEMA_VERSION, SendPayloadDocument, decode_send_payload_json,
    encode_send_payload_json,
};

use backend::OwnedPrivateBaseVdShareLinkBackend;

/// Default Send expiry duration: 7 days in seconds.
pub const DEFAULT_SEND_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

/// Default Send link viewer base URL for Arxiph Sends (`https://link.arxiph.com/s/`,
/// fragment `#1<base64url>`).
pub const DEFAULT_SEND_LINK_BASE: &str = arxiph_core::DEFAULT_LINK_BASE_URL;

/// Kind of ephemeral payload carried by a Arxiph Send.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind {
    Text,
    Credential,
    File,
}

/// Lifecycle state of a Arxiph Send (matches CRDT `Ranked(["active", "expired", "revoked"])`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendStatus {
    Active,
    Expired,
    Revoked,
}

/// Request parameters for creating an ephemeral Arxiph Send.
///
/// Only the fields relevant to `kind` are copied into `send_payloads`. All secret fields are
/// redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct CreateSendRequest {
    pub name: String,
    pub kind: SendKind,
    pub source_item_id: Option<ItemId>,
    pub text: Option<SecretString>,
    pub username: Option<String>,
    pub password: Option<SecretString>,
    pub notes: Option<SecretString>,
    pub file_name: Option<String>,
    pub file_mime: Option<String>,
    pub file_bytes: Option<SecretBytes>,
    pub hide_sender: bool,
    pub expires: Expiry,
    pub password_mode: LinkPassword,
    pub max_opens: Option<u32>,
    pub link_base: Option<String>,
    /// When `false` (default), the Send is free and served peer-to-peer from the user's own
    /// devices (`LinkReach::Devices`) with no Virtual Device required. When `true`, the Send
    /// requests offline storage on the Private Base Virtual Device (`LinkReach::Auto` /
    /// `LinkStoreConfig::VirtualDevice`, paid tier).
    pub available_offline: bool,
}

impl fmt::Debug for CreateSendRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSendRequest")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("source_item_id", &self.source_item_id)
            .field("text", &redacted_opt(&self.text))
            .field("username", &self.username)
            .field("password", &redacted_opt(&self.password))
            .field("notes", &redacted_opt(&self.notes))
            .field("file_name", &self.file_name)
            .field("file_mime", &self.file_mime)
            .field("file_bytes", &redacted_opt(&self.file_bytes))
            .field("hide_sender", &self.hide_sender)
            .field("expires", &self.expires)
            .field("password_mode", &self.password_mode)
            .field("max_opens", &self.max_opens)
            .field("link_base", &self.link_base)
            .field("available_offline", &self.available_offline)
            .finish()
    }
}

/// Persisted metadata summary of a Arxiph Send.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRecord {
    pub id: Uuid,
    pub payload_id: Uuid,
    pub pb_link_id: String,
    pub source_item_id: Option<ItemId>,
    pub name: String,
    pub kind: SendKind,
    pub status: SendStatus,
    pub max_opens: Option<u32>,
    pub opens: u32,
    pub expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

/// Newly created Arxiph Send including its one-time bearer URL and optional generated passphrase.
///
/// Both `url` (which carries the `#1` secret fragment key) and `generated_password` are redacted
/// in [`fmt::Debug`].
#[derive(Clone)]
pub struct CreatedSend {
    pub record: SendRecord,
    pub url: SecretString,
    pub generated_password: Option<SecretString>,
    pub availability: LinkAvailability,
    pub warnings: Vec<String>,
}

impl fmt::Debug for CreatedSend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedSend")
            .field("record", &self.record)
            .field("url", &REDACTED)
            .field(
                "generated_password",
                &redacted_opt(&self.generated_password),
            )
            .field("availability", &self.availability)
            .field("warnings", &self.warnings)
            .finish()
    }
}

impl CreatedSend {
    /// Text shown in place of the bearer link: the exact URL that Copy, the QR code and the
    /// share sheet carry, with only the `#` fragment key masked.
    #[must_use]
    pub fn display_url(&self) -> String {
        link_display_text(self.url.expose_secret())
    }
}

/// Mask the `#` fragment key of a bearer link while keeping its scheme, host and path intact.
#[must_use]
pub fn link_display_text(url: &str) -> String {
    match url.split_once('#') {
        Some((base, _key)) => format!("{base}#••••••••"),
        None => url.to_owned(),
    }
}

/// Summary returned by [`SendService::cleanup_expired`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SendCleanupReport {
    pub expired_marked: usize,
    pub payloads_deleted: usize,
}

/// High-level service managing Arxiph Sends inside a [`ArxiphVault`].
pub struct SendService<'a> {
    vault: &'a ArxiphVault,
    backend: Arc<dyn VdShareLinkBackend>,
}

impl fmt::Debug for SendService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendService")
            .field("vault_id", &self.vault.vault_id())
            .finish_non_exhaustive()
    }
}

impl<'a> SendService<'a> {
    /// Default constructor using [`PrivateBaseVdShareLinkBackend`] (SQ-321 VD-stored links).
    #[must_use]
    pub fn new(vault: &'a ArxiphVault) -> Self {
        let backend = Arc::new(OwnedPrivateBaseVdShareLinkBackend::new(Arc::clone(
            vault.privatebase(),
        )));
        Self { vault, backend }
    }

    /// Explicit narrow-trait constructor for custom or mocked [`VdShareLinkBackend`]
    /// implementations and offline unit/integration tests.
    #[must_use]
    pub fn with_backend(vault: &'a ArxiphVault, backend: Arc<dyn VdShareLinkBackend>) -> Self {
        Self { vault, backend }
    }

    /// Copies explicitly selected fields/file into ephemeral `send_payloads` (NOT a secret column)
    /// and creates a `LinkMode::View` link (`live: false`).
    pub async fn create(
        &self,
        req: CreateSendRequest,
        now_ms: u64,
    ) -> Result<CreatedSend, StoreError> {
        create::create_send(self.vault, self.backend.as_ref(), req, now_ms).await
    }

    /// List all Arxiph Sends recorded in this vault, newest first.
    pub fn list(&self) -> Result<Vec<SendRecord>, StoreError> {
        lifecycle::list_sends(self.vault)
    }

    /// Fetch a single Arxiph Send record by its UUID.
    pub fn get(&self, id: Uuid) -> Result<SendRecord, StoreError> {
        lifecycle::get_send(self.vault, id)
    }

    /// Revokes remote link via [`VdShareLinkBackend::revoke_vd_stored_link`], marks
    /// `sends.status = 'revoked'` with `revoked_at_ms = now_ms`, and hard-deletes the ephemeral
    /// `send_payloads` row.
    pub async fn revoke(&self, id: Uuid, now_ms: u64) -> Result<RevokeLinkReport, StoreError> {
        lifecycle::revoke_send(self.vault, self.backend.as_ref(), id, now_ms).await
    }

    /// Marks active Sends whose `expires_at_ms <= now_ms` OR whose opens reached `max_opens` as
    /// `expired` and hard-deletes every `send_payloads` row belonging to an expired,
    /// open-exhausted, or revoked Send.
    pub async fn cleanup_expired(&self, now_ms: u64) -> Result<SendCleanupReport, StoreError> {
        lifecycle::cleanup_expired_sends(self.vault, now_ms).await
    }

    /// Inspect the ephemeral `send_payloads` row for `payload_id`, returning its decoded
    /// [`SendPayloadDocument`] and optional sealed [`privatebase::BlobRef`].
    ///
    /// Returns `Ok(None)` once the payload row has been hard-deleted.
    pub fn read_ephemeral_payload(
        &self,
        payload_id: Uuid,
    ) -> Result<Option<(SendPayloadDocument, Option<privatebase::BlobRef>)>, StoreError> {
        lifecycle::read_ephemeral_payload(self.vault, payload_id)
    }
}
