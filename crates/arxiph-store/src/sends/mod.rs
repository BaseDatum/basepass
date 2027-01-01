// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Sends (BP-17) over Private Base Share Links.
//!
//! Copies explicitly selected text, credential, or sealed-blob file fields into the ephemeral
//! `send_payloads` table (intentionally NOT declared as a secret column so `share_link` exports it
//! in `rows.json`), mints a `LinkMode::View` frozen snapshot link (`live: false`) with `#1`
//! fragment key and optional BIP-39 / Argon2id password, and hard-deletes the ephemeral
//! `send_payloads` row on revocation, expiry cleanup, or creation failure.
//!
//! ## Free Peer-to-Peer Default & Private Base SQ-321 Virtual Device Opt-In
//! Arxiph is completely free peer-to-peer; the only paid tier is the Private Base Virtual Device
//! (offline/always-on storage):
//! - By default (`available_offline: false`), [`SendService::create`] uses [`LinkReach::Devices`]
//!   so Sends are served directly by the user's own devices with no Virtual Device required.
//! - When `available_offline: true`, [`SendService::create`] requests [`LinkReach::Auto`] through
//!   [`VdShareLinkBackend`], letting the Virtual Device act as the sole payment authority (SQ-321):
//!   this module never sets any client-side offline-share entitlement flag, maps VD payment
//!   refusals (`E6012` / `SHARE_OFFLINE_ENTITLEMENT_REQUIRED`) to [`StoreError::SendPlanRequired`],
//!   and maps store unavailability (`E7817` / `LINK_STORE_FAILED`) to [`StoreError::Link`].

pub mod backend;
pub mod payload;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use arxiph_core::ids::ItemId;
use arxiph_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt, secret_string,
};
use privatebase::{
    Expiry, LinkAvailability, LinkMode, LinkOptions, LinkPassword, LinkReach, LinkStoreConfig,
    LinkTarget, QueryRow, QueryRowExt as _, RevokeLinkOptions, RevokeLinkReport, SqlValue,
    blob_ref_from_sql_value,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::activity::{ActivityAction, ActivityEvent};
use crate::util::{local_device_id_string, new_uuid_v7, u64_to_i64_clamped};
use crate::watch::ItemChangeEvent;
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
use payload::{
    build_and_validate_payload, send_kind_from_str, send_kind_to_str, send_status_from_str,
    send_status_to_str, validate_link_base_url,
};

/// Default Send expiry duration: 7 days in seconds.
pub const DEFAULT_SEND_EXPIRY_SECS: u64 = 7 * 24 * 60 * 60;

/// Default Send link viewer base URL for Arxiph Sends (`https://link.arxiph.com/s/`,
/// fragment `#1<base64url>`).
///
/// Arxiph ships no server; when `CreateSendRequest::link_base` is `None`, Private Base
/// resolves the effective viewer URL from `LinkConfig` (`hosted_viewer_host` defaulting to
/// `link.arxiph.com`, plus optional `branded_viewer` pin), or falls back to
/// `DEFAULT_SEND_LINK_BASE` (`https://link.arxiph.com/s/`) so no Private Base default link
/// host is ever emitted.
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
    ///
    /// - When `req.available_offline` is `false` (default), creates a free peer-to-peer Send
    ///   served by the user's own devices (`LinkReach::Devices`), enforcing `max_opens` on the
    ///   serving device with no Virtual Device required.
    /// - When `req.available_offline` is `true`, requests offline Virtual Device storage
    ///   (`LinkReach::Auto`), using VD atomic `max_opens` when VD is configured or automatically
    ///   falling back to `LinkReach::Devices` on raw S3/custom stores when `max_opens.is_some()`.
    pub async fn create(
        &self,
        req: CreateSendRequest,
        now_ms: u64,
    ) -> Result<CreatedSend, StoreError> {
        self.vault.ensure_unlocked()?;

        let (payload_doc, resolved_expires_ms) = build_and_validate_payload(&req, now_ms)?;
        let pb = self.vault.privatebase();
        let explicit_link_base = req
            .link_base
            .as_deref()
            .map(validate_link_base_url)
            .transpose()?;
        let link_base = match explicit_link_base {
            Some(base) => Some(base),
            None => match pb.link_config() {
                Ok(cfg)
                    if cfg.hosted_viewer_host.is_some()
                        || cfg.branded_viewer.is_some()
                        || (!cfg.link_base.is_empty()
                            && cfg.link_base != link_core::DEFAULT_LINK_BASE) =>
                {
                    None
                }
                _ => Some(DEFAULT_SEND_LINK_BASE.to_owned()),
            },
        };
        let send_id = new_uuid_v7(now_ms)?;
        let payload_id = new_uuid_v7(now_ms)?;
        let send_id_str = send_id.to_string();
        let payload_id_str = payload_id.to_string();

        // Store file attachment as a sealed BlobRef before inserting send_payloads.
        let attachment_ref = if req.kind == SendKind::File {
            if let Some(ref file_bytes) = req.file_bytes {
                let mut blob_ref = pb
                    .put_blob(file_bytes.expose_secret())
                    .map_err(StoreError::from_privatebase)?;
                blob_ref.name = payload_doc.file_name.clone();
                blob_ref.media_type = payload_doc.file_mime.clone();
                Some(blob_ref)
            } else {
                None
            }
        } else {
            None
        };

        let payload_json = encode_send_payload_json(&payload_doc)?;

        // Insert ephemeral send_payloads row (non-secret table so share_link exports it in rows.json).
        let insert_res = match attachment_ref {
            Some(ref blob_ref) => pb.execute(
                "INSERT INTO send_payloads \
                 (id, send_kind, title, payload_json, attachment_ref, hide_sender, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                (
                    payload_id_str.as_str(),
                    send_kind_to_str(req.kind),
                    req.name.as_str(),
                    payload_json.as_str(),
                    blob_ref.to_value_bytes(),
                    req.hide_sender,
                    u64_to_i64_clamped(now_ms),
                ),
            ),
            None => pb.execute(
                "INSERT INTO send_payloads \
                 (id, send_kind, title, payload_json, hide_sender, created_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                (
                    payload_id_str.as_str(),
                    send_kind_to_str(req.kind),
                    req.name.as_str(),
                    payload_json.as_str(),
                    req.hide_sender,
                    u64_to_i64_clamped(now_ms),
                ),
            ),
        };
        drop(payload_json);
        insert_res.map_err(StoreError::from_privatebase)?;

        // Decide LinkReach:
        // - Default (`available_offline == false`): free peer-to-peer `LinkReach::Devices` so
        //   Sends work with no Virtual Device configured (`max_opens` is enforced on-device).
        // - Opt-in (`available_offline == true`): offline Virtual Device / store (`LinkReach::Auto`),
        //   except raw S3/Custom stores cannot enforce atomic max_opens (E7805), so fall back to
        //   `LinkReach::Devices` automatically when `max_opens` is set.
        let mut extra_warnings = Vec::new();
        let initial_reach = if !req.available_offline {
            LinkReach::Devices
        } else if req.max_opens.is_some() {
            match pb.link_config() {
                Ok(cfg)
                    if matches!(
                        cfg.store,
                        LinkStoreConfig::S3(_) | LinkStoreConfig::Custom(_)
                    ) =>
                {
                    extra_warnings.push(
                        "Configured S3/custom link store does not support atomic open counting; \
                         fell back to device-served reach for max_opens enforcement."
                            .to_owned(),
                    );
                    LinkReach::Devices
                }
                _ => LinkReach::Auto,
            }
        } else {
            LinkReach::Auto
        };

        let target = LinkTarget::row("send_payloads", payload_id_str.as_str());
        let link_options = LinkOptions {
            mode: LinkMode::View,
            expires: req.expires.clone(),
            password: req.password_mode.clone(),
            max_opens: req.max_opens,
            live: false,
            allow_join: Some(false),
            reach: initial_reach,
            title: Some(req.name.clone()),
            link_base,
        };

        let share_link_res = match self
            .backend
            .create_vd_stored_link(target.clone(), link_options.clone())
            .await
        {
            Ok(link) => Ok(link),
            // If the store returned E7805 (LINK_MAX_OPENS_NEEDS_DEVICE) while using Auto reach,
            // fall back automatically to LinkReach::Devices so max_opens still works.
            Err(StoreError::Link { code, .. })
                if code == privatebase::error_codes::LINK_MAX_OPENS_NEEDS_DEVICE
                    && initial_reach == LinkReach::Auto
                    && req.max_opens.is_some() =>
            {
                extra_warnings.push(
                    "Offline link store cannot count opens atomically (E7805); \
                     fell back to device-served reach."
                        .to_owned(),
                );
                let mut fallback_opts = link_options;
                fallback_opts.reach = LinkReach::Devices;
                self.backend
                    .create_vd_stored_link(target, fallback_opts)
                    .await
            }
            Err(err) => Err(err),
        };

        let share_link = match share_link_res {
            Ok(link) => link,
            Err(err) => {
                // Always hard-delete ephemeral plaintext row if link creation failed (e.g. E6012).
                let _ = pb.execute(
                    "DELETE FROM send_payloads WHERE id = ?1",
                    [payload_id_str.as_str()],
                );
                return Err(err);
            }
        };

        let effective_expires_at_ms = share_link.expires_at_ms.or(resolved_expires_ms);

        // Insert Send metadata row into `sends` matching `schema.rs` columns exactly.
        let mut cols: Vec<&'static str> = vec![
            "id",
            "payload_id",
            "pb_link_id",
            "name",
            "send_kind",
            "status",
            "opens",
            "created_at_ms",
        ];
        let mut vals: Vec<SqlValue> = vec![
            SqlValue::Text(send_id_str.clone()),
            SqlValue::Text(payload_id_str.clone()),
            SqlValue::Text(share_link.id.clone()),
            SqlValue::Text(req.name.clone()),
            SqlValue::Text(send_kind_to_str(req.kind).to_owned()),
            SqlValue::Text(send_status_to_str(SendStatus::Active).to_owned()),
            SqlValue::Integer(u64_to_i64_clamped(share_link.opens)),
            SqlValue::Integer(u64_to_i64_clamped(now_ms)),
        ];
        if let Some(source_id) = req.source_item_id {
            cols.push("source_item_id");
            vals.push(SqlValue::Text(source_id.to_string()));
        }
        if let Some(max_opens) = req.max_opens {
            cols.push("max_opens");
            vals.push(SqlValue::Integer(i64::from(max_opens)));
        }
        if let Some(exp) = effective_expires_at_ms {
            cols.push("expires_at_ms");
            vals.push(SqlValue::Integer(u64_to_i64_clamped(exp)));
        }

        let placeholders = (1..=cols.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let insert_send_sql = format!(
            "INSERT INTO sends ({}) VALUES ({placeholders})",
            cols.join(", ")
        );
        if let Err(err) = pb.execute(&insert_send_sql, vals) {
            // Roll back remote link and ephemeral payload on local persistence failure.
            let _ = self
                .backend
                .revoke_vd_stored_link(&share_link.id, RevokeLinkOptions::default())
                .await;
            let _ = pb.execute(
                "DELETE FROM send_payloads WHERE id = ?1",
                [payload_id_str.as_str()],
            );
            return Err(StoreError::from_privatebase(err));
        }

        // Record strictly metadata-only activity event (zero secrets).
        if let Ok(event_id) = new_uuid_v7(now_ms) {
            let actor_device_id = local_device_id_string(pb);
            let detail_json = serde_json::json!({
                "send_id": send_id_str,
                "pb_link_id": share_link.id,
                "kind": send_kind_to_str(req.kind),
            })
            .to_string();
            let event = ActivityEvent {
                id: event_id,
                item_id: req.source_item_id,
                action: ActivityAction::SendCreated,
                actor_device_id,
                detail_json,
                occurred_at_ms: now_ms,
            };
            let _ = self.vault.record_activity(&event).await;
        }

        let mut warnings = share_link.warnings;
        warnings.extend(extra_warnings);

        let record = SendRecord {
            id: send_id,
            payload_id,
            pb_link_id: share_link.id,
            source_item_id: req.source_item_id,
            name: req.name,
            kind: req.kind,
            status: SendStatus::Active,
            max_opens: req.max_opens,
            opens: u32::try_from(share_link.opens).unwrap_or(u32::MAX),
            expires_at_ms: effective_expires_at_ms,
            created_at_ms: now_ms,
            revoked_at_ms: None,
        };

        self.vault.notify_change(ItemChangeEvent::SendsChanged);

        Ok(CreatedSend {
            record,
            url: secret_string(share_link.url),
            generated_password: share_link.password.map(secret_string),
            availability: share_link.availability,
            warnings,
        })
    }

    /// List all Arxiph Sends recorded in this vault, newest first.
    pub fn list(&self) -> Result<Vec<SendRecord>, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let opens_by_link = load_pb_link_opens(pb);
        let result = pb
            .query(
                "SELECT s.id, s.payload_id, s.pb_link_id, s.source_item_id, s.name, \
                        s.send_kind, s.status, s.max_opens, s.opens, s.expires_at_ms, \
                        s.created_at_ms, s.revoked_at_ms \
                 FROM sends s \
                 ORDER BY s.created_at_ms DESC",
                (),
            )
            .map_err(StoreError::from_privatebase)?;

        result
            .rows
            .iter()
            .map(|row| decode_send_row(row, &opens_by_link))
            .collect()
    }

    /// Fetch a single Arxiph Send record by its UUID.
    pub fn get(&self, id: Uuid) -> Result<SendRecord, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let id_str = id.to_string();
        let opens_by_link = load_pb_link_opens(pb);
        let result = pb
            .query(
                "SELECT s.id, s.payload_id, s.pb_link_id, s.source_item_id, s.name, \
                        s.send_kind, s.status, s.max_opens, s.opens, s.expires_at_ms, \
                        s.created_at_ms, s.revoked_at_ms \
                 FROM sends s \
                 WHERE s.id = ?1",
                [id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;

        let Some(row) = result.rows.first() else {
            return Err(StoreError::NotFound {
                kind: "send",
                id: id_str,
            });
        };

        decode_send_row(row, &opens_by_link)
    }

    /// Revokes remote link via [`VdShareLinkBackend::revoke_vd_stored_link`], marks
    /// `sends.status = 'revoked'` with `revoked_at_ms = now_ms`, and hard-deletes the ephemeral
    /// `send_payloads` row.
    pub async fn revoke(&self, id: Uuid, now_ms: u64) -> Result<RevokeLinkReport, StoreError> {
        self.vault.ensure_unlocked()?;

        let record = self.get(id)?;
        let report = self
            .backend
            .revoke_vd_stored_link(&record.pb_link_id, RevokeLinkOptions::default())
            .await?;

        let pb = self.vault.privatebase();
        let id_str = id.to_string();
        let payload_id_str = record.payload_id.to_string();

        pb.execute(
            "UPDATE sends SET status = ?1, revoked_at_ms = ?2 WHERE id = ?3",
            (
                send_status_to_str(SendStatus::Revoked),
                u64_to_i64_clamped(now_ms),
                id_str.as_str(),
            ),
        )
        .map_err(StoreError::from_privatebase)?;

        // Hard-delete the ephemeral send_payloads row so no plaintext lingers locally or in sync.
        pb.execute(
            "DELETE FROM send_payloads WHERE id = ?1",
            [payload_id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;

        self.vault.notify_change(ItemChangeEvent::SendsChanged);
        Ok(report)
    }

    /// Marks active Sends whose `expires_at_ms <= now_ms` as `expired` and hard-deletes every
    /// `send_payloads` row belonging to an expired or revoked Send.
    pub async fn cleanup_expired(&self, now_ms: u64) -> Result<SendCleanupReport, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let now_i64 = u64_to_i64_clamped(now_ms);
        let mut report = SendCleanupReport::default();

        // 1. Find active Sends that have passed their expiry timestamp.
        let expiring = pb
            .query(
                "SELECT id, payload_id \
                 FROM sends \
                 WHERE status = 'active' \
                   AND expires_at_ms IS NOT NULL \
                   AND expires_at_ms > 0 \
                   AND expires_at_ms <= ?1",
                [now_i64],
            )
            .map_err(StoreError::from_privatebase)?;

        for row in &expiring.rows {
            let Some(send_id) = row.as_str(0) else {
                continue;
            };
            let payload_id = row.as_str(1);

            let updated = pb
                .execute(
                    "UPDATE sends SET status = 'expired' WHERE id = ?1",
                    [send_id],
                )
                .map_err(StoreError::from_privatebase)?;
            if updated > 0 {
                report.expired_marked = report.expired_marked.saturating_add(1);
            }

            if let Some(pid) = payload_id {
                let deleted = pb
                    .execute("DELETE FROM send_payloads WHERE id = ?1", [pid])
                    .map_err(StoreError::from_privatebase)?;
                report.payloads_deleted = report
                    .payloads_deleted
                    .saturating_add(usize::try_from(deleted).unwrap_or(usize::MAX));
            }
        }

        // 2. Hard-delete any remaining send_payloads rows belonging to expired/revoked sends
        //    (for instance, synced from another device).
        let lingering = pb
            .query(
                "SELECT p.id \
                 FROM send_payloads p \
                 INNER JOIN sends s ON s.payload_id = p.id \
                 WHERE s.status IN ('expired', 'revoked')",
                (),
            )
            .map_err(StoreError::from_privatebase)?;

        for row in &lingering.rows {
            if let Some(pid) = row.as_str(0) {
                let deleted = pb
                    .execute("DELETE FROM send_payloads WHERE id = ?1", [pid])
                    .map_err(StoreError::from_privatebase)?;
                report.payloads_deleted = report
                    .payloads_deleted
                    .saturating_add(usize::try_from(deleted).unwrap_or(usize::MAX));
            }
        }

        if report.expired_marked > 0 || report.payloads_deleted > 0 {
            self.vault.notify_change(ItemChangeEvent::SendsChanged);
        }

        Ok(report)
    }

    /// Inspect the ephemeral `send_payloads` row for `payload_id`, returning its decoded
    /// [`SendPayloadDocument`] and optional sealed [`privatebase::BlobRef`].
    ///
    /// Returns `Ok(None)` once the payload row has been hard-deleted.
    pub fn read_ephemeral_payload(
        &self,
        payload_id: Uuid,
    ) -> Result<Option<(SendPayloadDocument, Option<privatebase::BlobRef>)>, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let pid_str = payload_id.to_string();
        let res = pb
            .query(
                "SELECT payload_json, attachment_ref FROM send_payloads WHERE id = ?1",
                [pid_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;

        let Some(row) = res.rows.first() else {
            return Ok(None);
        };
        let payload_json = row.as_str(0).ok_or_else(|| {
            StoreError::Schema("send_payloads.payload_json is not TEXT".to_owned())
        })?;
        let doc = decode_send_payload_json(payload_json)?;
        let blob_ref = row.get(1).and_then(blob_ref_from_sql_value);
        Ok(Some((doc, blob_ref)))
    }
}

fn decode_send_row(
    row: &QueryRow,
    opens_by_link: &HashMap<String, u32>,
) -> Result<SendRecord, StoreError> {
    let id_str = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("sends.id is not TEXT".to_owned()))?;
    let id = Uuid::parse_str(id_str)
        .map_err(|err| StoreError::Schema(format!("invalid sends.id UUID '{id_str}': {err}")))?;

    let payload_id_str = row
        .as_str(1)
        .ok_or_else(|| StoreError::Schema("sends.payload_id is not TEXT".to_owned()))?;
    let payload_id = Uuid::parse_str(payload_id_str).map_err(|err| {
        StoreError::Schema(format!(
            "invalid sends.payload_id UUID '{payload_id_str}': {err}"
        ))
    })?;

    let pb_link_id = row
        .as_str(2)
        .ok_or_else(|| StoreError::Schema("sends.pb_link_id is not TEXT".to_owned()))?
        .to_owned();

    let source_item_id = match row.as_str(3) {
        Some(s) if !s.is_empty() => Some(ItemId::parse_str(s).map_err(|err| {
            StoreError::Schema(format!("invalid sends.source_item_id '{s}': {err}"))
        })?),
        _ => None,
    };

    let name = row
        .as_str(4)
        .ok_or_else(|| StoreError::Schema("sends.name is not TEXT".to_owned()))?
        .to_owned();

    let kind = row
        .as_str(5)
        .and_then(send_kind_from_str)
        .unwrap_or(SendKind::Text);

    let status_str = row
        .as_str(6)
        .ok_or_else(|| StoreError::Schema("sends.status is not TEXT".to_owned()))?;
    let status = send_status_from_str(status_str)?;

    let max_opens = row
        .as_i64(7)
        .filter(|&v| v > 0)
        .and_then(|v| u32::try_from(v).ok());

    let stored_opens = row
        .as_i64(8)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let expires_at_ms = row
        .as_i64(9)
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());

    let created_at_ms = row
        .as_i64(10)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let revoked_at_ms = row
        .as_i64(11)
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());

    let opens = opens_by_link
        .get(&pb_link_id)
        .copied()
        .unwrap_or(0)
        .max(stored_opens);

    Ok(SendRecord {
        id,
        payload_id,
        pb_link_id,
        source_item_id,
        name,
        kind,
        status,
        max_opens,
        opens,
        expires_at_ms,
        created_at_ms,
        revoked_at_ms,
    })
}

fn load_pb_link_opens(pb: &privatebase::PrivateBase) -> HashMap<String, u32> {
    pb.share_links()
        .unwrap_or_default()
        .into_iter()
        .map(|link| (link.id, u32::try_from(link.opens).unwrap_or(u32::MAX)))
        .collect()
}
