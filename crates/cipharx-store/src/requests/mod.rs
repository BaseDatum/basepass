// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! CiphArx Sensitive-Data Requests (BP-18) over Private Base Request Links (`LINK_FLAG_COLLECT`).
//!
//! Creates one-way collection links whose signed `CollectManifestV1` embeds an ephemeral
//! post-quantum hybrid **X-Wing (`X25519 + ML-KEM-768`)** public wrapping key `pk_req` while
//! keeping `sk_req` strictly inside the requester's encrypted Private Base vault (`sk_req` never
//! appears in the request URL). Polls sealed submissions from the Virtual Device or direct device
//! intake, unwraps payloads into the `data_request_submissions.payload_secret` Secret Column and
//! stores inline file answers (v1 cap: [`MAX_REQUEST_SUBMISSION_BYTES`] = 32,764 bytes) as sealed
//! [`privatebase::BlobRef`] objects in `data_request_submissions.attachment_ref`, converts
//! approved submissions into typed `vault_items`, and auto-revokes fulfilled links when configured.

pub mod codec;
pub mod responder;

pub use responder::{
    OpenedRequestPrompt, delete_request_submission_record, inspect_external_request_link,
    submit_external_request_link,
};

use std::fmt;
use std::io::Read as _;

use cipharx_core::ItemType;
use cipharx_core::ids::{FolderId, ItemId};
use cipharx_core::item::ItemMetadata;
use cipharx_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt, secret_bytes, secret_string,
};
use privatebase::{
    BlobRef, Expiry, LinkAvailability, LinkPassword, LinkReach, OpenBlobOptions, QueryRow,
    QueryRowExt as _, RequestLinkOptions, RequestValue, RevokeRequestLinkOptions,
    RevokeRequestLinkReport, SecretValue, SqlValue, SyncEngineError,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::activity::{ActivityAction, ActivityEvent};
use crate::util::{local_device_id_string, new_uuid_v7, u64_to_i64_clamped};
use crate::watch::ItemChangeEvent;
use crate::{CipharxVault, StoreError, VaultStore as _};

use codec::{
    SUBMISSION_PAYLOAD_SCHEMA_VERSION, StoredAnswer, StoredAnswerValue, StoredSubmissionPayload,
    build_vault_item_from_submission, decode_prompt_schema, decode_stored_submission,
    encode_prompt_schema, encode_stored_submission, request_status_from_str, request_status_to_str,
    to_pb_field, validate_create_data_request, validate_submission_size,
};

/// Default Request link viewer base URL for CiphArx Requests (`https://link.cipharx.com/s/`,
/// fragment `#1<base64url>`, `LINK_FLAG_COLLECT = 0x10`).
///
/// CiphArx ships no server; when `CreateDataRequest::link_base` is `None`, Private Base
/// resolves the effective viewer URL from `LinkConfig` (`hosted_viewer_host` defaulting to
/// `link.cipharx.com`, plus optional `branded_viewer` pin), or falls back to
/// `DEFAULT_REQUEST_LINK_BASE` (`https://link.cipharx.com/s/`) so no Private Base default link
/// host is ever emitted.
pub const DEFAULT_REQUEST_LINK_BASE: &str = cipharx_core::DEFAULT_LINK_BASE_URL;

/// Maximum plaintext submission payload bytes supported in v1 (`link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES`).
///
/// Inline file answers must fit within this 32,764-byte submission envelope in v1; once unwrapped
/// by the requester they are persisted as sealed `BlobRef` entries in `data_request_submissions.attachment_ref`.
pub const MAX_REQUEST_SUBMISSION_BYTES: usize = link_core::LINK_COLLECT_MAX_SUBMISSION_BYTES;

/// Lifecycle state of a CiphArx Request (matches CRDT
/// `Ranked(["open", "fulfilled", "expired", "revoked"])`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Open,
    Fulfilled,
    Expired,
    Revoked,
}

/// One custom prompt field specification in a CiphArx Request form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFieldSpec {
    pub name: String,
    pub label: String,
    pub kind: RequestFieldKindDto,
    pub required: bool,
}

/// Field value type accepted by a Request prompt field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestFieldKindDto {
    Text,
    Secret,
    Multiline,
    File,
}

/// Input parameters for creating a CiphArx sensitive-data Request link.
#[derive(Clone)]
pub struct CreateDataRequest {
    pub title: String,
    pub message: Option<String>,
    pub requester_label: Option<String>,
    pub fields: Vec<RequestFieldSpec>,
    pub target_folder_id: Option<FolderId>,
    pub expires: Expiry,
    pub password_mode: LinkPassword,
    pub max_submissions: u32,
    pub auto_revoke_on_fulfilled: bool,
    pub link_base: Option<String>,
}

impl fmt::Debug for CreateDataRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateDataRequest")
            .field("title", &self.title)
            .field("message", &self.message)
            .field("requester_label", &self.requester_label)
            .field("fields", &self.fields)
            .field("target_folder_id", &self.target_folder_id)
            .field("expires", &self.expires)
            .field("password_mode", &self.password_mode)
            .field("max_submissions", &self.max_submissions)
            .field("auto_revoke_on_fulfilled", &self.auto_revoke_on_fulfilled)
            .field("link_base", &self.link_base)
            .finish()
    }
}

/// Persisted metadata summary of a CiphArx Request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataRequestRecord {
    pub id: Uuid,
    pub pb_collect_link_id: String,
    pub title: String,
    pub fields: Vec<RequestFieldSpec>,
    pub target_folder_id: Option<FolderId>,
    pub status: RequestStatus,
    pub max_submissions: u32,
    pub submission_count: u32,
    pub auto_revoke_on_fulfilled: bool,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
}

/// Newly created CiphArx Request including its shareable URL (`sk_req` is NEVER in the URL)
/// and optional generated passphrase.
#[derive(Clone)]
pub struct CreatedDataRequest {
    pub record: DataRequestRecord,
    pub url: SecretString,
    pub generated_password: Option<SecretString>,
    pub availability: LinkAvailability,
    pub warnings: Vec<String>,
}

impl fmt::Debug for CreatedDataRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedDataRequest")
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

/// Decrypted submission received for a CiphArx Request, redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct RequestSubmissionRecord {
    pub id: Uuid,
    pub request_id: Uuid,
    pub pb_submission_id: String,
    pub responder_label: Option<String>,
    pub answers: Vec<SubmittedAnswer>,
    pub imported_item_id: Option<ItemId>,
    pub received_at_ms: u64,
}

impl fmt::Debug for RequestSubmissionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSubmissionRecord")
            .field("id", &self.id)
            .field("request_id", &self.request_id)
            .field("pb_submission_id", &self.pb_submission_id)
            .field("responder_label", &self.responder_label)
            .field("answers", &self.answers)
            .field("imported_item_id", &self.imported_item_id)
            .field("received_at_ms", &self.received_at_ms)
            .finish()
    }
}

/// One named answer inside a [`RequestSubmissionRecord`], redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct SubmittedAnswer {
    pub name: String,
    pub value: SubmittedAnswerValue,
}

impl fmt::Debug for SubmittedAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmittedAnswer")
            .field("name", &self.name)
            .field("value", &self.value)
            .finish()
    }
}

/// Value carried by a [`SubmittedAnswer`], redacted in [`fmt::Debug`] and zeroized on drop.
#[derive(Clone)]
pub enum SubmittedAnswerValue {
    Text(SecretString),
    File {
        name: String,
        mime: String,
        bytes: SecretBytes,
    },
}

impl fmt::Debug for SubmittedAnswerValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(_) => f.debug_tuple("Text").field(&REDACTED).finish(),
            Self::File { name, mime, .. } => f
                .debug_struct("File")
                .field("name", name)
                .field("mime", mime)
                .field("bytes", &REDACTED)
                .finish(),
        }
    }
}

/// High-level service managing CiphArx sensitive-data Requests inside a [`CipharxVault`].
pub struct RequestService<'a> {
    vault: &'a CipharxVault,
}

impl fmt::Debug for RequestService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestService")
            .field("vault_id", &self.vault.vault_id())
            .finish()
    }
}

impl<'a> RequestService<'a> {
    /// Construct a [`RequestService`] bound to `vault`.
    #[must_use]
    pub const fn new(vault: &'a CipharxVault) -> Self {
        Self { vault }
    }

    /// Create a new sensitive-data Request link (`LINK_FLAG_COLLECT`), keeping the ephemeral
    /// X-Wing `sk_req` strictly inside Private Base's encrypted vault and persisting metadata in
    /// `data_requests`.
    pub async fn create(
        &self,
        req: CreateDataRequest,
        now_ms: u64,
    ) -> Result<CreatedDataRequest, StoreError> {
        self.vault.ensure_unlocked()?;

        let (explicit_link_base, _validated_expires_ms) =
            validate_create_data_request(&req, now_ms)?;
        let pb = self.vault.privatebase();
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
                _ => Some(DEFAULT_REQUEST_LINK_BASE.to_owned()),
            },
        };

        let pb_fields: Vec<privatebase::RequestField> =
            req.fields.iter().map(to_pb_field).collect();
        let pb_opts = RequestLinkOptions {
            title: req.title.clone(),
            message: req.message.clone(),
            requester_label: req.requester_label.clone(),
            fields: pb_fields,
            expires: req.expires.clone(),
            password: req.password_mode.clone(),
            max_submissions: req.max_submissions,
            reach: LinkReach::Auto,
            link_base,
        };

        let pb_link = pb
            .create_request_link(pb_opts)
            .await
            .map_err(StoreError::from_privatebase)?;

        let request_id = new_uuid_v7(now_ms)?;
        let request_id_str = request_id.to_string();
        let prompt_schema_json = encode_prompt_schema(&req.fields, req.auto_revoke_on_fulfilled)?;

        let mut cols: Vec<&'static str> = vec![
            "id",
            "pb_collect_link_id",
            "title",
            "prompt_schema_json",
            "status",
            "max_submissions",
            "submission_count",
            "auto_revoke_on_fulfilled",
            "expires_at_ms",
            "created_at_ms",
        ];
        let mut vals: Vec<SqlValue> = vec![
            SqlValue::Text(request_id_str.clone()),
            SqlValue::Text(pb_link.id.clone()),
            SqlValue::Text(req.title.clone()),
            SqlValue::Text(prompt_schema_json),
            SqlValue::Text(request_status_to_str(RequestStatus::Open).to_owned()),
            SqlValue::Integer(i64::from(req.max_submissions)),
            SqlValue::Integer(0),
            SqlValue::Integer(i64::from(req.auto_revoke_on_fulfilled)),
            SqlValue::Integer(u64_to_i64_clamped(pb_link.expires_at_ms)),
            SqlValue::Integer(u64_to_i64_clamped(now_ms)),
        ];
        if let Some(folder_id) = req.target_folder_id {
            cols.push("target_folder_id");
            vals.push(SqlValue::Text(folder_id.to_string()));
        }

        let placeholders = (1..=cols.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "INSERT INTO data_requests ({}) VALUES ({placeholders})",
            cols.join(", ")
        );
        if let Err(err) = pb.execute(&sql, vals) {
            let _ = pb
                .revoke_request_link(&pb_link.id, RevokeRequestLinkOptions { purge: true })
                .await;
            return Err(StoreError::from_privatebase(err));
        }

        let record = DataRequestRecord {
            id: request_id,
            pb_collect_link_id: pb_link.id,
            title: req.title,
            fields: req.fields,
            target_folder_id: req.target_folder_id,
            status: RequestStatus::Open,
            max_submissions: req.max_submissions,
            submission_count: 0,
            auto_revoke_on_fulfilled: req.auto_revoke_on_fulfilled,
            expires_at_ms: pb_link.expires_at_ms,
            created_at_ms: now_ms,
            revoked_at_ms: None,
        };

        self.vault.notify_change(ItemChangeEvent::RequestsChanged);

        Ok(CreatedDataRequest {
            record,
            url: secret_string(pb_link.url),
            generated_password: pb_link.password.map(secret_string),
            availability: pb_link.availability,
            warnings: pb_link.warnings,
        })
    }

    /// List all sensitive-data Requests recorded in this vault, newest first.
    pub fn list(&self) -> Result<Vec<DataRequestRecord>, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let result = pb
            .query(
                "SELECT id, pb_collect_link_id, title, prompt_schema_json, target_folder_id, \
                        status, max_submissions, submission_count, auto_revoke_on_fulfilled, \
                        expires_at_ms, created_at_ms, revoked_at_ms \
                 FROM data_requests \
                 ORDER BY created_at_ms DESC",
                (),
            )
            .map_err(StoreError::from_privatebase)?;

        result.rows.iter().map(decode_request_row).collect()
    }

    /// Pull pending sealed submissions from the Virtual Device (and inspect device-intake
    /// submissions already stored in Private Base), unwrap them with `sk_req`, store decrypted
    /// payloads into `data_request_submissions.payload_secret` (and inline file answers as sealed
    /// `BlobRef`s in `attachment_ref`), and auto-revoke fulfilled links when configured.
    pub async fn poll_submissions(
        &self,
        now_ms: u64,
    ) -> Result<Vec<RequestSubmissionRecord>, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        // Pull any pending sealed submissions from the VD (returns Ok with stored=0 when no VD).
        let _fetch_report = pb
            .fetch_request_submissions()
            .await
            .map_err(StoreError::from_privatebase)?;

        let requests = self.list()?;
        let mut newly_received = Vec::new();

        for req in requests {
            let req_id_str = req.id.to_string();

            // Mark open requests expired if past deadline (still check VD retention window below).
            let mut effective_status = req.status;
            if effective_status == RequestStatus::Open && now_ms >= req.expires_at_ms {
                pb.execute(
                    "UPDATE data_requests SET status = ?1 WHERE id = ?2",
                    (
                        request_status_to_str(RequestStatus::Expired),
                        req_id_str.as_str(),
                    ),
                )
                .map_err(StoreError::from_privatebase)?;
                effective_status = RequestStatus::Expired;
            }

            // List sealed submissions Private Base holds for this collect link.
            let pb_subs = match pb.request_submissions(&req.pb_collect_link_id) {
                Ok(list) => list,
                Err(err)
                    if privatebase::error_code(&err)
                        == privatebase::error_codes::LINK_NOT_FOUND =>
                {
                    continue;
                }
                Err(err) => return Err(StoreError::from_privatebase(err)),
            };

            let mut current_count = req.submission_count;

            for sub_info in pb_subs {
                // Skip submissions already ingested into `data_request_submissions`.
                let existing = pb
                    .query(
                        "SELECT id FROM data_request_submissions WHERE pb_submission_id = ?1",
                        [sub_info.id.as_str()],
                    )
                    .map_err(StoreError::from_privatebase)?;
                if !existing.rows.is_empty() {
                    continue;
                }

                // Decrypt submission with X-Wing sk_req inside Private Base.
                let pb_sub = pb
                    .open_request_submission(&sub_info.id)
                    .map_err(StoreError::from_privatebase)?;

                let answers = convert_pb_answers(&pb_sub.answers);
                validate_submission_size(&answers)?;

                let received_at_ms = if pb_sub.received_at_ms > 0 {
                    pb_sub.received_at_ms
                } else {
                    now_ms
                };
                let ingested = self
                    .persist_ingested_submission(
                        req.id,
                        &pb_sub.id,
                        None,
                        answers,
                        received_at_ms,
                        now_ms,
                    )
                    .await?;

                current_count = current_count.saturating_add(1);
                newly_received.push(ingested);
            }

            if current_count >= req.max_submissions && effective_status == RequestStatus::Open {
                if req.auto_revoke_on_fulfilled {
                    let _ = pb
                        .revoke_request_link(
                            &req.pb_collect_link_id,
                            RevokeRequestLinkOptions { purge: false },
                        )
                        .await
                        .map_err(StoreError::from_privatebase)?;
                    pb.execute(
                        "UPDATE data_requests SET status = ?1, revoked_at_ms = ?2 WHERE id = ?3",
                        (
                            request_status_to_str(RequestStatus::Revoked),
                            u64_to_i64_clamped(now_ms),
                            req_id_str.as_str(),
                        ),
                    )
                    .map_err(StoreError::from_privatebase)?;
                } else {
                    pb.execute(
                        "UPDATE data_requests SET status = ?1 WHERE id = ?2",
                        (
                            request_status_to_str(RequestStatus::Fulfilled),
                            req_id_str.as_str(),
                        ),
                    )
                    .map_err(StoreError::from_privatebase)?;
                }
            }
        }

        if !newly_received.is_empty() {
            self.vault.notify_change(ItemChangeEvent::RequestsChanged);
        }

        Ok(newly_received)
    }

    /// List all decrypted submissions stored locally for `request_id`, oldest first.
    pub fn list_submissions(
        &self,
        request_id: Uuid,
    ) -> Result<Vec<RequestSubmissionRecord>, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let req_id_str = request_id.to_string();
        let result = pb
            .query(
                "SELECT id, request_id, pb_submission_id, responder_label, \
                        imported_item_id, received_at_ms \
                 FROM data_request_submissions \
                 WHERE request_id = ?1 \
                 ORDER BY received_at_ms ASC",
                [req_id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;

        let mut records = Vec::with_capacity(result.rows.len());
        for row in &result.rows {
            records.push(self.decode_submission_row(row)?);
        }
        Ok(records)
    }

    /// Imports a received submission into `vault_items` (and seals any file answer as a
    /// [`BlobRef`] attachment via [`crate::VaultStore::put_attachment`]).
    pub async fn import_submission_as_item(
        &self,
        submission_id: Uuid,
        item_type: ItemType,
        title: String,
        folder_id: Option<FolderId>,
        now_ms: u64,
    ) -> Result<ItemMetadata, StoreError> {
        self.vault.ensure_unlocked()?;

        let pb = self.vault.privatebase();
        let sub_id_str = submission_id.to_string();
        let result = pb
            .query(
                "SELECT id, request_id, pb_submission_id, responder_label, \
                        imported_item_id, received_at_ms \
                 FROM data_request_submissions \
                 WHERE id = ?1",
                [sub_id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;

        let Some(row) = result.rows.first() else {
            return Err(StoreError::NotFound {
                kind: "data_request_submission",
                id: sub_id_str,
            });
        };

        let submission = self.decode_submission_row(row)?;

        // Fall back to the parent request's target_folder_id if caller omitted folder_id.
        let effective_folder_id = match folder_id {
            Some(fid) => Some(fid),
            None => self.lookup_request_target_folder(submission.request_id)?,
        };

        let item_id = ItemId::from_uuid(new_uuid_v7(now_ms)?);
        let (item, attachments) = build_vault_item_from_submission(
            &submission,
            self.vault.vault_id(),
            item_id,
            item_type,
            title,
            effective_folder_id,
            now_ms,
        )?;

        let mut meta = self.vault.put_item(&item, now_ms).await?;

        for att in attachments {
            let att_meta = self
                .vault
                .put_attachment(
                    meta.id,
                    &att.file_name,
                    att.mime_type.as_deref(),
                    &att.bytes,
                    now_ms,
                )
                .await?;
            meta.attachments.push(att_meta);
        }

        pb.execute(
            "UPDATE data_request_submissions SET imported_item_id = ?1 WHERE id = ?2",
            (meta.id.to_string(), sub_id_str.as_str()),
        )
        .map_err(StoreError::from_privatebase)?;

        Ok(meta)
    }

    /// Revoke a Request link, stopping further submissions and optionally crypto-shredding keys
    /// and deleting stored submissions when `purge` is `true`.
    pub async fn revoke(
        &self,
        id: Uuid,
        purge: bool,
        now_ms: u64,
    ) -> Result<RevokeRequestLinkReport, StoreError> {
        self.vault.ensure_unlocked()?;

        let record = self.get_request(id)?;
        let pb = self.vault.privatebase();
        let report = pb
            .revoke_request_link(
                &record.pb_collect_link_id,
                RevokeRequestLinkOptions { purge },
            )
            .await
            .map_err(StoreError::from_privatebase)?;

        let id_str = id.to_string();
        pb.execute(
            "UPDATE data_requests SET status = ?1, revoked_at_ms = ?2 WHERE id = ?3",
            (
                request_status_to_str(RequestStatus::Revoked),
                u64_to_i64_clamped(now_ms),
                id_str.as_str(),
            ),
        )
        .map_err(StoreError::from_privatebase)?;

        if purge {
            pb.execute(
                "DELETE FROM data_request_submissions WHERE request_id = ?1",
                [id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;
        }

        self.vault.notify_change(ItemChangeEvent::RequestsChanged);
        Ok(report)
    }

    /// Store an already-unwrapped submission into `data_request_submissions` (`payload_secret`
    /// Secret Column + sealed `BlobRef` `attachment_ref`), increment `data_requests.submission_count`,
    /// and log a metadata-only [`ActivityAction::RequestReceived`] event.
    ///
    /// Used internally by [`Self::poll_submissions`] and available for end-to-end integration tests
    /// that unwrap a `link-core` submission directly without a live Virtual Device server.
    pub async fn ingest_decrypted_submission(
        &self,
        request_id: Uuid,
        pb_submission_id: &str,
        responder_label: Option<String>,
        answers: Vec<SubmittedAnswer>,
        received_at_ms: u64,
        now_ms: u64,
    ) -> Result<RequestSubmissionRecord, StoreError> {
        self.vault.ensure_unlocked()?;
        let req = self.get_request(request_id)?;
        validate_submission_size(&answers)?;

        let record = self
            .persist_ingested_submission(
                request_id,
                pb_submission_id,
                responder_label,
                answers,
                received_at_ms,
                now_ms,
            )
            .await?;

        let next_count = req.submission_count.saturating_add(1);
        if next_count >= req.max_submissions && req.status == RequestStatus::Open {
            let pb = self.vault.privatebase();
            let req_id_str = request_id.to_string();
            if req.auto_revoke_on_fulfilled {
                let _ = pb
                    .revoke_request_link(
                        &req.pb_collect_link_id,
                        RevokeRequestLinkOptions { purge: false },
                    )
                    .await;
                pb.execute(
                    "UPDATE data_requests SET status = ?1, revoked_at_ms = ?2 WHERE id = ?3",
                    (
                        request_status_to_str(RequestStatus::Revoked),
                        u64_to_i64_clamped(now_ms),
                        req_id_str.as_str(),
                    ),
                )
                .map_err(StoreError::from_privatebase)?;
            } else {
                pb.execute(
                    "UPDATE data_requests SET status = ?1 WHERE id = ?2",
                    (
                        request_status_to_str(RequestStatus::Fulfilled),
                        req_id_str.as_str(),
                    ),
                )
                .map_err(StoreError::from_privatebase)?;
            }
        }

        self.vault.notify_change(ItemChangeEvent::RequestsChanged);
        Ok(record)
    }

    async fn persist_ingested_submission(
        &self,
        request_id: Uuid,
        pb_submission_id: &str,
        responder_label: Option<String>,
        answers: Vec<SubmittedAnswer>,
        received_at_ms: u64,
        now_ms: u64,
    ) -> Result<RequestSubmissionRecord, StoreError> {
        let pb = self.vault.privatebase();
        let sub_id = new_uuid_v7(now_ms)?;
        let sub_id_str = sub_id.to_string();
        let req_id_str = request_id.to_string();

        // Seal any file answers into Private Base's sealed blob store; record the first file's
        // BlobRef in `data_request_submissions.attachment_ref` and all BlobRefs inside
        // `payload_secret` so multi-file submissions stay lossless.
        let mut primary_attachment_ref: Option<BlobRef> = None;
        let mut stored_answers = Vec::with_capacity(answers.len());

        for answer in &answers {
            match &answer.value {
                SubmittedAnswerValue::Text(secret) => {
                    stored_answers.push(StoredAnswer {
                        name: answer.name.clone(),
                        value: StoredAnswerValue::Text {
                            value: secret.clone(),
                        },
                    });
                }
                SubmittedAnswerValue::File { name, mime, bytes } => {
                    let mut blob_ref = pb
                        .put_blob(bytes.expose_secret())
                        .map_err(StoreError::from_privatebase)?;
                    blob_ref.name = Some(name.clone());
                    blob_ref.media_type = (!mime.is_empty()).then(|| mime.clone());
                    let ref_bytes = blob_ref.to_value_bytes();
                    if primary_attachment_ref.is_none() {
                        primary_attachment_ref = Some(blob_ref);
                    }
                    stored_answers.push(StoredAnswer {
                        name: answer.name.clone(),
                        value: StoredAnswerValue::File {
                            name: name.clone(),
                            mime: mime.clone(),
                            blob_ref_bytes: ref_bytes,
                        },
                    });
                }
            }
        }

        let stored_payload = StoredSubmissionPayload {
            schema_version: SUBMISSION_PAYLOAD_SCHEMA_VERSION,
            answers: stored_answers,
        };
        let encoded_secret = encode_stored_submission(&stored_payload)?;

        // Insert metadata row first (omitting optional columns when absent).
        let mut cols: Vec<&'static str> =
            vec!["id", "request_id", "pb_submission_id", "received_at_ms"];
        let mut vals: Vec<SqlValue> = vec![
            SqlValue::Text(sub_id_str.clone()),
            SqlValue::Text(req_id_str.clone()),
            SqlValue::Text(pb_submission_id.to_owned()),
            SqlValue::Integer(u64_to_i64_clamped(received_at_ms)),
        ];
        if let Some(ref label) = responder_label {
            cols.push("responder_label");
            vals.push(SqlValue::Text(label.clone()));
        }
        if let Some(ref blob_ref) = primary_attachment_ref {
            cols.push("attachment_ref");
            vals.push(SqlValue::Blob(blob_ref.to_value_bytes()));
        }

        let placeholders = (1..=cols.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let insert_sql = format!(
            "INSERT INTO data_request_submissions ({}) VALUES ({placeholders})",
            cols.join(", ")
        );
        pb.execute(&insert_sql, vals)
            .map_err(StoreError::from_privatebase)?;

        // Write decrypted submission answers strictly into the declared Secret Column.
        let secret_res = pb.set_secret(
            "data_request_submissions",
            [sub_id_str.as_str()],
            "payload_secret",
            SecretValue::Blob(encoded_secret),
        );
        if let Err(err) = secret_res {
            let _ = pb.execute(
                "DELETE FROM data_request_submissions WHERE id = ?1",
                [sub_id_str.as_str()],
            );
            return Err(StoreError::from_privatebase(err));
        }

        // Increment CRDT Counter column `submission_count`.
        pb.execute(
            "UPDATE data_requests SET submission_count = submission_count + 1 WHERE id = ?1",
            [req_id_str.as_str()],
        )
        .map_err(StoreError::from_privatebase)?;

        // Record metadata-only ActivityEvent (zero secrets).
        if let Ok(event_id) = new_uuid_v7(now_ms) {
            let detail_json = serde_json::json!({
                "request_id": req_id_str,
                "submission_id": sub_id_str,
                "pb_submission_id": pb_submission_id,
                "answer_count": answers.len(),
            })
            .to_string();
            let event = ActivityEvent {
                id: event_id,
                item_id: None,
                action: ActivityAction::RequestReceived,
                actor_device_id: local_device_id_string(pb),
                detail_json,
                occurred_at_ms: now_ms,
            };
            let _ = self.vault.record_activity(&event).await;
        }

        Ok(RequestSubmissionRecord {
            id: sub_id,
            request_id,
            pb_submission_id: pb_submission_id.to_owned(),
            responder_label,
            answers,
            imported_item_id: None,
            received_at_ms,
        })
    }

    fn get_request(&self, id: Uuid) -> Result<DataRequestRecord, StoreError> {
        let pb = self.vault.privatebase();
        let id_str = id.to_string();
        let result = pb
            .query(
                "SELECT id, pb_collect_link_id, title, prompt_schema_json, target_folder_id, \
                        status, max_submissions, submission_count, auto_revoke_on_fulfilled, \
                        expires_at_ms, created_at_ms, revoked_at_ms \
                 FROM data_requests \
                 WHERE id = ?1",
                [id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;

        let Some(row) = result.rows.first() else {
            return Err(StoreError::NotFound {
                kind: "data_request",
                id: id_str,
            });
        };
        decode_request_row(row)
    }

    fn lookup_request_target_folder(
        &self,
        request_id: Uuid,
    ) -> Result<Option<FolderId>, StoreError> {
        let pb = self.vault.privatebase();
        let req_id_str = request_id.to_string();
        let result = pb
            .query(
                "SELECT target_folder_id FROM data_requests WHERE id = ?1",
                [req_id_str.as_str()],
            )
            .map_err(StoreError::from_privatebase)?;
        let Some(row) = result.rows.first() else {
            return Ok(None);
        };
        match row.as_str(0) {
            Some(s) if !s.is_empty() => Ok(Some(FolderId::parse_str(s).map_err(|err| {
                StoreError::Schema(format!(
                    "invalid data_requests.target_folder_id '{s}': {err}"
                ))
            })?)),
            _ => Ok(None),
        }
    }

    fn decode_submission_row(&self, row: &QueryRow) -> Result<RequestSubmissionRecord, StoreError> {
        let pb = self.vault.privatebase();

        let id_str = row.as_str(0).ok_or_else(|| {
            StoreError::Schema("data_request_submissions.id is not TEXT".to_owned())
        })?;
        let id = Uuid::parse_str(id_str).map_err(|err| {
            StoreError::Schema(format!(
                "invalid data_request_submissions.id UUID '{id_str}': {err}"
            ))
        })?;

        let req_id_str = row.as_str(1).ok_or_else(|| {
            StoreError::Schema("data_request_submissions.request_id is not TEXT".to_owned())
        })?;
        let request_id = Uuid::parse_str(req_id_str).map_err(|err| {
            StoreError::Schema(format!(
                "invalid data_request_submissions.request_id UUID '{req_id_str}': {err}"
            ))
        })?;

        let pb_submission_id = row
            .as_str(2)
            .ok_or_else(|| {
                StoreError::Schema(
                    "data_request_submissions.pb_submission_id is not TEXT".to_owned(),
                )
            })?
            .to_owned();

        let responder_label = row.as_str(3).filter(|s| !s.is_empty()).map(str::to_owned);

        let imported_item_id = match row.as_str(4) {
            Some(s) if !s.is_empty() => Some(ItemId::parse_str(s).map_err(|err| {
                StoreError::Schema(format!(
                    "invalid data_request_submissions.imported_item_id '{s}': {err}"
                ))
            })?),
            _ => None,
        };

        let received_at_ms = row
            .as_i64(5)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);

        let secret_handle = pb
            .get_secret("data_request_submissions", [id_str], "payload_secret")
            .map_err(StoreError::from_privatebase)?;

        let answers = match secret_handle {
            None => Vec::new(),
            Some(handle) => {
                let raw_bytes = handle
                    .reveal_bytes()
                    .map_err(StoreError::from_privatebase)?;
                let stored = decode_stored_submission(raw_bytes.as_slice())?;
                drop(raw_bytes);
                drop(handle);

                let mut out = Vec::with_capacity(stored.answers.len());
                for item in stored.answers {
                    let value = match item.value {
                        StoredAnswerValue::Text { value } => SubmittedAnswerValue::Text(value),
                        StoredAnswerValue::File {
                            name,
                            mime,
                            blob_ref_bytes,
                        } => {
                            let blob_ref =
                                BlobRef::from_value_bytes(&blob_ref_bytes).ok_or_else(|| {
                                    StoreError::Blob(format!(
                                        "invalid BlobRef in request submission '{id_str}'"
                                    ))
                                })?;
                            let mut reader = pb
                                .open_blob(&blob_ref, OpenBlobOptions::fail_fast())
                                .map_err(StoreError::from_privatebase)?;
                            let mut raw = Zeroizing::new(Vec::new());
                            if let Err(io_err) = reader.read_to_end(&mut raw) {
                                if let Some(pb_err) = io_err
                                    .get_ref()
                                    .and_then(|e| e.downcast_ref::<SyncEngineError>())
                                    && matches!(pb_err, SyncEngineError::DatabaseLocked(_))
                                {
                                    return Err(StoreError::Locked);
                                }
                                return Err(StoreError::Io(io_err));
                            }
                            let bytes = secret_bytes(std::mem::take(&mut *raw));
                            SubmittedAnswerValue::File { name, mime, bytes }
                        }
                    };
                    out.push(SubmittedAnswer {
                        name: item.name,
                        value,
                    });
                }
                out
            }
        };

        Ok(RequestSubmissionRecord {
            id,
            request_id,
            pb_submission_id,
            responder_label,
            answers,
            imported_item_id,
            received_at_ms,
        })
    }
}

fn convert_pb_answers(pb_answers: &[privatebase::RequestAnswer]) -> Vec<SubmittedAnswer> {
    pb_answers
        .iter()
        .map(|ans| {
            let value = match &ans.value {
                RequestValue::Text(text) => SubmittedAnswerValue::Text(secret_string(text.clone())),
                RequestValue::File { name, mime, bytes } => SubmittedAnswerValue::File {
                    name: name.clone(),
                    mime: mime.clone(),
                    bytes: secret_bytes(bytes.clone()),
                },
            };
            SubmittedAnswer {
                name: ans.name.clone(),
                value,
            }
        })
        .collect()
}

fn decode_request_row(row: &QueryRow) -> Result<DataRequestRecord, StoreError> {
    let id_str = row
        .as_str(0)
        .ok_or_else(|| StoreError::Schema("data_requests.id is not TEXT".to_owned()))?;
    let id = Uuid::parse_str(id_str).map_err(|err| {
        StoreError::Schema(format!("invalid data_requests.id UUID '{id_str}': {err}"))
    })?;

    let pb_collect_link_id = row
        .as_str(1)
        .ok_or_else(|| {
            StoreError::Schema("data_requests.pb_collect_link_id is not TEXT".to_owned())
        })?
        .to_owned();

    let title = row
        .as_str(2)
        .ok_or_else(|| StoreError::Schema("data_requests.title is not TEXT".to_owned()))?
        .to_owned();

    let prompt_schema_json = row.as_str(3).ok_or_else(|| {
        StoreError::Schema("data_requests.prompt_schema_json is not TEXT".to_owned())
    })?;
    let (fields, schema_auto_revoke) = decode_prompt_schema(prompt_schema_json)?;

    let target_folder_id = match row.as_str(4) {
        Some(s) if !s.is_empty() => Some(FolderId::parse_str(s).map_err(|err| {
            StoreError::Schema(format!(
                "invalid data_requests.target_folder_id '{s}': {err}"
            ))
        })?),
        _ => None,
    };

    let status_str = row
        .as_str(5)
        .ok_or_else(|| StoreError::Schema("data_requests.status is not TEXT".to_owned()))?;
    let status = request_status_from_str(status_str)?;

    let max_submissions = row
        .as_i64(6)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1);

    let submission_count = row
        .as_i64(7)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);

    let auto_revoke_on_fulfilled = row.as_bool(8).unwrap_or(schema_auto_revoke);

    let expires_at_ms = row
        .as_i64(9)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let created_at_ms = row
        .as_i64(10)
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0);

    let revoked_at_ms = row
        .as_i64(11)
        .filter(|&v| v > 0)
        .and_then(|v| u64::try_from(v).ok());

    Ok(DataRequestRecord {
        id,
        pb_collect_link_id,
        title,
        fields,
        target_folder_id,
        status,
        max_submissions,
        submission_count,
        auto_revoke_on_fulfilled,
        expires_at_ms,
        created_at_ms,
        revoked_at_ms,
    })
}
