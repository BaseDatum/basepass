// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Off-UI-thread Tokio worker handlers for Wave 3 (`W3-VIEWS`, BP-27, Seam W3-S3).
//!
//! Executes all sealed `BlobRef` attachment I/O (`VaultStore::{put_attachment, read_attachment,
//! delete_attachment}`), Arxiph Sends (`SendService`), and Arxiph Sensitive-Data Requests
//! (`RequestService`) on the background worker thread so the Rune UI thread never performs
//! blocking SQLite, disk, crypto, or network I/O.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arxiph_core::ItemType;
use arxiph_crypto::secret::ExposeSecret;
use arxiph_store::requests::RequestService;
use arxiph_store::sends::SendService;
use arxiph_store::{ArxiphVault, StoreError, VaultStore as _};

use crate::views_state::{MAX_INLINE_PREVIEW_BYTES, ViewsCommand, ViewsEvent};
use crate::worker::{WorkerEvent, WorkerInbox};

/// Wall-clock Unix milliseconds (used strictly inside the off-UI-thread worker).
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Push a locked event or non-fatal `ViewsEvent::Error` for a `StoreError`.
fn push_store_error(inbox: &WorkerInbox, context: &str, err: StoreError) {
    match err {
        StoreError::Locked | StoreError::SecretHandleInvalidated => {
            inbox.push(WorkerEvent::VaultLocked {
                reason: "Vault locked".to_owned(),
            });
        }
        StoreError::SendPlanRequired { message, .. } => {
            inbox.push(WorkerEvent::Views(ViewsEvent::SendPlanRequired { message }));
        }
        other => {
            inbox.push(WorkerEvent::Views(ViewsEvent::Error {
                message: format!("{context}: {other}"),
            }));
        }
    }
}

/// Execute one [`ViewsCommand`] against `vault` off the UI thread, pushing resulting
/// [`WorkerEvent::Views`] events into `inbox`.
///
/// Returns `true` when the vault's item list changed and the worker loop should schedule a
/// `WorkerCommand::RefreshVault`.
pub async fn handle_views_command(
    vault: Option<&Arc<ArxiphVault>>,
    cmd: ViewsCommand,
    inbox: &WorkerInbox,
) -> bool {
    let Some(vault) = vault else {
        inbox.push(WorkerEvent::Views(ViewsEvent::Error {
            message: "No vault is currently open.".to_owned(),
        }));
        return false;
    };

    match cmd {
        ViewsCommand::UploadAttachment {
            item_id,
            file_name,
            mime_type,
            bytes,
        } => {
            match vault
                .put_attachment(
                    item_id,
                    &file_name,
                    mime_type.as_deref(),
                    &bytes,
                    now_unix_ms(),
                )
                .await
            {
                Ok(meta) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::AttachmentUploaded {
                        item_id,
                        meta,
                    }));
                    true
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to attach encrypted file", err);
                    false
                }
            }
        }
        ViewsCommand::LoadAttachmentPreview {
            item_id,
            attachment_id,
            mime_type,
        } => match vault.read_attachment(item_id, attachment_id).await {
            Ok(bytes) => {
                if bytes.expose_secret().len() > MAX_INLINE_PREVIEW_BYTES {
                    // Drop `bytes` (zeroizes immediately) and report size limit cleanly.
                    drop(bytes);
                    inbox.push(WorkerEvent::Views(ViewsEvent::Error {
                        message: "Attachment exceeds the 2 MiB inline preview limit.".to_owned(),
                    }));
                } else {
                    inbox.push(WorkerEvent::Views(ViewsEvent::AttachmentPreviewLoaded {
                        attachment_id,
                        mime_type,
                        bytes,
                    }));
                }
                false
            }
            Err(err) => {
                push_store_error(inbox, "Failed to open encrypted attachment", err);
                false
            }
        },
        ViewsCommand::DeleteAttachment {
            item_id,
            attachment_id,
        } => match vault.delete_attachment(item_id, attachment_id).await {
            Ok(()) => {
                inbox.push(WorkerEvent::Views(ViewsEvent::AttachmentDeleted {
                    item_id,
                    attachment_id,
                }));
                true
            }
            Err(err) => {
                push_store_error(inbox, "Failed to delete attachment", err);
                false
            }
        },
        ViewsCommand::RefreshSends => {
            let service = SendService::new(vault);
            match service.list() {
                Ok(sends) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::SendsLoaded(sends)));
                }
                Err(err) => push_store_error(inbox, "Failed to list Sends", err),
            }
            false
        }
        ViewsCommand::CreateSend { request } => {
            let service = SendService::new(vault);
            let offline = request.available_offline;
            if offline {
                let vd = vault.virtual_device_status();
                tracing::info!(
                    access = ?vd.access,
                    code = ?vd.code,
                    "offline Send requested"
                );
            }
            match service.create(*request, now_unix_ms()).await {
                Ok(created) => {
                    if offline {
                        tracing::info!(
                            availability = ?created.availability,
                            "offline Send created"
                        );
                    }
                    inbox.push(WorkerEvent::Views(ViewsEvent::SendCreated(Box::new(
                        created,
                    ))));
                    if let Ok(sends) = service.list() {
                        inbox.push(WorkerEvent::Views(ViewsEvent::SendsLoaded(sends)));
                    }
                }
                Err(err) => {
                    if offline {
                        tracing::info!(code = ?err.privatebase_code(), "offline Send failed");
                    }
                    push_store_error(inbox, "Failed to create Send", err);
                }
            }
            false
        }
        ViewsCommand::RevokeSend { send_id } => {
            let service = SendService::new(vault);
            match service.revoke(send_id, now_unix_ms()).await {
                Ok(_report) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::SendRevoked { send_id }));
                    if let Ok(sends) = service.list() {
                        inbox.push(WorkerEvent::Views(ViewsEvent::SendsLoaded(sends)));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to revoke Send", err),
            }
            false
        }
        ViewsCommand::RefreshRequests => {
            let service = RequestService::new(vault);
            match service.list() {
                Ok(requests) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::RequestsLoaded(requests)));
                }
                Err(err) => push_store_error(inbox, "Failed to list Requests", err),
            }
            false
        }
        ViewsCommand::CreateRequest { request } => {
            let service = RequestService::new(vault);
            match service.create(*request, now_unix_ms()).await {
                Ok(created) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::RequestCreated(Box::new(
                        created,
                    ))));
                    if let Ok(requests) = service.list() {
                        inbox.push(WorkerEvent::Views(ViewsEvent::RequestsLoaded(requests)));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to create Request", err),
            }
            false
        }
        ViewsCommand::PollRequestSubmissions { request_id } => {
            let service = RequestService::new(vault);
            if let Err(err) = service.poll_submissions(now_unix_ms()).await {
                push_store_error(inbox, "Failed to poll submissions", err);
                return false;
            }
            if let Ok(requests) = service.list() {
                inbox.push(WorkerEvent::Views(ViewsEvent::RequestsLoaded(requests)));
            }
            match service.list_submissions(request_id) {
                Ok(submissions) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::SubmissionsLoaded {
                        request_id,
                        submissions,
                    }));
                }
                Err(err) => push_store_error(inbox, "Failed to load submissions", err),
            }
            false
        }
        ViewsCommand::ImportSubmission {
            submission_id,
            title,
        } => {
            let service = RequestService::new(vault);
            match service
                .import_submission_as_item(
                    submission_id,
                    ItemType::SecureNote,
                    title,
                    None,
                    now_unix_ms(),
                )
                .await
            {
                Ok(meta) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::SubmissionImported {
                        submission_id,
                        item_id: meta.id,
                    }));
                    true
                }
                Err(err) => {
                    push_store_error(inbox, "Failed to import submission into vault", err);
                    false
                }
            }
        }
        ViewsCommand::RevokeRequest { request_id } => {
            let service = RequestService::new(vault);
            match service.revoke(request_id, false, now_unix_ms()).await {
                Ok(_report) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::RequestRevoked {
                        request_id,
                    }));
                    if let Ok(requests) = service.list() {
                        inbox.push(WorkerEvent::Views(ViewsEvent::RequestsLoaded(requests)));
                    }
                }
                Err(err) => push_store_error(inbox, "Failed to revoke Request", err),
            }
            false
        }
    }
}
