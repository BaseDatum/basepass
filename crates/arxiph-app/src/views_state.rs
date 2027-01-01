// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Wave 3 (`W3-VIEWS`, BP-27, Seam W3-S3) owned UI state, worker commands/events,
//! state-mutation helpers, and deterministic headless scenes for:
//! - Hero TOTP well (`ProgressCircle` + zero-rebuild `Live<f32>` ticks + QR export)
//! - Anchored Password / Passphrase / PIN generator popover (`zxcvbn` strength meter)
//! - Sealed `BlobRef` attachments & zero-disk preview modal (2 MiB cap, zeroized on drop)
//! - Arxiph Sends list, creation modal, vector `fast_qr` QR modal, and `E6012` callout
//! - Arxiph Sensitive-Data Requests list, creation modal, and sealed submission inbox

use std::fmt;
use std::time::Duration;

use arxiph_core::ItemType;
use arxiph_core::generator::{
    GeneratedSecret, GeneratorConfig, PassphraseConfig, PasswordConfig, PinConfig, generate,
};
use arxiph_core::ids::{AttachmentId, FolderId, ItemId};
use arxiph_core::item::{
    AttachmentMeta, ItemContent, ItemMetadata, ItemPayload, NoteFormat, SecureNoteItem, VaultItem,
};
use arxiph_core::strength::{StrengthScore, estimate_password_strength};
use arxiph_crypto::secret::{
    ExposeSecret, REDACTED, SecretBytes, SecretString, redacted_opt, secret_bytes, secret_string,
};
use arxiph_store::requests::responder::OpenedRequestPrompt;
use arxiph_store::requests::{
    CreateDataRequest, CreatedDataRequest, DataRequestRecord, RequestFieldKindDto,
    RequestFieldSpec, RequestStatus, RequestSubmissionRecord, SubmittedAnswer,
    SubmittedAnswerValue,
};
use arxiph_store::sends::{
    CreateSendRequest, CreatedSend, DEFAULT_SEND_LINK_BASE, SendKind, SendRecord, SendStatus,
};
use privatebase::{Expiry, LinkAvailability, LinkPassword};
use rune::{Live, LiveRegion, TextEdit, Tx, WakeKey};
use uuid::Uuid;

use crate::state::{
    AppState, NavSection, SCENE_UNIX_MS, SCENE_UNIX_SECS, SceneEntry, ThemeOverride,
    VaultListEntry, VaultSession, ZeroizingVaultState, demo_vault_state,
};
use crate::worker::WorkerCommand;

/// Maximum plaintext byte size permitted for zero-disk inline attachment previews (2 MiB).
pub const MAX_INLINE_PREVIEW_BYTES: usize = 2 * 1024 * 1024;

/// Maximum attachment upload size read from a user-picked file handle (64 MiB).
pub const MAX_ATTACHMENT_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Keyed wake identifier used for 1-second TOTP countdown wakes when a TOTP item is active.
pub const TOTP_WAKE_KEY: WakeKey = WakeKey::new(0x4250_544F_5450_0001);

/// Default expiry duration in hours when creating a new Send (7 days).
pub const DEFAULT_SEND_EXPIRY_HOURS: u64 = 168;

/// Zero-rebuild TOTP progress ring state (`Live<f32>`).
pub struct TotpLiveState {
    /// Progress fraction `0.0..=1.0` (`remaining / period`), mutated via `Live::set` + `Tx::live_only()`.
    pub progress: Live<f32>,
    /// Last displayed remaining seconds (`<= 5` triggers urgency danger tint + icon + label).
    pub remaining_secs: u32,
    pub period_secs: u32,
    pub show_qr_modal: bool,
}

impl Default for TotpLiveState {
    fn default() -> Self {
        Self {
            progress: Live::new(1.0),
            remaining_secs: arxiph_core::totp::DEFAULT_PERIOD_SECS,
            period_secs: arxiph_core::totp::DEFAULT_PERIOD_SECS,
            show_qr_modal: false,
        }
    }
}

impl TotpLiveState {
    /// Push a sub-second progress update (`0.0..=1.0`) directly to the GPU `Live<f32>` track
    /// without rebuilding or re-laying out the view (`Tx::live_only()`).
    pub fn set_live_progress(&self, fraction: f32, tx: &mut Tx) -> bool {
        let clamped = if fraction.is_finite() {
            fraction.clamp(0.0, 1.0)
        } else {
            0.0
        };
        if self.progress.set(clamped) {
            tx.live_only();
            true
        } else {
            false
        }
    }

    /// Reset TOTP modal visibility and live ring state on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.show_qr_modal = false;
        self.remaining_secs = arxiph_core::totp::DEFAULT_PERIOD_SECS;
        self.period_secs = arxiph_core::totp::DEFAULT_PERIOD_SECS;
        let _ = self.progress.snap(1.0);
    }
}

impl fmt::Debug for TotpLiveState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpLiveState")
            .field("progress", &self.progress.get())
            .field("remaining_secs", &self.remaining_secs)
            .field("period_secs", &self.period_secs)
            .field("show_qr_modal", &self.show_qr_modal)
            .finish()
    }
}

/// Anchored Password / Passphrase / PIN generator popover state.
pub struct GeneratorPopoverState {
    pub open: bool,
    pub config: GeneratorConfig,
    pub preview: Option<GeneratedSecret>,
    pub preview_strength: Option<StrengthScore>,
}

impl Default for GeneratorPopoverState {
    fn default() -> Self {
        Self {
            open: false,
            config: GeneratorConfig::Password(PasswordConfig::default()),
            preview: None,
            preview_strength: None,
        }
    }
}

impl GeneratorPopoverState {
    /// Regenerate the preview secret using the OS CSPRNG (`arxiph_core::generator::generate`)
    /// and update the cached offline `zxcvbn` strength rating.
    pub fn regenerate(&mut self) {
        match generate(&self.config) {
            Ok(secret) => {
                let score = estimate_password_strength(&secret.value, &[]).score;
                self.preview = Some(secret);
                self.preview_strength = Some(score);
            }
            Err(_) => {
                self.preview = None;
                self.preview_strength = None;
            }
        }
    }

    /// Active mode index for the 3-way segmented switcher:
    /// `0` = Password, `1` = Passphrase, `2` = PIN.
    #[must_use]
    pub const fn mode_index(&self) -> usize {
        match self.config {
            GeneratorConfig::Password(_) => 0,
            GeneratorConfig::Passphrase(_) => 1,
            GeneratorConfig::Pin(_) => 2,
        }
    }

    /// Wipe generated preview secret material and close the popover.
    pub fn clear_and_zeroize(&mut self) {
        self.open = false;
        self.preview = None;
        self.preview_strength = None;
    }
}

impl Drop for GeneratorPopoverState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for GeneratorPopoverState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratorPopoverState")
            .field("open", &self.open)
            .field("config", &self.config)
            .field("preview", &redacted_opt(&self.preview))
            .field("preview_strength", &self.preview_strength)
            .finish()
    }
}

/// Sealed `BlobRef` attachment panel state for the selected item.
#[derive(Default)]
pub struct AttachmentsViewState {
    pub loading: bool,
    pub preview_attachment_id: Option<AttachmentId>,
    pub preview_mime: Option<String>,
    /// Zeroized on drop/lock/item-switch; capped at 2 MiB for inline preview.
    pub preview_bytes: Option<SecretBytes>,
    pub error_message: Option<String>,
}

impl AttachmentsViewState {
    /// Drop and zeroize any in-memory decrypted attachment preview buffer.
    pub fn clear_preview(&mut self) {
        self.loading = false;
        self.preview_attachment_id = None;
        self.preview_mime = None;
        self.preview_bytes = None;
        self.error_message = None;
    }

    /// Clear all attachment state and zeroize preview memory.
    pub fn clear_and_zeroize(&mut self) {
        self.clear_preview();
    }
}

impl Drop for AttachmentsViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for AttachmentsViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentsViewState")
            .field("loading", &self.loading)
            .field("preview_attachment_id", &self.preview_attachment_id)
            .field("preview_mime", &self.preview_mime)
            .field("preview_bytes", &redacted_opt(&self.preview_bytes))
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Password protection mode selected inside the Create Send dialog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SendPasswordChoice {
    #[default]
    None,
    Generate,
    Custom,
}

/// Sends list, creation modal (Text / Credential / File), and `fast_qr` QR preview state.
pub struct SendsViewState {
    pub sends: Vec<SendRecord>,
    pub selected_send_id: Option<Uuid>,
    pub last_created: Option<CreatedSend>,
    pub qr_modal_open: bool,
    pub create_modal_open: bool,
    pub create_kind: SendKind,
    pub create_name_edit: TextEdit,
    pub create_text_edit: TextEdit,
    pub create_source_item_id: Option<ItemId>,
    pub create_file_name: Option<String>,
    pub create_file_mime: Option<String>,
    pub create_file_bytes: Option<SecretBytes>,
    pub create_hide_sender: bool,
    pub create_available_offline: bool,
    pub create_password_choice: SendPasswordChoice,
    pub create_password_edit: TextEdit,
    pub create_max_opens: Option<u32>,
    pub create_expiry_hours: u64,
    pub plan_required_notice: Option<String>,
    pub pending_fallback_request: Option<Box<CreateSendRequest>>,
}

impl Default for SendsViewState {
    fn default() -> Self {
        Self {
            sends: Vec::new(),
            selected_send_id: None,
            last_created: None,
            qr_modal_open: false,
            create_modal_open: false,
            create_kind: SendKind::Text,
            create_name_edit: TextEdit::new(String::new()),
            create_text_edit: TextEdit::new(String::new()),
            create_source_item_id: None,
            create_file_name: None,
            create_file_mime: None,
            create_file_bytes: None,
            create_hide_sender: false,
            create_available_offline: false,
            create_password_choice: SendPasswordChoice::None,
            create_password_edit: TextEdit::new(String::new()).secure(),
            create_max_opens: None,
            create_expiry_hours: DEFAULT_SEND_EXPIRY_HOURS,
            plan_required_notice: None,
            pending_fallback_request: None,
        }
    }
}

impl SendsViewState {
    /// Reset creation modal inputs (wiping any secret text/file/password buffers) and close modal.
    pub fn reset_create_modal(&mut self) {
        self.create_modal_open = false;
        self.create_kind = SendKind::Text;
        self.create_name_edit.replace_text(String::new());
        self.create_text_edit.replace_text(String::new());
        self.create_source_item_id = None;
        self.create_file_name = None;
        self.create_file_mime = None;
        self.create_file_bytes = None;
        self.create_hide_sender = false;
        self.create_available_offline = false;
        self.create_password_choice = SendPasswordChoice::None;
        self.create_password_edit.replace_text(String::new());
        self.create_max_opens = None;
        self.create_expiry_hours = DEFAULT_SEND_EXPIRY_HOURS;
    }

    /// Clear all Send records, bearer URLs, and draft editors on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.sends.clear();
        self.selected_send_id = None;
        self.last_created = None;
        self.qr_modal_open = false;
        self.plan_required_notice = None;
        self.pending_fallback_request = None;
        self.reset_create_modal();
    }
}

impl Drop for SendsViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for SendsViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendsViewState")
            .field("sends_len", &self.sends.len())
            .field("selected_send_id", &self.selected_send_id)
            .field("last_created", &redacted_opt(&self.last_created))
            .field("qr_modal_open", &self.qr_modal_open)
            .field("create_modal_open", &self.create_modal_open)
            .field("create_kind", &self.create_kind)
            .field("create_source_item_id", &self.create_source_item_id)
            .field("create_file_name", &self.create_file_name)
            .field("create_file_bytes", &redacted_opt(&self.create_file_bytes))
            .field("create_hide_sender", &self.create_hide_sender)
            .field("create_available_offline", &self.create_available_offline)
            .field("create_password_choice", &self.create_password_choice)
            .field("create_text_edit", &REDACTED)
            .field("create_password_edit", &REDACTED)
            .field("create_max_opens", &self.create_max_opens)
            .field("create_expiry_hours", &self.create_expiry_hours)
            .field("plan_required_notice", &self.plan_required_notice)
            .field(
                "pending_fallback_request",
                &redacted_opt(&self.pending_fallback_request),
            )
            .finish()
    }
}

/// Editable field definition inside the multi-field Request builder modal.
pub struct RequestFieldDraft {
    pub label_edit: TextEdit,
    pub kind: RequestFieldKindDto,
    pub required: bool,
}

impl RequestFieldDraft {
    /// Construct a new field draft with a human label, kind, and required flag.
    #[must_use]
    pub fn new(label: impl Into<String>, kind: RequestFieldKindDto, required: bool) -> Self {
        Self {
            label_edit: TextEdit::new(label.into()),
            kind,
            required,
        }
    }
}

impl fmt::Debug for RequestFieldDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestFieldDraft")
            .field("label", &self.label_edit.text)
            .field("kind", &self.kind)
            .field("required", &self.required)
            .finish()
    }
}

/// Requests list, multi-field creation modal, native responder modal, and sealed submission inbox.
pub struct RequestsViewState {
    pub requests: Vec<DataRequestRecord>,
    pub selected_request_id: Option<Uuid>,
    pub submissions: Vec<RequestSubmissionRecord>,
    pub last_created: Option<CreatedDataRequest>,
    pub create_modal_open: bool,
    pub create_title_edit: TextEdit,
    pub create_message_edit: TextEdit,
    pub create_field_label_edit: TextEdit,
    pub create_fields: Vec<RequestFieldDraft>,
    pub create_max_submissions: u32,
    pub create_expiry_hours: u64,
    pub create_password_edit: TextEdit,
    pub create_target_folder_id: Option<FolderId>,
    pub create_auto_revoke: bool,
    pub respond_modal_open: bool,
    pub respond_url_edit: TextEdit,
    pub respond_password_edit: TextEdit,
    pub respond_prompt: Option<OpenedRequestPrompt>,
    pub respond_answer_edits: Vec<(String, TextEdit)>,
    pub respond_busy: bool,
    pub respond_error: Option<String>,
    pub respond_receipt_summary: Option<String>,
    pub polling: bool,
    pub error_message: Option<String>,
}

impl Default for RequestsViewState {
    fn default() -> Self {
        Self {
            requests: Vec::new(),
            selected_request_id: None,
            submissions: Vec::new(),
            last_created: None,
            create_modal_open: false,
            create_title_edit: TextEdit::new(String::new()),
            create_message_edit: TextEdit::new(String::new()),
            create_field_label_edit: TextEdit::new("Secret Value".to_owned()),
            create_fields: vec![RequestFieldDraft::new(
                "Secret Value",
                RequestFieldKindDto::Secret,
                true,
            )],
            create_max_submissions: 1,
            create_expiry_hours: DEFAULT_SEND_EXPIRY_HOURS,
            create_password_edit: TextEdit::new(String::new()).secure(),
            create_target_folder_id: None,
            create_auto_revoke: true,
            respond_modal_open: false,
            respond_url_edit: TextEdit::new(String::new()),
            respond_password_edit: TextEdit::new(String::new()).secure(),
            respond_prompt: None,
            respond_answer_edits: Vec::new(),
            respond_busy: false,
            respond_error: None,
            respond_receipt_summary: None,
            polling: false,
            error_message: None,
        }
    }
}

impl RequestsViewState {
    /// Reset creation modal inputs and close the Create Request dialog.
    pub fn reset_create_modal(&mut self) {
        self.create_modal_open = false;
        self.create_title_edit.replace_text(String::new());
        self.create_message_edit.replace_text(String::new());
        self.create_field_label_edit
            .replace_text("Secret Value".to_owned());
        self.create_fields = vec![RequestFieldDraft::new(
            "Secret Value",
            RequestFieldKindDto::Secret,
            true,
        )];
        self.create_max_submissions = 1;
        self.create_expiry_hours = DEFAULT_SEND_EXPIRY_HOURS;
        self.create_password_edit.replace_text(String::new());
        self.create_target_folder_id = None;
        self.create_auto_revoke = true;
        self.error_message = None;
    }

    /// Wipe and close the native "Answer a Request Link" modal.
    pub fn reset_respond_modal(&mut self) {
        self.respond_modal_open = false;
        self.respond_url_edit.replace_text(String::new());
        self.respond_password_edit.replace_text(String::new());
        self.respond_prompt = None;
        for (_, edit) in &mut self.respond_answer_edits {
            edit.replace_text(String::new());
        }
        self.respond_answer_edits.clear();
        self.respond_busy = false;
        self.respond_error = None;
        self.respond_receipt_summary = None;
    }

    /// Wipe all decrypted submissions, request links, and form buffers on vault lock.
    pub fn clear_and_zeroize(&mut self) {
        self.requests.clear();
        self.selected_request_id = None;
        self.submissions.clear();
        self.last_created = None;
        self.polling = false;
        self.reset_create_modal();
        self.reset_respond_modal();
    }
}

impl Drop for RequestsViewState {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

impl fmt::Debug for RequestsViewState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestsViewState")
            .field("requests_len", &self.requests.len())
            .field("selected_request_id", &self.selected_request_id)
            .field("submissions_len", &self.submissions.len())
            .field("last_created", &redacted_opt(&self.last_created))
            .field("create_modal_open", &self.create_modal_open)
            .field("create_fields_len", &self.create_fields.len())
            .field("create_max_submissions", &self.create_max_submissions)
            .field("create_expiry_hours", &self.create_expiry_hours)
            .field("create_password_edit", &REDACTED)
            .field("create_target_folder_id", &self.create_target_folder_id)
            .field("respond_modal_open", &self.respond_modal_open)
            .field("respond_prompt", &self.respond_prompt.is_some())
            .field("respond_answer_edits_len", &self.respond_answer_edits.len())
            .field("respond_busy", &self.respond_busy)
            .field("polling", &self.polling)
            .field("error_message", &self.error_message)
            .finish()
    }
}

/// Aggregated Wave 3 feature-view state embedded inside `ZeroizingVaultState`.
#[derive(Default, Debug)]
pub struct ViewsState {
    pub totp: TotpLiveState,
    pub generator: GeneratorPopoverState,
    pub attachments: AttachmentsViewState,
    pub sends: SendsViewState,
    pub requests: RequestsViewState,
}

impl ViewsState {
    /// Wipe and zeroize all Wave 3 view buffers, previews, generated secrets, bearer Send URLs,
    /// and decrypted Request submissions. Invoked from `ZeroizingVaultState::drop`.
    pub fn clear_and_zeroize(&mut self) {
        self.totp.clear_and_zeroize();
        self.generator.clear_and_zeroize();
        self.attachments.clear_and_zeroize();
        self.sends.clear_and_zeroize();
        self.requests.clear_and_zeroize();
    }

    /// Update live TOTP countdown progress without waking the window at rest.
    ///
    /// - Returns `false` and cancels any TOTP wake when no TOTP item is selected (`0%` idle CPU).
    /// - Updates `self.totp.progress` (`Live<f32>`) and calls `tx.live_only()` when only the live
    ///   progress fraction adjusted within the same second tick (zero view rebuild).
    /// - Returns `true` ONLY when the visible second tick, period, or code window actually changed.
    pub fn poll_live_totp(
        &mut self,
        has_totp_selected: bool,
        now_unix_secs: u64,
        period_secs: u32,
        tx: &mut Tx,
    ) -> bool {
        if !has_totp_selected || period_secs == 0 {
            tx.cancel_wake(TOTP_WAKE_KEY);
            return false;
        }

        let period_u64 = u64::from(period_secs);
        let remaining = (period_u64 - (now_unix_secs % period_u64)) as u32;
        let fraction = (remaining as f32 / period_secs as f32).clamp(0.0, 1.0);

        if self.totp.remaining_secs == remaining && self.totp.period_secs == period_secs {
            if (self.totp.progress.get() - fraction).abs() > f32::EPSILON
                && self.totp.progress.set(fraction)
            {
                tx.live_only();
            }
            return false;
        }

        self.totp.remaining_secs = remaining;
        self.totp.period_secs = period_secs;
        let _ = self.totp.progress.set(fraction);
        true
    }
}

/// Off-UI-thread commands emitted by Wave 3 views.
pub enum ViewsCommand {
    UploadAttachment {
        item_id: ItemId,
        file_name: String,
        mime_type: Option<String>,
        bytes: SecretBytes,
    },
    LoadAttachmentPreview {
        item_id: ItemId,
        attachment_id: AttachmentId,
        mime_type: Option<String>,
    },
    DeleteAttachment {
        item_id: ItemId,
        attachment_id: AttachmentId,
    },
    RefreshSends,
    CreateSend {
        request: Box<CreateSendRequest>,
    },
    RevokeSend {
        send_id: Uuid,
    },
    RefreshRequests,
    CreateRequest {
        request: Box<CreateDataRequest>,
    },
    PollRequestSubmissions {
        request_id: Uuid,
    },
    ImportSubmission {
        submission_id: Uuid,
        title: String,
    },
    RevokeRequest {
        request_id: Uuid,
    },
}

impl fmt::Debug for ViewsCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UploadAttachment {
                item_id,
                file_name,
                mime_type,
                ..
            } => f
                .debug_struct("UploadAttachment")
                .field("item_id", item_id)
                .field("file_name", file_name)
                .field("mime_type", mime_type)
                .field("bytes", &REDACTED)
                .finish(),
            Self::LoadAttachmentPreview {
                item_id,
                attachment_id,
                mime_type,
            } => f
                .debug_struct("LoadAttachmentPreview")
                .field("item_id", item_id)
                .field("attachment_id", attachment_id)
                .field("mime_type", mime_type)
                .finish(),
            Self::DeleteAttachment {
                item_id,
                attachment_id,
            } => f
                .debug_struct("DeleteAttachment")
                .field("item_id", item_id)
                .field("attachment_id", attachment_id)
                .finish(),
            Self::RefreshSends => f.write_str("RefreshSends"),
            Self::CreateSend { request } => f
                .debug_struct("CreateSend")
                .field("request", request)
                .finish(),
            Self::RevokeSend { send_id } => f
                .debug_struct("RevokeSend")
                .field("send_id", send_id)
                .finish(),
            Self::RefreshRequests => f.write_str("RefreshRequests"),
            Self::CreateRequest { request } => f
                .debug_struct("CreateRequest")
                .field("request", request)
                .finish(),
            Self::PollRequestSubmissions { request_id } => f
                .debug_struct("PollRequestSubmissions")
                .field("request_id", request_id)
                .finish(),
            Self::ImportSubmission {
                submission_id,
                title,
            } => f
                .debug_struct("ImportSubmission")
                .field("submission_id", submission_id)
                .field("title", title)
                .finish(),
            Self::RevokeRequest { request_id } => f
                .debug_struct("RevokeRequest")
                .field("request_id", request_id)
                .finish(),
        }
    }
}

/// Off-UI-thread events delivered back to `AppState` for Wave 3 views.
pub enum ViewsEvent {
    AttachmentUploaded {
        item_id: ItemId,
        meta: AttachmentMeta,
    },
    AttachmentPreviewLoaded {
        attachment_id: AttachmentId,
        mime_type: Option<String>,
        bytes: SecretBytes,
    },
    AttachmentDeleted {
        item_id: ItemId,
        attachment_id: AttachmentId,
    },
    SendsLoaded(Vec<SendRecord>),
    SendCreated(Box<CreatedSend>),
    SendRevoked {
        send_id: Uuid,
    },
    SendPlanRequired {
        message: String,
    },
    RequestsLoaded(Vec<DataRequestRecord>),
    RequestCreated(Box<CreatedDataRequest>),
    SubmissionsLoaded {
        request_id: Uuid,
        submissions: Vec<RequestSubmissionRecord>,
    },
    SubmissionImported {
        submission_id: Uuid,
        item_id: ItemId,
    },
    RequestRevoked {
        request_id: Uuid,
    },
    Error {
        message: String,
    },
}

impl fmt::Debug for ViewsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AttachmentUploaded { item_id, meta } => f
                .debug_struct("AttachmentUploaded")
                .field("item_id", item_id)
                .field("attachment_id", &meta.id)
                .field("file_name", &meta.file_name)
                .finish(),
            Self::AttachmentPreviewLoaded {
                attachment_id,
                mime_type,
                ..
            } => f
                .debug_struct("AttachmentPreviewLoaded")
                .field("attachment_id", attachment_id)
                .field("mime_type", mime_type)
                .field("bytes", &REDACTED)
                .finish(),
            Self::AttachmentDeleted {
                item_id,
                attachment_id,
            } => f
                .debug_struct("AttachmentDeleted")
                .field("item_id", item_id)
                .field("attachment_id", attachment_id)
                .finish(),
            Self::SendsLoaded(list) => f
                .debug_struct("SendsLoaded")
                .field("count", &list.len())
                .finish(),
            Self::SendCreated(created) => f
                .debug_struct("SendCreated")
                .field("send_id", &created.record.id)
                .field("url", &REDACTED)
                .finish(),
            Self::SendRevoked { send_id } => f
                .debug_struct("SendRevoked")
                .field("send_id", send_id)
                .finish(),
            Self::SendPlanRequired { message } => f
                .debug_struct("SendPlanRequired")
                .field("message", message)
                .finish(),
            Self::RequestsLoaded(list) => f
                .debug_struct("RequestsLoaded")
                .field("count", &list.len())
                .finish(),
            Self::RequestCreated(created) => f
                .debug_struct("RequestCreated")
                .field("request_id", &created.record.id)
                .field("url", &REDACTED)
                .finish(),
            Self::SubmissionsLoaded {
                request_id,
                submissions,
            } => f
                .debug_struct("SubmissionsLoaded")
                .field("request_id", request_id)
                .field("count", &submissions.len())
                .finish(),
            Self::SubmissionImported {
                submission_id,
                item_id,
            } => f
                .debug_struct("SubmissionImported")
                .field("submission_id", submission_id)
                .field("item_id", item_id)
                .finish(),
            Self::RequestRevoked { request_id } => f
                .debug_struct("RequestRevoked")
                .field("request_id", request_id)
                .finish(),
            Self::Error { message } => f.debug_struct("Error").field("message", message).finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// State Mutation, Escape Dismissal, Worker Dispatch & Event Application
// ---------------------------------------------------------------------------

/// Dismiss the topmost open Wave 3 modal or popover on `Escape`.
///
/// Returns `true` if an overlay was closed.
pub fn dismiss_open_overlay(unlocked: &mut ZeroizingVaultState) -> bool {
    if unlocked.views.totp.show_qr_modal {
        unlocked.views.totp.show_qr_modal = false;
        return true;
    }
    if unlocked.views.generator.open {
        unlocked.views.generator.open = false;
        return true;
    }
    if unlocked.views.attachments.preview_attachment_id.is_some() {
        unlocked.views.attachments.clear_preview();
        return true;
    }
    if unlocked.views.sends.qr_modal_open {
        unlocked.views.sends.qr_modal_open = false;
        return true;
    }
    if unlocked.views.sends.create_modal_open {
        unlocked.views.sends.reset_create_modal();
        return true;
    }
    if unlocked.views.requests.respond_modal_open {
        unlocked.views.requests.reset_respond_modal();
        return true;
    }
    if unlocked.views.requests.create_modal_open {
        unlocked.views.requests.reset_create_modal();
        return true;
    }
    false
}

/// Apply an off-UI-thread [`ViewsEvent`] delivered by `views_worker` onto `AppState`.
pub fn apply_views_event(state: &mut AppState, event: ViewsEvent, now: f64, tx: &mut Tx) {
    let Some(unlocked) = state.unlocked_mut() else {
        return;
    };

    match event {
        ViewsEvent::AttachmentUploaded { item_id, meta } => {
            unlocked.views.attachments.loading = false;
            unlocked.views.attachments.error_message = None;
            if let Some(item) = unlocked.selected_item.as_mut()
                && item.metadata.id == item_id
            {
                item.metadata.attachments.push(meta.clone());
            }
            if let Some(cached) = unlocked.item_cache.get_mut(&item_id) {
                cached.metadata.attachments.push(meta.clone());
            }
            if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == item_id) {
                entry.metadata.attachments.push(meta.clone());
            }
            unlocked.set_toast(format!("Attached {}", meta.file_name), now, tx);
        }
        ViewsEvent::AttachmentPreviewLoaded {
            attachment_id,
            mime_type,
            bytes,
        } => {
            unlocked.views.attachments.loading = false;
            if bytes.expose_secret().len() > MAX_INLINE_PREVIEW_BYTES {
                unlocked.views.attachments.preview_attachment_id = None;
                unlocked.views.attachments.preview_mime = None;
                unlocked.views.attachments.preview_bytes = None;
                unlocked.views.attachments.error_message =
                    Some("Attachment exceeds the 2 MiB inline preview limit.".to_owned());
            } else {
                unlocked.views.attachments.error_message = None;
                unlocked.views.attachments.preview_attachment_id = Some(attachment_id);
                unlocked.views.attachments.preview_mime = mime_type;
                unlocked.views.attachments.preview_bytes = Some(bytes);
            }
        }
        ViewsEvent::AttachmentDeleted {
            item_id,
            attachment_id,
        } => {
            unlocked.views.attachments.loading = false;
            if unlocked.views.attachments.preview_attachment_id == Some(attachment_id) {
                unlocked.views.attachments.clear_preview();
            }
            if let Some(item) = unlocked.selected_item.as_mut()
                && item.metadata.id == item_id
            {
                item.metadata.attachments.retain(|a| a.id != attachment_id);
            }
            if let Some(cached) = unlocked.item_cache.get_mut(&item_id) {
                cached
                    .metadata
                    .attachments
                    .retain(|a| a.id != attachment_id);
            }
            if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == item_id) {
                entry.metadata.attachments.retain(|a| a.id != attachment_id);
            }
            unlocked.set_toast("Attachment deleted", now, tx);
        }
        ViewsEvent::SendsLoaded(sends) => {
            unlocked.views.sends.sends = sends;
            if unlocked.views.sends.selected_send_id.is_none() {
                unlocked.views.sends.selected_send_id =
                    unlocked.views.sends.sends.first().map(|s| s.id);
            }
        }
        ViewsEvent::SendCreated(created) => {
            let record = created.record.clone();
            unlocked.views.sends.plan_required_notice = None;
            unlocked.views.sends.pending_fallback_request = None;
            unlocked.views.sends.selected_send_id = Some(record.id);
            if !unlocked.views.sends.sends.iter().any(|s| s.id == record.id) {
                unlocked.views.sends.sends.insert(0, record);
            }
            unlocked.views.sends.last_created = Some(*created);
            unlocked.views.sends.reset_create_modal();
            unlocked.set_toast("Encrypted Send created", now, tx);
        }
        ViewsEvent::SendRevoked { send_id } => {
            if let Some(send) = unlocked
                .views
                .sends
                .sends
                .iter_mut()
                .find(|s| s.id == send_id)
            {
                send.status = SendStatus::Revoked;
                send.revoked_at_ms = Some(unlocked.totp_now_unix_secs.saturating_mul(1_000));
            }
            if unlocked
                .views
                .sends
                .last_created
                .as_ref()
                .is_some_and(|c| c.record.id == send_id)
            {
                unlocked.views.sends.last_created = None;
                unlocked.views.sends.qr_modal_open = false;
            }
            unlocked.set_toast("Send revoked and payload shredded", now, tx);
        }
        ViewsEvent::SendPlanRequired { message } => {
            unlocked.views.sends.plan_required_notice = Some(message);
            unlocked.views.sends.create_modal_open = false;
            tx.announce("Offline Send plan required", LiveRegion::Assertive);
        }
        ViewsEvent::RequestsLoaded(requests) => {
            unlocked.views.requests.polling = false;
            unlocked.views.requests.requests = requests;
            if unlocked.views.requests.selected_request_id.is_none() {
                unlocked.views.requests.selected_request_id =
                    unlocked.views.requests.requests.first().map(|r| r.id);
            }
        }
        ViewsEvent::RequestCreated(created) => {
            let record = created.record.clone();
            unlocked.views.requests.error_message = None;
            unlocked.views.requests.selected_request_id = Some(record.id);
            if !unlocked
                .views
                .requests
                .requests
                .iter()
                .any(|r| r.id == record.id)
            {
                unlocked.views.requests.requests.insert(0, record);
            }
            unlocked.views.requests.last_created = Some(*created);
            unlocked.views.requests.reset_create_modal();
            unlocked.set_toast("Sensitive-data Request created", now, tx);
        }
        ViewsEvent::SubmissionsLoaded {
            request_id,
            submissions,
        } => {
            unlocked.views.requests.polling = false;
            unlocked.views.requests.error_message = None;
            if unlocked.views.requests.selected_request_id == Some(request_id)
                || unlocked.views.requests.selected_request_id.is_none()
            {
                unlocked.views.requests.selected_request_id = Some(request_id);
                unlocked.views.requests.submissions = submissions;
            }
        }
        ViewsEvent::SubmissionImported {
            submission_id,
            item_id,
        } => {
            if let Some(sub) = unlocked
                .views
                .requests
                .submissions
                .iter_mut()
                .find(|s| s.id == submission_id)
            {
                sub.imported_item_id = Some(item_id);
            }
            unlocked.set_toast("Submission saved to vault", now, tx);
        }
        ViewsEvent::RequestRevoked { request_id } => {
            if let Some(req) = unlocked
                .views
                .requests
                .requests
                .iter_mut()
                .find(|r| r.id == request_id)
            {
                req.status = RequestStatus::Revoked;
                req.revoked_at_ms = Some(unlocked.totp_now_unix_secs.saturating_mul(1_000));
            }
            unlocked.set_toast("Request link revoked", now, tx);
        }
        ViewsEvent::Error { message } => {
            unlocked.views.attachments.loading = false;
            unlocked.views.requests.polling = false;
            unlocked.set_toast(message, now, tx);
        }
    }
}

/// Dispatch a [`ViewsCommand`] to the background vault worker when attached, or apply a
/// deterministic in-memory state transition in standalone/headless test mode.
pub fn dispatch_views_command(state: &mut AppState, cmd: ViewsCommand, tx: &mut Tx) {
    if let Some(worker) = &state.worker {
        let _ = worker.send(WorkerCommand::Views(cmd));
        return;
    }

    let now = state.clock;
    match cmd {
        ViewsCommand::UploadAttachment {
            item_id,
            file_name,
            mime_type,
            bytes,
        } => {
            let size_bytes = bytes.expose_secret().len() as u64;
            let att_id = AttachmentId::new_v7(SCENE_UNIX_MS + 100, [0x77; 10]);
            let meta = AttachmentMeta {
                id: att_id,
                file_name,
                mime_type,
                size_bytes,
                key_ref: format!("blob:demo:{att_id}"),
            };
            apply_views_event(
                state,
                ViewsEvent::AttachmentUploaded { item_id, meta },
                now,
                tx,
            );
        }
        ViewsCommand::LoadAttachmentPreview {
            item_id: _,
            attachment_id,
            mime_type,
        } => {
            let demo_bytes = secret_bytes(
                b"Arxiph Sealed Blob Preview (decrypted in-memory only)\nZero disk writes.\n"
                    .to_vec(),
            );
            apply_views_event(
                state,
                ViewsEvent::AttachmentPreviewLoaded {
                    attachment_id,
                    mime_type: mime_type.or_else(|| Some("text/plain".to_owned())),
                    bytes: demo_bytes,
                },
                now,
                tx,
            );
        }
        ViewsCommand::DeleteAttachment {
            item_id,
            attachment_id,
        } => {
            apply_views_event(
                state,
                ViewsEvent::AttachmentDeleted {
                    item_id,
                    attachment_id,
                },
                now,
                tx,
            );
        }
        ViewsCommand::RefreshSends => {}
        ViewsCommand::CreateSend { request } => {
            let now_ms = state.unlocked().map_or(SCENE_UNIX_MS, |u| {
                u.totp_now_unix_secs.saturating_mul(1_000)
            });
            let seq = state
                .unlocked()
                .map_or(1, |u| u.views.sends.sends.len() + 1) as u8;
            let send_id =
                Uuid::from_bytes([0x51, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, seq]);
            let payload_id =
                Uuid::from_bytes([0x52, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, seq]);
            let expires_at_ms = request.expires.resolve(now_ms).ok().flatten();
            let record = SendRecord {
                id: send_id,
                payload_id,
                pb_link_id: format!("lk_demo_send_{seq:04}"),
                source_item_id: request.source_item_id,
                name: request.name,
                kind: request.kind,
                status: SendStatus::Active,
                max_opens: request.max_opens,
                opens: 0,
                expires_at_ms,
                created_at_ms: now_ms,
                revoked_at_ms: None,
            };
            let created = CreatedSend {
                record,
                url: secret_string(format!(
                    "{DEFAULT_SEND_LINK_BASE}#1DemoSendKeyMaterial{seq:04}"
                )),
                generated_password: match request.password_mode {
                    LinkPassword::Generate => Some(secret_string(
                        "faience-obsidian-granite-cedar-river".to_owned(),
                    )),
                    _ => None,
                },
                availability: if request.available_offline {
                    LinkAvailability::Anytime
                } else {
                    LinkAvailability::WhileYourDevicesAreOnline
                },
                warnings: Vec::new(),
            };
            apply_views_event(state, ViewsEvent::SendCreated(Box::new(created)), now, tx);
        }
        ViewsCommand::RevokeSend { send_id } => {
            apply_views_event(state, ViewsEvent::SendRevoked { send_id }, now, tx);
        }
        ViewsCommand::RefreshRequests => {}
        ViewsCommand::CreateRequest { request } => {
            let now_ms = state.unlocked().map_or(SCENE_UNIX_MS, |u| {
                u.totp_now_unix_secs.saturating_mul(1_000)
            });
            let seq = state
                .unlocked()
                .map_or(1, |u| u.views.requests.requests.len() + 1) as u8;
            let req_id =
                Uuid::from_bytes([0x61, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, seq]);
            let record = DataRequestRecord {
                id: req_id,
                pb_collect_link_id: format!("lk_demo_req_{seq:04}"),
                title: request.title,
                fields: request.fields,
                target_folder_id: request.target_folder_id,
                status: RequestStatus::Open,
                max_submissions: request.max_submissions,
                submission_count: 0,
                auto_revoke_on_fulfilled: request.auto_revoke_on_fulfilled,
                expires_at_ms: now_ms + 7 * 86_400_000,
                created_at_ms: now_ms,
                revoked_at_ms: None,
            };
            let created = CreatedDataRequest {
                record,
                url: secret_string(format!(
                    "{}#1DemoRequestCollect{seq:04}",
                    arxiph_store::requests::DEFAULT_REQUEST_LINK_BASE
                )),
                generated_password: None,
                availability: LinkAvailability::Anytime,
                warnings: Vec::new(),
            };
            apply_views_event(
                state,
                ViewsEvent::RequestCreated(Box::new(created)),
                now,
                tx,
            );
        }
        ViewsCommand::PollRequestSubmissions { request_id } => {
            let existing = state
                .unlocked()
                .map(|u| u.views.requests.submissions.clone())
                .unwrap_or_default();
            apply_views_event(
                state,
                ViewsEvent::SubmissionsLoaded {
                    request_id,
                    submissions: existing,
                },
                now,
                tx,
            );
        }
        ViewsCommand::ImportSubmission {
            submission_id,
            title,
        } => {
            let now_ms = state.unlocked().map_or(SCENE_UNIX_MS, |u| {
                u.totp_now_unix_secs.saturating_mul(1_000)
            });
            let new_item_id = ItemId::new_v7(now_ms + 50, [0x88; 10]);
            if let Some(unlocked) = state.unlocked_mut() {
                let vault_id = unlocked.items.first().map_or_else(
                    || arxiph_core::ids::VaultId::new_v7(SCENE_UNIX_MS, [0x10; 10]),
                    |e| e.metadata.vault_id,
                );
                let meta =
                    ItemMetadata::new(new_item_id, vault_id, ItemType::SecureNote, title, now_ms);
                let note = SecureNoteItem {
                    body: SecretString::from("Imported from sealed Arxiph Request submission."),
                    format: NoteFormat::PlainText,
                };
                if let Ok(item) = VaultItem::new(
                    meta.clone(),
                    ItemPayload::new(ItemContent::SecureNote(note)),
                ) {
                    unlocked
                        .items
                        .insert(0, VaultListEntry::from_metadata(meta));
                    unlocked.item_cache.insert(new_item_id, item);
                    unlocked.recompute_filtered();
                }
            }
            apply_views_event(
                state,
                ViewsEvent::SubmissionImported {
                    submission_id,
                    item_id: new_item_id,
                },
                now,
                tx,
            );
        }
        ViewsCommand::RevokeRequest { request_id } => {
            apply_views_event(state, ViewsEvent::RequestRevoked { request_id }, now, tx);
        }
    }
}

/// Returns `true` when a Virtual Device endpoint is configured in settings or sync diagnostics.
#[must_use]
pub fn virtual_device_configured(state: &AppState, unlocked: &ZeroizingVaultState) -> bool {
    state
        .client_config
        .virtual_device
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || unlocked
            .sync_summary
            .as_ref()
            .and_then(|summary| summary.virtual_device_endpoint.as_deref())
            .is_some_and(|s| !s.trim().is_empty())
}

/// Build a [`CreateSendRequest`] from the modal's current draft editors (supporting Text,
/// Credential, and File payloads, sender hiding, free device-served default vs opt-in offline
/// Virtual Device storage, and None / Generate / Custom password modes) and dispatch it.
pub fn submit_create_send(state: &mut AppState, tx: &mut Tx) {
    let now = state.clock;
    let vd_configured = state
        .unlocked()
        .is_some_and(|u| virtual_device_configured(state, u));
    let req = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let kind = unlocked.views.sends.create_kind;
        let name = unlocked.views.sends.create_name_edit.text.trim().to_owned();
        if name.is_empty() {
            unlocked.set_toast("Enter a Send name first.", now, tx);
            return;
        }
        let pw_raw = unlocked
            .views
            .sends
            .create_password_edit
            .text
            .trim()
            .to_owned();
        let password_mode = match unlocked.views.sends.create_password_choice {
            SendPasswordChoice::None => {
                if pw_raw.is_empty() {
                    LinkPassword::None
                } else {
                    LinkPassword::Custom(pw_raw)
                }
            }
            SendPasswordChoice::Generate => LinkPassword::Generate,
            SendPasswordChoice::Custom => {
                if pw_raw.is_empty() {
                    unlocked.set_toast("Enter a custom access password or choose None.", now, tx);
                    return;
                }
                LinkPassword::Custom(pw_raw)
            }
        };
        let expiry_secs = unlocked
            .views
            .sends
            .create_expiry_hours
            .saturating_mul(3_600)
            .max(60);
        let hide_sender = unlocked.views.sends.create_hide_sender;
        let available_offline = vd_configured && unlocked.views.sends.create_available_offline;
        let max_opens = unlocked.views.sends.create_max_opens;

        let built = match kind {
            SendKind::Text => {
                let text = unlocked.views.sends.create_text_edit.text.clone();
                if text.trim().is_empty() {
                    unlocked.set_toast("Enter secret text to share first.", now, tx);
                    return;
                }
                CreateSendRequest {
                    name,
                    kind: SendKind::Text,
                    source_item_id: None,
                    text: Some(secret_string(text)),
                    username: None,
                    password: None,
                    notes: None,
                    file_name: None,
                    file_mime: None,
                    file_bytes: None,
                    hide_sender,
                    expires: Expiry::After(Duration::from_secs(expiry_secs)),
                    password_mode,
                    max_opens,
                    link_base: None,
                    available_offline,
                }
            }
            SendKind::Credential => {
                let source_id = unlocked.views.sends.create_source_item_id;
                let source_item = source_id
                    .and_then(|id| unlocked.item_cache.get(&id).cloned())
                    .or_else(|| {
                        unlocked.selected_item.as_ref().and_then(|item| {
                            (Some(item.metadata.id) == source_id).then(|| item.clone())
                        })
                    });
                let (username, password, notes) = if let Some(item) = source_item {
                    match &item.payload.content {
                        ItemContent::Login(login) => (
                            login.username.clone(),
                            login.password.clone(),
                            item.payload.notes.clone(),
                        ),
                        ItemContent::ApiCredential(api) => (
                            api.key_id.clone(),
                            Some(api.secret.clone()),
                            item.payload.notes.clone(),
                        ),
                        ItemContent::SecureNote(note) => {
                            (None, Some(note.body.clone()), item.payload.notes.clone())
                        }
                        _ => (
                            Some(item.metadata.title.clone()),
                            item.payload.notes.clone(),
                            None,
                        ),
                    }
                } else {
                    let fallback = unlocked.views.sends.create_text_edit.text.clone();
                    if fallback.trim().is_empty() {
                        unlocked.set_toast(
                            "Select a vault credential or enter secret text to send.",
                            now,
                            tx,
                        );
                        return;
                    }
                    (None, Some(secret_string(fallback)), None)
                };
                if username.is_none() && password.is_none() && notes.is_none() {
                    unlocked.set_toast(
                        "Selected item has no cached credential fields; open it once or pick another item.",
                        now,
                        tx,
                    );
                    return;
                }
                CreateSendRequest {
                    name,
                    kind: SendKind::Credential,
                    source_item_id: source_id,
                    text: None,
                    username,
                    password,
                    notes,
                    file_name: None,
                    file_mime: None,
                    file_bytes: None,
                    hide_sender,
                    expires: Expiry::After(Duration::from_secs(expiry_secs)),
                    password_mode,
                    max_opens,
                    link_base: None,
                    available_offline,
                }
            }
            SendKind::File => {
                let Some(file_bytes) = unlocked.views.sends.create_file_bytes.clone() else {
                    unlocked.set_toast("Choose a file to attach to this Send first.", now, tx);
                    return;
                };
                let file_name = unlocked
                    .views
                    .sends
                    .create_file_name
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "shared-file.bin".to_owned());
                let file_mime = unlocked
                    .views
                    .sends
                    .create_file_mime
                    .clone()
                    .or_else(|| Some("application/octet-stream".to_owned()));
                CreateSendRequest {
                    name,
                    kind: SendKind::File,
                    source_item_id: None,
                    text: None,
                    username: None,
                    password: None,
                    notes: None,
                    file_name: Some(file_name),
                    file_mime,
                    file_bytes: Some(file_bytes),
                    hide_sender,
                    expires: Expiry::After(Duration::from_secs(expiry_secs)),
                    password_mode,
                    max_opens,
                    link_base: None,
                    available_offline,
                }
            }
        };

        if built.available_offline {
            unlocked.views.sends.pending_fallback_request = Some(Box::new(built.clone()));
        } else {
            unlocked.views.sends.pending_fallback_request = None;
            unlocked.views.sends.plan_required_notice = None;
        }
        built
    };
    dispatch_views_command(
        state,
        ViewsCommand::CreateSend {
            request: Box::new(req),
        },
        tx,
    );
}

/// Retry an offline Send refused with `E6012` using the free peer-to-peer device path
/// (`available_offline = false`).
pub fn fallback_send_from_devices(state: &mut AppState, tx: &mut Tx) {
    let pending_req = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        unlocked.views.sends.plan_required_notice = None;
        unlocked.views.sends.create_available_offline = false;
        unlocked.views.sends.pending_fallback_request.take()
    };
    if let Some(mut req) = pending_req {
        req.available_offline = false;
        dispatch_views_command(state, ViewsCommand::CreateSend { request: req }, tx);
        return;
    }

    let can_resubmit_draft = state.unlocked().is_some_and(|u| {
        let s = &u.views.sends;
        let has_payload = match s.create_kind {
            SendKind::Text => !s.create_text_edit.text.trim().is_empty(),
            SendKind::Credential => s.create_source_item_id.is_some(),
            SendKind::File => s.create_file_bytes.is_some(),
        };
        !s.create_name_edit.text.trim().is_empty() && has_payload
    });
    if can_resubmit_draft {
        submit_create_send(state, tx);
    } else if let Some(unlocked) = state.unlocked_mut() {
        unlocked.views.sends.create_modal_open = true;
        tx.announce("Switched to free device-served Send", LiveRegion::Polite);
    }
}

/// Build a [`CreateDataRequest`] from the modal's multi-field builder & controls and dispatch it.
pub fn submit_create_request(state: &mut AppState, tx: &mut Tx) {
    let req = {
        let Some(unlocked) = state.unlocked_mut() else {
            return;
        };
        let requests = &mut unlocked.views.requests;
        let title = requests.create_title_edit.text.trim().to_owned();
        if title.is_empty() {
            requests.error_message = Some("Enter a title for this Request.".to_owned());
            return;
        }

        let mut fields: Vec<RequestFieldSpec> = Vec::new();
        let mut seen_names: Vec<String> = Vec::new();
        for (idx, draft) in requests.create_fields.iter().enumerate() {
            let raw = draft.label_edit.text.trim();
            if raw.is_empty() {
                continue;
            }
            let base = slugify_field_name(raw);
            let name = if seen_names.contains(&base) {
                format!("{base}_{}", idx + 1)
            } else {
                base
            };
            seen_names.push(name.clone());
            fields.push(RequestFieldSpec {
                name,
                label: raw.to_owned(),
                kind: draft.kind,
                required: draft.required,
            });
        }
        if fields.is_empty() {
            let fallback_label = {
                let raw = requests.create_field_label_edit.text.trim();
                if raw.is_empty() {
                    "Secret Value".to_owned()
                } else {
                    raw.to_owned()
                }
            };
            fields.push(RequestFieldSpec {
                name: slugify_field_name(&fallback_label),
                label: fallback_label,
                kind: RequestFieldKindDto::Secret,
                required: true,
            });
        }

        let message_raw = requests.create_message_edit.text.trim().to_owned();
        let message = (!message_raw.is_empty()).then_some(message_raw);
        let requester_label = Some(unlocked.vault_name.clone());
        let pw_raw = requests.create_password_edit.text.trim().to_owned();
        let password_mode = if pw_raw.is_empty() {
            LinkPassword::None
        } else {
            LinkPassword::Custom(pw_raw)
        };
        let expiry_secs = requests
            .create_expiry_hours
            .saturating_mul(3_600)
            .max(3_600);
        let max_submissions = requests.create_max_submissions.max(1);
        let auto_revoke_on_fulfilled = requests.create_auto_revoke;
        let target_folder_id = requests.create_target_folder_id;

        CreateDataRequest {
            title,
            message,
            requester_label,
            fields,
            target_folder_id,
            expires: Expiry::After(Duration::from_secs(expiry_secs)),
            password_mode,
            max_submissions,
            auto_revoke_on_fulfilled,
            link_base: None,
        }
    };
    dispatch_views_command(
        state,
        ViewsCommand::CreateRequest {
            request: Box::new(req),
        },
        tx,
    );
}

/// Apply the currently previewed generated secret into `detail_draft.password_edit`.
pub fn apply_generated_secret_to_field(state: &mut AppState, tx: &mut Tx) {
    let now = state.clock;
    if let Some(unlocked) = state.unlocked_mut()
        && let Some(preview) = unlocked.views.generator.preview.as_ref()
    {
        let value = preview.value.expose_secret().to_owned();
        unlocked.detail_draft.password_edit.replace_text(value);
        unlocked.detail_draft.editing = true;
        unlocked.views.generator.open = false;
        unlocked.set_toast("Applied generated secret to password field", now, tx);
    }
}

/// Switch generator mode (`0` = Password, `1` = Passphrase, `2` = PIN) and regenerate preview.
pub fn switch_generator_mode(state: &mut AppState, mode_index: usize) {
    if let Some(unlocked) = state.unlocked_mut() {
        let gen_state = &mut unlocked.views.generator;
        let next = match mode_index {
            0 => GeneratorConfig::Password(PasswordConfig::default()),
            1 => GeneratorConfig::Passphrase(PassphraseConfig::default()),
            _ => GeneratorConfig::Pin(PinConfig::default()),
        };
        gen_state.config = next;
        gen_state.regenerate();
    }
}

/// Format a byte count into a compact human-readable label (e.g. `"412 B"`, `"47.0 KiB"`).
#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    if bytes < 1_024 {
        format!("{bytes} B")
    } else if bytes < 1_024 * 1_024 {
        format!("{:.1} KiB", bytes as f64 / 1_024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1_024.0 * 1_024.0))
    }
}

fn slugify_field_name(label: &str) -> String {
    let mut slug = String::with_capacity(label.len());
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('_') {
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        "secret_value".to_owned()
    } else {
        trimmed.to_owned()
    }
}

// ---------------------------------------------------------------------------
// Deterministic Wave 3 Headless Scenes (Section 9.1 — `VIEWS_SCENES`)
// ---------------------------------------------------------------------------

/// Mandatory Wave 3 `W3-VIEWS` headless scenes appended to `state::SCENES` by the integrator.
pub const VIEWS_SCENES: &[SceneEntry] = &[
    ("views-totp", scene_views_totp),
    ("views-generator", scene_views_generator),
    ("views-attachments", scene_views_attachments),
    ("views-sends", scene_views_sends),
    ("views-sends-qr", scene_views_sends_qr),
    ("views-sends-create-off", scene_views_sends_create_off),
    ("views-sends-create-on", scene_views_sends_create_on),
    (
        "views-sends-create-disabled",
        scene_views_sends_create_disabled,
    ),
    (
        "views-sends-create-vd-sign-in",
        scene_views_sends_create_vd_sign_in,
    ),
    ("views-requests", scene_views_requests),
];

/// Scene `views-totp`: Unlocked dark workspace with a Login item containing an active TOTP secret
/// selected, showing the Hero TOTP well (`ProgressCircle` + `Live<f32>` at rest).
pub fn scene_views_totp(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.totp_now_unix_secs = SCENE_UNIX_SECS;
    unlocked.views.totp.period_secs = 30;
    unlocked.views.totp.remaining_secs = 30;
    let _ = unlocked.views.totp.progress.snap(1.0);
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-generator`: Unlocked dark workspace with the Password/Passphrase/PIN generator
/// popover open, syntax-colored preview, and `zxcvbn` strength meter visible.
pub fn scene_views_generator(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let cfg = PasswordConfig::default();
    let entropy_bits = cfg.estimated_entropy_bits();
    let sample = SecretString::from("Faience-9482!Obsidian#77");
    let score = estimate_password_strength(&sample, &[]).score;
    unlocked.views.generator.open = true;
    unlocked.views.generator.config = GeneratorConfig::Password(cfg);
    unlocked.views.generator.preview = Some(GeneratedSecret {
        value: sample,
        entropy_bits,
    });
    unlocked.views.generator.preview_strength = Some(score);
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-attachments`: Unlocked dark workspace with an item carrying sealed `BlobRef`
/// attachments and the zero-disk inline attachment preview modal visible.
pub fn scene_views_attachments(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    let att_text_id = AttachmentId::new_v7(SCENE_UNIX_MS + 201, [0xa1; 10]);
    let att_pdf_id = AttachmentId::new_v7(SCENE_UNIX_MS + 202, [0xa2; 10]);
    let demo_attachments = vec![
        AttachmentMeta {
            id: att_text_id,
            file_name: "recovery-codes.txt".to_owned(),
            mime_type: Some("text/plain".to_owned()),
            size_bytes: 128,
            key_ref: "blob:v1:7a9f3e21b804".to_owned(),
        },
        AttachmentMeta {
            id: att_pdf_id,
            file_name: "hardware-key-backup.pdf".to_owned(),
            mime_type: Some("application/pdf".to_owned()),
            size_bytes: 48_128,
            key_ref: "blob:v1:3c4d90a1f720".to_owned(),
        },
    ];
    if let Some(item) = unlocked.selected_item.as_mut() {
        item.metadata.attachments = demo_attachments.clone();
        let id = item.metadata.id;
        if let Some(cached) = unlocked.item_cache.get_mut(&id) {
            cached.metadata.attachments = demo_attachments.clone();
        }
        if let Some(entry) = unlocked.items.iter_mut().find(|e| e.metadata.id == id) {
            entry.metadata.attachments = demo_attachments;
        }
    }
    unlocked.views.attachments.preview_attachment_id = Some(att_text_id);
    unlocked.views.attachments.preview_mime = Some("text/plain".to_owned());
    unlocked.views.attachments.preview_bytes = Some(secret_bytes(
        b"GitHub Enterprise Backup Codes\n1. 8492-1047-FA1C\n2. 3910-5582-0B5D\n3. 7741-6209-44C4\n"
            .to_vec(),
    ));
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Build deterministic demo Sends used by `views-sends` and `views-sends-qr`.
#[must_use]
pub fn demo_send_records() -> Vec<SendRecord> {
    vec![
        SendRecord {
            id: Uuid::from_bytes([0x51; 16]),
            payload_id: Uuid::from_bytes([0x52; 16]),
            pb_link_id: "lk_9f8e7d6c5b4a3210".to_owned(),
            source_item_id: None,
            name: "Staging API Key Handoff".to_owned(),
            kind: SendKind::Credential,
            status: SendStatus::Active,
            max_opens: Some(3),
            opens: 1,
            expires_at_ms: Some(SCENE_UNIX_MS + 48 * 3_600_000),
            created_at_ms: SCENE_UNIX_MS.saturating_sub(3_600_000),
            revoked_at_ms: None,
        },
        SendRecord {
            id: Uuid::from_bytes([0x53; 16]),
            payload_id: Uuid::from_bytes([0x54; 16]),
            pb_link_id: "lk_1234567890abcdef".to_owned(),
            source_item_id: None,
            name: "Office Guest Wi-Fi Passphrase".to_owned(),
            kind: SendKind::Text,
            status: SendStatus::Expired,
            max_opens: Some(5),
            opens: 5,
            expires_at_ms: Some(SCENE_UNIX_MS.saturating_sub(7_200_000)),
            created_at_ms: SCENE_UNIX_MS.saturating_sub(7 * 86_400_000),
            revoked_at_ms: None,
        },
        SendRecord {
            id: Uuid::from_bytes([0x55; 16]),
            payload_id: Uuid::from_bytes([0x56; 16]),
            pb_link_id: "lk_fedcba0987654321".to_owned(),
            source_item_id: None,
            name: "Temporary Bastion Cert".to_owned(),
            kind: SendKind::File,
            status: SendStatus::Revoked,
            max_opens: Some(1),
            opens: 0,
            expires_at_ms: Some(SCENE_UNIX_MS + 24 * 3_600_000),
            created_at_ms: SCENE_UNIX_MS.saturating_sub(14_400_000),
            revoked_at_ms: Some(SCENE_UNIX_MS.saturating_sub(1_800_000)),
        },
    ]
}

/// Scene `views-sends`: Unlocked dark workspace navigated to `NavSection::Sends` showing
/// active/expired/revoked Sends list and selected Send detail card.
pub fn scene_views_sends(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Sends;
    let sends = demo_send_records();
    unlocked.views.sends.selected_send_id = sends.first().map(|s| s.id);
    unlocked.views.sends.sends = sends;
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}

/// Scene `views-sends-qr`: Unlocked dark workspace navigated to `NavSection::Sends` with the
/// vector `fast_qr` QR code modal open over a newly created Send.
pub fn scene_views_sends_qr(state: &mut AppState) {
    scene_views_sends(state);
    if let Some(unlocked) = state.unlocked_mut()
        && let Some(first) = unlocked.views.sends.sends.first().cloned()
    {
        unlocked.views.sends.last_created = Some(CreatedSend {
            record: first,
            url: secret_string(format!(
                "{DEFAULT_SEND_LINK_BASE}#1ArxiphFaienceVectorQrDemoKey2026"
            )),
            generated_password: None,
            availability: LinkAvailability::Anytime,
            warnings: Vec::new(),
        });
        unlocked.views.sends.qr_modal_open = true;
    }
}

/// Shared fixture for Create Send modal scenes.
fn populate_create_send_scene(
    state: &mut AppState,
    vd_endpoint: Option<&str>,
    available_offline: bool,
) {
    scene_views_sends(state);
    state.client_config.virtual_device = vd_endpoint.map(ToOwned::to_owned);
    if let Some(unlocked) = state.unlocked_mut() {
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device_endpoint = vd_endpoint.map(ToOwned::to_owned);
        }
        unlocked.views.sends.reset_create_modal();
        unlocked.views.sends.create_modal_open = true;
        unlocked
            .views
            .sends
            .create_name_edit
            .replace_text("Staging API Key Handoff");
        unlocked
            .views
            .sends
            .create_text_edit
            .replace_text("Rotate key after Friday maintenance window.");
        unlocked.views.sends.create_available_offline = available_offline;
    }
}

/// Scene `views-sends-create-off`: Create Send dialog with a Virtual Device configured and
/// "Available while I'm offline" OFF (free peer-to-peer default).
pub fn scene_views_sends_create_off(state: &mut AppState) {
    populate_create_send_scene(state, Some("https://vd.arxiph.example"), false);
}

/// Scene `views-sends-create-on`: Create Send dialog with a Virtual Device configured and
/// "Available while I'm offline" ON (paid Virtual Device storage).
pub fn scene_views_sends_create_on(state: &mut AppState) {
    populate_create_send_scene(state, Some("https://vd.arxiph.example"), true);
}

/// Scene `views-sends-create-disabled`: Create Send dialog with no Virtual Device configured,
/// showing "Available while I'm offline" disabled with its explanation.
pub fn scene_views_sends_create_disabled(state: &mut AppState) {
    populate_create_send_scene(state, None, false);
}

/// Scene `views-sends-create-vd-unavailable`: Create Send dialog signed in while Private Base
/// reports the hosted Virtual Device unavailable: the offline option says why, with the Private
/// Base code, and offers Retry.
pub fn scene_views_sends_create_vd_unavailable(state: &mut AppState) {
    populate_create_send_scene(state, None, false);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.account.configured = true;
        unlocked.contacts.account.signed_in = true;
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device.access = arxiph_store::VirtualDeviceAccess::Unavailable;
            summary.virtual_device.code = Some(5015);
        }
    }
}

/// Scene `views-sends-create-vd-sign-in`: Create Send dialog while signed out of Private Base:
/// the offline option explains the Virtual Device, shows the free-for-now notice and "Sign in".
pub fn scene_views_sends_create_vd_sign_in(state: &mut AppState) {
    populate_create_send_scene(state, None, false);
    if let Some(unlocked) = state.unlocked_mut() {
        unlocked.contacts.account.signed_in = false;
        if let Some(summary) = unlocked.sync_summary.as_mut() {
            summary.virtual_device.access = arxiph_store::VirtualDeviceAccess::SignInRequired;
            summary.virtual_device.code = Some(5011);
        }
    }
}

/// Scene `views-requests`: Unlocked dark workspace navigated to `NavSection::Requests` showing
/// open/fulfilled Data Requests and the sealed submission inbox inspector.
pub fn scene_views_requests(state: &mut AppState) {
    state.set_theme_override(Some(ThemeOverride {
        dark: true,
        increased_contrast: false,
    }));
    let mut unlocked = demo_vault_state("Personal Vault");
    unlocked.nav = NavSection::Requests;

    let req_open_id = Uuid::from_bytes([0x61; 16]);
    let req_fulfilled_id = Uuid::from_bytes([0x62; 16]);
    unlocked.views.requests.requests = vec![
        DataRequestRecord {
            id: req_open_id,
            pb_collect_link_id: "lk_req_open_001".to_owned(),
            title: "Vendor Production Webhook Secret".to_owned(),
            fields: vec![
                RequestFieldSpec {
                    name: "signing_secret".to_owned(),
                    label: "Webhook Signing Secret".to_owned(),
                    kind: RequestFieldKindDto::Secret,
                    required: true,
                },
                RequestFieldSpec {
                    name: "client_cert".to_owned(),
                    label: "Client Certificate (PEM)".to_owned(),
                    kind: RequestFieldKindDto::File,
                    required: false,
                },
            ],
            target_folder_id: unlocked.folders.first().map(|f| f.id),
            status: RequestStatus::Open,
            max_submissions: 2,
            submission_count: 1,
            auto_revoke_on_fulfilled: true,
            expires_at_ms: SCENE_UNIX_MS + 5 * 86_400_000,
            created_at_ms: SCENE_UNIX_MS.saturating_sub(7_200_000),
            revoked_at_ms: None,
        },
        DataRequestRecord {
            id: req_fulfilled_id,
            pb_collect_link_id: "lk_req_done_002".to_owned(),
            title: "Contractor SSH Public Key".to_owned(),
            fields: vec![RequestFieldSpec {
                name: "ssh_pubkey".to_owned(),
                label: "SSH Public Key".to_owned(),
                kind: RequestFieldKindDto::Multiline,
                required: true,
            }],
            target_folder_id: None,
            status: RequestStatus::Fulfilled,
            max_submissions: 1,
            submission_count: 1,
            auto_revoke_on_fulfilled: true,
            expires_at_ms: SCENE_UNIX_MS + 86_400_000,
            created_at_ms: SCENE_UNIX_MS.saturating_sub(86_400_000),
            revoked_at_ms: None,
        },
    ];
    unlocked.views.requests.selected_request_id = Some(req_open_id);
    unlocked.views.requests.submissions = vec![RequestSubmissionRecord {
        id: Uuid::from_bytes([0x63; 16]),
        request_id: req_open_id,
        pb_submission_id: "sub_xwing_001".to_owned(),
        responder_label: Some("payments-ops@vendor.example".to_owned()),
        answers: vec![
            SubmittedAnswer {
                name: "signing_secret".to_owned(),
                value: SubmittedAnswerValue::Text(SecretString::from(
                    "whsec_pq_xwing_9482_Faience!",
                )),
            },
            SubmittedAnswer {
                name: "client_cert".to_owned(),
                value: SubmittedAnswerValue::File {
                    name: "vendor-client.pem".to_owned(),
                    mime: "application/x-pem-file".to_owned(),
                    bytes: secret_bytes(
                        b"-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n".to_vec(),
                    ),
                },
            },
        ],
        imported_item_id: None,
        received_at_ms: SCENE_UNIX_MS.saturating_sub(900_000),
    }];
    unlocked.recompute_filtered();
    state.session = VaultSession::Unlocked(Box::new(unlocked));
}
