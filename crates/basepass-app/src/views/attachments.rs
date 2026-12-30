// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sealed `BlobRef` attachment list and zero-disk in-memory preview modal
//! (`"attachments/section"`, `"attachments/preview-modal"`).
//!
//! - Uses `Tx::pick_file` (`FileDialogOptions::add_to_recent(false)`) and performs file reads
//!   strictly on a background thread (`docs/memory.md`: zero UI-thread file I/O).
//! - Previews decrypted bytes strictly in RAM inside zeroizing `SecretBytes` (capped at 2 MiB,
//!   wiped on modal close, item switch, or vault lock).

use std::io::Read as _;

use basepass_core::ids::ItemId;
use basepass_core::item::AttachmentMeta;
use basepass_crypto::secret::{ExposeSecret, secret_bytes};
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, FileDialogOptions, FileHandle, Tx, col, el, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Dialog, IconButton,
    IconButtonVariant,
};
use zeroize::Zeroizing;

use crate::state::{AppState, ZeroizingVaultState};
use crate::views_state::{
    MAX_ATTACHMENT_UPLOAD_BYTES, MAX_INLINE_PREVIEW_BYTES, ViewsCommand, ViewsEvent,
    dispatch_views_command, format_byte_size,
};
use crate::worker::{WorkerCommand, WorkerEvent};

/// Render the sealed `BlobRef` attachments section for the selected item and mount the
/// zero-disk preview modal into `layer` when active (Seam W3-S3 frozen signature).
#[must_use]
pub fn section_view(
    unlocked: &ZeroizingVaultState,
    attachments: &[AttachmentMeta],
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let selected_item_id = unlocked.selected_id;
    let att_state = &unlocked.views.attachments;

    let mut header = row()
        .key("attachments/header")
        .w_full()
        .gap(8.0)
        .justify_between()
        .items_center()
        .child(
            row()
                .key("attachments/title-group")
                .gap(6.0)
                .items_center()
                .grow(1.0)
                .min_w(0.0)
                .child(icons::paperclip(15.0, k.c.icon_accent).key("attachments/icon"))
                .child(
                    text("Encrypted Attachments")
                        .key("attachments/heading")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .truncate(),
                )
                .child(
                    Badge::new(attachments.len().to_string())
                        .variant(BadgeVariant::Subtle)
                        .mono()
                        .build(k)
                        .key("attachments/count-badge"),
                ),
        );

    if let Some(item_id) = selected_item_id {
        header = header.child(
            Button::new("Add File")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .icon(&icons::raw::UPLOAD)
                .press_on_return(true)
                .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                    trigger_pick_attachment(item_id, tx);
                })
                .build(k)
                .key("attachments/add-btn"),
        );
    }

    let mut card = col()
        .key("attachments/section")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(header);

    if let Some(err) = &att_state.error_message {
        card = card.child(
            Callout::danger()
                .title("Attachment Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("attachments/error-callout"),
        );
    }

    if att_state.loading {
        card = card.child(
            row()
                .key("attachments/loading")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::clock(14.0, k.c.icon_muted).key("attachments/loading-icon"))
                .child(
                    text("Decrypting sealed BlobRef in memory...")
                        .key("attachments/loading-text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted),
                ),
        );
    }

    if attachments.is_empty() {
        card = card.child(
            text("No encrypted files attached. Files are sealed with per-attachment XChaCha20-Poly1305 AEAD keys.")
                .key("attachments/empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    } else {
        for meta in attachments {
            card = card.child(attachment_row(selected_item_id, meta, k, ext));
        }
    }

    if let Some(preview_id) = att_state.preview_attachment_id {
        let meta = attachments.iter().find(|a| a.id == preview_id);
        mount_preview_modal(unlocked, meta, k, ext, layer);
    }

    card
}

fn attachment_row(
    item_id: Option<ItemId>,
    meta: &AttachmentMeta,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let att_id = meta.id;
    let mime_label = meta
        .mime_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    let size_label = format_byte_size(meta.size_bytes);
    let preview_mime = meta.mime_type.clone();
    let over_preview_cap = meta.size_bytes as usize > MAX_INLINE_PREVIEW_BYTES;

    let mut actions = row().key("actions").gap(4.0).items_center();
    if let Some(owner_id) = item_id {
        actions = actions
            .child(
                Button::new("Preview")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::EYE)
                    .disabled(over_preview_cap)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.views.attachments.loading = true;
                            u.views.attachments.error_message = None;
                        }
                        dispatch_views_command(
                            s,
                            ViewsCommand::LoadAttachmentPreview {
                                item_id: owner_id,
                                attachment_id: att_id,
                                mime_type: preview_mime.clone(),
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("preview-btn"),
            )
            .child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .label(format!("Delete {}", meta.file_name))
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        dispatch_views_command(
                            s,
                            ViewsCommand::DeleteAttachment {
                                item_id: owner_id,
                                attachment_id: att_id,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("delete-btn"),
            );
    }

    row()
        .key(format!("attachments/row/{att_id}"))
        .w_full()
        .px(10.0)
        .py(8.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(k.radius.md)
        .fill(k.c.layer_02)
        .border_gradient(1.0, ext.rim_specular, k.c.border_muted)
        .child(
            row()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(
                    el().key("file-icon-well")
                        .size(30.0, 30.0)
                        .radius(k.radius.sm)
                        .fill(k.c.layer_03)
                        .center()
                        .child(icons::file(15.0, k.c.icon_accent)),
                )
                .child(
                    col()
                        .key("copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text(meta.file_name.as_str())
                                .key("name")
                                .font(k.ty.ui_medium)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(
                            row()
                                .key("badges")
                                .gap(6.0)
                                .items_center()
                                .child(
                                    Badge::new(mime_label)
                                        .variant(BadgeVariant::Subtle)
                                        .build(k)
                                        .key("mime-badge"),
                                )
                                .child(
                                    Badge::new(size_label)
                                        .variant(BadgeVariant::Neutral)
                                        .mono()
                                        .build(k)
                                        .key("size-badge"),
                                ),
                        ),
                ),
        )
        .child(actions)
}

fn mount_preview_modal(
    unlocked: &ZeroizingVaultState,
    meta: Option<&AttachmentMeta>,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) {
    let att_state = &unlocked.views.attachments;
    let file_name = meta.map_or("Encrypted Attachment", |m| m.file_name.as_str());
    let mime = att_state
        .preview_mime
        .as_deref()
        .or_else(|| meta.and_then(|m| m.mime_type.as_deref()))
        .unwrap_or("application/octet-stream");

    let (byte_count, preview_body) = match &att_state.preview_bytes {
        Some(secret) => {
            let raw = secret.expose_secret();
            let count = raw.len() as u64;
            let body = if is_text_like_mime(mime)
                && let Ok(utf8) = std::str::from_utf8(raw)
            {
                let snippet: String = utf8.chars().take(4_096).collect();
                col()
                    .key("attachments/preview-text-well")
                    .w_full()
                    .padding(12.0)
                    .radius(k.radius.md)
                    .fill(k.c.layer_03)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        text(snippet)
                            .key("attachments/preview-text")
                            .font(ext.secret_mono)
                            .color(k.c.text_base)
                            .selectable(true)
                            .wrap()
                            .w_full(),
                    )
            } else {
                let hex_preview = format_hex_head(raw, 64);
                col()
                    .key("attachments/preview-bin-well")
                    .w_full()
                    .padding(12.0)
                    .gap(6.0)
                    .radius(k.radius.md)
                    .fill(k.c.layer_03)
                    .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                    .child(
                        text("Binary attachment decrypted in RAM (first 64 bytes hex):")
                            .key("attachments/preview-bin-caption")
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(
                        text(hex_preview)
                            .key("attachments/preview-bin-hex")
                            .font(ext.secret_mono)
                            .color(ext.secret_digit)
                            .wrap()
                            .w_full(),
                    )
            };
            (count, body)
        }
        None => (
            meta.map_or(0, |m| m.size_bytes),
            text("Loading decrypted attachment in memory...")
                .key("attachments/preview-loading")
                .font(k.ty.ui)
                .color(k.c.text_muted),
        ),
    };

    let content = col()
        .key("attachments/preview-body")
        .w_full()
        .gap(12.0)
        .child(
            row()
                .key("attachments/preview-meta")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(
                    Badge::new(mime)
                        .variant(BadgeVariant::Subtle)
                        .icon(&icons::raw::FILE_TEXT)
                        .build(k)
                        .key("attachments/preview-mime"),
                )
                .child(
                    Badge::new(format_byte_size(byte_count))
                        .variant(BadgeVariant::Neutral)
                        .mono()
                        .build(k)
                        .key("attachments/preview-size"),
                )
                .child(
                    Badge::new("Zero-Disk RAM Preview")
                        .variant(BadgeVariant::Success)
                        .icon(&icons::raw::SHIELD_CHECK)
                        .build(k)
                        .key("attachments/preview-ram-badge"),
                ),
        )
        .child(preview_body);

    let footer = row()
        .key("attachments/preview-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Close & Wipe")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .icon(&icons::raw::LOCK)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.attachments.clear_preview();
                    }
                })
                .build(k)
                .key("attachments/preview-close-btn"),
        );

    Dialog::new("attachments/preview-modal", file_name)
        .content_key("attachments/preview-modal")
        .description("Decrypted in volatile memory only. Buffer is zeroized on close or lock.")
        .open(true)
        .width(560.0)
        .height(440.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(content)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.attachments.clear_preview();
            }
        })
        .build(k, layer);
}

fn trigger_pick_attachment(item_id: ItemId, tx: &mut Tx) {
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = "Attach Encrypted File".to_owned();
    tx.pick_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
        let handle = match result {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(err) => {
                if let Some(u) = s.unlocked_mut() {
                    u.views.attachments.error_message = Some(format!("File picker error: {err}"));
                }
                return;
            }
        };
        if let Some(u) = s.unlocked_mut() {
            u.views.attachments.loading = true;
            u.views.attachments.error_message = None;
        }
        if let Some(worker) = s.worker.clone() {
            spawn_handle_upload(item_id, handle, worker);
        } else {
            // Standalone/headless fixture path when no worker is attached.
            let file_name = handle.name().to_owned();
            let mime_type = handle.mime().map(str::to_owned);
            dispatch_views_command(
                s,
                ViewsCommand::UploadAttachment {
                    item_id,
                    file_name,
                    mime_type,
                    bytes: secret_bytes(Vec::new()),
                },
                tx,
            );
        }
    });
}

fn spawn_handle_upload(
    item_id: ItemId,
    handle: FileHandle,
    worker: crate::worker::VaultWorkerHandle,
) {
    let inbox = worker.inbox().clone();
    let file_name = handle.name().to_owned();
    let mime_type = handle.mime().map(str::to_owned);
    let _ = std::thread::Builder::new()
        .name("basepass-attach-read".to_owned())
        .spawn(move || {
            let reader = match handle.reader() {
                Ok(r) => r,
                Err(err) => {
                    inbox.push(WorkerEvent::Views(ViewsEvent::Error {
                        message: format!("Unable to open attachment file: {err}"),
                    }));
                    return;
                }
            };
            let mut buf = Zeroizing::new(Vec::new());
            let limit = (MAX_ATTACHMENT_UPLOAD_BYTES as u64).saturating_add(1);
            if let Err(err) = reader.take(limit).read_to_end(&mut buf) {
                inbox.push(WorkerEvent::Views(ViewsEvent::Error {
                    message: format!("Unable to read attachment file: {err}"),
                }));
                return;
            }
            if buf.len() > MAX_ATTACHMENT_UPLOAD_BYTES {
                inbox.push(WorkerEvent::Views(ViewsEvent::Error {
                    message: "Attachment exceeds the 64 MiB maximum file size.".to_owned(),
                }));
                return;
            }
            let raw = std::mem::take(&mut *buf);
            let _ = worker.send(WorkerCommand::Views(ViewsCommand::UploadAttachment {
                item_id,
                file_name,
                mime_type,
                bytes: secret_bytes(raw),
            }));
        });
}

fn is_text_like_mime(mime: &str) -> bool {
    let lower = mime.to_ascii_lowercase();
    lower.starts_with("text/")
        || matches!(
            lower.as_str(),
            "application/json"
                | "application/xml"
                | "application/x-pem-file"
                | "application/pkcs8"
                | "application/yaml"
        )
}

fn format_hex_head(bytes: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 3);
    for (idx, &b) in bytes[..take].iter().enumerate() {
        if idx > 0 {
            out.push(if idx % 16 == 0 { '\n' } else { ' ' });
        }
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    if bytes.len() > max_bytes {
        out.push_str(" ...");
    }
    out
}
