// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Sealed `BlobRef` attachment list (`components::FieldCard` with hairline row dividers) and
//! zero-disk in-memory preview modal (`"attachments/section"`, `"attachments/preview-modal"`).
//!
//! - Uses `Tx::pick_file` (`FileDialogOptions::add_to_recent(false)`) and performs file reads
//!   strictly on a background thread (`docs/memory.md`: zero UI-thread file I/O).
//! - Previews decrypted bytes strictly in RAM inside zeroizing `SecretBytes` (capped at 2 MiB,
//!   wiped on modal close, item switch, or vault lock).

use std::io::Read as _;

use cipharx_core::ids::ItemId;
use cipharx_core::item::AttachmentMeta;
use cipharx_crypto::secret::{ExposeSecret, secret_bytes};
use cipharx_theme::{CipharxExt, Kit, icons};
use rune::{El, FileDialogOptions, FileHandle, Tx, col, el, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, IconButton, IconButtonVariant,
};
use zeroize::Zeroizing;

use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{FieldCard, PillTone, status_pill};
use crate::views_state::{
    MAX_ATTACHMENT_UPLOAD_BYTES, MAX_INLINE_PREVIEW_BYTES, ViewsCommand, ViewsEvent,
    dispatch_views_command, format_byte_size,
};
use crate::worker::{WorkerCommand, WorkerEvent};

/// Render the sealed `BlobRef` attachments section for the selected item inside a recessed
/// `FieldCard` and mount the zero-disk preview modal into `layer` when active (Seam W3-S3 frozen
/// signature).
#[must_use]
pub fn section_view(
    unlocked: &ZeroizingVaultState,
    attachments: &[AttachmentMeta],
    k: &Kit,
    ext: &CipharxExt,
    layer: &mut Vec<El>,
) -> El {
    let selected_item_id = unlocked.selected_id;
    let att_state = &unlocked.views.attachments;
    let divider_color = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut header = row()
        .key("attachments/header")
        .w_full()
        .gap(8.0)
        .justify_between()
        .items_center()
        .child(
            row()
                .key("attachments/title-group")
                .gap(8.0)
                .items_center()
                .grow(1.0)
                .min_w(0.0)
                .child(
                    icons::paperclip(13.0, k.c.icon_muted)
                        .key("attachments/icon")
                        .a11y_hidden(),
                )
                .child(
                    text("ENCRYPTED ATTACHMENTS")
                        .key("attachments/heading")
                        .font(ext.section_label)
                        .color(k.c.text_faint)
                        .truncate(),
                )
                .child(status_pill(
                    "attachments/count-badge",
                    attachments.len().to_string(),
                    None,
                    PillTone::Muted,
                    k,
                    ext,
                )),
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
                .key("attachments/add-btn")
                .radius(6.0),
        );
    }

    let mut card = FieldCard::new("attachments/section").gap(8.0).child(header);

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
                .child(
                    icons::clock(14.0, k.c.icon_muted)
                        .key("attachments/loading-icon")
                        .a11y_hidden(),
                )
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
                .font(ext.item_subtitle)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    } else {
        for (idx, meta) in attachments.iter().enumerate() {
            card = card.child(
                el().key(format!("attachments/div-{idx}"))
                    .w_full()
                    .h(1.0)
                    .fill(divider_color)
                    .a11y_hidden(),
            );
            let is_pinned = unlocked.pinned_attachment_refs.contains(&meta.key_ref);
            card = card.child(attachment_row(selected_item_id, meta, is_pinned, k, ext));
        }
    }

    if let Some(preview_id) = att_state.preview_attachment_id {
        let meta = attachments.iter().find(|a| a.id == preview_id);
        mount_preview_modal(unlocked, meta, k, ext, layer);
    }

    card.build(k, ext)
}

fn attachment_row(
    item_id: Option<ItemId>,
    meta: &AttachmentMeta,
    is_pinned: bool,
    k: &Kit,
    ext: &CipharxExt,
) -> El {
    let att_id = meta.id;
    let row_key = format!("attachments/row/{att_id}");
    let mime_label = meta
        .mime_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    let size_label = format_byte_size(meta.size_bytes);
    let meta_caption = format!("{mime_label} · {size_label}");
    let preview_mime = meta.mime_type.clone();
    let download_file_name = meta.file_name.clone();
    let key_ref_for_pin = meta.key_ref.clone();
    let over_preview_cap = meta.size_bytes as usize > MAX_INLINE_PREVIEW_BYTES;

    let mut actions = row()
        .key(format!("{row_key}/actions"))
        .gap(4.0)
        .items_center();
    if let Some(owner_id) = item_id {
        actions = actions
            .child(
                crate::views::components::scroll_safe_disabled(
                    Button::new("Preview")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::EYE)
                        .help(if over_preview_cap {
                            "Attachment exceeds 2 MiB inline preview limit"
                        } else {
                            "Decrypt and preview in volatile RAM"
                        })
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
                        }),
                    over_preview_cap,
                    ButtonVariant::Outline,
                    k,
                )
                .build(k)
                .key(format!("{row_key}/preview-btn"))
                .radius(6.0),
            )
            .child(
                Button::new("Download")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::DOWNLOAD)
                    .help(format!("Decrypt and save {} to disk", meta.file_name))
                    .press_on_return(true)
                    .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                        let mut opts = FileDialogOptions::new().add_to_recent(false);
                        opts.title = "Save Decrypted Attachment".to_owned();
                        opts.file_name = Some(download_file_name.clone());
                        tx.save_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
                            if let Ok(Some(dest_path)) = result
                                && let Some(worker) = &s.worker
                            {
                                let _ = worker.send(WorkerCommand::DownloadAttachment {
                                    item_id: owner_id,
                                    attachment_id: att_id,
                                    dest_path,
                                });
                                tx.announce(
                                    "Decrypting and saving attachment",
                                    rune::LiveRegion::Polite,
                                );
                            }
                        });
                    })
                    .build(k)
                    .key(format!("{row_key}/download-btn"))
                    .radius(6.0),
            )
            .child(
                Button::new(if is_pinned {
                    "Pinned Offline"
                } else {
                    "Keep Offline"
                })
                .variant(if is_pinned {
                    ButtonVariant::Outline
                } else {
                    ButtonVariant::GhostMuted
                })
                .control_size(ControlSize::Small)
                .help(if is_pinned {
                    "Unpin encrypted attachment blob from local offline cache"
                } else {
                    "Pin encrypted attachment blob locally for offline access"
                })
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let next_pinned = !is_pinned;
                    if let Some(u) = s.unlocked_mut() {
                        if next_pinned {
                            u.pinned_attachment_refs.insert(key_ref_for_pin.clone());
                        } else {
                            u.pinned_attachment_refs.remove(&key_ref_for_pin);
                        }
                    }
                    if let Some(worker) = &s.worker {
                        let _ = worker.send(WorkerCommand::SetAttachmentPinned {
                            key_ref: key_ref_for_pin.clone(),
                            pinned: next_pinned,
                        });
                        tx.announce(
                            if next_pinned {
                                "Pinned attachment for offline access"
                            } else {
                                "Unpinned attachment from offline cache"
                            },
                            rune::LiveRegion::Polite,
                        );
                    }
                })
                .build(k)
                .key(format!("{row_key}/pin-btn"))
                .radius(6.0),
            )
            .child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .control_size(ControlSize::Small)
                    .label(format!("Delete {}", meta.file_name))
                    .help(format!("Delete {}", meta.file_name))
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
                    .key(format!("{row_key}/delete-btn")),
            );
    }

    row()
        .key(row_key.clone())
        .w_full()
        .py(2.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .key(format!("{row_key}/info"))
                .grow(1.0)
                .min_w(0.0)
                .gap(10.0)
                .items_center()
                .child(
                    el().key(format!("{row_key}/icon"))
                        .size(28.0, 28.0)
                        .min_w(28.0)
                        .min_h(28.0)
                        .radius(k.radius.sm)
                        .fill(k.c.layer_02)
                        .border(1.0, k.c.border_muted)
                        .center()
                        .a11y_hidden()
                        .child(icons::file(14.0, k.c.icon_muted)),
                )
                .child(
                    col()
                        .key(format!("{row_key}/copy"))
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(meta.file_name.as_str())
                                .key(format!("{row_key}/name"))
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(
                            text(meta_caption)
                                .key(format!("{row_key}/meta"))
                                .font(ext.item_subtitle)
                                .color(k.c.text_faint)
                                .truncate()
                                .w_full(),
                        ),
                ),
        )
        .child(actions)
}

fn mount_preview_modal(
    unlocked: &ZeroizingVaultState,
    meta: Option<&AttachmentMeta>,
    k: &Kit,
    ext: &CipharxExt,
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
                FieldCard::new("attachments/preview-text-well")
                    .well()
                    .child(
                        text(snippet)
                            .key("attachments/preview-text")
                            .font(ext.secret_mono)
                            .color(k.c.text_base)
                            .selectable(true)
                            .wrap()
                            .w_full(),
                    )
                    .build(k, ext)
            } else {
                let hex_preview = format_hex_head(raw, 64);
                FieldCard::new("attachments/preview-bin-well")
                    .well()
                    .gap(6.0)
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
                    .build(k, ext)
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
                .flex_wrap()
                .gap(6.0)
                .items_center()
                .child(status_pill(
                    "attachments/preview-mime",
                    mime,
                    Some(&icons::raw::FILE_TEXT),
                    PillTone::Muted,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "attachments/preview-size",
                    format_byte_size(byte_count),
                    None,
                    PillTone::Muted,
                    k,
                    ext,
                ))
                .child(status_pill(
                    "attachments/preview-ram-badge",
                    "Zero-Disk RAM Preview",
                    Some(&icons::raw::SHIELD_CHECK),
                    PillTone::Success,
                    k,
                    ext,
                )),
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
                .key("attachments/preview-close-btn")
                .radius(8.0),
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
        .name("cipharx-attach-read".to_owned())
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
    let bytes = mime.as_bytes();
    (bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"text/"))
        || mime.eq_ignore_ascii_case("application/json")
        || mime.eq_ignore_ascii_case("application/xml")
        || mime.eq_ignore_ascii_case("application/x-pem-file")
        || mime.eq_ignore_ascii_case("application/pkcs8")
        || mime.eq_ignore_ascii_case("application/yaml")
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
