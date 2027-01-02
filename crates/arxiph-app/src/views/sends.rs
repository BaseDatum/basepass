// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Sends views (`"sends/root"`, `"sends/titlebar-drag"`, `"sends/list"`,
//! `"sends/create-modal"`, `"sends/qr-modal"`, `"sends/plan-callout"`, `"sends/inspector-root"`).
//!
//! Displays active/expired/revoked ephemeral Sends over Private Base Share Links, the Create Send
//! dialog, a pure GPU vector `fast_qr` QR modal (zero raw hex literals), concealed bearer URL
//! copy (`Tx::copy_secret`), revocation, and the `E6012` offline-plan callout.

use std::io::Read as _;

use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, secret_bytes};
use arxiph_store::sends::{SendKind, SendRecord, SendStatus};
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use privatebase::LinkAvailability;
use rune::{
    Color, El, FileDialogOptions, FileHandle, Icon, LiveRegion, ScrollSpec, Tx, col, row, text,
};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field, IconButton,
    IconButtonVariant, SegmentedControl, Switch, TextArea, TextInput,
};
use zeroize::Zeroizing;

use crate::feature_views_state::FeatureViewsEvent;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::field_card::{field_card, field_row};
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::responsive::{compact_button, compact_icon_button, compact_inspector_button};
use crate::views::totp_well::qr_canvas;
use crate::views_state::{
    MAX_ATTACHMENT_UPLOAD_BYTES, SendPasswordChoice, ViewsCommand, dispatch_views_command,
    fallback_send_from_devices, format_byte_size, submit_create_send, virtual_device_configured,
};
use crate::worker::{WorkerEvent, WorkerInbox};

/// Render the Sends main pane and mount Create Send / QR modals into `layer` when open.
#[must_use]
pub fn main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let sends_state = &unlocked.views.sends;
    let vd_configured = virtual_device_configured(state, unlocked);

    let header = row()
        .key("sends/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("sends/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Sends")
                        .key("sends/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("Ephemeral end-to-end encrypted links via Private Base.")
                        .key("sends/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("sends/header-actions")
                .gap(6.0)
                .items_center()
                .child(
                    IconButton::new(&icons::raw::REFRESH_CW)
                        .variant(IconButtonVariant::GhostMuted)
                        .label("Refresh Sends")
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            dispatch_views_command(s, ViewsCommand::RefreshSends, tx);
                        })
                        .build(k)
                        .key("sends/refresh-btn"),
                )
                .child(
                    Button::new("New Send")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::PLUS)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.reset_create_modal();
                                u.views.sends.create_modal_open = true;
                            }
                        })
                        .build(k)
                        .key("sends/new-btn"),
                ),
        );

    let mut list_col = col()
        .key("sends/list")
        .role("list")
        .label("Encrypted Sends")
        .w_full()
        .padding(20.0)
        .gap(10.0);

    if let Some(plan_msg) = &sends_state.plan_required_notice {
        list_col = list_col.child(plan_required_callout(plan_msg, false, k));
    }

    if sends_state.sends.is_empty() {
        list_col = list_col.child(
            field_card("sends/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("sends/empty-inner")
                        .w_full()
                        .py(12.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::send(28.0, k.c.icon_faint).key("sends/empty-icon"))
                        .child(
                            text("No encrypted Sends yet")
                                .key("sends/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text("Create an expiring Send to share text, credentials, or files without exposing your vault.")
                                .key("sends/empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for send in &sends_state.sends {
            let selected = sends_state.selected_send_id == Some(send.id);
            list_col = list_col.child(send_card(
                send,
                selected,
                unlocked.totp_now_unix_secs,
                k,
                ext,
            ));
        }
    }

    if sends_state.create_modal_open {
        mount_create_send_modal(unlocked, vd_configured, false, k, ext, layer);
    }
    if sends_state.qr_modal_open
        && let Some(created) = &sends_state.last_created
    {
        mount_send_qr_modal(created, k, ext, layer);
    }

    col()
        .key("sends/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("sends/divider"))
        .child(
            col()
                .key("sends/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

/// Render the Compact (`< 640 pt`) phone Sends main pane (Seam W6-S6).
///
/// Stacks header controls, enforces `>= 44 pt` touch targets, and pushes `MobilePane::Detail` on
/// Send card tap or via `"responsive/open-inspector-btn"`.
#[must_use]
pub fn compact_main_view(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let sends_state = &unlocked.views.sends;
    let vd_configured = virtual_device_configured(state, unlocked);

    let header = col()
        .key("sends/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Sends")
                .key("sends/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Ephemeral end-to-end encrypted links served through Private Base.")
                .key("sends/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("sends/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(compact_icon_button(
                    "sends/refresh-btn",
                    &icons::raw::REFRESH_CW,
                    "Refresh Sends",
                    k.c.icon_muted,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        dispatch_views_command(s, ViewsCommand::RefreshSends, tx);
                    },
                ))
                .child(
                    compact_button(
                        "New Send",
                        ButtonVariant::Contrast,
                        Some(&icons::raw::PLUS),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.reset_create_modal();
                                u.views.sends.create_modal_open = true;
                            }
                            tx.announce("Opened create Send dialog", LiveRegion::Polite);
                        },
                    )
                    .key("sends/new-btn"),
                )
                .child(compact_inspector_button(
                    "Details",
                    "Sends",
                    &icons::raw::LINK,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let mut list_col = col()
        .key("sends/list")
        .role("list")
        .label("Encrypted Sends")
        .w_full()
        .padding(14.0)
        .gap(10.0);

    if let Some(plan_msg) = &sends_state.plan_required_notice {
        list_col = list_col.child(plan_required_callout(plan_msg, true, k));
    }

    // Just created: the phone list shows the same next steps the desktop inspector does, so a
    // Send can be addressed to a contact or an @handle without opening Details.
    if let Some(created) = &sends_state.last_created {
        let copy_url = created.url.expose_secret().to_owned();
        list_col = list_col.child(
            field_card("sends/compact-created")
                .title("SEND CREATED")
                .gap(8.0)
                .child(
                    text(created.record.name.as_str())
                        .key("sends/compact-created-name")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .w_full(),
                )
                .child(
                    row()
                        .key("sends/compact-created-actions")
                        .w_full()
                        .gap(8.0)
                        .flex_wrap()
                        .items_center()
                        .child(
                            compact_button(
                                "Copy Link",
                                ButtonVariant::Outline,
                                Some(&icons::raw::COPY),
                                false,
                                k,
                                move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value("Send link", &copy_url, tx);
                                },
                            )
                            .key("sends/compact-copy-link-btn"),
                        )
                        .child(
                            compact_button(
                                "Send to a contact…",
                                ButtonVariant::Contrast,
                                Some(&icons::raw::USERS),
                                false,
                                k,
                                crate::contacts_dispatch::open_share_for_created_send,
                            )
                            .key("sends/compact-share-contact-btn"),
                        ),
                )
                .build(k, ext),
        );
    }

    if sends_state.sends.is_empty() {
        list_col = list_col.child(
            field_card("sends/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("sends/empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::send(28.0, k.c.icon_faint).key("sends/empty-icon"))
                        .child(
                            text("No encrypted Sends yet")
                                .key("sends/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            text("Create an expiring Send to share text, credentials, or files without exposing your vault.")
                                .key("sends/empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for send in &sends_state.sends {
            let selected = sends_state.selected_send_id == Some(send.id);
            list_col = list_col.child(compact_send_card(
                send,
                selected,
                unlocked.totp_now_unix_secs,
                k,
                ext,
            ));
        }
    }

    if sends_state.create_modal_open {
        mount_create_send_modal(unlocked, vd_configured, true, k, ext, layer);
    }
    if sends_state.qr_modal_open
        && let Some(created) = &sends_state.last_created
    {
        mount_send_qr_modal(created, k, ext, layer);
    }

    col()
        .key("sends/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("sends/divider"))
        .child(
            col()
                .key("sends/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn compact_send_card(
    send: &SendRecord,
    selected: bool,
    now_unix_secs: u64,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let select_id = send.id;
    let opens_str = match send.max_opens {
        Some(max) => format!("{} / {} opens", send.opens, max),
        None => format!("{} opens", send.opens),
    };
    let meta_line = format!(
        "{} · {} · {}",
        send_kind_label(send.kind),
        opens_str,
        format_expiry_label(send.expires_at_ms, now_unix_secs * 1_000),
    );

    col()
        .key(format!("sends/row/{}", send.id))
        .role("button")
        .label(format!("{} — {meta_line}", send.name))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .min_h(metrics::TOUCH_TARGET_MIN)
        .px(12.0)
        .py(10.0)
        .gap(6.0)
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState, tx: &mut Tx| {
            if let Some(u) = s.unlocked_mut() {
                u.views.sends.selected_send_id = Some(select_id);
            }
            s.responsive.open_detail();
            tx.announce("Opened Sends details", LiveRegion::Polite);
        })
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::render(send_kind_icon(send.kind), 15.0, k.c.icon_accent).key("icon"))
                .child(
                    text(send.name.as_str())
                        .key("name")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
        .child(
            row()
                .key("status-row")
                .w_full()
                .gap(6.0)
                .flex_wrap()
                .items_center()
                .child(send_status_pill("status", send.status, k, ext)),
        )
        .child(
            text(meta_line)
                .key("meta")
                .font(ext.item_subtitle)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
}

/// Render the right-hand Send detail & bearer-link inspector pane (Seam W3-S3 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let sends_state = &unlocked.views.sends;
    let mut body = col()
        .key("sends/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(created) = &sends_state.last_created {
        let copy_url = created.url.expose_secret().to_owned();
        let (avail_label, avail_tone, avail_icon) = availability_pill(created.availability);
        let masked_link = created.display_url();

        let mut created_card = field_card("sends/created-card")
            .title("SHAREABLE LINK")
            .gap(10.0)
            .child(
                row()
                    .key("created-head")
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .child(
                        text(created.record.name.as_str())
                            .key("created-title")
                            .font(ext.item_title)
                            .color(k.c.text_strong)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(status_pill(
                        "created-avail",
                        avail_label,
                        Some(avail_icon),
                        avail_tone,
                        k,
                        ext,
                    )),
            )
            .child(
                row()
                    .key("created-link-well")
                    .w_full()
                    .px(10.0)
                    .py(8.0)
                    .gap(8.0)
                    .items_center()
                    .radius(8.0)
                    .fill(ext.surface_well)
                    .border(1.0, card_border(k))
                    .child(
                        text(masked_link)
                            .key("created-link-preview")
                            .font(ext.secret_mono)
                            .color(k.c.text_accent)
                            .truncate()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            )
            .child(
                text("Bearer URL carries the #1 fragment key and never reaches any server. Copy via concealed clipboard or display the QR code.")
                    .key("created-hint")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );

        if created.availability == LinkAvailability::SameNetworkOnly {
            created_card = created_card.child(same_network_only_callout(k).key("created-lan-only"));
        } else if created.availability != LinkAvailability::Anytime {
            created_card = created_card.child(
                row()
                    .key("created-device-note")
                    .w_full()
                    .gap(6.0)
                    .items_center()
                    .child(icons::render(&icons::raw::MONITOR, 13.0, k.c.text_accent).key("icon"))
                    .child(
                        text(DEVICES_ONLINE_NOTE)
                            .key("text")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    ),
            );
        }

        created_card = created_card.child(
            row()
                .key("created-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    compact_button(
                        "Copy Link",
                        ButtonVariant::Contrast,
                        Some(&icons::raw::COPY),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_secret_value("Send link", &copy_url, tx);
                        },
                    )
                    .key("sends/copy-link-btn"),
                )
                .child(
                    compact_button(
                        "Show QR",
                        ButtonVariant::Outline,
                        Some(&icons::raw::QR_CODE),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.qr_modal_open = true;
                            }
                            tx.announce("Opened Send QR code dialog", LiveRegion::Polite);
                        },
                    )
                    .key("sends/open-qr-btn"),
                )
                .child(crate::views::share_to_contact::share_button(
                    "sends/share-contact-btn",
                    "Send to a contact…",
                    crate::contacts_dispatch::open_share_for_created_send,
                    k,
                )),
        );

        if let Some(gen_pw) = &created.generated_password {
            let copy_pw = gen_pw.expose_secret().to_owned();
            created_card = created_card.child(
                compact_button(
                    "Copy Generated Passphrase",
                    ButtonVariant::Outline,
                    Some(&icons::raw::KEY),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        s.copy_secret_value("Send passphrase", &copy_pw, tx);
                    },
                )
                .key("sends/copy-passphrase-btn")
                .w_full(),
            );
        }

        body = body.child(created_card.build(k, ext));
    }

    let selected = sends_state
        .selected_send_id
        .and_then(|id| sends_state.sends.iter().find(|s| s.id == id))
        .or_else(|| sends_state.sends.first());

    if let Some(send) = selected {
        let send_id = send.id;
        let opens_text = match send.max_opens {
            Some(max) => format!("{} / {} opens used", send.opens, max),
            None => format!("{} opens (unlimited)", send.opens),
        };
        let expiry_text =
            format_expiry_label(send.expires_at_ms, unlocked.totp_now_unix_secs * 1_000);

        body = body
            .child(
                text(send.name.as_str())
                    .key("sends/inspector-title")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("sends/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(send_status_pill("status", send.status, k, ext))
                    .child(status_pill(
                        "kind",
                        send_kind_label(send.kind),
                        Some(send_kind_icon(send.kind)),
                        PillTone::Muted,
                        k,
                        ext,
                    )),
            )
            .child(
                field_card("sends/inspector-meta")
                    .title("SEND DETAILS")
                    .gap(8.0)
                    .child(
                        field_row(
                            "link-id-row",
                            "Link ID",
                            text(send.pb_link_id.as_str())
                                .key("link-id")
                                .font(ext.secret_mono)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
                        )
                        .build(k),
                    )
                    .child(
                        field_row(
                            "opens-row",
                            "Opens",
                            text(opens_text)
                                .key("opens")
                                .font(k.ty.ui)
                                .color(k.c.text_base)
                                .wrap()
                                .w_full(),
                        )
                        .build(k),
                    )
                    .child(
                        field_row(
                            "expiry-row",
                            "Expires",
                            text(expiry_text)
                                .key("expiry")
                                .font(k.ty.ui)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .build(k),
                    )
                    .build(k, ext),
            );

        if send.status == SendStatus::Active {
            body = body.child(
                compact_button(
                    "Revoke Send & Shred Payload",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        dispatch_views_command(s, ViewsCommand::RevokeSend { send_id }, tx);
                    },
                )
                .key("sends/inspector-revoke-btn")
                .w_full(),
            );
        }
    } else {
        body = body.child(
            text("Select a Send to inspect open counts, expiry status, or revoke access.")
                .key("sends/inspector-empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("sends/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn send_card(
    send: &SendRecord,
    selected: bool,
    now_unix_secs: u64,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let select_id = send.id;
    let opens_str = match send.max_opens {
        Some(max) => format!("{} / {} opens", send.opens, max),
        None => format!("{} opens", send.opens),
    };
    let meta_line = format!(
        "{} · {} · {}",
        send_kind_label(send.kind),
        opens_str,
        format_expiry_label(send.expires_at_ms, now_unix_secs * 1_000),
    );

    row()
        .key(format!("sends/row/{}", send.id))
        .role("button")
        .label(format!("{} — {meta_line}", send.name))
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(14.0)
        .py(11.0)
        .gap(10.0)
        .items_center()
        .justify_between()
        .radius(10.0)
        .fill(if selected {
            ext.primary_soft
        } else {
            k.c.bg_base
        })
        .hover_fill(if selected {
            ext.primary_soft
        } else {
            k.c.hover
        })
        .press_fill(k.c.pressed)
        .border(1.0, row_border(selected, k))
        .on_press(move |s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.sends.selected_send_id = Some(select_id);
            }
        })
        .child(
            col()
                .key("info")
                .grow(1.0)
                .min_w(0.0)
                .gap(3.0)
                .child(
                    row()
                        .key("title-row")
                        .w_full()
                        .gap(6.0)
                        .items_center()
                        .child(
                            icons::render(send_kind_icon(send.kind), 15.0, k.c.icon_accent)
                                .key("icon"),
                        )
                        .child(
                            text(send.name.as_str())
                                .key("name")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(
                    text(meta_line)
                        .key("meta")
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("trailing")
                .gap(8.0)
                .items_center()
                .child(send_status_pill("status", send.status, k, ext))
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
}

fn plan_required_callout(plan_msg: &str, compact: bool, k: &Kit) -> El {
    let fallback_btn = if compact {
        compact_button(
            "Send from my devices instead",
            ButtonVariant::Contrast,
            Some(&icons::raw::MONITOR),
            false,
            k,
            |s: &mut AppState, tx: &mut Tx| {
                fallback_send_from_devices(s, tx);
            },
        )
        .key("sends/plan-fallback-btn")
    } else {
        Button::new("Send from my devices instead")
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::MONITOR)
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                fallback_send_from_devices(s, tx);
            })
            .build(k)
            .key("sends/plan-fallback-btn")
    };

    Callout::warning()
        .title("Offline Send Plan Required (E6012)")
        .description(plan_msg.to_owned())
        .icon(&icons::raw::SHIELD_ALERT)
        .role("alert")
        .action(fallback_btn)
        .build(k)
        .key("sends/plan-callout")
}

fn mount_create_send_modal(
    unlocked: &ZeroizingVaultState,
    vd_configured: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let sends = &unlocked.views.sends;
    let effective_offline = vd_configured && sends.create_available_offline;
    let kind_idx = match sends.create_kind {
        SendKind::Text => 0,
        SendKind::Credential => 1,
        SendKind::File => 2,
    };
    let pw_idx = match sends.create_password_choice {
        SendPasswordChoice::None => 0,
        SendPasswordChoice::Generate => 1,
        SendPasswordChoice::Custom => 2,
    };

    let expiry_presets: [(&str, u64); 4] = [
        ("1 hour", 1),
        ("24 hours", 24),
        ("7 days", 168),
        ("30 days", 720),
    ];
    let mut expiry_row = row().key("sends/expiry-row").w_full().gap(6.0).flex_wrap();
    for (label, hours) in expiry_presets {
        let active = sends.create_expiry_hours == hours;
        expiry_row = expiry_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.sends.create_expiry_hours = hours;
                    }
                })
                .build(k)
                .key(format!("sends/expiry/{hours}")),
        );
    }

    let open_presets: [(&str, Option<u32>); 4] = [
        ("Unlimited", None),
        ("1 open", Some(1)),
        ("5 opens", Some(5)),
        ("10 opens", Some(10)),
    ];
    let mut opens_row = row().key("sends/opens-row").w_full().gap(6.0).flex_wrap();
    for (label, limit) in open_presets {
        let active = sends.create_max_opens == limit;
        opens_row = opens_row.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.sends.create_max_opens = limit;
                    }
                })
                .build(k)
                .key(format!("sends/max-opens/{label}")),
        );
    }

    let mut form = col()
        .key("sends/create-form")
        .w_full()
        .gap(12.0)
        .child(
            Field::new()
                .label("Send Type")
                .control(
                    SegmentedControl::new(&["Text", "Credential", "File"], Some(kind_idx))
                        .key("sends/create-kind-seg")
                        .width(None)
                        .label("Send Type")
                        .on_pick(|s: &mut AppState, idx: usize, _tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.create_kind = match idx {
                                    0 => SendKind::Text,
                                    1 => SendKind::Credential,
                                    _ => SendKind::File,
                                };
                            }
                        })
                        .build(k),
                )
                .build(k)
                .key("sends/create-kind-field"),
        )
        .child(
            Field::new()
                .label("Send Name")
                .control(
                    TextInput::new(&sends.create_name_edit)
                        .label("Send Name")
                        .placeholder("e.g. Staging API Key Handoff")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.sends.create_name_edit)
                        })
                        .build(k)
                        .key("sends/create-name-input"),
                )
                .build(k)
                .key("sends/create-name-field"),
        );

    match sends.create_kind {
        SendKind::Text => {
            form = form.child(
                Field::new()
                    .label("Secret Text")
                    .control(
                        TextArea::new(&sends.create_text_edit)
                            .rows(3)
                            .width(None)
                            .label("Secret Text")
                            .placeholder("Enter the sensitive text to share...")
                            .return_inserts_newline(true)
                            .on_edit_opt(|s: &mut AppState| {
                                s.unlocked_mut()
                                    .map(|u| &mut u.views.sends.create_text_edit)
                            })
                            .build(k)
                            .key("sends/create-text-input"),
                    )
                    .build(k)
                    .key("sends/create-text-field"),
            );
        }
        SendKind::Credential => {
            let mut item_list = col().key("sends/cred-item-list").w_full().gap(6.0);
            for entry in unlocked.items.iter().filter(|e| !e.metadata.is_deleted()) {
                let item_id = entry.metadata.id;
                let title = entry.metadata.title.clone();
                let active = sends.create_source_item_id == Some(item_id);
                item_list = item_list.child(
                    Button::new(title.clone())
                        .variant(if active {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.create_source_item_id = Some(item_id);
                                if u.views.sends.create_name_edit.text.trim().is_empty() {
                                    u.views.sends.create_name_edit.replace_text(title.clone());
                                }
                            }
                            s.select_item(item_id, tx);
                        })
                        .build(k)
                        .key(format!("sends/cred-item/{item_id}"))
                        .w_full(),
                );
            }
            form = form.child(
                col()
                    .key("sends/cred-picker-group")
                    .w_full()
                    .gap(6.0)
                    .child(
                        text("Select Vault Credential to Snapshot")
                            .key("sends/cred-picker-label")
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(
                        col()
                            .key("sends/cred-picker-scroll")
                            .w_full()
                            .max_h(160.0)
                            .min_h(0.0)
                            .scroll(ScrollSpec::default())
                            .child(item_list),
                    ),
            );
        }
        SendKind::File => {
            let file_summary = match (&sends.create_file_name, &sends.create_file_bytes) {
                (Some(name), Some(bytes)) => {
                    format!(
                        "{name} ({})",
                        format_byte_size(bytes.expose_secret().len() as u64)
                    )
                }
                _ => "No file chosen yet (read off-UI-thread into zeroizing memory).".to_owned(),
            };
            form = form.child(
                col()
                    .key("sends/file-picker-group")
                    .w_full()
                    .gap(8.0)
                    .child(
                        text("Encrypted File Payload")
                            .key("sends/file-picker-label")
                            .font(k.ty.small_medium)
                            .color(k.c.text_muted),
                    )
                    .child(
                        row()
                            .key("sends/file-picker-row")
                            .w_full()
                            .gap(8.0)
                            .items_center()
                            .child(
                                Button::new("Choose File")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Regular)
                                    .icon(&icons::raw::PAPERCLIP)
                                    .press_on_return(true)
                                    .on_press(|_s: &mut AppState, tx: &mut Tx| {
                                        trigger_pick_send_file(tx);
                                    })
                                    .build(k)
                                    .key("sends/pick-file-btn"),
                            )
                            .child(
                                text(file_summary)
                                    .key("sends/picked-file-summary")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .truncate()
                                    .grow(1.0)
                                    .min_w(0.0),
                            ),
                    ),
            );
        }
    }

    let mut offline_sw_builder = Switch::new(effective_offline)
        .key("sends/offline-switch")
        .label("Available while I'm offline")
        .hide_label()
        .disabled(!vd_configured)
        .on_toggle(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.sends.create_available_offline = !u.views.sends.create_available_offline;
            }
        });
    if !vd_configured {
        // Avoid Rune's offscreen `layer_opacity` dim wrapper on compact disabled switches inside
        // scrollers; `Switch::standard()` uses flat disabled fill/border tokens instead.
        offline_sw_builder = offline_sw_builder.standard();
    }
    let mut offline_sw = offline_sw_builder.build(k);
    if compact {
        offline_sw = offline_sw
            .min_w(metrics::TOUCH_TARGET_MIN)
            .min_h(metrics::TOUCH_TARGET_MIN);
    }

    let mut offline_row = row()
        .key("sends/offline-row")
        .w_full()
        .gap(12.0)
        .items_center()
        .justify_between();
    if compact {
        offline_row = offline_row.min_h(metrics::TOUCH_TARGET_MIN);
    }
    offline_row = offline_row
        .child(
            text("Available while I'm offline")
                .key("sends/offline-label")
                .font(k.ty.ui_compact)
                .color(if vd_configured {
                    k.c.text_strong
                } else {
                    k.c.text_faint
                })
                .wrap()
                .grow(1.0)
                .min_w(0.0),
        )
        .child(offline_sw);

    let mut availability_box = col()
        .key("sends/availability-section")
        .w_full()
        .px(12.0)
        .py(10.0)
        .gap(6.0)
        .radius(8.0)
        .fill(ext.surface_well)
        .border(1.0, card_border(k))
        .child(offline_row);

    if !vd_configured {
        let needs_sign_in = crate::views::sync_diagnostics::needs_virtual_device_sign_in(unlocked);
        availability_box = availability_box.child(
            text(if needs_sign_in {
                "Needs a Virtual Device. Sign in with your email to add one.".to_owned()
            } else {
                offline_send_unavailable_text(unlocked)
            })
            .key("sends/offline-disabled-note")
            .font(k.ty.text_xsmall)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        );
        // E5029: the account's month is held by another vault; a retry is refused the same way.
        let claimed_elsewhere = unlocked
            .sync_summary
            .as_ref()
            .is_some_and(|s| s.virtual_device.is_claimed_by_other_storage());
        if !needs_sign_in && !claimed_elsewhere && unlocked.contacts.account.signed_in {
            let connecting = unlocked.vd_connecting;
            // Honour the connect backoff (rate limit, renewal not due): never a retry loop.
            let held = crate::views::sync_diagnostics::vd_retry_text(
                unlocked
                    .sync_summary
                    .as_ref()
                    .and_then(|s| s.virtual_device.retry_after_unix_secs),
                unlocked.totp_now_unix_secs,
            );
            if let Some(held) = &held {
                availability_box = availability_box.child(
                    text(held.as_str())
                        .key("sends/offline-retry-after")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }
            availability_box = availability_box.child(
                Button::new(if connecting { "Connecting…" } else { "Retry" })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .icon(&icons::raw::REFRESH_CW)
                    .disabled(connecting || held.is_some())
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        let vd = s
                            .unlocked()
                            .and_then(|u| u.sync_summary.as_ref())
                            .map(|summary| summary.virtual_device.clone())
                            .unwrap_or_default();
                        tracing::info!(
                            access = ?vd.access,
                            code = ?vd.code,
                            "offline Send unavailable; retrying Virtual Device connect"
                        );
                        if let Some(worker) = &s.worker {
                            let _ = worker.send(crate::worker::WorkerCommand::ConnectVirtualDevice);
                            if let Some(u) = s.unlocked_mut() {
                                u.vd_connecting = true;
                            }
                            tx.announce("Connecting your Virtual Device", LiveRegion::Polite);
                        }
                    })
                    .build(k)
                    .key("sends/offline-retry-btn"),
            );
        }
        if needs_sign_in {
            availability_box = availability_box
                .child(
                    crate::views::account_settings::virtual_device_pricing_notice(
                        "sends/vd-pricing-notice",
                        k,
                    ),
                )
                .child(
                    Button::new("Sign in")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::KEY_ROUND)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.sends.reset_create_modal();
                            }
                            s.select_nav(crate::state::NavSection::Settings);
                            s.set_settings_section(crate::state::SettingsSection::SyncAndDevices);
                            tx.announce("Opened Sync and Devices to sign in", LiveRegion::Polite);
                        })
                        .build(k)
                        .key("sends/offline-sign-in-btn"),
                );
        }
    } else if unlocked
        .sync_summary
        .as_ref()
        .is_some_and(|s| s.virtual_device.is_attached())
    {
        availability_box = availability_box.child(
            crate::views::account_settings::virtual_device_pricing_notice(
                "sends/vd-pricing-notice",
                k,
            ),
        );
    }

    if effective_offline {
        availability_box = availability_box.child(
            row()
                .key("sends/availability-note")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::render(&icons::raw::GLOBE, 13.0, k.c.text_accent).key("icon"))
                .child(
                    text("Stored encrypted on your Virtual Device so it opens even when your devices are offline.")
                        .key("text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    } else {
        availability_box = availability_box.child(
            row()
                .key("sends/availability-note")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::render(&icons::raw::MONITOR, 13.0, k.c.text_accent).key("icon"))
                .child(
                    text("Opens only while one of your devices is online.")
                        .key("text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    form = form.child(availability_box);

    form = form.child(
        Field::new()
            .label("Link Access Password")
            .control(
                SegmentedControl::new(&["None", "Auto-Generate", "Custom"], Some(pw_idx))
                    .key("sends/create-pw-mode-seg")
                    .width(None)
                    .label("Link Access Password Mode")
                    .on_pick(|s: &mut AppState, idx: usize, _tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.views.sends.create_password_choice = match idx {
                                0 => SendPasswordChoice::None,
                                1 => SendPasswordChoice::Generate,
                                _ => SendPasswordChoice::Custom,
                            };
                        }
                    })
                    .build(k),
            )
            .build(k)
            .key("sends/create-pw-mode-field"),
    );

    if sends.create_password_choice == SendPasswordChoice::Custom {
        form = form.child(
            Field::new()
                .label("Custom Access Password")
                .control(
                    TextInput::new(&sends.create_password_edit)
                        .secure()
                        .label("Custom Access Password")
                        .placeholder("Enter passphrase to deliver out-of-band")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.sends.create_password_edit)
                        })
                        .build(k)
                        .key("sends/create-password-input"),
                )
                .build(k)
                .key("sends/create-password-field"),
        );
    }

    form = form
        .child(
            Switch::new(sends.create_hide_sender)
                .label("Hide sender identity from recipient")
                .on_toggle(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.sends.create_hide_sender = !u.views.sends.create_hide_sender;
                    }
                })
                .build(k)
                .key("sends/hide-sender-switch"),
        )
        .child(
            col()
                .key("sends/expiry-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Expiration")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(expiry_row),
        )
        .child(
            col()
                .key("sends/opens-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Open Limit")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(opens_row),
        );

    let has_payload = match sends.create_kind {
        SendKind::Text => !sends.create_text_edit.text.trim().is_empty(),
        SendKind::Credential => sends.create_source_item_id.is_some(),
        SendKind::File => sends.create_file_bytes.is_some(),
    };
    let can_submit = !sends.create_name_edit.text.trim().is_empty() && has_payload;

    let footer = row()
        .key("sends/create-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.sends.reset_create_modal();
                    }
                })
                .build(k)
                .key("sends/create-cancel-btn"),
        )
        .child(
            Button::new("Create Send")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SEND)
                .disabled(!can_submit)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| submit_create_send(s, tx))
                .build(k)
                .key("sends/create-submit-btn"),
        );

    Dialog::new("sends/create-modal", "Create Encrypted Send")
        .content_key("sends/create-modal")
        .description(
            "Encrypted client-side with a one-time #1 fragment key and auto-shredded on revoke.",
        )
        .open(true)
        .width(if compact { 360.0 } else { 540.0 })
        .height(if compact { 620.0 } else { 640.0 })
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.sends.reset_create_modal();
            }
        })
        .build(k, layer);
}

fn trigger_pick_send_file(tx: &mut Tx) {
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = "Select File for Encrypted Send".to_owned();
    tx.pick_file(opts, move |s: &mut AppState, result, _tx: &mut Tx| {
        let handle = match result {
            Ok(Some(h)) => h,
            Ok(None) => return,
            Err(err) => {
                s.inbox
                    .push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!("File picker error: {err}"),
                    }));
                return;
            }
        };
        spawn_send_file_read(handle, s.inbox.clone());
    });
}

fn spawn_send_file_read(handle: FileHandle, inbox: WorkerInbox) {
    let file_name = handle.name().to_owned();
    let file_mime = handle.mime().map(str::to_owned);
    let _ = std::thread::Builder::new()
        .name("arxiph-send-file-read".to_owned())
        .spawn(move || {
            let reader = match handle.reader() {
                Ok(r) => r,
                Err(err) => {
                    inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                        message: format!("Unable to open selected file: {err}"),
                    }));
                    return;
                }
            };
            let mut buf = Zeroizing::new(Vec::new());
            let limit = (MAX_ATTACHMENT_UPLOAD_BYTES as u64).saturating_add(1);
            if let Err(err) = reader.take(limit).read_to_end(&mut buf) {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: format!("Unable to read selected file: {err}"),
                }));
                return;
            }
            if buf.len() > MAX_ATTACHMENT_UPLOAD_BYTES {
                inbox.push(WorkerEvent::FeatureViews(FeatureViewsEvent::Error {
                    message: "Selected Send file exceeds the 64 MiB maximum size.".to_owned(),
                }));
                return;
            }
            let raw = std::mem::take(&mut *buf);
            inbox.push(WorkerEvent::FeatureViews(
                FeatureViewsEvent::SendFilePicked {
                    file_name,
                    file_mime,
                    bytes: secret_bytes(raw),
                },
            ));
        });
}

fn mount_send_qr_modal(
    created: &arxiph_store::sends::CreatedSend,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let qr_el = match QrMatrix::encode_secret(&created.url, ErrorCorrection::Medium) {
        Ok(matrix) => qr_canvas(&matrix, 224.0, "Encrypted Send link QR code", k),
        Err(err) => Callout::danger()
            .title("QR Code Unavailable")
            .description(err.to_string())
            .role("alert")
            .build(k)
            .key("sends/qr-error"),
    };

    let (avail_label, avail_tone, avail_icon) = availability_pill(created.availability);
    let copy_url = created.url.expose_secret().to_owned();

    let mut content = col()
        .key("sends/qr-body")
        .w_full()
        .items_center()
        .gap(12.0)
        .child(
            row()
                .key("sends/qr-head-row")
                .gap(8.0)
                .items_center()
                .child(
                    text(created.record.name.as_str())
                        .key("sends/qr-send-name")
                        .font(ext.item_title)
                        .color(k.c.text_strong),
                )
                .child(status_pill(
                    "sends/qr-avail-badge",
                    avail_label,
                    Some(avail_icon),
                    avail_tone,
                    k,
                    ext,
                )),
        )
        .child(qr_el);

    if created.availability == LinkAvailability::SameNetworkOnly {
        content = content.child(same_network_only_callout(k).key("sends/qr-lan-only"));
    } else if created.availability != LinkAvailability::Anytime {
        content = content.child(
            text(DEVICES_ONLINE_NOTE)
                .key("sends/qr-device-note")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    content = content.child(
        Callout::info()
            .title("End-to-End Encrypted Bearer Link")
            .description(
                "Scan this vector QR code to open the Send in any browser. The decryption \
                 key stays in the #1 URL fragment and never reaches any server.",
            )
            .icon(&icons::raw::SHIELD_CHECK)
            .build(k)
            .key("sends/qr-info"),
    );

    let footer = row()
        .key("sends/qr-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Copy Bearer URL")
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::COPY)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_secret_value("Send link", &copy_url, tx);
                })
                .build(k)
                .key("sends/qr-copy-btn"),
        )
        .child(
            Button::new("Done")
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.sends.qr_modal_open = false;
                    }
                })
                .build(k)
                .key("sends/qr-close-btn"),
        );

    Dialog::new("sends/qr-modal", "Share Send via QR Code")
        .content_key("sends/qr-modal")
        .description("Rendered directly with GPU vector quads from fast_qr.")
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(content)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.sends.qr_modal_open = false;
            }
        })
        .build(k, layer);
}

fn card_border(k: &Kit) -> Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}

fn row_border(selected: bool, k: &Kit) -> Color {
    if selected {
        if k.is_increased_contrast() {
            k.c.text_accent
        } else {
            k.alpha(k.c.text_accent, 0.35)
        }
    } else {
        card_border(k)
    }
}

fn send_status_pill(key: &str, status: SendStatus, k: &Kit, ext: &ArxiphExt) -> El {
    let (label, tone, icon) = match status {
        SendStatus::Active => ("Active", PillTone::Success, &icons::raw::CIRCLE_CHECK),
        SendStatus::Expired => ("Expired", PillTone::Warning, &icons::raw::CLOCK),
        SendStatus::Revoked => ("Revoked", PillTone::Danger, &icons::raw::CIRCLE_X),
    };
    status_pill(key, label, Some(icon), tone, k, ext)
}

fn send_kind_label(kind: SendKind) -> &'static str {
    match kind {
        SendKind::Text => "Text",
        SendKind::Credential => "Credential",
        SendKind::File => "File",
    }
}

fn send_kind_icon(kind: SendKind) -> &'static Icon {
    match kind {
        SendKind::Text => &icons::raw::FILE_TEXT,
        SendKind::Credential => &icons::raw::KEY,
        SendKind::File => &icons::raw::PAPERCLIP,
    }
}

/// Shown for relay-served links (no Virtual Device copy).
const DEVICES_ONLINE_NOTE: &str = "Opens only while one of your devices is online.";

/// Plain warning for a link that only works on the sender's local network.
const SAME_NETWORK_ONLY_NOTE: &str = "This link only opens for people on the same network as \
     this device (for example the same Wi-Fi). No Private Base relay was available when it was \
     created, so the link points at this device's local address. Check your connection, then \
     create the Send again to get a link that opens anywhere.";

fn same_network_only_callout(k: &Kit) -> El {
    Callout::warning()
        .title("Local Network Only")
        .description(SAME_NETWORK_ONLY_NOTE)
        .icon(&icons::raw::WIFI_OFF)
        .role("alert")
        .build(k)
}

fn availability_pill(avail: LinkAvailability) -> (&'static str, PillTone, &'static Icon) {
    match avail {
        LinkAvailability::Anytime => ("Available Anytime", PillTone::Success, &icons::raw::GLOBE),
        LinkAvailability::WhileYourDevicesAreOnline => (
            "While Devices Online",
            PillTone::Warning,
            &icons::raw::MONITOR,
        ),
        LinkAvailability::SameNetworkOnly => {
            ("Same Network Only", PillTone::Muted, &icons::raw::WIFI_OFF)
        }
    }
}

fn format_expiry_label(expires_at_ms: Option<u64>, now_ms: u64) -> String {
    let Some(exp) = expires_at_ms else {
        return "No expiry".to_owned();
    };
    if exp <= now_ms {
        return "Expired".to_owned();
    }
    let rem_secs = (exp - now_ms) / 1_000;
    if rem_secs < 3_600 {
        format!("Expires in {}m", (rem_secs / 60).max(1))
    } else if rem_secs < 86_400 {
        format!("Expires in {}h", rem_secs / 3_600)
    } else {
        format!("Expires in {}d", rem_secs / 86_400)
    }
}

/// Why "Available while I'm offline" can't be used: the Virtual Device state and, when Private
/// Base gave one, its code, e.g. "Offline Sends need your Virtual Device: unavailable (E5015)."
#[must_use]
pub fn offline_send_unavailable_text(unlocked: &ZeroizingVaultState) -> String {
    use arxiph_store::VirtualDeviceAccess as A;
    let vd = unlocked
        .sync_summary
        .as_ref()
        .map(|s| s.virtual_device.clone())
        .unwrap_or_default();
    if vd.is_claimed_by_other_storage() {
        return format!(
            "Offline Sends need your Virtual Device. {} (E{})",
            arxiph_store::VIRTUAL_DEVICE_CLAIMED_BY_OTHER_STORAGE_DETAIL,
            arxiph_store::VD_CODE_CLAIMED_BY_OTHER_STORAGE
        );
    }
    let state = match vd.access {
        A::Unknown => "not connected yet",
        A::Connected | A::GracePeriod => "connecting",
        A::NotEnabled => "not switched on for Arxiph",
        A::SignInRequired if unlocked.contacts.account.signed_in => "needs a verified email",
        A::SignInRequired => "needs you to sign in",
        A::NeedsPurchase => "needs a plan",
        A::Revoked => "turned off for this account",
        A::Unavailable => "unavailable",
    };
    match vd.code {
        Some(code) => format!("Offline Sends need your Virtual Device: {state} (E{code})."),
        None => format!("Offline Sends need your Virtual Device: {state}."),
    }
}
