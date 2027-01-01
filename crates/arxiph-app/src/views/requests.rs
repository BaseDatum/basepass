// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Sensitive-Data Requests views (`"requests/root"`, `"requests/titlebar-drag"`,
//! `"requests/list"`, `"requests/create-modal"`, `"requests/inspector-root"`,
//! `"requests/submissions-section"`).
//!
//! Creates one-way post-quantum X-Wing (`X25519 + ML-KEM-768`) Request Links where `sk_req`
//! stays strictly inside the user's encrypted vault, polls sealed submissions, reveals/copies
//! decrypted answers safely (`Tx::copy_secret`), imports submissions into `vault_items`, and
//! revokes Request Links.

use arxiph_crypto::secret::{ExposeSecret, secret_string};
use arxiph_store::requests::{
    DataRequestRecord, MAX_REQUEST_SUBMISSION_BYTES, RequestFieldKindDto, RequestStatus,
    RequestSubmissionRecord, SubmittedAnswerValue,
};
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use rune::{Color, El, FileDialogOptions, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Dialog, Divider, Field, IconButton,
    IconButtonVariant, Switch, TextArea, TextInput,
};

use crate::feature_views_state::{FeatureViewsCommand, dispatch_feature_views_command};
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::field_card::field_card;
use crate::views::components::status_pill::{PillTone, status_pill};
use crate::views::detail::CONCEALED_MASK;
use crate::views::responsive::{compact_button, compact_inspector_button};
use crate::views_state::{
    RequestFieldDraft, ViewsCommand, dispatch_views_command, format_byte_size,
    submit_create_request,
};

/// Render the Requests main pane and mount the Create Request dialog into `layer` when open
/// (Seam W3-S3 frozen signature).
#[must_use]
pub fn main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let req_state = &unlocked.views.requests;
    let poll_target = req_state
        .selected_request_id
        .or_else(|| req_state.requests.first().map(|r| r.id));

    let header = row()
        .key("requests/header")
        .w_full()
        .px(20.0)
        .pt(4.0)
        .pb(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            col()
                .key("requests/header-copy")
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Requests")
                        .key("requests/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong),
                )
                .child(
                    text("One-way X-Wing (PQ hybrid) collection links; sk_req never leaves your vault.")
                        .key("requests/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                ),
        )
        .child(
            row()
                .key("requests/header-actions")
                .gap(6.0)
                .items_center()
                .child(
                    Button::new(if req_state.polling { "Polling..." } else { "Poll" })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::REFRESH_CW)
                        .disabled(req_state.polling || poll_target.is_none())
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(request_id) = poll_target {
                                if let Some(u) = s.unlocked_mut() {
                                    u.views.requests.polling = true;
                                }
                                dispatch_views_command(
                                    s,
                                    ViewsCommand::PollRequestSubmissions { request_id },
                                    tx,
                                );
                            }
                        })
                        .build(k)
                        .key("requests/poll-btn"),
                )
                .child(
                    Button::new("Answer Link")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::LINK)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.requests.reset_respond_modal();
                                u.views.requests.respond_modal_open = true;
                            }
                        })
                        .build(k)
                        .key("requests/answer-link-btn"),
                )
                .child(
                    Button::new("New Request")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .icon(&icons::raw::PLUS)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.requests.reset_create_modal();
                                u.views.requests.create_modal_open = true;
                            }
                        })
                        .build(k)
                        .key("requests/new-btn"),
                ),
        );

    let mut list_col = col()
        .key("requests/list")
        .role("list")
        .label("Sensitive-data requests")
        .w_full()
        .padding(20.0)
        .gap(10.0);

    if let Some(err) = &req_state.error_message {
        list_col = list_col.child(
            Callout::danger()
                .title("Request Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("requests/error-callout"),
        );
    }

    if req_state.requests.is_empty() {
        list_col = list_col.child(
            field_card("requests/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("requests/empty-inner")
                        .w_full()
                        .py(12.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::inbox(28.0, k.c.icon_faint).key("requests/empty-icon"))
                        .child(
                            text("No data requests created yet")
                                .key("requests/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text("Create a Request Link to collect credentials or small files sealed directly to your vault's X-Wing public key.")
                                .key("requests/empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for req in &req_state.requests {
            let selected = req_state.selected_request_id == Some(req.id);
            list_col = list_col.child(request_card(req, selected, k, ext));
        }
    }

    if req_state.create_modal_open {
        mount_create_request_modal(unlocked, k, layer);
    }
    if req_state.respond_modal_open {
        mount_respond_request_modal(unlocked, k, layer);
    }

    col()
        .key("requests/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("requests/divider"))
        .child(
            col()
                .key("requests/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

/// Render the Compact (`< 640 pt`) phone Sensitive-Data Requests main pane (Seam W6-S6).
///
/// Stacks header controls, enforces `>= 44 pt` touch targets, and pushes `MobilePane::Detail` on
/// Request card tap or via `"responsive/open-inspector-btn"` so the sealed submission inbox is
/// directly reachable on phones.
#[must_use]
pub fn compact_main_view(
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) -> El {
    let req_state = &unlocked.views.requests;
    let poll_target = req_state
        .selected_request_id
        .or_else(|| req_state.requests.first().map(|r| r.id));

    let header = col()
        .key("requests/header")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(8.0)
        .child(
            text("Requests")
                .key("requests/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("One-way X-Wing (PQ hybrid) collection links; sk_req never leaves your vault.")
                .key("requests/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row()
                .key("requests/header-actions")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .items_center()
                .child(
                    compact_button(
                        if req_state.polling {
                            "Polling..."
                        } else {
                            "Poll"
                        },
                        ButtonVariant::Outline,
                        Some(&icons::raw::REFRESH_CW),
                        req_state.polling || poll_target.is_none(),
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            if let Some(request_id) = poll_target {
                                if let Some(u) = s.unlocked_mut() {
                                    u.views.requests.polling = true;
                                }
                                dispatch_views_command(
                                    s,
                                    ViewsCommand::PollRequestSubmissions { request_id },
                                    tx,
                                );
                            }
                        },
                    )
                    .key("requests/poll-btn"),
                )
                .child(
                    compact_button(
                        "Answer Link",
                        ButtonVariant::Outline,
                        Some(&icons::raw::LINK),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.requests.reset_respond_modal();
                                u.views.requests.respond_modal_open = true;
                            }
                            tx.announce("Opened answer request link dialog", LiveRegion::Polite);
                        },
                    )
                    .key("requests/answer-link-btn"),
                )
                .child(
                    compact_button(
                        "New Request",
                        ButtonVariant::Contrast,
                        Some(&icons::raw::PLUS),
                        false,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.views.requests.reset_create_modal();
                                u.views.requests.create_modal_open = true;
                            }
                            tx.announce("Opened create request dialog", LiveRegion::Polite);
                        },
                    )
                    .key("requests/new-btn"),
                )
                .child(compact_inspector_button(
                    "Inbox",
                    "Requests",
                    &icons::raw::INBOX,
                    ButtonVariant::Outline,
                    k,
                )),
        );

    let mut list_col = col()
        .key("requests/list")
        .role("list")
        .label("Sensitive-data requests")
        .w_full()
        .padding(14.0)
        .gap(10.0);

    if let Some(err) = &req_state.error_message {
        list_col = list_col.child(
            Callout::danger()
                .title("Request Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("requests/error-callout"),
        );
    }

    if req_state.requests.is_empty() {
        list_col = list_col.child(
            field_card("requests/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("requests/empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(8.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::inbox(28.0, k.c.icon_faint).key("requests/empty-icon"))
                        .child(
                            text("No data requests created yet")
                                .key("requests/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            text("Create a Request Link to collect credentials or small files sealed directly to your vault's X-Wing public key.")
                                .key("requests/empty-desc")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_faint)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        for req in &req_state.requests {
            let selected = req_state.selected_request_id == Some(req.id);
            list_col = list_col.child(compact_request_card(req, selected, k, ext));
        }
    }

    if req_state.create_modal_open {
        mount_create_request_modal(unlocked, k, layer);
    }
    if req_state.respond_modal_open {
        mount_respond_request_modal(unlocked, k, layer);
    }

    col()
        .key("requests/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("requests/divider"))
        .child(
            col()
                .key("requests/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn compact_request_card(req: &DataRequestRecord, selected: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let select_id = req.id;
    let meta_line = format!(
        "{} / {} submissions · {} field(s){}",
        req.submission_count,
        req.max_submissions,
        req.fields.len(),
        if req.auto_revoke_on_fulfilled {
            " · Auto-revoke"
        } else {
            ""
        }
    );

    col()
        .key(format!("requests/row/{}", req.id))
        .role("button")
        .label(format!("{} — {meta_line}", req.title))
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
                u.views.requests.selected_request_id = Some(select_id);
            }
            s.responsive.open_detail();
            tx.announce("Opened Requests details", LiveRegion::Polite);
        })
        .child(
            row()
                .key("title-row")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(icons::inbox(15.0, k.c.icon_accent).key("icon"))
                .child(
                    text(req.title.as_str())
                        .key("title")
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
                .child(request_status_pill("status", req.status, k, ext)),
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

/// Render the right-hand Request detail & sealed submission inbox inspector pane
/// (Seam W3-S3 frozen signature).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let req_state = &unlocked.views.requests;
    let mut body = col()
        .key("requests/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(created) = &req_state.last_created {
        let copy_url = created.url.expose_secret().to_owned();
        body = body.child(
            field_card("requests/created-card")
                .title("REQUEST LINK")
                .gap(8.0)
                .child(
                    row()
                        .key("created-head")
                        .w_full()
                        .flex_wrap()
                        .justify_between()
                        .items_center()
                        .gap(8.0)
                        .child(
                            text(created.record.title.as_str())
                                .key("title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(
                            compact_button(
                                "Copy Link",
                                ButtonVariant::Contrast,
                                Some(&icons::raw::COPY),
                                false,
                                k,
                                move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value("Request link", &copy_url, tx);
                                },
                            )
                            .key("requests/copy-link-btn"),
                        )
                        .child(crate::views::share_to_contact::share_button(
                            "requests/ask-contact-btn",
                            "Ask a contact…",
                            crate::contacts_dispatch::open_share_for_created_request,
                            k,
                        )),
                )
                .child(
                    text("Responses are sealed to this link's ephemeral X-Wing pk_req; only your vault holds sk_req.")
                        .key("note")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .build(k, ext),
        );
    }

    let selected = req_state
        .selected_request_id
        .and_then(|id| req_state.requests.iter().find(|r| r.id == id))
        .or_else(|| req_state.requests.first());

    if let Some(req) = selected {
        let req_id = req.id;
        let mut fields_row = row()
            .key("requests/field-badges")
            .w_full()
            .gap(6.0)
            .flex_wrap();
        for (idx, field) in req.fields.iter().enumerate() {
            let kind_tag = match field.kind {
                RequestFieldKindDto::Text => "Text",
                RequestFieldKindDto::Secret => "Secret",
                RequestFieldKindDto::Multiline => "Notes",
                RequestFieldKindDto::File => "File",
            };
            fields_row = fields_row.child(status_pill(
                format!("requests/field/{idx}/{}", field.name),
                format!("{} ({kind_tag})", field.label),
                None,
                PillTone::Muted,
                k,
                ext,
            ));
        }

        let mut actions_row = row()
            .key("requests/inspector-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(
                compact_button(
                    "Poll Submissions",
                    ButtonVariant::Outline,
                    Some(&icons::raw::REFRESH_CW),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.views.requests.polling = true;
                        }
                        dispatch_views_command(
                            s,
                            ViewsCommand::PollRequestSubmissions { request_id: req_id },
                            tx,
                        );
                    },
                )
                .key("requests/inspector-poll-btn"),
            );

        if req.status == RequestStatus::Open {
            actions_row = actions_row.child(
                compact_button(
                    "Revoke Link",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        dispatch_views_command(
                            s,
                            ViewsCommand::RevokeRequest { request_id: req_id },
                            tx,
                        );
                    },
                )
                .key("requests/inspector-revoke-btn"),
            );
        }

        body = body
            .child(
                text(req.title.as_str())
                    .key("requests/inspector-title")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            )
            .child(
                row()
                    .key("requests/inspector-badges")
                    .w_full()
                    .gap(6.0)
                    .flex_wrap()
                    .items_center()
                    .child(request_status_pill("status", req.status, k, ext))
                    .child(status_pill(
                        "count",
                        format!(
                            "{} / {} received",
                            req.submission_count, req.max_submissions
                        ),
                        None,
                        PillTone::Muted,
                        k,
                        ext,
                    ))
                    .child(status_pill(
                        "pq-badge",
                        "X-Wing PQ",
                        Some(&icons::raw::SHIELD_CHECK),
                        PillTone::Accent,
                        k,
                        ext,
                    )),
            )
            .child(
                field_card("requests/fields-card")
                    .title("REQUESTED FIELDS")
                    .gap(8.0)
                    .child(fields_row)
                    .build(k, ext),
            )
            .child(actions_row)
            .child(Divider::horizontal().build(k).key("requests/inbox-divider"));

        // Sealed Submission Inbox
        let matching: Vec<&RequestSubmissionRecord> = req_state
            .submissions
            .iter()
            .filter(|s| s.request_id == req.id)
            .collect();

        let mut inbox_col = col()
            .key("requests/submissions-section")
            .w_full()
            .gap(10.0)
            .child(
                row()
                    .key("requests/submissions-header")
                    .w_full()
                    .justify_between()
                    .items_center()
                    .child(
                        text(format!("Submission Inbox ({})", matching.len()))
                            .key("heading")
                            .font(ext.item_title)
                            .color(k.c.text_strong),
                    ),
            );

        if matching.is_empty() {
            inbox_col = inbox_col.child(
                text("No submissions unwrapped yet. Click Poll Submissions to check for sealed responses.")
                    .key("requests/submissions-empty")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );
        } else {
            for sub in matching {
                inbox_col = inbox_col.child(submission_card(unlocked, req, sub, k, ext));
            }
        }

        body = body.child(inbox_col);
    } else {
        body = body.child(
            text(
                "Select a Request to poll sealed submissions and import responses into your vault.",
            )
            .key("requests/inspector-empty")
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        );
    }

    col()
        .key("requests/inspector-root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn request_card(req: &DataRequestRecord, selected: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let select_id = req.id;
    let meta_line = format!(
        "{} / {} submissions · {} field(s){}",
        req.submission_count,
        req.max_submissions,
        req.fields.len(),
        if req.auto_revoke_on_fulfilled {
            " · Auto-revoke"
        } else {
            ""
        }
    );

    row()
        .key(format!("requests/row/{}", req.id))
        .role("button")
        .label(format!("{} — {meta_line}", req.title))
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
                u.views.requests.selected_request_id = Some(select_id);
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
                        .child(icons::inbox(15.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(req.title.as_str())
                                .key("title")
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
                .child(request_status_pill("status", req.status, k, ext))
                .child(icons::chevron_right(14.0, k.c.icon_faint).key("chevron")),
        )
}

fn submission_card(
    unlocked: &ZeroizingVaultState,
    req: &DataRequestRecord,
    sub: &RequestSubmissionRecord,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let responder = sub
        .responder_label
        .as_deref()
        .unwrap_or("Anonymous Responder");
    let sub_id = sub.id;
    let import_title = format!("{} — {responder}", req.title);

    let action_el = if sub.imported_item_id.is_some() {
        status_pill(
            "imported-badge",
            "Saved to Vault",
            Some(&icons::raw::CIRCLE_CHECK),
            PillTone::Success,
            k,
            ext,
        )
    } else {
        compact_button(
            "Save to Vault",
            ButtonVariant::Contrast,
            Some(&icons::raw::DOWNLOAD),
            false,
            k,
            move |s: &mut AppState, tx: &mut Tx| {
                dispatch_views_command(
                    s,
                    ViewsCommand::ImportSubmission {
                        submission_id: sub_id,
                        title: import_title.clone(),
                    },
                    tx,
                );
            },
        )
        .key("import-btn")
    };

    let delete_sub_id = sub.id.to_string();
    let header_actions = row()
        .key("sub-actions")
        .gap(6.0)
        .items_center()
        .child(action_el)
        .child(
            IconButton::new(&icons::raw::TRASH)
                .variant(IconButtonVariant::GhostDanger)
                .label("Delete submission record")
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    dispatch_feature_views_command(
                        s,
                        FeatureViewsCommand::DeleteRequestSubmission {
                            submission_id: delete_sub_id.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key(format!("delete-sub-btn-{}", sub.id)),
        );

    let mut card = field_card(format!("requests/submission/{}", sub.id))
        .gap(8.0)
        .child(
            row()
                .key("sub-header")
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .justify_between()
                .items_center()
                .child(
                    row()
                        .key("responder-group")
                        .gap(6.0)
                        .items_center()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(icons::user(14.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(responder)
                                .key("responder")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        ),
                )
                .child(header_actions),
        );

    for (idx, answer) in sub.answers.iter().enumerate() {
        match &answer.value {
            SubmittedAnswerValue::Text(secret) => {
                let field_key = format!("req-sub/{}/{idx}", sub.id);
                let revealed = unlocked.revealed_fields.contains(&field_key);
                let reveal_toggle_key = field_key.clone();
                let copy_label = answer.name.clone();
                let copy_val = secret.expose_secret().to_owned();
                let displayed = if revealed {
                    secret.expose_secret()
                } else {
                    CONCEALED_MASK
                };

                card = card.child(
                    row()
                        .key(format!("answer-{idx}"))
                        .w_full()
                        .px(10.0)
                        .py(6.0)
                        .gap(6.0)
                        .items_center()
                        .radius(8.0)
                        .fill(ext.surface_well)
                        .border(1.0, card_border(k))
                        .child(
                            col()
                                .key("copy")
                                .grow(1.0)
                                .min_w(0.0)
                                .gap(2.0)
                                .child(
                                    text(answer.name.as_str())
                                        .key("name")
                                        .font(k.ty.small_medium)
                                        .color(k.c.text_faint),
                                )
                                .child(
                                    text(displayed)
                                        .key("val")
                                        .font(ext.secret_mono)
                                        .color(if revealed {
                                            ext.secret_digit
                                        } else {
                                            k.c.text_muted
                                        })
                                        .truncate()
                                        .w_full(),
                                ),
                        )
                        .child(
                            IconButton::new(if revealed {
                                &icons::raw::EYE_OFF
                            } else {
                                &icons::raw::EYE
                            })
                            .variant(IconButtonVariant::GhostMuted)
                            .label(if revealed {
                                "Hide submitted secret"
                            } else {
                                "Reveal submitted secret"
                            })
                            .press_on_return(true)
                            .on_press(move |s: &mut AppState| {
                                s.toggle_reveal_field(&reveal_toggle_key);
                            })
                            .build(k)
                            .key("reveal-btn"),
                        )
                        .child(
                            IconButton::new(&icons::raw::COPY)
                                .variant(IconButtonVariant::GhostMuted)
                                .label(format!("Copy {}", answer.name))
                                .press_on_return(true)
                                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                                    s.copy_secret_value(&copy_label, &copy_val, tx);
                                })
                                .build(k)
                                .key("copy-btn"),
                        ),
                );
            }
            SubmittedAnswerValue::File { name, mime, bytes } => {
                let size_str = format_byte_size(bytes.expose_secret().len() as u64);
                let field_name = answer.name.clone();
                let suggested_name = name.clone();
                card = card.child(
                    row()
                        .key(format!("answer-{idx}"))
                        .w_full()
                        .px(10.0)
                        .py(6.0)
                        .gap(8.0)
                        .flex_wrap()
                        .items_center()
                        .radius(8.0)
                        .fill(ext.surface_well)
                        .border(1.0, card_border(k))
                        .child(icons::paperclip(14.0, k.c.icon_accent).key("icon"))
                        .child(
                            text(name.as_str())
                                .key("file-name")
                                .font(k.ty.ui_compact)
                                .color(k.c.text_strong)
                                .truncate()
                                .grow(1.0)
                                .min_w(0.0),
                        )
                        .child(status_pill(
                            "mime",
                            mime.as_str(),
                            None,
                            PillTone::Muted,
                            k,
                            ext,
                        ))
                        .child(status_pill("size", size_str, None, PillTone::Muted, k, ext))
                        .child(
                            Button::new("Download")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .icon(&icons::raw::DOWNLOAD)
                                .press_on_return(true)
                                .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                                    trigger_save_request_file(
                                        sub_id,
                                        field_name.clone(),
                                        suggested_name.clone(),
                                        tx,
                                    );
                                })
                                .build(k)
                                .key(format!("download-file-{idx}")),
                        ),
                );
            }
        }
    }

    card.build(k, ext)
}

fn trigger_save_request_file(
    submission_id: uuid::Uuid,
    field_name: String,
    suggested_name: String,
    tx: &mut Tx,
) {
    let mut opts = FileDialogOptions::new().add_to_recent(false);
    opts.title = format!("Save Submitted File ({suggested_name})");
    opts.file_name = Some(suggested_name);
    tx.save_file(opts, move |s: &mut AppState, result, tx: &mut Tx| {
        let dest_path = match result {
            Ok(Some(path)) => path,
            Ok(None) => return,
            Err(err) => {
                if let Some(u) = s.unlocked_mut() {
                    u.views.requests.error_message = Some(format!("Save dialog error: {err}"));
                }
                return;
            }
        };
        dispatch_feature_views_command(
            s,
            FeatureViewsCommand::DownloadRequestFile {
                submission_id,
                field_name: field_name.clone(),
                dest_path,
            },
            tx,
        );
    });
}

fn mount_create_request_modal(unlocked: &ZeroizingVaultState, k: &Kit, layer: &mut Vec<El>) {
    let req_state = &unlocked.views.requests;

    // Multi-field prompt builder
    let mut fields_col = col().key("requests/fields-builder").w_full().gap(8.0);
    let field_count = req_state.create_fields.len();
    for (idx, draft) in req_state.create_fields.iter().enumerate() {
        let next_kind = match draft.kind {
            RequestFieldKindDto::Secret => RequestFieldKindDto::Text,
            RequestFieldKindDto::Text => RequestFieldKindDto::Multiline,
            RequestFieldKindDto::Multiline => RequestFieldKindDto::File,
            RequestFieldKindDto::File => RequestFieldKindDto::Secret,
        };
        let kind_label = match draft.kind {
            RequestFieldKindDto::Text => "Text",
            RequestFieldKindDto::Secret => "Secret",
            RequestFieldKindDto::Multiline => "Notes",
            RequestFieldKindDto::File => "File",
        };
        let req_label = if draft.required {
            "Required"
        } else {
            "Optional"
        };

        let mut field_row_el = row()
            .key(format!("requests/field-draft/{idx}"))
            .w_full()
            .gap(6.0)
            .items_center()
            .child(
                TextInput::new(&draft.label_edit)
                    .label(format!("Field {} Label", idx + 1))
                    .placeholder("e.g. API Key or PEM Certificate")
                    .width(None)
                    .on_edit_opt(move |s: &mut AppState| {
                        s.unlocked_mut()
                            .and_then(|u| u.views.requests.create_fields.get_mut(idx))
                            .map(|f| &mut f.label_edit)
                    })
                    .build(k)
                    .key(format!("requests/field-draft-input/{idx}"))
                    .grow(1.0)
                    .min_w(0.0),
            )
            .child(
                Button::new(kind_label)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut()
                            && let Some(f) = u.views.requests.create_fields.get_mut(idx)
                        {
                            f.kind = next_kind;
                        }
                    })
                    .build(k)
                    .key(format!("requests/field-draft-kind/{idx}")),
            )
            .child(
                Button::new(req_label)
                    .variant(if draft.required {
                        ButtonVariant::Contrast
                    } else {
                        ButtonVariant::Outline
                    })
                    .control_size(ControlSize::Small)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut()
                            && let Some(f) = u.views.requests.create_fields.get_mut(idx)
                        {
                            f.required = !f.required;
                        }
                    })
                    .build(k)
                    .key(format!("requests/field-draft-req/{idx}")),
            );

        if field_count > 1 {
            field_row_el = field_row_el.child(
                IconButton::new(&icons::raw::X)
                    .variant(IconButtonVariant::GhostDanger)
                    .label(format!("Remove field {}", idx + 1))
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut()
                            && u.views.requests.create_fields.len() > 1
                            && idx < u.views.requests.create_fields.len()
                        {
                            u.views.requests.create_fields.remove(idx);
                        }
                    })
                    .build(k)
                    .key(format!("requests/field-draft-remove/{idx}")),
            );
        }
        fields_col = fields_col.child(field_row_el);
    }

    fields_col = fields_col.child(
        Button::new("Add Prompt Field")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .icon(&icons::raw::PLUS)
            .press_on_return(true)
            .on_press(|s: &mut AppState| {
                if let Some(u) = s.unlocked_mut() {
                    let n = u.views.requests.create_fields.len() + 1;
                    u.views.requests.create_fields.push(RequestFieldDraft::new(
                        format!("Field {n}"),
                        RequestFieldKindDto::Secret,
                        true,
                    ));
                }
            })
            .build(k)
            .key("requests/add-field-btn"),
    );

    // Max submissions selector
    let mut max_sub_row = row()
        .key("requests/max-sub-row")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for cap in [1u32, 3, 5, 10] {
        let active = req_state.create_max_submissions == cap;
        max_sub_row = max_sub_row.child(
            Button::new(format!("{cap}"))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.requests.create_max_submissions = cap;
                    }
                })
                .build(k)
                .key(format!("requests/max-sub/{cap}")),
        );
    }

    // Expiry presets
    let mut expiry_row = row()
        .key("requests/expiry-row")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    for (label, hours) in [("24h", 24u64), ("7d", 168), ("14d", 336), ("30d", 720)] {
        let active = req_state.create_expiry_hours == hours;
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
                        u.views.requests.create_expiry_hours = hours;
                    }
                })
                .build(k)
                .key(format!("requests/expiry/{hours}")),
        );
    }

    // Target folder selector
    let mut folder_row = row()
        .key("requests/folder-row")
        .w_full()
        .gap(6.0)
        .flex_wrap();
    folder_row = folder_row.child(
        Button::new("No Folder")
            .variant(if req_state.create_target_folder_id.is_none() {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Small)
            .press_on_return(true)
            .on_press(|s: &mut AppState| {
                if let Some(u) = s.unlocked_mut() {
                    u.views.requests.create_target_folder_id = None;
                }
            })
            .build(k)
            .key("requests/folder/none"),
    );
    for folder in &unlocked.folders {
        let fid = folder.id;
        let active = req_state.create_target_folder_id == Some(fid);
        folder_row = folder_row.child(
            Button::new(folder.name.clone())
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.requests.create_target_folder_id = Some(fid);
                    }
                })
                .build(k)
                .key(format!("requests/folder/{fid}")),
        );
    }

    let form = col()
        .key("requests/create-form")
        .w_full()
        .gap(12.0)
        .child(
            Field::new()
                .label("Request Title")
                .control(
                    TextInput::new(&req_state.create_title_edit)
                        .label("Request Title")
                        .placeholder("e.g. Vendor Webhook Signing Secret")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.requests.create_title_edit)
                        })
                        .build(k)
                        .key("requests/create-title-input"),
                )
                .build(k)
                .key("requests/create-title-field"),
        )
        .child(
            col()
                .key("requests/fields-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Prompt Fields")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(fields_col),
        )
        .child(
            Field::new()
                .label("Instructions for Responder (optional)")
                .control(
                    TextArea::new(&req_state.create_message_edit)
                        .rows(3)
                        .width(None)
                        .label("Instructions")
                        .placeholder("Explain what credential or certificate to submit...")
                        .return_inserts_newline(true)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.requests.create_message_edit)
                        })
                        .build(k)
                        .key("requests/create-message-input"),
                )
                .build(k)
                .key("requests/create-message-field"),
        )
        .child(
            Field::new()
                .label("Optional Access Password")
                .control(
                    TextInput::new(&req_state.create_password_edit)
                        .secure()
                        .label("Optional Access Password")
                        .placeholder("Leave empty for link-only access")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.requests.create_password_edit)
                        })
                        .build(k)
                        .key("requests/create-password-input"),
                )
                .build(k)
                .key("requests/create-password-field"),
        )
        .child(
            col()
                .key("requests/max-sub-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Max Submissions")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(max_sub_row),
        )
        .child(
            col()
                .key("requests/expiry-group")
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
                .key("requests/folder-group")
                .w_full()
                .gap(6.0)
                .child(
                    text("Target Vault Folder")
                        .key("label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(folder_row),
        )
        .child(
            Switch::new(req_state.create_auto_revoke)
                .label("Auto-revoke link once submission cap is fulfilled")
                .on_toggle(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.requests.create_auto_revoke = !u.views.requests.create_auto_revoke;
                    }
                })
                .build(k)
                .key("requests/auto-revoke-switch"),
        )
        .child(
            Callout::info()
                .title("Post-Quantum Sealed Intake")
                .description(format!(
                    "Responders seal submissions to an ephemeral X-Wing (X25519 + ML-KEM-768) \
                     public key. Inline file answers are limited to {} bytes ({:.1} KiB) in v1.",
                    MAX_REQUEST_SUBMISSION_BYTES,
                    MAX_REQUEST_SUBMISSION_BYTES as f64 / 1024.0,
                ))
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("requests/create-pq-callout"),
        );

    let can_submit = !req_state.create_title_edit.text.trim().is_empty();

    let footer = row()
        .key("requests/create-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.requests.reset_create_modal();
                    }
                })
                .build(k)
                .key("requests/create-cancel-btn"),
        )
        .child(
            Button::new("Create Request")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::INBOX)
                .disabled(!can_submit)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| submit_create_request(s, tx))
                .build(k)
                .key("requests/create-submit-btn"),
        );

    Dialog::new("requests/create-modal", "Create Sensitive-Data Request")
        .content_key("requests/create-modal")
        .description("Generate a one-way collection link encrypted directly to your vault.")
        .open(true)
        .width(560.0)
        .height(620.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.requests.reset_create_modal();
            }
        })
        .build(k, layer);
}

fn mount_respond_request_modal(unlocked: &ZeroizingVaultState, k: &Kit, layer: &mut Vec<El>) {
    let req_state = &unlocked.views.requests;
    let mut form = col().key("requests/respond-form").w_full().gap(12.0);

    if let Some(err) = &req_state.respond_error {
        form = form.child(
            Callout::danger()
                .title("Request Link Error")
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("requests/respond-error"),
        );
    }
    if let Some(receipt) = &req_state.respond_receipt_summary {
        form = form.child(
            Callout::info()
                .title("Submission Sealed & Delivered")
                .description(receipt.clone())
                .icon(&icons::raw::CIRCLE_CHECK)
                .build(k)
                .key("requests/respond-receipt"),
        );
    }

    form = form
        .child(
            Field::new()
                .label("Request Link URL")
                .control(
                    TextInput::new(&req_state.respond_url_edit)
                        .label("Request Link URL")
                        .placeholder("https://.../r/...#1...")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.requests.respond_url_edit)
                        })
                        .build(k)
                        .key("requests/respond-url-input"),
                )
                .build(k)
                .key("requests/respond-url-field"),
        )
        .child(
            Field::new()
                .label("Access Password (if required)")
                .control(
                    TextInput::new(&req_state.respond_password_edit)
                        .secure()
                        .label("Access Password")
                        .placeholder("Optional out-of-band passphrase")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .map(|u| &mut u.views.requests.respond_password_edit)
                        })
                        .build(k)
                        .key("requests/respond-password-input"),
                )
                .build(k)
                .key("requests/respond-password-field"),
        )
        .child(
            Button::new(if req_state.respond_busy {
                "Inspecting..."
            } else {
                "Inspect Request Link"
            })
            .variant(ButtonVariant::Outline)
            .icon(&icons::raw::SEARCH)
            .disabled(req_state.respond_busy || req_state.respond_url_edit.text.trim().is_empty())
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| {
                let cmd = {
                    let Some(u) = s.unlocked_mut() else {
                        return;
                    };
                    let url = u.views.requests.respond_url_edit.text.trim().to_owned();
                    let pw = u.views.requests.respond_password_edit.text.clone();
                    let password = (!pw.is_empty()).then(|| secret_string(pw));
                    u.views.requests.respond_busy = true;
                    u.views.requests.respond_error = None;
                    FeatureViewsCommand::InspectRequestLink { url, password }
                };
                dispatch_feature_views_command(s, cmd, tx);
            })
            .build(k)
            .key("requests/respond-inspect-btn"),
        );

    if let Some(prompt) = &req_state.respond_prompt {
        let requester = prompt
            .requester_label
            .as_deref()
            .unwrap_or("Verified Private Base Requester");
        form = form.child(
            Callout::info()
                .title(prompt.title.clone())
                .description(format!(
                    "Requested by {requester}. {}",
                    prompt.message.as_deref().unwrap_or("")
                ))
                .icon(&icons::raw::SHIELD_CHECK)
                .build(k)
                .key("requests/respond-prompt-info"),
        );

        for (idx, field) in prompt.fields.iter().enumerate() {
            if let Some((_, edit)) = req_state.respond_answer_edits.get(idx) {
                let mut input = TextInput::new(edit)
                    .label(field.label.clone())
                    .placeholder(format!("Enter {}", field.label))
                    .width(None)
                    .on_edit_opt(move |s: &mut AppState| {
                        s.unlocked_mut()
                            .and_then(|u| u.views.requests.respond_answer_edits.get_mut(idx))
                            .map(|(_, e)| e)
                    });
                if field.kind == RequestFieldKindDto::Secret {
                    input = input.secure();
                }
                form = form.child(
                    Field::new()
                        .label(if field.required {
                            format!("{} *", field.label)
                        } else {
                            field.label.clone()
                        })
                        .control(
                            input
                                .build(k)
                                .key(format!("requests/respond-answer-input/{idx}")),
                        )
                        .build(k)
                        .key(format!("requests/respond-answer-field/{idx}")),
                );
            }
        }
    }

    let can_submit = req_state.respond_prompt.is_some() && !req_state.respond_busy;
    let footer = row()
        .key("requests/respond-footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Close")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.views.requests.reset_respond_modal();
                    }
                })
                .build(k)
                .key("requests/respond-close-btn"),
        )
        .child(
            Button::new("Encrypt & Submit")
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SEND)
                .disabled(!can_submit)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    let cmd = {
                        let Some(u) = s.unlocked_mut() else {
                            return;
                        };
                        let url = u.views.requests.respond_url_edit.text.trim().to_owned();
                        let pw = u.views.requests.respond_password_edit.text.clone();
                        let password = (!pw.is_empty()).then(|| secret_string(pw));
                        let answers: Vec<(String, String)> = u
                            .views
                            .requests
                            .respond_answer_edits
                            .iter()
                            .map(|(name, edit)| (name.clone(), edit.text.clone()))
                            .collect();
                        u.views.requests.respond_busy = true;
                        u.views.requests.respond_error = None;
                        FeatureViewsCommand::RespondRequestLink {
                            url,
                            password,
                            answers,
                        }
                    };
                    dispatch_feature_views_command(s, cmd, tx);
                })
                .build(k)
                .key("requests/respond-submit-btn"),
        );

    Dialog::new("requests/respond-modal", "Answer a Request Link")
        .content_key("requests/respond-modal")
        .description("Inspect and answer a Private Base Request link natively inside Arxiph using X-Wing PQ sealing.")
        .open(true)
        .width(540.0)
        .height(560.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.views.requests.reset_respond_modal();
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

fn request_status_pill(key: &str, status: RequestStatus, k: &Kit, ext: &ArxiphExt) -> El {
    let (label, tone, icon) = match status {
        RequestStatus::Open => ("Open", PillTone::Success, &icons::raw::INBOX),
        RequestStatus::Fulfilled => ("Fulfilled", PillTone::Accent, &icons::raw::CIRCLE_CHECK),
        RequestStatus::Expired => ("Expired", PillTone::Warning, &icons::raw::CLOCK),
        RequestStatus::Revoked => ("Revoked", PillTone::Danger, &icons::raw::CIRCLE_X),
    };
    status_pill(key, label, Some(icon), tone, k, ext)
}
