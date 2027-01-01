// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Contacts Inbox views (`"inbox/root"`, `"inbox/list"`, `"inbox/row/{index}"`,
//! `"inbox/inspector"`).
//!
//! Displays incoming connect requests (at the top of Inbox), received items/Sends (including
//! `@<handle>-agent` deliveries tagged "For your agents"), data Requests, shared-vault invites,
//! and generic contact links, with explicit user-approved actions.

use arxiph_core::handles::{display_handle, format_security_code};
use arxiph_store::contacts::{InboxEntry, InboxEntryKind, ReceivedSendPreview};
use arxiph_store::sends::SendKind;
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use rune::{Color, El, Icon, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{ButtonVariant, Callout, Divider, IconButton, IconButtonVariant};

use crate::contacts_dispatch::dispatch_contacts_command;
use crate::contacts_state::{ContactsCommand, ContactsViewState};
use crate::contacts_strings as strings;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{
    AvatarSize, PillTone, field_card, field_row, monogram_avatar, status_pill,
};
use crate::views::contacts::trust_pill;
use crate::views::responsive::{compact_button, compact_icon_button, compact_inspector_button};

/// Render the desktop Contacts Inbox main pane (`SecondarySplit` list column).
#[must_use]
pub fn main_view(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    _layer: &mut Vec<El>,
) -> El {
    inbox_pane(unlocked, false, k, ext)
}

/// Render the compact (`< 640 pt`) phone Contacts Inbox main pane under the Sends tab.
#[must_use]
pub fn compact_main_view(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    _layer: &mut Vec<El>,
) -> El {
    inbox_pane(unlocked, true, k, ext)
}

fn inbox_pane(unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let contacts = &unlocked.contacts;
    let pad = if compact { 14.0 } else { 20.0 };
    let ordered = ordered_inbox_entries(contacts);

    let header_copy = col()
        .key("inbox/header-copy")
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(
            text(strings::NAV_INBOX)
                .key("inbox/title")
                .font(ext.display_h2)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        )
        .child(
            text("Requests and shares from your contacts.")
                .key("inbox/subtitle")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );

    let header = if compact {
        col()
            .key("inbox/header")
            .w_full()
            .px(pad)
            .pt(12.0)
            .pb(12.0)
            .gap(8.0)
            .child(header_copy)
            .child(
                row()
                    .key("inbox/header-actions")
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .items_center()
                    .child(compact_icon_button(
                        "inbox/refresh-btn",
                        &icons::raw::REFRESH_CW,
                        "Refresh inbox",
                        k.c.icon_muted,
                        k,
                        |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(s, ContactsCommand::Refresh, tx);
                        },
                    ))
                    .child(compact_inspector_button(
                        "Details",
                        strings::NAV_INBOX,
                        &icons::raw::INBOX,
                        ButtonVariant::Outline,
                        k,
                    )),
            )
    } else {
        row()
            .key("inbox/header")
            .w_full()
            .px(pad)
            .pt(4.0)
            .pb(12.0)
            .gap(10.0)
            .items_center()
            .justify_between()
            .child(header_copy)
            .child(
                row()
                    .key("inbox/header-actions")
                    .gap(6.0)
                    .items_center()
                    .child(
                        IconButton::new(&icons::raw::REFRESH_CW)
                            .variant(IconButtonVariant::GhostMuted)
                            .label("Refresh inbox")
                            .press_on_return(true)
                            .on_press(|s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(s, ContactsCommand::Refresh, tx);
                            })
                            .build(k)
                            .key("inbox/refresh-btn"),
                    ),
            )
    };

    let mut list_col = col()
        .key("inbox/list")
        .role("list")
        .label(strings::NAV_INBOX)
        .w_full()
        .padding(pad)
        .gap(10.0);

    if ordered.is_empty() {
        list_col = list_col.child(
            field_card("inbox/empty")
                .gap(8.0)
                .child(
                    col()
                        .key("inbox/empty-inner")
                        .role("status")
                        .live_region(LiveRegion::Polite)
                        .w_full()
                        .py(12.0)
                        .items_center()
                        .gap(8.0)
                        .child(icons::inbox(28.0, k.c.icon_faint).key("inbox/empty-icon"))
                        .child(
                            text(strings::EMPTY_INBOX_TITLE)
                                .key("inbox/empty-title")
                                .font(ext.item_title)
                                .color(k.c.text_strong)
                                .wrap()
                                .w_full(),
                        )
                        .child(
                            text(strings::EMPTY_INBOX_BODY)
                                .key("inbox/empty-body")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .wrap()
                                .w_full(),
                        ),
                )
                .build(k, ext),
        );
    } else {
        let selected_id = contacts
            .selected_inbox_id
            .as_deref()
            .filter(|id| ordered.iter().any(|e| e.id == *id))
            .or_else(|| ordered.first().map(|e| e.id.as_str()));

        for (index, entry) in ordered.iter().enumerate() {
            let selected = selected_id == Some(entry.id.as_str());
            list_col = list_col.child(inbox_row(index, entry, selected, compact, k, ext));
        }
    }

    col()
        .key("inbox/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("inbox/divider"))
        .child(
            col()
                .key("inbox/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn inbox_row(
    index: usize,
    entry: &InboxEntry,
    selected: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let entry_id = entry.id.clone();
    let title = entry_display_title(entry);
    let sender = entry.from.display_name();
    let subtitle = match &entry.message {
        Some(msg) if !msg.trim().is_empty() => format!("{sender} · {}", msg.trim()),
        _ => format!("From {sender}"),
    };
    let accessible = format!(
        "{title}, {}, from {sender}{}",
        entry_kind_label(entry.kind),
        if entry.for_agent {
            ", for your agents"
        } else {
            ""
        }
    );

    let mut badges = row()
        .key(format!("inbox/row/{index}/badges"))
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(status_pill(
            format!("inbox/row/{index}/kind"),
            entry_kind_label(entry.kind),
            Some(entry_kind_icon(entry.kind)),
            entry_kind_tone(entry.kind),
            k,
            ext,
        ))
        .child(trust_pill(
            format!("inbox/row/{index}/trust"),
            entry.from.trust,
            k,
            ext,
        ));

    if entry.for_agent {
        badges = badges.child(status_pill(
            format!("inbox/row/{index}/agent-tag"),
            strings::INBOX_FOR_AGENTS,
            Some(&icons::raw::BOT),
            PillTone::Accent,
            k,
            ext,
        ));
    }

    let mut head = row()
        .key(format!("inbox/row/{index}/head"))
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            icons::render(entry_kind_icon(entry.kind), 15.0, k.c.icon_accent)
                .key(format!("inbox/row/{index}/icon")),
        )
        .child(
            text(title.as_str())
                .key(format!("inbox/row/{index}/title"))
                .font(ext.item_title)
                .color(k.c.text_strong)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    if compact {
        head = head.child(
            icons::chevron_right(14.0, k.c.icon_faint).key(format!("inbox/row/{index}/chevron")),
        );
    }

    let mut card = col()
        .key(format!("inbox/row/{index}"))
        .role("button")
        .label(accessible)
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(if compact { 12.0 } else { 14.0 })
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
                if u.contacts
                    .inbox_preview
                    .as_ref()
                    .is_some_and(|p| p.entry_id != entry_id)
                {
                    u.contacts.inbox_preview = None;
                }
                if u.contacts.selected_inbox_id.as_deref() != Some(entry_id.as_str()) {
                    u.contacts.inbox_password_edit.replace_text(String::new());
                    u.contacts.inbox_password_entry_id = None;
                }
                u.contacts.selected_inbox_id = Some(entry_id.clone());
            }
            if compact {
                s.responsive.open_detail();
                tx.announce("Opened inbox item", LiveRegion::Polite);
            }
        })
        .child(head)
        .child(
            text(subtitle)
                .key(format!("inbox/row/{index}/from"))
                .font(ext.item_subtitle)
                .color(k.c.text_muted)
                .truncate()
                .w_full(),
        )
        .child(badges);

    if compact {
        card = card.min_h(metrics::TOUCH_TARGET_MIN);
    }
    card
}

/// Render the right-hand Inbox inspector (and phone detail pane).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let contacts = &unlocked.contacts;
    let ordered = ordered_inbox_entries(contacts);
    let selected = contacts
        .selected_inbox_id
        .as_deref()
        .and_then(|id| ordered.iter().copied().find(|e| e.id == id))
        .or_else(|| ordered.first().copied());

    let mut body = col()
        .key("inbox/inspector/body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(entry) = selected {
        let sender = entry.from.display_name();
        let title = entry_display_title(entry);
        let from_line = match &entry.from.handle {
            Some(h) if entry.from.nickname.is_some() => {
                format!("From {sender} ({})", display_handle(h))
            }
            _ => format!("From {sender}"),
        };

        let mut badges = row()
            .key("inbox/inspector/badges")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .items_center()
            .child(status_pill(
                "inbox/inspector/kind",
                entry_kind_label(entry.kind),
                Some(entry_kind_icon(entry.kind)),
                entry_kind_tone(entry.kind),
                k,
                ext,
            ))
            .child(trust_pill(
                "inbox/inspector/trust",
                entry.from.trust,
                k,
                ext,
            ));

        if entry.from.handle_checked {
            badges = badges.child(status_pill(
                "inbox/inspector/checked",
                strings::REQ_CHECKED_HANDLE,
                Some(&icons::raw::CHECK),
                PillTone::Accent,
                k,
                ext,
            ));
        }

        if entry.for_agent {
            badges = badges.child(status_pill(
                "inbox/inspector/agent-tag",
                strings::INBOX_FOR_AGENTS,
                Some(&icons::raw::BOT),
                PillTone::Accent,
                k,
                ext,
            ));
        }

        body = body
            .child(
                row()
                    .key("inbox/inspector/header")
                    .w_full()
                    .gap(12.0)
                    .items_center()
                    .child(monogram_avatar(
                        "inbox/inspector/avatar",
                        &sender,
                        AvatarSize::Lg,
                        k,
                        ext,
                    ))
                    .child(
                        col()
                            .key("inbox/inspector/heading")
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(title.as_str())
                                    .key("inbox/inspector/title")
                                    .font(ext.display_h2)
                                    .color(k.c.text_strong)
                                    .wrap()
                                    .w_full(),
                            )
                            .child(
                                text(from_line)
                                    .key("inbox/inspector/from")
                                    .font(k.ty.text_xsmall)
                                    .color(k.c.text_muted)
                                    .wrap()
                                    .w_full(),
                            ),
                    ),
            )
            .child(badges);

        if entry.for_agent {
            body = body.child(
                Callout::info()
                    .title(strings::INBOX_FOR_AGENTS)
                    .description(
                        "Save this to your vault first, then approve a use-only grant for an agent.",
                    )
                    .icon(&icons::raw::BOT)
                    .build(k)
                    .key("inbox/inspector/agent-callout"),
            );
        }

        let matching_req = if entry.kind == InboxEntryKind::ConnectRequest {
            contacts.requests.iter().find(|r| {
                r.contact.contact_id == entry.id || r.contact.contact_id == entry.from.contact_id
            })
        } else {
            None
        };

        let message_text = entry
            .message
            .as_deref()
            .or_else(|| matching_req.and_then(|r| r.intro.as_deref()))
            .filter(|m| !m.trim().is_empty());

        if let Some(msg) = message_text {
            body = body.child(
                field_card("inbox/inspector/message-card")
                    .title("MESSAGE")
                    .gap(6.0)
                    .child(
                        text(msg)
                            .key("inbox/inspector/message")
                            .font(k.ty.ui)
                            .color(k.c.text_base)
                            .wrap()
                            .w_full(),
                    )
                    .build(k, ext),
            );
        }

        if let Some(req) = matching_req {
            let formatted_code = format_security_code(&req.security_code, 3);
            if !formatted_code.is_empty() {
                body = body.child(
                    field_card("inbox/inspector/code-card")
                        .well()
                        .title("SECURITY CODE")
                        .gap(6.0)
                        .child(
                            text(formatted_code)
                                .key("inbox/inspector/code")
                                .font(ext.secret_mono)
                                .color(k.c.text_strong)
                                .selectable(true)
                                .wrap()
                                .w_full(),
                        )
                        .build(k, ext),
                );
            }
        }

        let active_preview = contacts
            .inbox_preview
            .as_ref()
            .filter(|p| p.entry_id == entry.id);

        if let Some(preview) = active_preview {
            body = body.child(preview_summary_card(preview, k, ext));
        } else if contacts.inbox_password_entry_id.as_deref() == Some(entry.id.as_str()) {
            body = body.child(password_prompt_card(contacts, &entry.id, k, ext));
        }

        body = body.child(inspector_actions(entry, active_preview, k));
    } else {
        body = body.child(
            text("Select an item in your Inbox to review and choose an action.")
                .key("inbox/inspector/empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("inbox/inspector")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn preview_summary_card(preview: &ReceivedSendPreview, k: &Kit, ext: &ArxiphExt) -> El {
    let kind_label = match preview.kind {
        SendKind::Credential => "Login credential",
        SendKind::Text => "Secure note",
        SendKind::File => "File",
    };

    let mut card = field_card("inbox/inspector/preview-card")
        .title("PREVIEW")
        .gap(8.0)
        .child(
            field_row(
                "inbox/inspector/preview-kind-row",
                "Type",
                text(kind_label)
                    .key("inbox/inspector/preview-kind")
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .wrap()
                    .w_full(),
            )
            .build(k),
        );

    if let Some(username) = &preview.username {
        card = card.child(
            field_row(
                "inbox/inspector/preview-user-row",
                "Username",
                text(username.as_str())
                    .key("inbox/inspector/preview-user")
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full(),
            )
            .build(k),
        );
    }

    if let Some(file_name) = &preview.file_name {
        card = card.child(
            field_row(
                "inbox/inspector/preview-file-row",
                "File",
                text(file_name.as_str())
                    .key("inbox/inspector/preview-file")
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full(),
            )
            .build(k),
        );
    }

    let mut contains = Vec::new();
    if preview.has_secret {
        contains.push("secret");
    }
    if preview.has_notes {
        contains.push("notes");
    }
    if !contains.is_empty() {
        card = card.child(
            field_row(
                "inbox/inspector/preview-contains-row",
                "Includes",
                text(contains.join(", "))
                    .key("inbox/inspector/preview-contains")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .build(k),
        );
    }

    card.build(k, ext)
}

fn inspector_actions(entry: &InboxEntry, preview: Option<&ReceivedSendPreview>, k: &Kit) -> El {
    let mut actions = row()
        .key("inbox/inspector/actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center();

    match entry.kind {
        InboxEntryKind::ConnectRequest => {
            let accept_id = entry.from.contact_id.clone();
            let decline_id = entry.from.contact_id.clone();
            let block_id = entry.from.contact_id.clone();
            actions = actions
                .child(
                    compact_button(
                        strings::REQ_ACCEPT,
                        ButtonVariant::Contrast,
                        Some(&icons::raw::CHECK),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::AcceptRequest {
                                    contact_id: accept_id.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/accept-btn"),
                )
                .child(
                    compact_button(
                        strings::REQ_DECLINE,
                        ButtonVariant::Outline,
                        Some(&icons::raw::X),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::DeclineRequest {
                                    contact_id: decline_id.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/decline-btn"),
                )
                .child(
                    compact_button(
                        strings::REQ_BLOCK,
                        ButtonVariant::Danger,
                        Some(&icons::raw::SHIELD_ALERT),
                        false,
                        k,
                        move |s: &mut AppState, _tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.contacts.confirm_block_contact_id = Some(block_id.clone());
                            }
                        },
                    )
                    .key("inbox/block-btn"),
                );
        }
        InboxEntryKind::Item | InboxEntryKind::Send => {
            let is_file = preview.is_some_and(|p| p.kind == SendKind::File);
            if is_file {
                let open_id = entry.id.clone();
                actions = actions.child(
                    compact_button(
                        strings::INBOX_OPEN_BROWSER,
                        ButtonVariant::Contrast,
                        Some(&icons::raw::EXTERNAL_LINK),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::OpenInboxInBrowser {
                                    entry_id: open_id.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/open-btn"),
                );
            } else {
                if entry.for_agent {
                    let grant_id = entry.id.clone();
                    actions = actions.child(
                        compact_button(
                            strings::INBOX_SAVE_AND_GRANT,
                            ButtonVariant::Contrast,
                            Some(&icons::raw::BOT),
                            false,
                            k,
                            move |s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::SaveInboxEntry {
                                        entry_id: grant_id.clone(),
                                        password: None,
                                        grant_to_agent: true,
                                    },
                                    tx,
                                );
                            },
                        )
                        .key("inbox/save-grant-btn"),
                    );
                }

                let save_id = entry.id.clone();
                let preview_id = entry.id.clone();
                actions = actions
                    .child(
                        compact_button(
                            strings::INBOX_SAVE,
                            if entry.for_agent {
                                ButtonVariant::Outline
                            } else {
                                ButtonVariant::Contrast
                            },
                            Some(&icons::raw::DOWNLOAD),
                            false,
                            k,
                            move |s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::SaveInboxEntry {
                                        entry_id: save_id.clone(),
                                        password: typed_inbox_password(s),
                                        grant_to_agent: false,
                                    },
                                    tx,
                                );
                            },
                        )
                        .key("inbox/save-btn"),
                    )
                    .child(
                        compact_button(
                            "Preview",
                            ButtonVariant::Outline,
                            Some(&icons::raw::EYE),
                            false,
                            k,
                            move |s: &mut AppState, tx: &mut Tx| {
                                dispatch_contacts_command(
                                    s,
                                    ContactsCommand::PreviewInboxEntry {
                                        entry_id: preview_id.clone(),
                                        password: typed_inbox_password(s),
                                    },
                                    tx,
                                );
                            },
                        )
                        .key("inbox/preview-btn"),
                    );
            }

            actions = actions.child(dismiss_btn(&entry.id, k));
        }
        InboxEntryKind::Request => {
            let answer_id = entry.id.clone();
            actions = actions
                .child(
                    compact_button(
                        strings::INBOX_ANSWER,
                        ButtonVariant::Contrast,
                        Some(&icons::raw::SEND),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::AnswerInboxRequest {
                                    entry_id: answer_id.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/answer-btn"),
                )
                .child(dismiss_btn(&entry.id, k));
        }
        InboxEntryKind::SharedVaultInvite => {
            let join_id = entry.id.clone();
            let local_name = entry
                .title
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .unwrap_or("Shared Vault")
                .to_owned();
            actions = actions
                .child(
                    compact_button(
                        strings::INBOX_JOIN_VAULT,
                        ButtonVariant::Contrast,
                        Some(&icons::raw::USERS),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::JoinInboxVault {
                                    entry_id: join_id.clone(),
                                    local_name: local_name.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/join-btn"),
                )
                .child(dismiss_btn(&entry.id, k));
        }
        InboxEntryKind::Link => {
            let open_id = entry.id.clone();
            actions = actions
                .child(
                    compact_button(
                        strings::INBOX_OPEN_BROWSER,
                        ButtonVariant::Contrast,
                        Some(&icons::raw::EXTERNAL_LINK),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::OpenInboxInBrowser {
                                    entry_id: open_id.clone(),
                                },
                                tx,
                            );
                        },
                    )
                    .key("inbox/open-btn"),
                )
                .child(dismiss_btn(&entry.id, k));
        }
    }

    actions
}

/// Password typed for a password-protected received Send, if any.
fn typed_inbox_password(s: &AppState) -> Option<arxiph_crypto::secret::SecretString> {
    s.unlocked()
        .map(|u| u.contacts.inbox_password_edit.text.as_str())
        .filter(|pw| !pw.is_empty())
        .map(|pw| arxiph_crypto::secret::secret_string(pw.to_owned()))
}

/// Password field for a received Send whose link asked for one before any preview existed.
fn password_prompt_card(
    contacts: &ContactsViewState,
    entry_id: &str,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let open_id = entry_id.to_owned();
    let submit_id = entry_id.to_owned();
    let mut card = field_card("inbox/password-card").gap(10.0);
    if let Some(msg) = &contacts.error_message {
        card = card.child(
            Callout::warning()
                .description(msg.clone())
                .icon(&icons::raw::KEY)
                .role("alert")
                .build(k)
                .key("inbox/password-prompt")
                .w_full(),
        );
    }
    card.child(
        rune_kit_core::Field::new()
            .label(strings::INBOX_PASSWORD_LABEL)
            .control(
                rune_kit_core::TextInput::new(&contacts.inbox_password_edit)
                    .label(strings::INBOX_PASSWORD_LABEL)
                    .secure()
                    .width(None)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut()
                            .map(|u| &mut u.contacts.inbox_password_edit)
                    })
                    .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                        let password = typed_inbox_password(s);
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::PreviewInboxEntry {
                                entry_id: submit_id.clone(),
                                password,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("inbox/password-input"),
            )
            .build(k)
            .key("inbox/password-field"),
    )
    .child(
        compact_button(
            strings::INBOX_PASSWORD_OPEN,
            ButtonVariant::Contrast,
            Some(&icons::raw::EYE),
            contacts.inbox_password_edit.text.is_empty(),
            k,
            move |s: &mut AppState, tx: &mut Tx| {
                let password = typed_inbox_password(s);
                dispatch_contacts_command(
                    s,
                    ContactsCommand::PreviewInboxEntry {
                        entry_id: open_id.clone(),
                        password,
                    },
                    tx,
                );
            },
        )
        .key("inbox/password-open-btn"),
    )
    .build(k, ext)
}

fn dismiss_btn(entry_id: &str, k: &Kit) -> El {
    let dismiss_id = entry_id.to_owned();
    compact_button(
        strings::INBOX_DISMISS,
        ButtonVariant::Outline,
        Some(&icons::raw::X),
        false,
        k,
        move |s: &mut AppState, tx: &mut Tx| {
            dispatch_contacts_command(
                s,
                ContactsCommand::DismissInboxEntry {
                    entry_id: dismiss_id.clone(),
                },
                tx,
            );
        },
    )
    .key("inbox/dismiss-btn")
}

fn ordered_inbox_entries(contacts: &ContactsViewState) -> Vec<&InboxEntry> {
    let mut ordered = Vec::with_capacity(contacts.inbox.len());
    ordered.extend(
        contacts
            .inbox
            .iter()
            .filter(|e| e.kind == InboxEntryKind::ConnectRequest),
    );
    ordered.extend(
        contacts
            .inbox
            .iter()
            .filter(|e| e.kind != InboxEntryKind::ConnectRequest),
    );
    ordered
}

fn entry_display_title(entry: &InboxEntry) -> String {
    if let Some(title) = entry
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        return title.to_owned();
    }
    match entry.kind {
        InboxEntryKind::ConnectRequest => entry.from.display_name(),
        InboxEntryKind::Item => "Shared item".to_owned(),
        InboxEntryKind::Send => "Encrypted Send".to_owned(),
        InboxEntryKind::Request => "Data request".to_owned(),
        InboxEntryKind::SharedVaultInvite => "Shared vault invite".to_owned(),
        InboxEntryKind::Link => "Shared link".to_owned(),
    }
}

fn entry_kind_label(kind: InboxEntryKind) -> &'static str {
    match kind {
        InboxEntryKind::ConnectRequest => "Connect request",
        InboxEntryKind::Item => "Item",
        InboxEntryKind::Send => "Send",
        InboxEntryKind::Request => "Request",
        InboxEntryKind::SharedVaultInvite => "Shared vault",
        InboxEntryKind::Link => "Link",
    }
}

fn entry_kind_icon(kind: InboxEntryKind) -> &'static Icon {
    match kind {
        InboxEntryKind::ConnectRequest => &icons::raw::USER,
        InboxEntryKind::Item => &icons::raw::KEY_ROUND,
        InboxEntryKind::Send => &icons::raw::SEND,
        InboxEntryKind::Request => &icons::raw::FILE_TEXT,
        InboxEntryKind::SharedVaultInvite => &icons::raw::USERS,
        InboxEntryKind::Link => &icons::raw::LINK,
    }
}

fn entry_kind_tone(kind: InboxEntryKind) -> PillTone {
    match kind {
        InboxEntryKind::ConnectRequest => PillTone::Accent,
        InboxEntryKind::SharedVaultInvite => PillTone::Success,
        InboxEntryKind::Item
        | InboxEntryKind::Send
        | InboxEntryKind::Request
        | InboxEntryKind::Link => PillTone::Muted,
    }
}

fn row_border(selected: bool, k: &Kit) -> Color {
    if selected {
        if k.is_increased_contrast() {
            k.c.text_accent
        } else {
            k.alpha(k.c.text_accent, 0.35)
        }
    } else if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}
