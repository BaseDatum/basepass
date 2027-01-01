// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Arxiph Contacts list and inspector views (`"contacts/root"`, `"contacts/list"`,
//! `"contacts/row/{index}"`, `"contacts/inspector"`, `"contacts/inspector/deliveries"`).
//!
//! Renders verified/unverified/key-changed contact rows using canonical `arxiph-theme` tokens,
//! directory alarms, empty states for signed-out / no-handle / ready vaults, contact actions, and
//! delivery history with manual resend.

use arxiph_core::ItemType;
use arxiph_core::handles::display_handle;
use arxiph_store::contacts::{
    ContactStatus, ContactSummary, DeliveryRecord, DeliveryRecordKind, DeliveryState, HandlesAlarm,
    TrustState,
};
use arxiph_theme::{ArxiphExt, Kit, icons, metrics};
use rune::{Color, El, LiveRegion, ScrollSpec, Tx, col, row, text};
use rune_kit_core::{
    Button, ButtonVariant, Callout, ControlSize, Divider, IconButton, IconButtonVariant, TextInput,
};

use crate::contacts_dispatch::{
    dispatch_contacts_command, open_add_contact, open_share_for_item, open_verify,
};
use crate::contacts_state::{ContactsCommand, ContactsViewState};
use crate::contacts_strings as strings;
use crate::state::{AppState, NavSection, SettingsSection, ZeroizingVaultState};
use crate::views::components::{
    AvatarSize, PillTone, field_card, field_row, monogram_avatar, status_pill,
};
use crate::views::responsive::{compact_button, compact_icon_button, compact_inspector_button};

/// Render the desktop Contacts main pane (`SecondarySplit` list column).
#[must_use]
pub fn main_view(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    _layer: &mut Vec<El>,
) -> El {
    contacts_pane(unlocked, false, k, ext)
}

/// Render the compact (`< 640 pt`) phone Contacts main pane under the Sends tab.
#[must_use]
pub fn compact_main_view(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    k: &Kit,
    ext: &ArxiphExt,
    _layer: &mut Vec<El>,
) -> El {
    contacts_pane(unlocked, true, k, ext)
}

/// Render the canonical trust pill (`Verified` / `Not verified` / `Key changed`), reused by
/// Inbox and the share-to-contact modal.
#[must_use]
#[inline]
pub fn trust_pill(key: impl Into<String>, trust: TrustState, k: &Kit, ext: &ArxiphExt) -> El {
    trust_pill_inner(key.into(), trust, k, ext)
}

fn trust_pill_inner(key: String, trust: TrustState, k: &Kit, ext: &ArxiphExt) -> El {
    let (label, glyph, tone) = match trust {
        TrustState::Verified => (
            strings::TRUST_VERIFIED,
            &icons::raw::SHIELD_CHECK,
            PillTone::Success,
        ),
        TrustState::Unverified => (
            strings::TRUST_UNVERIFIED,
            &icons::raw::SHIELD,
            PillTone::Muted,
        ),
        TrustState::KeyChanged => (
            strings::TRUST_KEY_CHANGED,
            &icons::raw::SHIELD_ALERT,
            PillTone::Danger,
        ),
    };
    status_pill(key, label, Some(glyph), tone, k, ext)
}

fn contacts_pane(unlocked: &ZeroizingVaultState, compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    let contacts = &unlocked.contacts;
    let pad = if compact { 14.0 } else { 20.0 };
    let subtitle_text = contacts.my_handle.as_ref().map_or_else(
        || "End-to-end encrypted contacts pinned to hybrid PQ keys.".to_owned(),
        |mine| {
            let formatted = display_handle(&mine.handle);
            if mine.published {
                format!("Your handle: {formatted}")
            } else {
                format!("Your handle: {formatted} · {}", strings::HANDLE_PUBLISHING)
            }
        },
    );

    let actions = if compact {
        row()
            .key("contacts/header-actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(compact_icon_button(
                "contacts/refresh-btn",
                &icons::raw::REFRESH_CW,
                "Refresh contacts",
                k.c.icon_muted,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    dispatch_contacts_command(s, ContactsCommand::Refresh, tx);
                },
            ))
            .child(
                compact_button(
                    strings::CONTACTS_ADD_IN_PERSON,
                    ButtonVariant::Outline,
                    Some(&icons::raw::QR_CODE),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| {
                        dispatch_contacts_command(s, ContactsCommand::ShowLanOffer, tx);
                    },
                )
                .key("contacts/in-person-btn"),
            )
            .child(
                compact_button(
                    strings::CONTACTS_ADD,
                    ButtonVariant::Contrast,
                    Some(&icons::raw::PLUS),
                    false,
                    k,
                    |s: &mut AppState, tx: &mut Tx| open_add_contact(s, tx),
                )
                .key("contacts/add-btn"),
            )
            .child(compact_inspector_button(
                "Details",
                strings::CONTACTS_TITLE,
                &icons::raw::USER,
                ButtonVariant::Outline,
                k,
            ))
    } else {
        row()
            .key("contacts/header-actions")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .items_center()
            .child(
                IconButton::new(&icons::raw::REFRESH_CW)
                    .variant(IconButtonVariant::GhostMuted)
                    .label("Refresh contacts")
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        dispatch_contacts_command(s, ContactsCommand::Refresh, tx);
                    })
                    .build(k)
                    .key("contacts/refresh-btn"),
            )
            .child(
                Button::new(strings::CONTACTS_ADD_IN_PERSON)
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::QR_CODE)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| {
                        dispatch_contacts_command(s, ContactsCommand::ShowLanOffer, tx);
                    })
                    .build(k)
                    .key("contacts/in-person-btn"),
            )
            .child(
                Button::new(strings::CONTACTS_ADD)
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::PLUS)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| open_add_contact(s, tx))
                    .build(k)
                    .key("contacts/add-btn"),
            )
    };

    let filter_bar = TextInput::new(&contacts.filter_edit)
        .leading_icon(&icons::raw::SEARCH)
        .placeholder(strings::CONTACTS_FILTER_PLACEHOLDER)
        .label(strings::CONTACTS_FILTER_PLACEHOLDER)
        .width(None)
        .clear_button()
        .on_edit_opt(|s: &mut AppState| s.unlocked_mut().map(|u| &mut u.contacts.filter_edit))
        .on_action(|s: &mut AppState, _tx: &mut Tx| {
            if let Some(u) = s.unlocked_mut() {
                u.contacts.filter_edit.replace_text(String::new());
            }
        })
        .build(k)
        .key("contacts/filter");

    let header = col()
        .key("contacts/header")
        .w_full()
        .px(pad)
        .pt(if compact { 12.0 } else { 4.0 })
        .pb(12.0)
        .gap(10.0)
        .child(
            col()
                .key("contacts/header-copy")
                .w_full()
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(strings::CONTACTS_TITLE)
                        .key("contacts/title")
                        .font(ext.display_h2)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(subtitle_text)
                        .key("contacts/subtitle")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(actions)
        .child(filter_bar);

    let mut list_col = col()
        .key("contacts/list")
        .role("list")
        .label(strings::CONTACTS_TITLE)
        .w_full()
        .padding(pad)
        .gap(10.0);

    if let Some(banner) = directory_banner(contacts, compact, k) {
        list_col = list_col.child(banner);
    }

    let filtered = contacts.filtered_contacts();
    if contacts.contacts.is_empty() {
        list_col = list_col.child(empty_contacts_card(contacts, compact, k, ext));
    } else if filtered.is_empty() {
        list_col = list_col.child(empty_filter_card(compact, k, ext));
    } else {
        let selected_id = contacts
            .selected_contact()
            .or_else(|| filtered.first().copied())
            .map(|c| c.contact_id.as_str());
        for (index, contact) in filtered.iter().enumerate() {
            let selected = selected_id == Some(contact.contact_id.as_str());
            list_col = list_col.child(contact_row(index, contact, selected, compact, k, ext));
        }
    }

    col()
        .key("contacts/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .child(header)
        .child(Divider::horizontal().build(k).key("contacts/divider"))
        .child(
            col()
                .key("contacts/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(list_col),
        )
}

fn directory_banner(contacts: &ContactsViewState, compact: bool, k: &Kit) -> Option<El> {
    if let Some(alarm) = contacts.directory.alarm {
        let (title, body, danger) = match alarm {
            HandlesAlarm::BindingUnexpected => (
                "Handle changed outside your devices",
                strings::DIRECTORY_ALARM_UNEXPECTED,
                true,
            ),
            HandlesAlarm::DirectoryInconsistent => (
                "Directory warning",
                strings::DIRECTORY_ALARM_INCONSISTENT,
                true,
            ),
            HandlesAlarm::Moderated => ("Handle updated", strings::DIRECTORY_ALARM_MODERATED, false),
            HandlesAlarm::Suspended => ("Handle suspended", strings::DIRECTORY_ALARM_SUSPENDED, true),
        };
        let callout = if danger {
            Callout::danger()
        } else {
            Callout::warning()
        };
        let clear_btn = if compact {
            compact_button(
                strings::DIRECTORY_CLEAR_ALARM,
                ButtonVariant::Outline,
                None,
                false,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    dispatch_contacts_command(s, ContactsCommand::ClearDirectoryAlarm, tx);
                },
            )
            .key("contacts/directory-clear-btn")
        } else {
            Button::new(strings::DIRECTORY_CLEAR_ALARM)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    dispatch_contacts_command(s, ContactsCommand::ClearDirectoryAlarm, tx);
                })
                .build(k)
                .key("contacts/directory-clear-btn")
        };
        return Some(
            callout
                .title(title)
                .description(body)
                .icon(&icons::raw::SHIELD_ALERT)
                .role("alert")
                .action(clear_btn)
                .build(k)
                .key("contacts/directory-banner"),
        );
    }

    contacts.error_message.as_ref().map(|msg| {
        Callout::warning()
            .title("Directory notice")
            .description(msg.as_str())
            .icon(&icons::raw::WIFI_OFF)
            .role("status")
            .build(k)
            .key("contacts/directory-banner")
    })
}

fn empty_contacts_card(
    contacts: &ContactsViewState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let body = if !contacts.account.signed_in {
        strings::EMPTY_CONTACTS_SIGNED_OUT_BODY.to_owned()
    } else if let Some(mine) = &contacts.my_handle {
        strings::EMPTY_CONTACTS_BODY.replace("{handle}", &display_handle(&mine.handle))
    } else {
        strings::EMPTY_CONTACTS_NO_HANDLE_BODY.to_owned()
    };

    let mut actions = row()
        .key("contacts/empty-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .justify_center()
        .items_center();

    if !contacts.account.signed_in {
        actions = actions
            .child(action_btn(
                "contacts/empty-primary-btn",
                strings::BTN_SIGN_IN,
                ButtonVariant::Contrast,
                Some(&icons::raw::USER),
                compact,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    s.set_settings_section(SettingsSection::Account);
                    tx.announce("Opened Account settings", LiveRegion::Polite);
                },
            ))
            .child(action_btn(
                "contacts/empty-secondary-btn",
                strings::CONTACTS_ADD_IN_PERSON,
                ButtonVariant::Outline,
                Some(&icons::raw::QR_CODE),
                compact,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    dispatch_contacts_command(s, ContactsCommand::ShowLanOffer, tx);
                },
            ));
    } else if contacts.my_handle.is_none() {
        actions = actions
            .child(action_btn(
                "contacts/empty-primary-btn",
                strings::BTN_CHOOSE_HANDLE,
                ButtonVariant::Contrast,
                Some(&icons::raw::USER),
                compact,
                k,
                |s: &mut AppState, tx: &mut Tx| {
                    s.set_settings_section(SettingsSection::Account);
                    tx.announce("Opened Account settings", LiveRegion::Polite);
                },
            ))
            .child(action_btn(
                "contacts/empty-secondary-btn",
                strings::CONTACTS_ADD,
                ButtonVariant::Outline,
                Some(&icons::raw::PLUS),
                compact,
                k,
                |s: &mut AppState, tx: &mut Tx| open_add_contact(s, tx),
            ));
    } else {
        actions = actions.child(action_btn(
            "contacts/empty-primary-btn",
            strings::CONTACTS_ADD,
            ButtonVariant::Contrast,
            Some(&icons::raw::PLUS),
            compact,
            k,
            |s: &mut AppState, tx: &mut Tx| open_add_contact(s, tx),
        ));
    }

    field_card("contacts/empty")
        .gap(10.0)
        .child(
            col()
                .key("contacts/empty-inner")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .py(10.0)
                .items_center()
                .gap(8.0)
                .child(icons::users(28.0, k.c.icon_faint).key("contacts/empty-icon"))
                .child(
                    text(strings::EMPTY_CONTACTS_SIGNED_OUT_TITLE)
                        .key("contacts/empty-title")
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(body)
                        .key("contacts/empty-body")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(actions),
        )
        .build(k, ext)
}

fn empty_filter_card(compact: bool, k: &Kit, ext: &ArxiphExt) -> El {
    field_card("contacts/empty")
        .gap(8.0)
        .child(
            col()
                .key("contacts/empty-inner")
                .role("status")
                .live_region(LiveRegion::Polite)
                .w_full()
                .py(10.0)
                .items_center()
                .gap(8.0)
                .child(
                    text("No contacts match your search")
                        .key("contacts/empty-title")
                        .font(ext.item_title)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(action_btn(
                    "contacts/empty-clear-btn",
                    "Clear search",
                    ButtonVariant::Outline,
                    None,
                    compact,
                    k,
                    |s: &mut AppState, _tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.filter_edit.replace_text(String::new());
                        }
                    },
                )),
        )
        .build(k, ext)
}

fn contact_row(
    index: usize,
    contact: &ContactSummary,
    selected: bool,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let contact_id = contact.contact_id.clone();
    let name = contact.display_name();
    let status_text = contact_status_text(contact);
    let subtitle = match (&contact.nickname, &contact.handle) {
        (Some(_), Some(h)) => format!("{} · {status_text}", display_handle(h)),
        _ => status_text.clone(),
    };
    let accessible = format!("{name}, {status_text}, {}", trust_label(contact.trust));

    let mut badges = row()
        .key(format!("contacts/row/{index}/badges"))
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center()
        .child(trust_pill(
            format!("contacts/row/{index}/trust"),
            contact.trust,
            k,
            ext,
        ));

    if contact.status != ContactStatus::Connected {
        badges = badges.child(contact_status_pill(
            format!("contacts/row/{index}/status"),
            contact.status,
            k,
            ext,
        ));
    }

    let mut head = row()
        .key(format!("contacts/row/{index}/head"))
        .w_full()
        .gap(6.0)
        .items_center()
        .child(
            text(name.as_str())
                .key(format!("contacts/row/{index}/name"))
                .font(ext.item_title)
                .color(k.c.text_strong)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );
    if compact {
        head = head.child(
            icons::chevron_right(14.0, k.c.icon_faint)
                .key(format!("contacts/row/{index}/chevron")),
        );
    }

    let mut row_el = row()
        .key(format!("contacts/row/{index}"))
        .role("button")
        .label(accessible)
        .a11y_selected(selected)
        .focusable(true)
        .press_on_return()
        .w_full()
        .px(if compact { 12.0 } else { 14.0 })
        .py(10.0)
        .gap(10.0)
        .items_center()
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
                u.contacts.selected_contact_id = Some(contact_id.clone());
            }
            if compact {
                s.responsive.open_detail();
                tx.announce("Opened contact details", LiveRegion::Polite);
            }
        })
        .child(monogram_avatar(
            format!("contacts/row/{index}/avatar"),
            &name,
            AvatarSize::Sm,
            k,
            ext,
        ))
        .child(
            col()
                .key(format!("contacts/row/{index}/info"))
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(head)
                .child(
                    text(subtitle)
                        .key(format!("contacts/row/{index}/meta"))
                        .font(ext.item_subtitle)
                        .color(k.c.text_muted)
                        .truncate()
                        .w_full(),
                )
                .child(badges),
        );

    if compact {
        row_el = row_el.min_h(metrics::TOUCH_TARGET_MIN);
    }
    row_el
}

/// Render the right-hand Contacts inspector (and phone detail pane).
#[must_use]
pub fn inspector_view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &ArxiphExt) -> El {
    let contacts = &unlocked.contacts;
    let selected = contacts
        .selected_contact()
        .or_else(|| contacts.contacts.first());

    let mut body = col()
        .key("contacts/inspector/body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    if let Some(contact) = selected {
        let name = contact.display_name();
        let cid = contact.contact_id.clone();
        let current_nick = contact.nickname.clone().unwrap_or_default();
        let recipient_text = contact
            .handle
            .as_deref()
            .map_or_else(|| name.clone(), display_handle);

        let mut heading = col()
            .key("contacts/inspector/heading")
            .grow(1.0)
            .min_w(0.0)
            .gap(2.0)
            .child(
                text(name.as_str())
                    .key("contacts/inspector/name")
                    .font(ext.display_h2)
                    .color(k.c.text_strong)
                    .wrap()
                    .w_full(),
            );
        if let Some(h) = &contact.handle {
            heading = heading.child(
                text(display_handle(h))
                    .key("contacts/inspector/handle")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            );
        }

        let mut badges = row()
            .key("contacts/inspector/badges")
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .items_center()
            .child(trust_pill("contacts/inspector/trust", contact.trust, k, ext))
            .child(contact_status_pill(
                "contacts/inspector/status",
                contact.status,
                k,
                ext,
            ));
        if contact.handle_checked {
            badges = badges.child(status_pill(
                "contacts/inspector/checked",
                strings::REQ_CHECKED_HANDLE,
                Some(&icons::raw::CHECK),
                PillTone::Accent,
                k,
                ext,
            ));
        }

        body = body
            .child(
                row()
                    .key("contacts/inspector/header")
                    .w_full()
                    .gap(12.0)
                    .items_center()
                    .child(monogram_avatar(
                        "contacts/inspector/avatar",
                        &name,
                        AvatarSize::Lg,
                        k,
                        ext,
                    ))
                    .child(heading),
            )
            .child(badges);

        if contact.trust == TrustState::KeyChanged {
            let review_cid = cid.clone();
            body = body.child(
                Callout::danger()
                    .title(strings::KEY_CHANGED_TITLE.replace("{name}", &name))
                    .description("Review and verify the new security code before sharing secrets.")
                    .icon(&icons::raw::SHIELD_ALERT)
                    .role("alert")
                    .action(
                        compact_button(
                            "Review",
                            ButtonVariant::Outline,
                            Some(&icons::raw::SHIELD_ALERT),
                            false,
                            k,
                            move |s: &mut AppState, _tx: &mut Tx| {
                                if let Some(u) = s.unlocked_mut() {
                                    u.contacts.key_changed_contact_id = Some(review_cid.clone());
                                }
                            },
                        )
                        .key("contacts/inspector/key-changed-review-btn"),
                    )
                    .build(k)
                    .key("contacts/inspector/key-changed-callout"),
            );
        }

        if contact.status == ContactStatus::WantsToConnect {
            let acc_cid = cid.clone();
            let dec_cid = cid.clone();
            body = body.child(
                Callout::info()
                    .title(strings::STATUS_WANTS_TO_CONNECT)
                    .description("Accept to start sharing secrets with this contact.")
                    .icon(&icons::raw::USER)
                    .action(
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
                                        contact_id: acc_cid.clone(),
                                    },
                                    tx,
                                );
                            },
                        )
                        .key("contacts/inspector/req-accept-btn"),
                    )
                    .action(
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
                                        contact_id: dec_cid.clone(),
                                    },
                                    tx,
                                );
                            },
                        )
                        .key("contacts/inspector/req-decline-btn"),
                    )
                    .build(k)
                    .key("contacts/inspector/request-callout"),
            );
        }

        let share_cid = cid.clone();
        let share_trust = contact.trust;
        let verify_cid = cid.clone();
        let rename_cid = cid.clone();
        let block_cid = cid.clone();
        let is_blocked = contact.status == ContactStatus::Blocked;
        let remove_cid = cid.clone();

        let actions = row()
            .key("contacts/inspector/actions")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(
                compact_button(
                    strings::SHARE_BUTTON,
                    ButtonVariant::Contrast,
                    Some(&icons::raw::SEND),
                    !contact.can_receive(),
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        open_share_from_contact(s, &share_cid, &recipient_text, share_trust, tx);
                    },
                )
                .key("contacts/inspector/share-btn"),
            )
            .child(
                compact_button(
                    if contact.trust == TrustState::KeyChanged {
                        strings::KEY_CHANGED_VERIFY
                    } else {
                        "Verify"
                    },
                    ButtonVariant::Outline,
                    Some(&icons::raw::SHIELD_CHECK),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| open_verify(s, verify_cid.clone(), tx),
                )
                .key("contacts/inspector/verify-btn"),
            )
            .child(
                compact_button(
                    "Rename",
                    ButtonVariant::Outline,
                    Some(&icons::raw::PENCIL),
                    false,
                    k,
                    move |s: &mut AppState, _tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.rename_contact_id = Some(rename_cid.clone());
                            u.contacts.rename_edit.replace_text(current_nick.clone());
                        }
                    },
                )
                .key("contacts/inspector/rename-btn"),
            )
            .child(
                compact_button(
                    if is_blocked {
                        "Unblock"
                    } else {
                        strings::REQ_BLOCK
                    },
                    ButtonVariant::Outline,
                    Some(if is_blocked {
                        &icons::raw::SHIELD
                    } else {
                        &icons::raw::SHIELD_ALERT
                    }),
                    false,
                    k,
                    move |s: &mut AppState, tx: &mut Tx| {
                        if is_blocked {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::UnblockContact {
                                    contact_id: block_cid.clone(),
                                },
                                tx,
                            );
                        } else if let Some(u) = s.unlocked_mut() {
                            u.contacts.confirm_block_contact_id = Some(block_cid.clone());
                        }
                    },
                )
                .key("contacts/inspector/block-btn"),
            )
            .child(
                compact_button(
                    "Remove",
                    ButtonVariant::Danger,
                    Some(&icons::raw::TRASH),
                    false,
                    k,
                    move |s: &mut AppState, _tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.confirm_remove_contact_id = Some(remove_cid.clone());
                        }
                    },
                )
                .key("contacts/inspector/remove-btn"),
            );

        let handle_display = contact
            .handle
            .as_deref()
            .map_or_else(|| "No handle".to_owned(), display_handle);

        let details = field_card("contacts/inspector/details")
            .title("CONTACT DETAILS")
            .gap(8.0)
            .child(
                field_row(
                    "contacts/inspector/handle-row",
                    "Handle",
                    text(handle_display)
                        .key("contacts/inspector/handle-val")
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .truncate()
                        .w_full(),
                )
                .build(k),
            )
            .child(
                field_row(
                    "contacts/inspector/status-row",
                    "Status",
                    text(contact_status_text(contact))
                        .key("contacts/inspector/status-val")
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .wrap()
                        .w_full(),
                )
                .build(k),
            )
            .child(
                field_row(
                    "contacts/inspector/provenance-row",
                    "Added via",
                    text(provenance_label(&contact.provenance))
                        .key("contacts/inspector/provenance-val")
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .build(k),
            )
            .build(k, ext);

        body = body
            .child(actions)
            .child(details)
            .child(Divider::horizontal().build(k).key("contacts/inspector/divider"))
            .child(deliveries_section(contact, &contacts.deliveries, k, ext));
    } else {
        body = body.child(
            text("Select a contact to verify codes, share items, or review past shares.")
                .key("contacts/inspector/empty")
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    col()
        .key("contacts/inspector")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .scroll(ScrollSpec::default())
        .child(body)
}

fn deliveries_section(
    contact: &ContactSummary,
    all_deliveries: &[DeliveryRecord],
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let contact_name = contact.display_name();
    let matching: Vec<&DeliveryRecord> = all_deliveries
        .iter()
        .filter(|d| d.contact_id == contact.contact_id)
        .collect();

    let mut section = col()
        .key("contacts/inspector/deliveries")
        .w_full()
        .gap(8.0)
        .child(
            text(strings::DELIVERIES_TITLE)
                .key("contacts/inspector/deliveries-title")
                .font(ext.item_title)
                .color(k.c.text_strong)
                .wrap()
                .w_full(),
        );

    if matching.is_empty() {
        return section.child(
            text("Nothing shared with this contact yet.")
                .key("contacts/inspector/deliveries-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }

    for (index, delivery) in matching.iter().enumerate() {
        let delivery_id = delivery.id;
        let state_text = match delivery.state {
            DeliveryState::Sent => strings::DELIVERY_SENT_DETAIL.replace("{name}", &contact_name),
            DeliveryState::QueuedUntilAccepted => {
                strings::DELIVERY_QUEUED_DETAIL.replace("{name}", &contact_name)
            }
        };

        let mut badges = row()
            .key(format!("contacts/inspector/delivery/{index}/badges"))
            .w_full()
            .gap(6.0)
            .flex_wrap()
            .items_center()
            .child(status_pill(
                format!("contacts/inspector/delivery/{index}/kind"),
                delivery_kind_label(delivery.kind),
                None,
                PillTone::Muted,
                k,
                ext,
            ));

        if delivery.for_agent {
            badges = badges.child(status_pill(
                format!("contacts/inspector/delivery/{index}/agent"),
                strings::INBOX_FOR_AGENTS,
                Some(&icons::raw::BOT),
                PillTone::Accent,
                k,
                ext,
            ));
        }

        section = section.child(
            field_card(format!("contacts/inspector/delivery/{index}"))
                .gap(6.0)
                .child(
                    text(delivery.title.as_str())
                        .key(format!("contacts/inspector/delivery/{index}/name"))
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .wrap()
                        .w_full(),
                )
                .child(badges)
                .child(
                    text(state_text)
                        .key(format!("contacts/inspector/delivery/{index}/state"))
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(
                    compact_button(
                        strings::DELIVERY_SEND_AGAIN,
                        ButtonVariant::Outline,
                        Some(&icons::raw::REFRESH_CW),
                        false,
                        k,
                        move |s: &mut AppState, tx: &mut Tx| {
                            dispatch_contacts_command(
                                s,
                                ContactsCommand::Resend { delivery_id },
                                tx,
                            );
                        },
                    )
                    .key(format!("contacts/inspector/delivery/{index}/resend-btn")),
                )
                .build(k, ext),
        );
    }

    section
}

fn open_share_from_contact(
    state: &mut AppState,
    contact_id: &str,
    recipient_text: &str,
    trust: TrustState,
    tx: &mut Tx,
) {
    if trust == TrustState::KeyChanged {
        if let Some(u) = state.unlocked_mut() {
            u.contacts.key_changed_contact_id = Some(contact_id.to_owned());
        }
        tx.announce("Review security code change before sharing", LiveRegion::Polite);
        return;
    }

    let candidate_item = state.unlocked().and_then(|u| {
        let is_shareable = |ty: ItemType| {
            matches!(
                ty,
                ItemType::Login | ItemType::SecureNote | ItemType::ApiCredential
            )
        };
        if let Some(sel) = &u.selected_item
            && !sel.metadata.is_deleted()
            && is_shareable(sel.metadata.item_type)
        {
            return Some(sel.metadata.id);
        }
        u.items
            .iter()
            .find(|e| {
                !e.metadata.is_deleted()
                    && is_shareable(e.metadata.item_type)
                    && u.item_cache.contains_key(&e.metadata.id)
            })
            .or_else(|| {
                u.items
                    .iter()
                    .find(|e| !e.metadata.is_deleted() && is_shareable(e.metadata.item_type))
            })
            .map(|e| e.metadata.id)
    });

    if let Some(item_id) = candidate_item {
        open_share_for_item(state, item_id, tx);
        if let Some(u) = state.unlocked_mut()
            && let Some(modal) = u.contacts.share_modal.as_mut()
        {
            modal.selected_contact_id = Some(contact_id.to_owned());
            modal.recipient_edit.replace_text(recipient_text.to_owned());
        }
    } else {
        state.select_nav(NavSection::AllItems);
        tx.announce("Open an item to share with this contact", LiveRegion::Polite);
    }
}

fn action_btn(
    key: &'static str,
    label: &'static str,
    variant: ButtonVariant,
    glyph: Option<&'static rune::Icon>,
    compact: bool,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    if compact {
        compact_button(label, variant, glyph, false, k, on_press).key(key)
    } else {
        let mut btn = Button::new(label)
            .variant(variant)
            .control_size(ControlSize::Regular)
            .press_on_return(true)
            .on_press(on_press);
        if let Some(ic) = glyph {
            btn = btn.icon(ic);
        }
        btn.build(k).key(key)
    }
}

fn contact_status_text(contact: &ContactSummary) -> String {
    match contact.status {
        ContactStatus::WaitingForThem => {
            strings::STATUS_WAITING.replace("{name}", &contact.display_name())
        }
        ContactStatus::WantsToConnect => strings::STATUS_WANTS_TO_CONNECT.to_owned(),
        ContactStatus::Connected => strings::STATUS_CONNECTED.to_owned(),
        ContactStatus::Declined => strings::STATUS_DECLINED.to_owned(),
        ContactStatus::Blocked => strings::STATUS_BLOCKED.to_owned(),
        ContactStatus::Removed => "Removed".to_owned(),
    }
}

fn contact_status_pill(
    key: impl Into<String>,
    status: ContactStatus,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let (label, glyph, tone) = match status {
        ContactStatus::Connected => (
            strings::STATUS_CONNECTED,
            &icons::raw::CIRCLE_CHECK,
            PillTone::Success,
        ),
        ContactStatus::WaitingForThem => ("Waiting", &icons::raw::CLOCK, PillTone::Warning),
        ContactStatus::WantsToConnect => (
            strings::STATUS_WANTS_TO_CONNECT,
            &icons::raw::USER,
            PillTone::Accent,
        ),
        ContactStatus::Declined => (
            strings::STATUS_DECLINED,
            &icons::raw::CIRCLE_X,
            PillTone::Muted,
        ),
        ContactStatus::Blocked => (
            strings::STATUS_BLOCKED,
            &icons::raw::OCTAGON_ALERT,
            PillTone::Danger,
        ),
        ContactStatus::Removed => ("Removed", &icons::raw::CIRCLE_X, PillTone::Muted),
    };
    status_pill(key, label, Some(glyph), tone, k, ext)
}

fn trust_label(trust: TrustState) -> &'static str {
    match trust {
        TrustState::Verified => strings::TRUST_VERIFIED,
        TrustState::Unverified => strings::TRUST_UNVERIFIED,
        TrustState::KeyChanged => strings::TRUST_KEY_CHANGED,
    }
}

fn provenance_label(provenance: &str) -> &'static str {
    match provenance {
        "handle" => "Handle directory",
        "link" => "Contact link",
        "lan" => "In person (LAN)",
        "request" => "Connect request",
        _ => "Contact",
    }
}

fn delivery_kind_label(kind: DeliveryRecordKind) -> &'static str {
    match kind {
        DeliveryRecordKind::Item => "Item",
        DeliveryRecordKind::Send => "Send",
        DeliveryRecordKind::Request => "Request",
        DeliveryRecordKind::VaultInvite => "Shared vault",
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
