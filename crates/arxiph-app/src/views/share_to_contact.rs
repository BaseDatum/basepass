// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Share-with-contact modal (`views/share_to_contact.rs`, §11.5.4).
//!
//! Shared across item inspection, Send-created, shared-vault invite, and Request-created entry
//! points. Supports existing contacts and typed `@handle` / `@handle-agent` recipients, surfaces
//! trust and agent routing notes, and shows the neutral Virtual Device notice (`SHARE_NO_VD_NOTE`)
//! only when no Virtual Device is configured (§4.3).

use std::borrow::Cow;

use arxiph_core::handles::{display_agent_address, display_handle, parse_recipient};
use arxiph_store::contacts::{ContactSummary, LookupStatus, TrustState};
use arxiph_store::shared::VaultRole;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{Color, El, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, ControlSize, Dialog, Field, TextInput};

use crate::contacts_dispatch::{
    ShareRecipientCheck, close_share, resolve_share_recipient, share_recipient_check, submit_share,
};
use crate::contacts_state::{ShareModalState, ShareSubjectView};
use crate::contacts_strings as strings;
use crate::state::{AppState, ZeroizingVaultState};
use crate::views::components::{AvatarSize, FieldCard, monogram_avatar};
use crate::views::contacts::trust_pill;
use crate::views_state;

const PHONE_SHEET_WIDTH: f32 = 374.0;
const PHONE_SHEET_HEIGHT: f32 = 828.0;
const MAX_SUGGESTIONS: usize = 6;

/// Reusable outline trigger button with the `USERS` icon (frozen §11.5.4 signature).
#[must_use]
pub fn share_button(
    key: &str,
    label: &'static str,
    on_press: fn(&mut AppState, &mut Tx),
    k: &Kit,
) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .icon(&icons::raw::USERS)
        .press_on_return(true)
        .on_press(move |s: &mut AppState, tx: &mut Tx| on_press(s, tx))
        .build(k)
        .key(key)
}

/// Mount the Share-with-contact modal into `layer` when `unlocked.contacts.share_modal` is open
/// (frozen §11.5.4 signature).
pub fn mount_share_modal(
    state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let Some(modal) = &unlocked.contacts.share_modal else {
        return;
    };

    let ck: Cow<'_, Kit> = if compact && !k.touch_controls() {
        Cow::Owned(k.with_touch_controls(true))
    } else {
        Cow::Borrowed(k)
    };
    let k = ck.as_ref();

    let resolved = resolve_preview_recipient(unlocked, modal);
    let is_shared_vault = matches!(modal.subject, ShareSubjectView::SharedVault { .. });
    let agent_vault_refused = is_shared_vault && resolved.for_agent;

    let mut form = col().key("share-contact/form").w_full().gap(12.0);

    form = form.child(build_subject_card(&modal.subject, k, ext));
    if let Some(filter) = &modal.item_picker {
        form = form.child(build_item_picker(unlocked, modal, filter, k, ext));
    }

    if let Some(done) = &modal.done_message {
        form = form.child(
            Callout::success()
                .description(done.clone())
                .icon(&icons::raw::CIRCLE_CHECK)
                .build(k)
                .key("share-contact/done"),
        );
    }

    if let Some(err) = &modal.error_message {
        form = form.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("share-contact/error"),
        );
    }

    form = form.child(
        Field::new()
            .label(strings::SHARE_TO_LABEL)
            .control(
                TextInput::new(&modal.recipient_edit)
                    .label(strings::SHARE_TO_LABEL)
                    .placeholder(strings::SHARE_TO_PLACEHOLDER)
                    .width(None)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut()
                            .and_then(|u| u.contacts.share_modal.as_mut())
                            .map(|m| &mut m.recipient_edit)
                    })
                    .on_change(|s: &mut AppState, _| {
                        if let Some(m) = s
                            .unlocked_mut()
                            .and_then(|u| u.contacts.share_modal.as_mut())
                        {
                            m.selected_contact_id = None;
                            m.error_message = None;
                            m.resolved = None;
                        }
                    })
                    .on_submit(|s: &mut AppState, tx: &mut Tx| submit_share(s, tx))
                    .build(k)
                    .key("share-contact/to"),
            )
            .build(k)
            .key("share-contact/to-field"),
    );

    let recipient_check = share_recipient_check(&unlocked.contacts, modal);
    if let Some(card) = build_resolve_row(modal, &recipient_check, k, ext) {
        form = form.child(card);
    }

    let suggestions = matching_suggestions(unlocked, modal);
    if !suggestions.is_empty() {
        form = form.child(build_suggestions_list(
            &suggestions,
            modal.selected_contact_id.as_deref(),
            k,
            ext,
        ));
    }

    if is_shared_vault {
        form = form.child(build_role_picker(&modal.role, k));
    }

    form = form.child(
        Field::new()
            .label(strings::SHARE_MESSAGE_LABEL)
            .control(
                TextInput::new(&modal.message_edit)
                    .label(strings::SHARE_MESSAGE_LABEL)
                    .placeholder("Add a short note")
                    .width(None)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut()
                            .and_then(|u| u.contacts.share_modal.as_mut())
                            .map(|m| &mut m.message_edit)
                    })
                    .build(k)
                    .key("share-contact/message"),
            )
            .build(k)
            .key("share-contact/message-field"),
    );

    if agent_vault_refused {
        let agent = resolved
            .agent_address
            .as_deref()
            .unwrap_or(resolved.display_name.as_str());
        form = form.child(
            Callout::danger()
                .description(strings::SHARE_AGENT_VAULT_REFUSED.replace("{agent}", agent))
                .icon(&icons::raw::SHIELD_ALERT)
                .role("alert")
                .build(k)
                .key("share-contact/agent-vault-refused"),
        );
    } else if resolved.for_agent
        && let Some(owner_handle) = resolved.owner_handle.as_deref()
    {
        form = form.child(
            Callout::info()
                .description(strings::SHARE_AGENT_NOTE.replace("{handle}", owner_handle))
                .icon(&icons::raw::BOT)
                .build(k)
                .key("share-contact/agent-note"),
        );
    }

    if let Some(contact) = resolved.contact {
        match contact.trust {
            TrustState::Unverified => {
                form = form.child(
                    Callout::neutral()
                        .description(
                            strings::SHARE_UNVERIFIED_NOTE
                                .replace("{name}", &contact.display_name()),
                        )
                        .icon(&icons::raw::INFO)
                        .build(k)
                        .key("share-contact/trust-note"),
                );
            }
            TrustState::KeyChanged => {
                let cid = contact.contact_id.clone();
                form = form.child(
                    Callout::danger()
                        .description(
                            strings::SHARE_KEY_CHANGED_NOTE
                                .replace("{name}", &contact.display_name()),
                        )
                        .icon(&icons::raw::SHIELD_ALERT)
                        .action(
                            Button::new("Review")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .press_on_return(true)
                                .on_press(move |s: &mut AppState| {
                                    close_share(s);
                                    if let Some(u) = s.unlocked_mut() {
                                        u.contacts.key_changed_contact_id = Some(cid.clone());
                                    }
                                })
                                .build(k)
                                .key("share-contact/review-key-btn"),
                        )
                        .build(k)
                        .key("share-contact/trust-note"),
                );
            }
            TrustState::Verified => {}
        }
    }

    if !views_state::virtual_device_configured(state, unlocked) {
        form = form.child(
            row()
                .key("share-contact/note")
                .w_full()
                .gap(8.0)
                .items_start()
                .px(10.0)
                .py(8.0)
                .radius(k.radius.md)
                .fill(k.c.layer_02)
                .border(1.0, card_border(k))
                .child(icons::info(14.0, k.c.icon_muted).key("share-contact/note/icon"))
                .child(
                    text(strings::SHARE_NO_VD_NOTE.replace("{name}", &resolved.display_name))
                        .key("share-contact/note/text")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }

    let has_recipient =
        modal.selected_contact_id.is_some() || !modal.recipient_edit.text.trim().is_empty();
    let resolved_blocked = recipient_check == ShareRecipientCheck::Resolved
        && modal.resolved.as_ref().is_some_and(|(_, v)| {
            matches!(
                v.status,
                LookupStatus::OwnerChanged
                    | LookupStatus::KeyChanged
                    | LookupStatus::Rotated
                    | LookupStatus::Unavailable
            )
        });
    let can_submit = has_recipient
        && !modal.busy
        && !modal.resolving
        && !agent_vault_refused
        && !resolved_blocked
        && !matches!(recipient_check, ShareRecipientCheck::LookUp(_));

    let footer = if modal.done_message.is_some() {
        row()
            .key("share-contact/footer")
            .gap(8.0)
            .items_center()
            .child(
                Button::new("Done")
                    .variant(ButtonVariant::Contrast)
                    .press_on_return(true)
                    .on_press(close_share)
                    .build(k)
                    .key("share-contact/close-btn"),
            )
    } else {
        row()
            .key("share-contact/footer")
            .gap(8.0)
            .flex_wrap()
            .items_center()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Outline)
                    .press_on_return(true)
                    .on_press(close_share)
                    .build(k)
                    .key("share-contact/cancel-btn"),
            )
            .child(
                Button::new(strings::SHARE_BUTTON)
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::SEND)
                    .disabled(!can_submit)
                    .press_on_return(true)
                    .on_press(submit_share)
                    .build(k)
                    .key("share-contact/submit-btn"),
            )
    };

    let dialog = Dialog::new("share-contact/modal", strings::SHARE_TITLE)
        .content_key("share-contact/modal")
        .open(true)
        .width(if compact { PHONE_SHEET_WIDTH } else { 500.0 })
        .layer_margin(if compact { 8.0 } else { 16.0 })
        .body_padded(true)
        .body_scrollable(true)
        .child(form)
        .footer(footer)
        .on_close(close_share);

    if compact {
        dialog.height(PHONE_SHEET_HEIGHT).build(k, layer);
    } else {
        dialog.fit().build(k, layer);
    }
}

/// "Look up" action for a typed handle that is not a contact, then who it resolved to
/// (directory-verified) before anything is sent.
fn build_resolve_row(
    modal: &ShareModalState,
    check: &ShareRecipientCheck,
    k: &Kit,
    ext: &ArxiphExt,
) -> Option<El> {
    match check {
        ShareRecipientCheck::NotNeeded => None,
        ShareRecipientCheck::LookUp(input) => {
            let shown = parse_recipient(input)
                .map(|a| display_handle(&a.handle))
                .unwrap_or_else(|_| input.clone());
            Some(
                row()
                    .key("share-contact/resolve-row")
                    .w_full()
                    .gap(8.0)
                    .items_center()
                    .flex_wrap()
                    .child(
                        text(strings::SHARE_LOOK_UP_FIRST.replace("{handle}", &shown))
                            .key("share-contact/resolve-hint")
                            .font(k.ty.text_xsmall)
                            .color(k.c.text_muted)
                            .wrap()
                            .grow(1.0)
                            .min_w(0.0),
                    )
                    .child(
                        Button::new(if modal.resolving {
                            strings::SHARE_LOOKING_UP
                        } else {
                            strings::SHARE_LOOK_UP
                        })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .icon(&icons::raw::SEARCH)
                        .disabled(modal.resolving)
                        .press_on_return(true)
                        .on_press(resolve_share_recipient)
                        .build(k)
                        .key("share-contact/resolve-btn"),
                    ),
            )
        }
        ShareRecipientCheck::Resolved => {
            let (_, view) = modal.resolved.as_ref()?;
            let handle = view.handle.as_deref().map_or_else(
                || modal.recipient_edit.text.trim().to_owned(),
                |h| {
                    if view.for_agent {
                        display_agent_address(h)
                    } else {
                        display_handle(h)
                    }
                },
            );
            let (message, callout) = match view.status {
                LookupStatus::New => (
                    strings::SHARE_RESOLVED_NEW.replace("{handle}", &handle),
                    Callout::info(),
                ),
                LookupStatus::OwnerChanged => (
                    strings::SHARE_RESOLVED_OWNER_CHANGED.replace("{handle}", &handle),
                    Callout::danger(),
                ),
                LookupStatus::KnownContact | LookupStatus::Rotated => (
                    strings::SHARE_RESOLVED_KNOWN.replace("{handle}", &handle),
                    Callout::success(),
                ),
                LookupStatus::KeyChanged => (
                    strings::SHARE_RESOLVED_KEY_CHANGED.replace("{handle}", &handle),
                    Callout::danger(),
                ),
                LookupStatus::Unavailable => (
                    strings::SHARE_RESOLVED_UNAVAILABLE.replace("{handle}", &handle),
                    Callout::danger(),
                ),
            };
            let code_head: String = view
                .security_code
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ");
            let mut col_el = col().key("share-contact/resolved").w_full().gap(6.0).child(
                callout
                    .description(message)
                    .icon(&icons::raw::USER)
                    .build(k)
                    .key("share-contact/resolved-callout")
                    .w_full(),
            );
            if view.status != LookupStatus::Unavailable && !code_head.is_empty() {
                col_el = col_el.child(
                    text(strings::SHARE_RESOLVED_CODE.replace("{code}", &code_head))
                        .key("share-contact/resolved-code")
                        .font(ext.secret_mono)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }
            Some(col_el)
        }
    }
}

struct ResolvedRecipientPreview<'a> {
    contact: Option<&'a ContactSummary>,
    display_name: String,
    for_agent: bool,
    owner_handle: Option<String>,
    agent_address: Option<String>,
}

fn resolve_preview_recipient<'a>(
    unlocked: &'a ZeroizingVaultState,
    modal: &ShareModalState,
) -> ResolvedRecipientPreview<'a> {
    let trimmed = modal.recipient_edit.text.trim();
    let parsed = (!trimmed.is_empty())
        .then(|| parse_recipient(trimmed).ok())
        .flatten();

    let contact = modal
        .selected_contact_id
        .as_deref()
        .and_then(|id| {
            unlocked
                .contacts
                .contacts
                .iter()
                .find(|c| c.contact_id == id)
        })
        .or_else(|| {
            parsed.as_ref().and_then(|addr| {
                unlocked
                    .contacts
                    .contacts
                    .iter()
                    .find(|c| c.handle.as_deref() == Some(addr.handle.as_str()))
            })
        })
        .or_else(|| {
            (!trimmed.is_empty())
                .then(|| {
                    unlocked
                        .contacts
                        .contacts
                        .iter()
                        .find(|c| c.display_name().eq_ignore_ascii_case(trimmed))
                })
                .flatten()
        });

    let for_agent = parsed.as_ref().is_some_and(|a| a.for_agent);
    let owner_handle = parsed.as_ref().map(|a| display_handle(&a.handle));
    let agent_address = parsed
        .as_ref()
        .filter(|a| a.for_agent)
        .map(|a| display_agent_address(&a.handle));

    let display_name = if let Some(c) = contact {
        c.display_name()
    } else if let Some(addr) = &parsed {
        if addr.for_agent {
            display_agent_address(&addr.handle)
        } else {
            display_handle(&addr.handle)
        }
    } else if !trimmed.is_empty() {
        trimmed.to_owned()
    } else {
        "The recipient".to_owned()
    };

    ResolvedRecipientPreview {
        contact,
        display_name,
        for_agent,
        owner_handle,
        agent_address,
    }
}

fn build_subject_card(subject: &ShareSubjectView, k: &Kit, ext: &ArxiphExt) -> El {
    let (icon_glyph, summary) = match subject {
        ShareSubjectView::Item { title, .. } => (
            &icons::raw::KEY_ROUND,
            strings::SHARE_ITEM_SUBJECT.replace("{name}", title),
        ),
        ShareSubjectView::CreatedSend { title, .. } => (
            &icons::raw::SEND,
            strings::SHARE_ITEM_SUBJECT.replace("{name}", title),
        ),
        ShareSubjectView::SharedVault { name, .. } => (
            &icons::raw::USERS,
            strings::SHARE_VAULT_SUBJECT.replace("{name}", name),
        ),
        ShareSubjectView::CreatedRequest { title, .. } | ShareSubjectView::NewRequest { title } => {
            (
                &icons::raw::INBOX,
                strings::SHARE_REQUEST_SUBJECT.replace("{name}", title),
            )
        }
    };

    FieldCard::new("share-contact/subject")
        .well()
        .gap(6.0)
        .child(
            row()
                .key("share-contact/subject/row")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    icons::render(icon_glyph, 16.0, k.c.icon_accent)
                        .key("share-contact/subject/icon"),
                )
                .child(
                    text(summary)
                        .key("share-contact/subject/text")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .wrap()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        )
        .build(k, ext)
}

const MAX_ITEM_CHOICES: usize = 5;

/// "What to share" picker (modal opened from a contact): a filter field plus up to
/// [`MAX_ITEM_CHOICES`] shareable items; the current subject is highlighted.
fn build_item_picker(
    unlocked: &ZeroizingVaultState,
    modal: &ShareModalState,
    filter: &rune::TextEdit,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let current = match &modal.subject {
        ShareSubjectView::Item { item_id, .. } => Some(*item_id),
        _ => None,
    };
    let needle = filter.text.trim().to_lowercase();
    let mut list = col().key("share-contact/items").w_full().gap(4.0);
    let choices = unlocked
        .items
        .iter()
        .filter(|e| {
            !e.metadata.is_deleted()
                && crate::contacts_dispatch::is_contact_shareable(e.metadata.item_type)
                && (needle.is_empty() || e.metadata.title.to_lowercase().contains(&needle))
        })
        .take(MAX_ITEM_CHOICES);
    let mut any = false;
    for (idx, entry) in choices.enumerate() {
        any = true;
        let item_id = entry.metadata.id;
        let is_selected = current == Some(item_id);
        list = list.child(
            row()
                .key(format!("share-contact/item/{idx}"))
                .role("radio")
                .label(entry.metadata.title.clone())
                .a11y_selected(is_selected)
                .focusable(true)
                .press_on_return()
                .w_full()
                .px(10.0)
                .py(6.0)
                .gap(8.0)
                .items_center()
                .radius(k.radius.md)
                .fill(if is_selected {
                    ext.primary_soft
                } else {
                    k.c.bg_base
                })
                .hover_fill(if is_selected {
                    ext.primary_soft
                } else {
                    k.c.hover
                })
                .press_fill(k.c.pressed)
                .border(
                    1.0,
                    if is_selected {
                        k.alpha(k.c.text_accent, 0.35)
                    } else {
                        card_border(k)
                    },
                )
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    crate::contacts_dispatch::choose_share_item(s, item_id, tx);
                })
                .child(
                    text(entry.metadata.title.as_str())
                        .key(format!("share-contact/item/{idx}/title"))
                        .font(ext.item_title)
                        .color(k.c.text_strong)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    if !any {
        list = list.child(
            text(strings::SHARE_NO_SHAREABLE_ITEMS)
                .key("share-contact/items-empty")
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    col()
        .key("share-contact/item-picker")
        .w_full()
        .gap(6.0)
        .child(
            Field::new()
                .label(strings::SHARE_PICK_ITEM_LABEL)
                .control(
                    TextInput::new(filter)
                        .label(strings::SHARE_PICK_ITEM_LABEL)
                        .placeholder(strings::SHARE_PICK_ITEM_PLACEHOLDER)
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut()
                                .and_then(|u| u.contacts.share_modal.as_mut())
                                .and_then(|m| m.item_picker.as_mut())
                        })
                        .build(k)
                        .key("share-contact/item-filter"),
                )
                .build(k)
                .key("share-contact/item-filter-field"),
        )
        .child(list)
}

fn matching_suggestions<'a>(
    unlocked: &'a ZeroizingVaultState,
    modal: &ShareModalState,
) -> Vec<&'a ContactSummary> {
    let raw = modal.recipient_edit.text.trim();
    let stripped = raw.strip_prefix('@').unwrap_or(raw);
    let needle = stripped
        .strip_suffix("-agent")
        .unwrap_or(stripped)
        .to_ascii_lowercase();

    unlocked
        .contacts
        .contacts
        .iter()
        .filter(|c| c.can_receive())
        .filter(|c| {
            if needle.is_empty() {
                return true;
            }
            c.display_name().to_ascii_lowercase().contains(&needle)
                || c.handle
                    .as_deref()
                    .is_some_and(|h| h.to_ascii_lowercase().contains(&needle))
        })
        .take(MAX_SUGGESTIONS)
        .collect()
}

fn build_suggestions_list(
    suggestions: &[&ContactSummary],
    selected_id: Option<&str>,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let mut list = col().key("share-contact/suggestions").w_full().gap(4.0);

    for (idx, contact) in suggestions.iter().enumerate() {
        let is_selected = selected_id == Some(contact.contact_id.as_str());
        let display = contact.display_name();
        let handle_text = contact.handle.as_deref().map(display_handle);
        let fill_text = handle_text.clone().unwrap_or_else(|| display.clone());
        let cid = contact.contact_id.clone();

        let mut text_col = col()
            .key(format!("share-contact/suggestion/{idx}/copy"))
            .grow(1.0)
            .min_w(0.0)
            .gap(1.0)
            .child(
                text(display.clone())
                    .key(format!("share-contact/suggestion/{idx}/name"))
                    .font(ext.item_title)
                    .color(k.c.text_strong)
                    .truncate()
                    .w_full(),
            );

        if let Some(h) = handle_text
            && h != display
        {
            text_col = text_col.child(
                text(h)
                    .key(format!("share-contact/suggestion/{idx}/handle"))
                    .font(ext.item_subtitle)
                    .color(k.c.text_muted)
                    .truncate()
                    .w_full(),
            );
        }

        let border = if is_selected {
            if k.is_increased_contrast() {
                k.c.text_accent
            } else {
                k.alpha(k.c.text_accent, 0.35)
            }
        } else {
            card_border(k)
        };

        let item = row()
            .key(format!("share-contact/suggestion/{idx}"))
            .role("button")
            .label(display.clone())
            .focusable(true)
            .press_on_return()
            .w_full()
            .px(10.0)
            .py(6.0)
            .gap(8.0)
            .items_center()
            .radius(k.radius.md)
            .fill(if is_selected {
                ext.primary_soft
            } else {
                k.c.bg_base
            })
            .hover_fill(if is_selected {
                ext.primary_soft
            } else {
                k.c.hover
            })
            .press_fill(k.c.pressed)
            .border(1.0, border)
            .on_press(move |s: &mut AppState| {
                if let Some(m) = s
                    .unlocked_mut()
                    .and_then(|u| u.contacts.share_modal.as_mut())
                {
                    m.selected_contact_id = Some(cid.clone());
                    m.recipient_edit.replace_text(fill_text.clone());
                    m.error_message = None;
                }
            })
            .child(monogram_avatar(
                format!("share-contact/suggestion/{idx}/avatar"),
                &display,
                AvatarSize::Sm,
                k,
                ext,
            ))
            .child(text_col)
            .child(trust_pill(
                format!("share-contact/suggestion/{idx}/trust"),
                contact.trust,
                k,
                ext,
            ));

        list = list.child(item);
    }

    list
}

fn build_role_picker(current: &VaultRole, k: &Kit) -> El {
    let choices = [
        (VaultRole::Admin, "Admin", "admin"),
        (VaultRole::Editor, "Editor", "editor"),
        (VaultRole::Viewer, "Viewer", "viewer"),
    ];

    let mut buttons = row()
        .key("share-contact/role/row")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .items_center();

    for (role, label, slug) in choices {
        let active = *current == role;
        let role_clone = role.clone();
        buttons = buttons.child(
            Button::new(label)
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(m) = s
                        .unlocked_mut()
                        .and_then(|u| u.contacts.share_modal.as_mut())
                    {
                        m.role = role_clone.clone();
                    }
                })
                .build(k)
                .key(format!("share-contact/role/{slug}")),
        );
    }

    col()
        .key("share-contact/role")
        .w_full()
        .gap(6.0)
        .child(
            text("Role")
                .key("share-contact/role/label")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(buttons)
}

fn card_border(k: &Kit) -> Color {
    if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    }
}
