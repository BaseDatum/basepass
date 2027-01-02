// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Modal dialogs and phone sheets for Contacts and Inbox (`views/contacts_modals.rs`, §11.5.4).
//!
//! Mounts each overlay into `layer` only when its corresponding state on `unlocked.contacts` is
//! active: Add contact (+ lookup preview), In-person LAN QR, Verify (+ manual confirmation),
//! Key changed, Confirm remove, Confirm block, Rename nickname, and Inbox preview/password.

use std::borrow::Cow;

use arxiph_core::contact_qr::{ContactQrPayload, classify_contact_payload};
use arxiph_core::handles::{display_agent_address, display_handle, format_security_code};
use arxiph_core::qr::{ErrorCorrection, QrMatrix};
use arxiph_crypto::secret::{ExposeSecret, secret_bytes, secret_string};
use arxiph_store::contacts::{LookupStatus, LookupView, NICKNAME_MAX_CHARS, ReceivedSendPreview};
use arxiph_store::sends::SendKind;
use arxiph_theme::{ArxiphExt, Kit, icons};
use rune::{El, LiveRegion, Tx, col, row, text};
use rune_kit_core::{Button, ButtonVariant, Callout, Dialog, Field, TextInput};

use crate::contacts_dispatch::{dispatch_contacts_command, open_verify};
use crate::contacts_state::ContactsCommand;
use crate::contacts_strings as strings;
use crate::mobile_bridge;
use crate::state::{AppState, NavSection, ZeroizingVaultState};
use crate::views::components::{FieldCard, FieldRow, PillTone, scroll_safe_disabled, status_pill};
use crate::views::totp_well;

const E6205_UNAVAILABLE_TEXT: &str =
    "No one has that handle. Check the spelling, or ask them for their contact link.";
const NICKNAME_TOO_LONG_TEXT: &str = "Nicknames can be up to 64 characters.";
const PHONE_SHEET_WIDTH: f32 = 374.0;
const PHONE_SHEET_HEIGHT: f32 = 828.0;

/// Mount every currently open Contacts or Inbox modal into `layer` (frozen §11.5.4 signature).
pub fn mount_contacts_modals(
    _state: &AppState,
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let ck: Cow<'_, Kit> = if compact && !k.touch_controls() {
        Cow::Owned(k.with_touch_controls(true))
    } else {
        Cow::Borrowed(k)
    };
    let k = ck.as_ref();
    let c = &unlocked.contacts;

    if c.add_modal_open {
        mount_add_contact_modal(unlocked, compact, k, ext, layer);
    }
    if c.lan_offer.is_some() || c.lan_offer_matrix.is_some() {
        mount_lan_offer_modal(unlocked, compact, k, ext, layer);
    }
    if let Some(contact_id) = &c.verify_contact_id {
        mount_verify_modal(unlocked, contact_id, compact, k, ext, layer);
    }
    if let Some(contact_id) = &c.key_changed_contact_id {
        mount_key_changed_modal(unlocked, contact_id, compact, k, layer);
    }
    if let Some(contact_id) = &c.confirm_remove_contact_id {
        mount_confirm_remove_modal(unlocked, contact_id, compact, k, layer);
    }
    if let Some(contact_id) = &c.confirm_block_contact_id {
        mount_confirm_block_modal(unlocked, contact_id, compact, k, layer);
    }
    if let Some(contact_id) = &c.rename_contact_id {
        mount_rename_modal(unlocked, contact_id, compact, k, layer);
    }
    if let Some(preview) = &c.inbox_preview {
        mount_inbox_preview_modal(unlocked, preview, compact, k, ext, layer);
    }
}

fn sheet_dialog(
    key: &'static str,
    title: impl Into<String>,
    desktop_w: f32,
    compact: bool,
    full_sheet: bool,
) -> Dialog {
    let dialog = Dialog::new(key, title)
        .content_key(key)
        .open(true)
        .width(if compact {
            PHONE_SHEET_WIDTH
        } else {
            desktop_w
        })
        .layer_margin(if compact { 8.0 } else { 16.0 })
        .body_padded(true)
        .body_scrollable(true);
    if compact && full_sheet {
        dialog.height(PHONE_SHEET_HEIGHT)
    } else {
        dialog.fit()
    }
}

fn format_code_for_viewport(raw: &str, compact: bool) -> String {
    let per_row = if compact { 3 } else { 4 };
    let formatted = format_security_code(raw, per_row);
    if formatted.is_empty() {
        raw.to_owned()
    } else {
        formatted
    }
}

fn security_code_well(
    well_key: &'static str,
    code_key: &'static str,
    raw_code: &str,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let formatted = format_code_for_viewport(raw_code, compact);
    FieldCard::new(well_key)
        .well()
        .gap(6.0)
        .child(
            text(formatted)
                .key(code_key)
                .font(ext.secret_mono)
                .color(k.c.text_strong)
                .selectable(true)
                .wrap()
                .w_full(),
        )
        .build(k, ext)
}

fn submit_add_lookup(state: &mut AppState, tx: &mut Tx) {
    let payload = {
        let Some(u) = state.unlocked_mut() else {
            return;
        };
        let trimmed = u.contacts.add_input_edit.text.trim();
        if trimmed.is_empty() {
            u.contacts.error_message = Some(strings::ADD_NOT_RECOGNISED.to_owned());
            tx.announce(strings::ADD_NOT_RECOGNISED, LiveRegion::Assertive);
            return;
        }
        classify_contact_payload(trimmed.as_bytes())
    };

    match payload {
        ContactQrPayload::Handle(input) => {
            if let Some(u) = state.unlocked_mut() {
                u.contacts.add_busy = true;
                u.contacts.error_message = None;
            }
            dispatch_contacts_command(state, ContactsCommand::LookupHandle { input }, tx);
        }
        ContactQrPayload::ContactLink(url) => {
            if let Some(u) = state.unlocked_mut() {
                u.contacts.add_busy = true;
                u.contacts.error_message = None;
            }
            dispatch_contacts_command(
                state,
                ContactsCommand::OpenContactLink {
                    url: secret_string(url),
                },
                tx,
            );
        }
        ContactQrPayload::LanPairing(raw) => {
            if let Some(u) = state.unlocked_mut() {
                u.contacts.add_busy = true;
                u.contacts.error_message = None;
            }
            dispatch_contacts_command(
                state,
                ContactsCommand::SubmitContactPayload {
                    payload: secret_bytes(raw.into_bytes()),
                },
                tx,
            );
        }
        ContactQrPayload::VerifyCode(_) | ContactQrPayload::NotContact => {
            if let Some(u) = state.unlocked_mut() {
                u.contacts.error_message = Some(strings::ADD_NOT_RECOGNISED.to_owned());
            }
            tx.announce(strings::ADD_NOT_RECOGNISED, LiveRegion::Assertive);
        }
    }
}

fn close_add_modal(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.add_modal_open = false;
        u.contacts.add_busy = false;
        u.contacts.add_owner_changed_confirmed = false;
        u.contacts.lookup = None;
        u.contacts.error_message = None;
        u.contacts.add_input_edit.replace_text(String::new());
        u.contacts.add_intro_edit.replace_text(String::new());
    }
}

fn mount_add_contact_modal(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let c = &unlocked.contacts;
    let mut form = col().key("contacts/add-modal/form").w_full().gap(12.0);

    if let Some(err) = &c.error_message {
        form = form.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("contacts/add-modal/error"),
        );
    }

    let find_disabled = c.add_busy || c.add_input_edit.text.trim().is_empty();
    let find_variant = if c.lookup.is_some() {
        ButtonVariant::Outline
    } else {
        ButtonVariant::Contrast
    };
    let find_btn = scroll_safe_disabled(
        Button::new(strings::ADD_FIND)
            .variant(find_variant)
            .icon(&icons::raw::SEARCH)
            .press_on_return(true)
            .on_press(submit_add_lookup),
        find_disabled,
        find_variant,
        k,
    )
    .build(k)
    .key("contacts/add-modal/find-btn");

    let input_el = TextInput::new(&c.add_input_edit)
        .label(strings::ADD_FIELD_LABEL)
        .placeholder(strings::ADD_FIELD_PLACEHOLDER)
        .width(None)
        .on_edit_opt(|s: &mut AppState| s.unlocked_mut().map(|u| &mut u.contacts.add_input_edit))
        .on_change(|s: &mut AppState, _| {
            if let Some(u) = s.unlocked_mut() {
                u.contacts.error_message = None;
                u.contacts.add_owner_changed_confirmed = false;
            }
        })
        .on_submit(submit_add_lookup)
        .build(k)
        .key("contacts/add-modal/input");

    let mut secondary_actions = row()
        .key("contacts/add-modal/secondary-actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(find_btn)
        .child(
            Button::new(strings::CONTACTS_ADD_IN_PERSON)
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::QR_CODE)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    close_add_modal(s);
                    dispatch_contacts_command(s, ContactsCommand::ShowLanOffer, tx);
                })
                .build(k)
                .key("contacts/add-modal/in-person-btn"),
        );

    if mobile_bridge::has_native_scanner() {
        secondary_actions = secondary_actions.child(
            Button::new(strings::ADD_IN_PERSON_SCAN)
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::CAMERA)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.scanning = true;
                    }
                    let _ = mobile_bridge::open_native_scanner();
                    tx.announce("Camera scanner opened", LiveRegion::Polite);
                })
                .build(k)
                .key("contacts/add-modal/scan-btn"),
        );
    }

    form = form
        .child(
            Field::new()
                .label(strings::ADD_FIELD_LABEL)
                .control(input_el)
                .build(k)
                .key("contacts/add-modal/input-field"),
        )
        .child(secondary_actions);

    let mut send_lookup: Option<(u64, bool, String)> = None;
    if let Some(lookup) = &c.lookup {
        if matches!(
            lookup.status,
            LookupStatus::New | LookupStatus::OwnerChanged
        ) {
            send_lookup = Some((
                lookup.lookup_id,
                lookup.status == LookupStatus::OwnerChanged,
                lookup.security_code.clone(),
            ));
        }
        form = form.child(build_lookup_result(unlocked, lookup, compact, k, ext));
    }

    let mut footer = row()
        .key("contacts/add-modal/footer")
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(close_add_modal)
                .build(k)
                .key("contacts/add-modal/close-btn"),
        );

    if let Some((lookup_id, is_owner_changed, confirmed_security_code)) = send_lookup {
        let send_disabled = c.add_busy || (is_owner_changed && !c.add_owner_changed_confirmed);
        footer = footer.child(
            Button::new(strings::ADD_SEND_REQUEST)
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SEND)
                .disabled(send_disabled)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let intro = s.unlocked_mut().and_then(|u| {
                        u.contacts.add_busy = true;
                        u.contacts.error_message = None;
                        let trimmed = u.contacts.add_intro_edit.text.trim().to_owned();
                        (!trimmed.is_empty()).then_some(trimmed)
                    });
                    let cmd = if is_owner_changed {
                        ContactsCommand::ConnectOwnerChangedLookup {
                            lookup_id,
                            confirmed_security_code: confirmed_security_code.clone(),
                            intro,
                        }
                    } else {
                        ContactsCommand::ConnectLookup { lookup_id, intro }
                    };
                    dispatch_contacts_command(s, cmd, tx);
                })
                .build(k)
                .key("contacts/add-modal/send-btn"),
        );
    }

    sheet_dialog(
        "contacts/add-modal",
        strings::ADD_TITLE,
        500.0,
        compact,
        true,
    )
    .child(form)
    .footer(footer)
    .on_close(close_add_modal)
    .build(k, layer);
}

fn build_lookup_result(
    unlocked: &ZeroizingVaultState,
    lookup: &LookupView,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
) -> El {
    let handle_label = lookup
        .handle
        .as_deref()
        .map_or_else(|| strings::UNNAMED_CONTACT.to_owned(), display_handle);

    let mut box_el = col().key("contacts/add-modal/result").w_full().gap(10.0);

    if lookup.for_agent
        && let Some(canonical) = lookup.handle.as_deref()
    {
        let agent = display_agent_address(canonical);
        let owner = display_handle(canonical);
        box_el = box_el.child(
            Callout::info()
                .description(
                    strings::ADD_AGENT_ADDRESS_NOTE
                        .replace("{agent}", &agent)
                        .replace("{handle}", &owner),
                )
                .icon(&icons::raw::BOT)
                .build(k)
                .key("contacts/add-modal/agent-note"),
        );
    }

    match lookup.status {
        LookupStatus::New | LookupStatus::OwnerChanged => {
            if lookup.status == LookupStatus::OwnerChanged {
                box_el = box_el.child(
                    Callout::danger()
                        .description(
                            strings::ADD_OWNER_CHANGED_BODY.replace("{handle}", &handle_label),
                        )
                        .icon(&icons::raw::TRIANGLE_ALERT)
                        .build(k)
                        .key("contacts/add-modal/owner-changed"),
                );
            } else {
                box_el = box_el.child(
                    text(strings::ADD_NEW_BODY.replace("{handle}", &handle_label))
                        .key("contacts/add-modal/new-body")
                        .font(k.ty.text_xsmall)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                );
            }

            box_el = box_el.child(security_code_well(
                "contacts/add-modal/code-well",
                "contacts/add-modal/code",
                &lookup.security_code,
                compact,
                k,
                ext,
            ));

            if lookup.status == LookupStatus::OwnerChanged {
                let confirmed = unlocked.contacts.add_owner_changed_confirmed;
                let (label, variant, icon) = if confirmed {
                    (
                        strings::ADD_OWNER_CHANGED_CONFIRMED,
                        ButtonVariant::Contrast,
                        &icons::raw::CIRCLE_CHECK,
                    )
                } else {
                    (
                        strings::ADD_OWNER_CHANGED_CONFIRM,
                        ButtonVariant::Outline,
                        &icons::raw::SHIELD_ALERT,
                    )
                };
                box_el = box_el.child(
                    Button::new(label)
                        .variant(variant)
                        .icon(icon)
                        .press_on_return(true)
                        .on_press(|s: &mut AppState, _tx: &mut Tx| {
                            if let Some(u) = s.unlocked_mut() {
                                u.contacts.add_owner_changed_confirmed =
                                    !u.contacts.add_owner_changed_confirmed;
                            }
                        })
                        .build(k)
                        .key("contacts/add-modal/owner-changed-confirm-btn"),
                );
            }

            box_el = box_el.child(
                Field::new()
                    .label(strings::ADD_INTRO_LABEL)
                    .control(
                        TextInput::new(&unlocked.contacts.add_intro_edit)
                            .label(strings::ADD_INTRO_LABEL)
                            .placeholder("Optional note")
                            .width(None)
                            .on_edit_opt(|s: &mut AppState| {
                                s.unlocked_mut().map(|u| &mut u.contacts.add_intro_edit)
                            })
                            .build(k)
                            .key("contacts/add-modal/intro"),
                    )
                    .build(k)
                    .key("contacts/add-modal/intro-field"),
            );
        }
        LookupStatus::KnownContact => {
            let existing = lookup.existing_contact_id.clone();
            box_el = box_el
                .child(
                    Callout::info()
                        .description(strings::ADD_KNOWN_BODY.replace("{handle}", &handle_label))
                        .icon(&icons::raw::CIRCLE_CHECK)
                        .build(k)
                        .key("contacts/add-modal/known"),
                )
                .child(
                    Button::new("Open")
                        .variant(ButtonVariant::Contrast)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            close_add_modal(s);
                            s.select_nav(NavSection::Contacts);
                            if let Some(cid) = existing.clone()
                                && let Some(u) = s.unlocked_mut()
                            {
                                u.contacts.selected_contact_id = Some(cid);
                            }
                            if compact {
                                s.responsive.open_detail();
                            }
                        })
                        .build(k)
                        .key("contacts/add-modal/open-btn"),
                );
        }
        LookupStatus::Rotated | LookupStatus::KeyChanged => {
            let existing = lookup.existing_contact_id.clone();
            box_el = box_el
                .child(
                    Callout::danger()
                        .description(
                            strings::ADD_KEY_CHANGED_BODY.replace("{handle}", &handle_label),
                        )
                        .icon(&icons::raw::SHIELD_ALERT)
                        .role("alert")
                        .build(k)
                        .key("contacts/add-modal/key-changed"),
                )
                .child(security_code_well(
                    "contacts/add-modal/code-well",
                    "contacts/add-modal/code",
                    &lookup.security_code,
                    compact,
                    k,
                    ext,
                ))
                .child(
                    Button::new("Review")
                        .variant(ButtonVariant::Danger)
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState| {
                            close_add_modal(s);
                            if let Some(cid) = existing.clone()
                                && let Some(u) = s.unlocked_mut()
                            {
                                u.contacts.key_changed_contact_id = Some(cid);
                            }
                        })
                        .build(k)
                        .key("contacts/add-modal/review-btn"),
                );
        }
        LookupStatus::Unavailable => {
            box_el = box_el.child(
                Callout::danger()
                    .description(E6205_UNAVAILABLE_TEXT)
                    .role("alert")
                    .build(k)
                    .key("contacts/add-modal/unavailable"),
            );
        }
    }

    box_el
}

fn close_lan_modal(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.lan_offer = None;
        u.contacts.lan_offer_matrix = None;
        u.contacts.scanning = false;
        u.contacts.error_message = None;
    }
}

fn mount_lan_offer_modal(
    unlocked: &ZeroizingVaultState,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let c = &unlocked.contacts;
    let fallback_matrix = if c.lan_offer_matrix.is_none() {
        c.lan_offer
            .as_ref()
            .and_then(|s| QrMatrix::encode_secret(s, ErrorCorrection::Medium).ok())
    } else {
        None
    };
    let qr_matrix = c.lan_offer_matrix.as_ref().or(fallback_matrix.as_ref());
    let qr_size = if compact { 196.0 } else { 224.0 };

    let mut body = col()
        .key("contacts/lan-modal/body")
        .w_full()
        .items_center()
        .gap(12.0);

    if !c.add_modal_open
        && let Some(err) = &c.error_message
    {
        body = body.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("contacts/lan-modal/error"),
        );
    }

    if let Some(matrix) = qr_matrix {
        body = body.child(
            FieldCard::new("contacts/lan-modal/qr-card")
                .well()
                .gap(8.0)
                .child(
                    row()
                        .key("contacts/lan-modal/qr-wrap")
                        .w_full()
                        .justify_center()
                        .child(totp_well::qr_canvas_with_prefix(
                            "contacts-lan-qr",
                            matrix,
                            qr_size,
                            "In-person contact QR code",
                            k,
                        )),
                )
                .build(k, ext),
        );
    }

    let mut actions = row()
        .key("contacts/lan-modal/actions")
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .justify_center()
        .items_center();

    if mobile_bridge::has_native_scanner() {
        actions = actions.child(
            Button::new(strings::ADD_IN_PERSON_SCAN)
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::CAMERA)
                .press_on_return(true)
                .on_press(|s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.scanning = true;
                    }
                    let _ = mobile_bridge::open_native_scanner();
                    tx.announce("Camera scanner opened", LiveRegion::Polite);
                })
                .build(k)
                .key("contacts/lan-modal/scan-btn"),
        );
    } else {
        actions = actions.child(
            Button::new("Paste their code")
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::CLIPBOARD)
                .press_on_return(true)
                .on_press(|_s: &mut AppState, tx: &mut Tx| {
                    tx.read_clipboard(|s: &mut AppState, content, tx: &mut Tx| {
                        let pasted = content.text().trim().to_owned();
                        if pasted.is_empty() {
                            tx.announce("Clipboard is empty", LiveRegion::Assertive);
                            return;
                        }
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::SubmitContactPayload {
                                payload: secret_bytes(pasted.into_bytes()),
                            },
                            tx,
                        );
                    });
                })
                .build(k)
                .key("contacts/lan-modal/paste-btn"),
        );
    }

    if let Some(offer) = &c.lan_offer {
        let offer_copy = offer.clone();
        actions = actions.child(
            Button::new("Copy code")
                .variant(ButtonVariant::Outline)
                .icon(&icons::raw::COPY)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_secret_value("In-person code", offer_copy.expose_secret(), tx);
                })
                .build(k)
                .key("contacts/lan-modal/copy-btn"),
        );
    }

    body = body.child(actions);

    let footer = row()
        .key("contacts/lan-modal/footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Done")
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(close_lan_modal)
                .build(k)
                .key("contacts/lan-modal/close-btn"),
        );

    sheet_dialog(
        "contacts/lan-modal",
        strings::CONTACTS_ADD_IN_PERSON,
        460.0,
        compact,
        true,
    )
    .description(strings::ADD_IN_PERSON_SHOW)
    .child(body)
    .footer(footer)
    .on_close(close_lan_modal)
    .build(k, layer);
}

fn close_verify_modal(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.verify_contact_id = None;
        u.contacts.verify_digits = None;
        u.contacts.verify_qr = None;
        u.contacts.verify_qr_matrix = None;
        u.contacts.verify_paste_edit.replace_text(String::new());
        u.contacts.verify_confirm_open = false;
        u.contacts.scanning = false;
        u.contacts.error_message = None;
    }
}

fn submit_verify_paste(state: &mut AppState, contact_id: String, tx: &mut Tx) {
    let raw = state.unlocked().map_or_else(String::new, |u| {
        u.contacts.verify_paste_edit.text.trim().to_owned()
    });
    if raw.is_empty() {
        tx.read_clipboard(move |s: &mut AppState, content, tx: &mut Tx| {
            let pasted = content.text().trim().to_owned();
            if pasted.is_empty() {
                tx.announce("Paste their verification code first", LiveRegion::Assertive);
                return;
            }
            if let Some(u) = s.unlocked_mut() {
                u.contacts.verify_paste_edit.replace_text(pasted.clone());
                u.contacts.error_message = None;
            }
            dispatch_contacts_command(
                s,
                ContactsCommand::MarkVerified {
                    contact_id: contact_id.clone(),
                    scanned_qr: Some(secret_string(pasted)),
                },
                tx,
            );
        });
        return;
    }
    if let Some(u) = state.unlocked_mut() {
        u.contacts.error_message = None;
    }
    dispatch_contacts_command(
        state,
        ContactsCommand::MarkVerified {
            contact_id,
            scanned_qr: Some(secret_string(raw)),
        },
        tx,
    );
}

fn mount_verify_modal(
    unlocked: &ZeroizingVaultState,
    contact_id: &str,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let c = &unlocked.contacts;
    let name = c.contact_name(contact_id);
    let cid_scan = contact_id.to_owned();
    let cid_paste = contact_id.to_owned();
    let cid_mark = contact_id.to_owned();
    let has_camera = mobile_bridge::has_native_scanner();

    let mut body = col().key("contacts/verify-modal/body").w_full().gap(12.0);

    if let Some(err) = &c.error_message {
        body = body.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("contacts/verify-modal/error"),
        );
    }

    let digits_raw = c.verify_digits.as_deref().unwrap_or("Loading…");
    body = body.child(security_code_well(
        "contacts/verify-modal/code-well",
        "contacts/verify-modal/code",
        digits_raw,
        compact,
        k,
        ext,
    ));

    let fallback_matrix = if c.verify_qr_matrix.is_none() {
        c.verify_qr
            .as_ref()
            .and_then(|s| QrMatrix::encode_secret(s, ErrorCorrection::Medium).ok())
    } else {
        None
    };
    if let Some(matrix) = c.verify_qr_matrix.as_ref().or(fallback_matrix.as_ref()) {
        let qr_size = if compact { 192.0 } else { 216.0 };
        body = body.child(
            row()
                .key("contacts/verify-modal/qr-wrap")
                .w_full()
                .justify_center()
                .child(totp_well::qr_canvas_with_prefix(
                    "contacts-verify-qr",
                    matrix,
                    qr_size,
                    "Contact security code QR",
                    k,
                )),
        );
    }

    if !has_camera {
        body = body.child(
            Field::new()
                .label("Paste their QR code")
                .control(
                    TextInput::new(&c.verify_paste_edit)
                        .secure()
                        .label("Paste their QR code")
                        .placeholder("privatebase-contact-verify:v1:…")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.contacts.verify_paste_edit)
                        })
                        .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                            submit_verify_paste(s, cid_paste.clone(), tx);
                        })
                        .build(k)
                        .key("contacts/verify-modal/paste-input"),
                )
                .build(k)
                .key("contacts/verify-modal/paste-field"),
        );
    }

    body = body.child(
        row()
            .key("contacts/verify-modal/scan-row")
            .w_full()
            .justify_center()
            .child(
                Button::new(strings::VERIFY_SCAN)
                    .variant(ButtonVariant::Outline)
                    .icon(if has_camera {
                        &icons::raw::CAMERA
                    } else {
                        &icons::raw::QR_CODE
                    })
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if has_camera {
                            if let Some(u) = s.unlocked_mut() {
                                u.contacts.scanning = true;
                            }
                            let _ = mobile_bridge::open_native_scanner();
                            tx.announce("Camera scanner opened", LiveRegion::Polite);
                        } else {
                            submit_verify_paste(s, cid_scan.clone(), tx);
                        }
                    })
                    .build(k)
                    .key("contacts/verify-modal/scan-btn"),
            ),
    );

    if c.verify_confirm_open {
        body = body.child(
            Callout::warning()
                .description(strings::VERIFY_CONFIRM.replace("{name}", &name))
                .icon(&icons::raw::SHIELD_ALERT)
                .build(k)
                .key("contacts/verify-modal/confirm-callout"),
        );
    }

    let footer = if c.verify_confirm_open {
        row()
            .key("contacts/verify-modal/footer")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .justify_end()
            .items_center()
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Outline)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.verify_confirm_open = false;
                        }
                    })
                    .build(k)
                    .key("contacts/verify-modal/confirm-cancel-btn"),
            )
            .child(
                Button::new(strings::VERIFY_MARK)
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::SHIELD_CHECK)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.verify_confirm_open = false;
                        }
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::MarkVerified {
                                contact_id: cid_mark.clone(),
                                scanned_qr: None,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("contacts/verify-modal/mark-btn"),
            )
    } else {
        row()
            .key("contacts/verify-modal/footer")
            .w_full()
            .gap(8.0)
            .flex_wrap()
            .justify_end()
            .items_center()
            .child(
                Button::new(strings::VERIFY_NOT_NOW)
                    .variant(ButtonVariant::Outline)
                    .press_on_return(true)
                    .on_press(close_verify_modal)
                    .build(k)
                    .key("contacts/verify-modal/not-now-btn"),
            )
            .child(
                Button::new(strings::VERIFY_MARK)
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::SHIELD_CHECK)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.verify_confirm_open = true;
                        }
                    })
                    .build(k)
                    .key("contacts/verify-modal/mark-btn"),
            )
    };

    sheet_dialog(
        "contacts/verify-modal",
        strings::VERIFY_TITLE.replace("{name}", &name),
        480.0,
        compact,
        true,
    )
    .description(strings::VERIFY_BODY.replace("{name}", &name))
    .child(body)
    .footer(footer)
    .on_close(close_verify_modal)
    .build(k, layer);
}

fn close_key_changed_modal(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.key_changed_contact_id = None;
        u.contacts.error_message = None;
    }
}

fn mount_key_changed_modal(
    unlocked: &ZeroizingVaultState,
    contact_id: &str,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let name = unlocked.contacts.contact_name(contact_id);
    let cid_verify = contact_id.to_owned();
    let cid_accept = contact_id.to_owned();
    let cid_block = contact_id.to_owned();

    let mut body = col()
        .key("contacts/key-changed-modal/body")
        .w_full()
        .gap(12.0)
        .child(
            Callout::danger()
                .description(strings::KEY_CHANGED_BODY)
                .icon(&icons::raw::SHIELD_ALERT)
                .role("alert")
                .build(k)
                .key("contacts/key-changed-modal/callout"),
        );

    if let Some(err) = &unlocked.contacts.error_message {
        body = body.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("contacts/key-changed-modal/error"),
        );
    }

    let footer = row()
        .key("contacts/key-changed-modal/footer")
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new(strings::REQ_BLOCK)
                .variant(ButtonVariant::Danger)
                .press_on_return(true)
                .on_press(move |s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.key_changed_contact_id = None;
                        u.contacts.confirm_block_contact_id = Some(cid_block.clone());
                    }
                })
                .build(k)
                .key("contacts/key-changed-modal/block-btn"),
        )
        .child(
            Button::new(strings::KEY_CHANGED_ACCEPT)
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    close_key_changed_modal(s);
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::AcknowledgeKeyChange {
                            contact_id: cid_accept.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key("contacts/key-changed-modal/accept-btn"),
        )
        .child(
            Button::new(strings::KEY_CHANGED_VERIFY)
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::SHIELD_CHECK)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    close_key_changed_modal(s);
                    open_verify(s, cid_verify.clone(), tx);
                })
                .build(k)
                .key("contacts/key-changed-modal/verify-btn"),
        );

    sheet_dialog(
        "contacts/key-changed-modal",
        strings::KEY_CHANGED_TITLE.replace("{name}", &name),
        480.0,
        compact,
        false,
    )
    .child(body)
    .footer(footer)
    .on_close(close_key_changed_modal)
    .build(k, layer);
}

fn mount_confirm_remove_modal(
    unlocked: &ZeroizingVaultState,
    contact_id: &str,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let name = unlocked.contacts.contact_name(contact_id);
    let cid = contact_id.to_owned();

    let footer = row()
        .key("contacts/confirm-remove/footer")
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.confirm_remove_contact_id = None;
                    }
                })
                .build(k)
                .key("contacts/confirm-remove/cancel-btn"),
        )
        .child(
            Button::new("Remove")
                .variant(ButtonVariant::Danger)
                .icon(&icons::raw::TRASH)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.confirm_remove_contact_id = None;
                    }
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::RemoveContact {
                            contact_id: cid.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key("contacts/confirm-remove/confirm-btn"),
        );

    Dialog::alert("contacts/confirm-remove", format!("Remove {name}?"))
        .content_key("contacts/confirm-remove")
        .description(strings::REMOVE_CONFIRM.replace("{name}", &name))
        .open(true)
        .width(if compact { PHONE_SHEET_WIDTH } else { 440.0 })
        .layer_margin(if compact { 8.0 } else { 16.0 })
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.contacts.confirm_remove_contact_id = None;
            }
        })
        .build(k, layer);
}

fn mount_confirm_block_modal(
    unlocked: &ZeroizingVaultState,
    contact_id: &str,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let name = unlocked.contacts.contact_name(contact_id);
    let cid = contact_id.to_owned();

    let footer = row()
        .key("contacts/confirm-block/footer")
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(|s: &mut AppState| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.confirm_block_contact_id = None;
                    }
                })
                .build(k)
                .key("contacts/confirm-block/cancel-btn"),
        )
        .child(
            Button::new(strings::REQ_BLOCK)
                .variant(ButtonVariant::Danger)
                .icon(&icons::raw::SHIELD_ALERT)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    if let Some(u) = s.unlocked_mut() {
                        u.contacts.confirm_block_contact_id = None;
                    }
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::BlockContact {
                            contact_id: cid.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key("contacts/confirm-block/confirm-btn"),
        );

    Dialog::alert("contacts/confirm-block", format!("Block {name}?"))
        .content_key("contacts/confirm-block")
        .description(strings::BLOCK_CONFIRM.replace("{name}", &name))
        .open(true)
        .width(if compact { PHONE_SHEET_WIDTH } else { 440.0 })
        .layer_margin(if compact { 8.0 } else { 16.0 })
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .footer(footer)
        .on_close(|s: &mut AppState| {
            if let Some(u) = s.unlocked_mut() {
                u.contacts.confirm_block_contact_id = None;
            }
        })
        .build(k, layer);
}

fn close_rename_modal(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.rename_contact_id = None;
        u.contacts.rename_edit.replace_text(String::new());
        u.contacts.error_message = None;
    }
}

fn submit_rename(state: &mut AppState, contact_id: String, tx: &mut Tx) {
    let nickname = {
        let Some(u) = state.unlocked_mut() else {
            return;
        };
        let trimmed = u.contacts.rename_edit.text.trim().to_owned();
        if trimmed.chars().count() > NICKNAME_MAX_CHARS {
            u.contacts.error_message = Some(NICKNAME_TOO_LONG_TEXT.to_owned());
            tx.announce(NICKNAME_TOO_LONG_TEXT, LiveRegion::Assertive);
            return;
        }
        u.contacts.rename_contact_id = None;
        u.contacts.rename_edit.replace_text(String::new());
        u.contacts.error_message = None;
        (!trimmed.is_empty()).then_some(trimmed)
    };
    dispatch_contacts_command(
        state,
        ContactsCommand::SetNickname {
            contact_id,
            nickname,
        },
        tx,
    );
}

fn mount_rename_modal(
    unlocked: &ZeroizingVaultState,
    contact_id: &str,
    compact: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) {
    let c = &unlocked.contacts;
    let cid_submit = contact_id.to_owned();
    let cid_btn = contact_id.to_owned();

    let mut form = col().key("contacts/rename-modal/form").w_full().gap(10.0);
    if let Some(err) = &c.error_message {
        form = form.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("contacts/rename-modal/error"),
        );
    }

    form = form.child(
        Field::new()
            .label(strings::RENAME_LABEL)
            .control(
                TextInput::new(&c.rename_edit)
                    .label(strings::RENAME_LABEL)
                    .placeholder("Leave blank to use handle")
                    .width(None)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut().map(|u| &mut u.contacts.rename_edit)
                    })
                    .on_change(|s: &mut AppState, _| {
                        if let Some(u) = s.unlocked_mut() {
                            u.contacts.error_message = None;
                        }
                    })
                    .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                        submit_rename(s, cid_submit.clone(), tx);
                    })
                    .build(k)
                    .key("contacts/rename-modal/input"),
            )
            .build(k)
            .key("contacts/rename-modal/field"),
    );

    let footer = row()
        .key("contacts/rename-modal/footer")
        .gap(8.0)
        .items_center()
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(close_rename_modal)
                .build(k)
                .key("contacts/rename-modal/cancel-btn"),
        )
        .child(
            Button::new("Save")
                .variant(ButtonVariant::Contrast)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    submit_rename(s, cid_btn.clone(), tx);
                })
                .build(k)
                .key("contacts/rename-modal/save-btn"),
        );

    sheet_dialog(
        "contacts/rename-modal",
        strings::RENAME_LABEL,
        420.0,
        compact,
        false,
    )
    .child(form)
    .footer(footer)
    .on_close(close_rename_modal)
    .build(k, layer);
}

fn close_inbox_preview(state: &mut AppState) {
    if let Some(u) = state.unlocked_mut() {
        u.contacts.inbox_preview = None;
        u.contacts.inbox_password_edit.replace_text(String::new());
        u.contacts.error_message = None;
    }
}

fn take_inbox_password(state: &mut AppState) -> Option<arxiph_crypto::secret::SecretString> {
    let raw = state.unlocked_mut().map(|u| {
        let pw = u.contacts.inbox_password_edit.text.clone();
        u.contacts.inbox_password_edit.replace_text(String::new());
        pw
    })?;
    (!raw.is_empty()).then(|| secret_string(raw))
}

fn mount_inbox_preview_modal(
    unlocked: &ZeroizingVaultState,
    preview: &ReceivedSendPreview,
    compact: bool,
    k: &Kit,
    ext: &ArxiphExt,
    layer: &mut Vec<El>,
) {
    let c = &unlocked.contacts;
    let sender_name = c
        .inbox
        .iter()
        .find(|e| e.id == preview.entry_id)
        .map_or_else(
            || strings::UNNAMED_CONTACT.to_owned(),
            |e| e.from.display_name(),
        );
    let title = preview
        .title
        .clone()
        .unwrap_or_else(|| "Shared item".to_owned());

    let kind_label = match preview.kind {
        SendKind::Credential => "Login",
        SendKind::Text => "Secure note",
        SendKind::File => "File",
    };

    let mut body = col().key("inbox/preview-modal/body").w_full().gap(12.0);

    if preview.for_agent {
        body = body.child(
            row()
                .key("inbox/preview-modal/agent-row")
                .w_full()
                .child(status_pill(
                    "inbox/preview-modal/agent-tag",
                    strings::INBOX_FOR_AGENTS,
                    Some(&icons::raw::BOT),
                    PillTone::Accent,
                    k,
                    ext,
                )),
        );
    }

    if let Some(err) = &c.error_message {
        body = body.child(
            Callout::danger()
                .description(err.clone())
                .role("alert")
                .build(k)
                .key("inbox/preview-modal/error"),
        );
    }

    let mut card = FieldCard::new("inbox/preview-modal/summary")
        .well()
        .gap(8.0)
        .child(
            FieldRow::new(
                "inbox/preview-modal/from",
                "From",
                text(sender_name.clone())
                    .font(k.ty.ui_medium)
                    .color(k.c.text_strong)
                    .truncate(),
            )
            .stacked(compact)
            .build(k),
        )
        .child(
            FieldRow::new(
                "inbox/preview-modal/kind",
                "Type",
                text(kind_label)
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .nowrap(),
            )
            .stacked(compact)
            .build(k),
        );

    if let Some(user) = &preview.username {
        card = card.child(
            FieldRow::new(
                "inbox/preview-modal/username",
                "Username",
                text(user.as_str())
                    .font(ext.secret_mono)
                    .color(k.c.text_strong)
                    .truncate(),
            )
            .stacked(compact)
            .build(k),
        );
    }
    if preview.has_secret {
        card = card.child(
            FieldRow::new(
                "inbox/preview-modal/secret",
                "Secret",
                text("Included (concealed)")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .nowrap(),
            )
            .stacked(compact)
            .build(k),
        );
    }
    if preview.has_notes {
        card = card.child(
            FieldRow::new(
                "inbox/preview-modal/notes",
                "Notes",
                text("Included")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .nowrap(),
            )
            .stacked(compact)
            .build(k),
        );
    }
    if let Some(file_name) = &preview.file_name {
        card = card.child(
            FieldRow::new(
                "inbox/preview-modal/file",
                "File",
                text(file_name.as_str())
                    .font(k.ty.ui)
                    .color(k.c.text_strong)
                    .truncate(),
            )
            .stacked(compact)
            .build(k),
        );
    }

    body = body.child(card.build(k, ext));

    let entry_pw = preview.entry_id.clone();
    body = body.child(
        Field::new()
            .label("Password (if required)")
            .control(
                TextInput::new(&c.inbox_password_edit)
                    .secure()
                    .label("Password")
                    .placeholder(strings::INBOX_PASSWORD_PROMPT.replace("{name}", &sender_name))
                    .width(None)
                    .on_edit_opt(|s: &mut AppState| {
                        s.unlocked_mut()
                            .map(|u| &mut u.contacts.inbox_password_edit)
                    })
                    .on_submit(move |s: &mut AppState, tx: &mut Tx| {
                        let pw = s
                            .unlocked()
                            .map(|u| u.contacts.inbox_password_edit.text.clone())
                            .filter(|p| !p.is_empty())
                            .map(secret_string);
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::PreviewInboxEntry {
                                entry_id: entry_pw.clone(),
                                password: pw,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("inbox/preview-modal/password-input"),
            )
            .build(k)
            .key("inbox/preview-modal/password-field"),
    );

    let entry_dismiss = preview.entry_id.clone();
    let entry_primary = preview.entry_id.clone();
    let entry_secondary = preview.entry_id.clone();

    let mut footer = row()
        .key("inbox/preview-modal/footer")
        .gap(8.0)
        .flex_wrap()
        .items_center()
        .child(
            Button::new(strings::INBOX_DISMISS)
                .variant(ButtonVariant::Outline)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    close_inbox_preview(s);
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::DismissInboxEntry {
                            entry_id: entry_dismiss.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key("inbox/preview-modal/dismiss-btn"),
        );

    if preview.kind == SendKind::File {
        footer = footer.child(
            Button::new(strings::INBOX_OPEN_BROWSER)
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::EXTERNAL_LINK)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    close_inbox_preview(s);
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::OpenInboxInBrowser {
                            entry_id: entry_primary.clone(),
                        },
                        tx,
                    );
                })
                .build(k)
                .key("inbox/preview-modal/open-btn"),
        );
    } else if preview.for_agent {
        footer = footer
            .child(
                Button::new(strings::INBOX_SAVE)
                    .variant(ButtonVariant::Outline)
                    .icon(&icons::raw::DOWNLOAD)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        let password = take_inbox_password(s);
                        close_inbox_preview(s);
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::SaveInboxEntry {
                                entry_id: entry_secondary.clone(),
                                password,
                                grant_to_agent: false,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("inbox/preview-modal/save-btn"),
            )
            .child(
                Button::new(strings::INBOX_SAVE_AND_GRANT)
                    .variant(ButtonVariant::Contrast)
                    .icon(&icons::raw::BOT)
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState, tx: &mut Tx| {
                        let password = take_inbox_password(s);
                        close_inbox_preview(s);
                        dispatch_contacts_command(
                            s,
                            ContactsCommand::SaveInboxEntry {
                                entry_id: entry_primary.clone(),
                                password,
                                grant_to_agent: true,
                            },
                            tx,
                        );
                    })
                    .build(k)
                    .key("inbox/preview-modal/save-grant-btn"),
            );
    } else {
        footer = footer.child(
            Button::new(strings::INBOX_SAVE)
                .variant(ButtonVariant::Contrast)
                .icon(&icons::raw::DOWNLOAD)
                .press_on_return(true)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let password = take_inbox_password(s);
                    close_inbox_preview(s);
                    dispatch_contacts_command(
                        s,
                        ContactsCommand::SaveInboxEntry {
                            entry_id: entry_primary.clone(),
                            password,
                            grant_to_agent: false,
                        },
                        tx,
                    );
                })
                .build(k)
                .key("inbox/preview-modal/save-btn"),
        );
    }

    sheet_dialog("inbox/preview-modal", title, 480.0, compact, true)
        .child(body)
        .footer(footer)
        .on_close(close_inbox_preview)
        .build(k, layer);
}
