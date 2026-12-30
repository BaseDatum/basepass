// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Item detail & editor inspector (`"workspace/detail"`):
//! - Resend-style Secret Wells (`"detail/field/{name}"`) with `El::border_gradient` specular top rim
//! - Character-class password syntax coloring (`ext.secret_alpha`, `ext.secret_digit`,
//!   `ext.secret_symbol`, `ext.secret_mono`) via `rune::rich` + `rune::Span`
//! - Hero TOTP well (`"detail/totp"`) with slashed-zero monospace readout & urgent countdown tint
//! - Multi-line secure notes (`"detail/notes"`) using `TextArea::return_inserts_newline(true)`
//! - Concealed auto-clearing clipboard copy via `Tx::copy_secret`

use basepass_core::item::{CustomFieldValue, ItemContent, VaultItem};
use basepass_core::strength::StrengthScore;
use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, Kit, icons};
use rune::{El, ScrollSpec, Span, Tx, col, el, rich, row, text};
use rune_kit_core::{
    Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Divider, Field, IconButton,
    IconButtonVariant, TextArea, TextInput,
};

use crate::state::{AppState, ZeroizingVaultState, item_type_short_label};
use crate::views::sidebar::icon_for_item_type;

/// Fixed mask rendered when a secret well is concealed (never leaks secret length or bytes).
pub const CONCEALED_MASK: &str = "••••••••••••";

/// Build character-class syntax spans for a revealed password/secret string.
///
/// - Alphabetic chars -> `ext.secret_alpha`
/// - ASCII digits (`0-9`) -> `ext.secret_digit` (Faience turquoise) at weight `500.0`
/// - Symbols & punctuation -> `ext.secret_symbol` (Egyptian Plum) at weight `500.0`
#[must_use]
pub fn build_password_spans(secret: &str, ext: &BasePassExt) -> Vec<Span> {
    let mut spans: Vec<Span> = Vec::new();
    let mut iter = secret.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        let class = classify_secret_char(ch);
        let mut end = start + ch.len_utf8();
        while let Some(&(next_idx, next_ch)) = iter.peek() {
            if classify_secret_char(next_ch) != class {
                break;
            }
            end = next_idx + next_ch.len_utf8();
            iter.next();
        }
        let span = match class {
            CharClass::Alpha => Span::new(start, end).color(ext.secret_alpha),
            CharClass::Digit => Span::new(start, end).color(ext.secret_digit).weight(500.0),
            CharClass::Symbol => Span::new(start, end).color(ext.secret_symbol).weight(500.0),
        };
        spans.push(span);
    }
    spans
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CharClass {
    Alpha,
    Digit,
    Symbol,
}

#[inline]
fn classify_secret_char(ch: char) -> CharClass {
    if ch.is_ascii_digit() {
        CharClass::Digit
    } else if ch.is_alphabetic() {
        CharClass::Alpha
    } else {
        CharClass::Symbol
    }
}

/// Render the right-hand item detail & editor pane.
#[must_use]
pub fn view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt) -> El {
    let Some(item) = &unlocked.selected_item else {
        return empty_detail_view(k);
    };

    let header = detail_header(item, unlocked.detail_draft.editing, k, ext);
    let body_content = if unlocked.detail_draft.editing {
        editor_body(unlocked, item, k)
    } else {
        inspector_body(unlocked, item, k, ext)
    };

    col()
        .key("detail/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.bg_base)
        .child(header)
        .child(Divider::horizontal().build(k).key("detail/divider"))
        .child(
            col()
                .key("detail/scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(body_content),
        )
}

fn empty_detail_view(k: &Kit) -> El {
    col()
        .key("detail/empty")
        .w_full()
        .h_full()
        .min_h(0.0)
        .center()
        .padding(32.0)
        .gap(10.0)
        .fill(k.c.bg_base)
        .child(icons::shield(32.0, k.c.icon_faint).key("detail/empty-icon"))
        .child(
            text("Select an item to inspect")
                .key("detail/empty-title")
                .font(k.ty.ui_medium)
                .color(k.c.text_muted),
        )
        .child(
            text("Secrets stay concealed until revealed or copied to the auto-clearing clipboard.")
                .key("detail/empty-desc")
                .font(k.ty.text_xsmall)
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        )
}

fn detail_header(item: &VaultItem, editing: bool, k: &Kit, ext: &BasePassExt) -> El {
    let glyph = icon_for_item_type(item.metadata.item_type);
    let fav_icon_color = if item.metadata.favorite {
        k.c.icon_accent
    } else {
        k.c.icon_muted
    };

    let mut actions = row().key("detail/actions").gap(6.0).items_center();
    actions = actions.child(
        IconButton::new(&icons::raw::STAR)
            .variant(IconButtonVariant::GhostMuted)
            .pressed(item.metadata.favorite)
            .label(if item.metadata.favorite {
                "Remove from Favorites"
            } else {
                "Add to Favorites"
            })
            .press_on_return(true)
            .on_press(|s: &mut AppState, tx: &mut Tx| s.toggle_selected_favorite(tx))
            .build(k)
            .key("detail/fav-btn"),
    );

    if editing {
        actions = actions
            .child(
                Button::new("Cancel")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            if let Some(current) = u.selected_item.clone() {
                                u.detail_draft.load_from_item(&current);
                            }
                            u.detail_draft.editing = false;
                        }
                    })
                    .build(k)
                    .key("detail/cancel-edit-btn"),
            )
            .child(
                Button::new("Save")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::CHECK)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.save_detail_draft(tx))
                    .build(k)
                    .key("detail/save-btn"),
            );
    } else {
        actions = actions
            .child(
                Button::new("Edit")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::PENCIL)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.editing = true;
                        }
                    })
                    .build(k)
                    .key("detail/edit-btn"),
            )
            .child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .label(if item.metadata.is_deleted() {
                        "Restore Item"
                    } else {
                        "Move to Trash"
                    })
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.trash_or_restore_selected(tx))
                    .build(k)
                    .key("detail/trash-btn"),
            );
    }

    row()
        .key("detail/header")
        .w_full()
        .px(20.0)
        .py(14.0)
        .gap(12.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .key("detail/title-group")
                .grow(1.0)
                .min_w(0.0)
                .gap(12.0)
                .items_center()
                .child(
                    el().key("detail/type-icon-well")
                        .size(40.0, 40.0)
                        .radius(k.radius.lg)
                        .fill(k.c.layer_01)
                        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
                        .center()
                        .child(icons::render(glyph, 20.0, fav_icon_color)),
                )
                .child(
                    col()
                        .key("detail/title-copy")
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text(item.metadata.title.as_str())
                                .key("detail/title")
                                .font(ext.display_h2)
                                .color(k.c.text_strong)
                                .truncate()
                                .w_full(),
                        )
                        .child(
                            row()
                                .key("detail/meta-badges")
                                .gap(6.0)
                                .items_center()
                                .child(
                                    Badge::new(item_type_short_label(item.metadata.item_type))
                                        .variant(BadgeVariant::Subtle)
                                        .build(k)
                                        .key("detail/type-badge"),
                                )
                                .child(
                                    text(format!("rev {}", item.metadata.rev))
                                        .key("detail/rev-label")
                                        .font(k.ty.text_xsmall)
                                        .color(k.c.text_faint),
                                ),
                        ),
                ),
        )
        .child(actions)
}

fn inspector_body(
    unlocked: &ZeroizingVaultState,
    item: &VaultItem,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let mut stack = col()
        .key("detail/inspector-body")
        .w_full()
        .padding(20.0)
        .gap(14.0);

    match &item.payload.content {
        ItemContent::Login(login) => {
            if let Some(username) = &login.username {
                stack = stack.child(plain_well("username", "Username", username, k, ext));
            }
            if let Some(password) = &login.password {
                stack = stack.child(secret_well(
                    "password",
                    "Password",
                    password.expose_secret(),
                    unlocked.revealed_fields.contains("password"),
                    unlocked.selected_password_strength,
                    k,
                    ext,
                ));
            }
            if let Some(totp) = &login.totp
                && let Ok(code) = totp.code_at(unlocked.totp_now_unix_secs)
            {
                stack = stack.child(totp_well(
                    code.code.expose_secret(),
                    code.remaining_secs,
                    k,
                    ext,
                ));
            }
            for (idx, uri) in login.uris.iter().enumerate() {
                stack = stack.child(plain_well(
                    &format!("uri-{idx}"),
                    if idx == 0 {
                        "Website"
                    } else {
                        "Additional URI"
                    },
                    &uri.uri,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::SecureNote(note) => {
            stack = stack.child(secret_well(
                "note-body",
                "Encrypted Note Body",
                note.body.expose_secret(),
                unlocked.revealed_fields.contains("note-body"),
                None,
                k,
                ext,
            ));
        }
        ItemContent::Card(card) => {
            if let Some(holder) = &card.cardholder_name {
                stack = stack.child(plain_well("cardholder", "Cardholder", holder, k, ext));
            }
            if let Some(number) = &card.number {
                stack = stack.child(secret_well(
                    "card-number",
                    "Card Number",
                    number.expose_secret(),
                    unlocked.revealed_fields.contains("card-number"),
                    None,
                    k,
                    ext,
                ));
            }
            if let (Some(m), Some(y)) = (card.exp_month, card.exp_year) {
                stack = stack.child(plain_well(
                    "card-expiry",
                    "Expiration",
                    &format!("{m:02} / {y}"),
                    k,
                    ext,
                ));
            }
            if let Some(cvv) = &card.security_code {
                stack = stack.child(secret_well(
                    "card-cvv",
                    "Security Code",
                    cvv.expose_secret(),
                    unlocked.revealed_fields.contains("card-cvv"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(pin) = &card.pin {
                stack = stack.child(secret_well(
                    "card-pin",
                    "Card PIN",
                    pin.expose_secret(),
                    unlocked.revealed_fields.contains("card-pin"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::Identity(id) => {
            if let Some(name) = id.full_name() {
                stack = stack.child(plain_well("full-name", "Full Name", &name, k, ext));
            }
            if let Some(email) = &id.email {
                stack = stack.child(plain_well("email", "Email", email, k, ext));
            }
            if let Some(phone) = &id.phone {
                stack = stack.child(plain_well("phone", "Phone", phone, k, ext));
            }
            if let Some(ssn) = &id.ssn {
                stack = stack.child(secret_well(
                    "ssn",
                    "National ID / SSN",
                    ssn.expose_secret(),
                    unlocked.revealed_fields.contains("ssn"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(passport) = &id.passport_number {
                stack = stack.child(secret_well(
                    "passport",
                    "Passport Number",
                    passport.expose_secret(),
                    unlocked.revealed_fields.contains("passport"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::SshKey(ssh) => {
            stack = stack
                .child(plain_well(
                    "fingerprint",
                    "Fingerprint",
                    &ssh.fingerprint,
                    k,
                    ext,
                ))
                .child(plain_well(
                    "public-key",
                    "Public Key",
                    &ssh.public_key,
                    k,
                    ext,
                ))
                .child(secret_well(
                    "private-key",
                    "Private Key",
                    ssh.private_key.expose_secret(),
                    unlocked.revealed_fields.contains("private-key"),
                    None,
                    k,
                    ext,
                ));
            if let Some(passphrase) = &ssh.passphrase {
                stack = stack.child(secret_well(
                    "passphrase",
                    "Passphrase",
                    passphrase.expose_secret(),
                    unlocked.revealed_fields.contains("passphrase"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::ApiCredential(api) => {
            if let Some(service) = &api.service {
                stack = stack.child(plain_well("service", "Service", service, k, ext));
            }
            if let Some(key_id) = &api.key_id {
                stack = stack.child(plain_well("key-id", "Key ID", key_id, k, ext));
            }
            stack = stack.child(secret_well(
                "api-secret",
                "API Secret",
                api.secret.expose_secret(),
                unlocked.revealed_fields.contains("api-secret"),
                None,
                k,
                ext,
            ));
            if let Some(secondary) = &api.secondary_secret {
                stack = stack.child(secret_well(
                    "secondary-secret",
                    "Secondary Secret",
                    secondary.expose_secret(),
                    unlocked.revealed_fields.contains("secondary-secret"),
                    None,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::Passkey(pk) => {
            stack = stack.child(plain_well(
                "rp-id",
                "Relying Party",
                &pk.passkey.rp_id,
                k,
                ext,
            ));
            if let Some(user_name) = pk.passkey.user_name.as_deref() {
                stack = stack.child(plain_well("user-name", "Account", user_name, k, ext));
            }
        }
    }

    // Custom fields
    for (idx, field) in item.payload.custom_fields.iter().enumerate() {
        let key_slug = format!("custom-{idx}");
        match &field.value {
            CustomFieldValue::Text(val) => {
                stack = stack.child(plain_well(&key_slug, &field.name, val, k, ext));
            }
            CustomFieldValue::Hidden(sec) => {
                stack = stack.child(secret_well(
                    &key_slug,
                    &field.name,
                    sec.expose_secret(),
                    unlocked.revealed_fields.contains(&key_slug),
                    None,
                    k,
                    ext,
                ));
            }
            CustomFieldValue::Boolean(b) => {
                stack = stack.child(plain_well(
                    &key_slug,
                    &field.name,
                    if *b { "Enabled" } else { "Disabled" },
                    k,
                    ext,
                ));
            }
            CustomFieldValue::Linked(target) => {
                stack = stack.child(plain_well(
                    &key_slug,
                    &field.name,
                    &format!("Linked ({target:?})"),
                    k,
                    ext,
                ));
            }
        }
    }

    // Multi-line secure notes editor (always mounted with `.return_inserts_newline(true)`!)
    let notes_field = Field::new()
        .label("Secure Notes")
        .control(
            TextArea::new(&unlocked.detail_draft.notes_edit)
                .rows(6)
                .width(None)
                .label("Secure Notes")
                .placeholder("Encrypted notes (Return inserts a newline)...")
                .return_inserts_newline(true)
                .on_edit_opt(|s: &mut AppState| {
                    s.unlocked_mut().map(|u| &mut u.detail_draft.notes_edit)
                })
                .build(k)
                .key("detail/notes"),
        )
        .build(k)
        .key("detail/notes-field");

    stack = stack.child(notes_field);

    // Tags row
    if !item.metadata.tags.is_empty() {
        let mut tag_row = row().key("detail/tags").w_full().gap(6.0).items_center();
        for (idx, tag) in item.metadata.tags.iter().enumerate() {
            tag_row = tag_row.child(
                Badge::new(tag.clone())
                    .variant(BadgeVariant::Neutral)
                    .icon(&icons::raw::TAG)
                    .build(k)
                    .key(format!("detail/tag/{idx}/{tag}")),
            );
        }
        stack = stack.child(tag_row);
    }

    stack
}

fn editor_body(unlocked: &ZeroizingVaultState, _item: &VaultItem, k: &Kit) -> El {
    let draft = &unlocked.detail_draft;
    col()
        .key("detail/editor-body")
        .w_full()
        .padding(20.0)
        .gap(14.0)
        .child(
            Field::new()
                .label("Title")
                .control(
                    TextInput::new(&draft.title_edit)
                        .label("Title")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.title_edit)
                        })
                        .build(k)
                        .key("detail/edit-title"),
                )
                .build(k)
                .key("detail/edit-title-field"),
        )
        .child(
            Field::new()
                .label("Username / Identifier")
                .control(
                    TextInput::new(&draft.username_edit)
                        .label("Username / Identifier")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.username_edit)
                        })
                        .build(k)
                        .key("detail/edit-username"),
                )
                .build(k)
                .key("detail/edit-username-field"),
        )
        .child(
            Field::new()
                .label("Password / Secret")
                .control(
                    TextInput::new(&draft.password_edit)
                        .secure()
                        .label("Password / Secret")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.password_edit)
                        })
                        .build(k)
                        .key("detail/edit-password"),
                )
                .build(k)
                .key("detail/edit-password-field"),
        )
        .child(
            Field::new()
                .label("Website URI")
                .control(
                    TextInput::new(&draft.uri_edit)
                        .label("Website URI")
                        .placeholder("https://example.com")
                        .width(None)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.uri_edit)
                        })
                        .build(k)
                        .key("detail/edit-uri"),
                )
                .build(k)
                .key("detail/edit-uri-field"),
        )
        .child(
            Field::new()
                .label("Secure Notes")
                .control(
                    TextArea::new(&draft.notes_edit)
                        .rows(6)
                        .width(None)
                        .label("Secure Notes")
                        .return_inserts_newline(true)
                        .on_edit_opt(|s: &mut AppState| {
                            s.unlocked_mut().map(|u| &mut u.detail_draft.notes_edit)
                        })
                        .build(k)
                        .key("detail/notes"),
                )
                .build(k)
                .key("detail/edit-notes-field"),
        )
}

fn plain_well(field_name: &str, label: &str, value: &str, k: &Kit, ext: &BasePassExt) -> El {
    let copy_label = label.to_owned();
    let copy_val = value.to_owned();

    col()
        .key(format!("detail/field/{field_name}"))
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(4.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            text(label)
                .key("label")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(
            row()
                .key("value-row")
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    text(value)
                        .key("value")
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .selectable(true)
                        .truncate()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    IconButton::new(&icons::raw::COPY)
                        .variant(IconButtonVariant::GhostMuted)
                        .label(format!("Copy {label}"))
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_secret_value(&copy_label, &copy_val, tx);
                        })
                        .build(k)
                        .key("copy-btn"),
                ),
        )
}

/// Resend-style Secret Well with specular top rim, character-class password syntax highlighting,
/// conceal/reveal toggle, and 30s concealed clipboard copy (`Tx::copy_secret`).
fn secret_well(
    field_name: &str,
    label: &str,
    secret_plaintext: &str,
    revealed: bool,
    strength: Option<StrengthScore>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let reveal_name = field_name.to_owned();
    let copy_label = label.to_owned();
    let copy_secret = secret_plaintext.to_owned();

    let mut header_row = row()
        .key("header")
        .w_full()
        .justify_between()
        .items_center()
        .child(
            text(label)
                .key("label")
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        );

    if let Some(score) = strength {
        let variant = match score {
            StrengthScore::VeryStrong | StrengthScore::Strong => BadgeVariant::Success,
            StrengthScore::Fair => BadgeVariant::Warning,
            StrengthScore::Weak | StrengthScore::VeryWeak => BadgeVariant::Danger,
        };
        header_row = header_row.child(
            Badge::new(score.label())
                .variant(variant)
                .build(k)
                .key("strength-badge"),
        );
    }

    let value_el = if revealed {
        let spans = build_password_spans(secret_plaintext, ext);
        rich(secret_plaintext, spans)
            .key("value")
            .font(ext.secret_mono)
            .color(ext.secret_alpha)
            .selectable(true)
            .wrap()
            .grow(1.0)
            .min_w(0.0)
    } else {
        text(CONCEALED_MASK)
            .key("value")
            .font(ext.secret_mono)
            .color(k.c.text_muted)
            .truncate()
            .grow(1.0)
            .min_w(0.0)
    };

    col()
        .key(format!("detail/field/{field_name}"))
        .w_full()
        .px(14.0)
        .py(10.0)
        .gap(6.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_03)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(header_row)
        .child(
            row()
                .key("value-row")
                .w_full()
                .gap(6.0)
                .items_center()
                .child(value_el)
                .child(
                    IconButton::new(if revealed {
                        &icons::raw::EYE_OFF
                    } else {
                        &icons::raw::EYE
                    })
                    .variant(IconButtonVariant::GhostMuted)
                    .pressed(revealed)
                    .label(if revealed {
                        format!("Hide {label}")
                    } else {
                        format!("Reveal {label}")
                    })
                    .press_on_return(true)
                    .on_press(move |s: &mut AppState| s.toggle_reveal_field(&reveal_name))
                    .build(k)
                    .key("reveal-btn"),
                )
                .child(
                    IconButton::new(&icons::raw::COPY)
                        .variant(IconButtonVariant::GhostMuted)
                        .label(format!("Copy {label}"))
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_secret_value(&copy_label, &copy_secret, tx);
                        })
                        .build(k)
                        .key("copy-btn"),
                ),
        )
}

fn totp_well(code: &str, remaining_secs: u32, k: &Kit, ext: &BasePassExt) -> El {
    let formatted = if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    };
    let urgent = remaining_secs < 5;
    let code_color = if urgent {
        ext.totp_urgent
    } else {
        k.c.text_accent
    };
    let copy_code = code.to_owned();

    col()
        .key("detail/totp")
        .w_full()
        .px(14.0)
        .py(12.0)
        .gap(6.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_03)
        .border_gradient(1.0, ext.rim_specular, k.c.border_base)
        .child(
            row()
                .key("totp/header")
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    text("One-Time Password (TOTP)")
                        .key("totp/label")
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted),
                )
                .child(
                    Badge::new(format!("{remaining_secs}s"))
                        .variant(if urgent {
                            BadgeVariant::Danger
                        } else {
                            BadgeVariant::Subtle
                        })
                        .mono()
                        .build(k)
                        .key("totp/countdown"),
                ),
        )
        .child(
            row()
                .key("totp/code-row")
                .w_full()
                .justify_between()
                .items_center()
                .child(
                    text(formatted)
                        .key("totp/code")
                        .font(ext.totp_hero)
                        .color(code_color),
                )
                .child(
                    IconButton::new(&icons::raw::COPY)
                        .variant(IconButtonVariant::GhostMuted)
                        .label("Copy TOTP code")
                        .press_on_return(true)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_secret_value("TOTP code", &copy_code, tx);
                        })
                        .build(k)
                        .key("totp/copy-btn"),
                ),
        )
}
