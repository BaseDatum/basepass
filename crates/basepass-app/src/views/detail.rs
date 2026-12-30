// SPDX-FileCopyrightText: 2026 BaseDatum
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! Item detail & editor inspector (`"workspace/detail"`):
//! - `38 pt` window-drag strip (`components::titlebar::drag_strip`) with `.no_window_drag()`
//!   isolation on header action clusters
//! - `44x44 pt` monogram header (`components::monogram_avatar`), Space Grotesk title, and desktop
//!   `"Open & fill"` primary Faience CTA (Owner Ruling #3)
//! - Grouped recessed `components::FieldCard` containers (`k.c.bg_base` inside `k.c.layer_01`)
//!   with `92 pt` labeled `FieldRow`s and hairline row dividers
//! - Character-class password syntax coloring (`ext.secret_alpha`, `ext.secret_digit`,
//!   `ext.secret_symbol`, `ext.secret_mono`) via `rune::rich` + `rune::Span` + 4-segment strength
//!   bar with WCAG 1.4.1 text label
//! - Read-only selectable wrapped notes in inspector mode; editable `TextArea` with
//!   `.return_inserts_newline(true)` exclusively in edit mode
//! - Concealed auto-clearing clipboard copy via `AppState::copy_secret_value`

use basepass_core::item::{CustomFieldValue, ItemContent, VaultItem};
use basepass_core::passkey::{PasskeyAlgorithm, StoredPasskey};
use basepass_core::strength::StrengthScore;
use basepass_crypto::ItemType;
use basepass_crypto::secret::ExposeSecret;
use basepass_theme::{BasePassExt, Kit, brand, icons};
use rune::{Color, El, ScrollSpec, Span, Tx, col, el, rich, row, text};
use rune_kit_core::{
    Button, ButtonVariant, ControlSize, Field, IconButton, IconButtonVariant, TextArea, TextInput,
};

use crate::state::{AppState, ZeroizingVaultState, item_type_short_label};
use crate::views::components::{
    AvatarSize, FieldCard, FieldRow, PillTone, drag_strip, monogram_avatar, status_pill,
    tag_chips_row,
};

/// Fixed mask rendered when a secret well is concealed (never leaks secret length or bytes).
pub const CONCEALED_MASK: &str = "••••••••••••";

/// Number of segments rendered in the inline password strength bar under the password row.
const STRENGTH_SEGMENTS: usize = 4;

/// Month abbreviations for quiet civil-date formatting of item timestamps.
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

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
pub fn view(unlocked: &ZeroizingVaultState, k: &Kit, ext: &BasePassExt, layer: &mut Vec<El>) -> El {
    let Some(item) = &unlocked.selected_item else {
        return empty_detail_view(k, ext);
    };

    let header = detail_header(unlocked, item, unlocked.detail_draft.editing, k, ext, layer);
    let body_content = if unlocked.detail_draft.editing {
        editor_body(unlocked, item, k, ext)
    } else {
        inspector_body(unlocked, item, k, ext, layer)
    };

    col()
        .key("detail/root")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radial_gradient(
            [0.92, 0.04],
            280.0,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(drag_strip("detail/titlebar-drag", 0.0))
        .child(header)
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

fn empty_detail_view(k: &Kit, ext: &BasePassExt) -> El {
    col()
        .key("detail/empty")
        .w_full()
        .h_full()
        .min_h(0.0)
        .fill(k.c.layer_01)
        .radial_gradient(
            [0.92, 0.04],
            280.0,
            [(0.0, ext.primary_glow), (1.0, Color::TRANSPARENT)],
        )
        .child(drag_strip("detail/titlebar-drag", 0.0))
        .child(
            col()
                .key("detail/empty-body")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .center()
                .padding(32.0)
                .gap(10.0)
                .child(
                    brand::mark_mono_l(36.0, k.c.icon_faint)
                        .key("detail/empty-icon")
                        .a11y_hidden(),
                )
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
                        .max_w(320.0),
                ),
        )
}

fn detail_header(
    unlocked: &ZeroizingVaultState,
    item: &VaultItem,
    editing: bool,
    k: &Kit,
    ext: &BasePassExt,
    layer: &mut Vec<El>,
) -> El {
    let subtitle = format!(
        "{} · {} · rev {}",
        item_type_short_label(item.metadata.item_type),
        unlocked.vault_name,
        item.metadata.rev
    );

    let mut actions = row()
        .key("detail/actions")
        .gap(8.0)
        .items_center()
        .no_window_drag();

    actions = actions.child(crate::views::generator::popover_trigger_and_overlay(
        unlocked, k, ext, layer,
    ));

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
                    .key("detail/cancel-edit-btn")
                    .radius(8.0),
            )
            .child(
                Button::new("Save")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::CHECK)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.save_detail_draft(tx))
                    .build(k)
                    .key("detail/save-btn")
                    .radius(8.0),
            );
    } else {
        actions = actions
            .child(
                IconButton::new(&icons::raw::STAR)
                    .variant(IconButtonVariant::GhostMuted)
                    .pressed(item.metadata.favorite)
                    .label(if item.metadata.favorite {
                        "Remove from Favorites"
                    } else {
                        "Add to Favorites"
                    })
                    .help(if item.metadata.favorite {
                        "Remove from Favorites"
                    } else {
                        "Add to Favorites"
                    })
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.toggle_selected_favorite(tx))
                    .build(k)
                    .key("detail/fav-btn"),
            )
            .child(
                IconButton::new(&icons::raw::TRASH)
                    .variant(IconButtonVariant::GhostDanger)
                    .label(if item.metadata.is_deleted() {
                        "Restore Item"
                    } else {
                        "Move to Trash"
                    })
                    .help(if item.metadata.is_deleted() {
                        "Restore Item"
                    } else {
                        "Move to Trash"
                    })
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.trash_or_restore_selected(tx))
                    .build(k)
                    .key("detail/trash-btn"),
            )
            .child(
                Button::new("Edit")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Regular)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState| {
                        if let Some(u) = s.unlocked_mut() {
                            u.detail_draft.editing = true;
                        }
                    })
                    .build(k)
                    .key("detail/edit-btn")
                    .radius(8.0),
            );

        if item.metadata.item_type == ItemType::Login {
            actions = actions.child(
                Button::new("Open & fill")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .icon(&icons::raw::EXTERNAL_LINK)
                    .press_on_return(true)
                    .on_press(|s: &mut AppState, tx: &mut Tx| s.open_and_fill_selected(tx))
                    .build(k)
                    .key("detail/open-fill-btn")
                    .radius(8.0),
            );
        }
    }

    row()
        .key("detail/header")
        .w_full()
        .px(24.0)
        .pt(4.0)
        .pb(16.0)
        .gap(14.0)
        .items_center()
        .justify_between()
        .child(
            row()
                .key("detail/title-group")
                .grow(1.0)
                .min_w(0.0)
                .gap(14.0)
                .items_center()
                .child(monogram_avatar(
                    "detail/avatar",
                    &item.metadata.title,
                    AvatarSize::Lg,
                    k,
                    ext,
                ))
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
                            text(subtitle)
                                .key("detail/subtitle")
                                .font(k.ty.text_xsmall)
                                .color(k.c.text_muted)
                                .truncate()
                                .w_full(),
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
    layer: &mut Vec<El>,
) -> El {
    let mut stack = col()
        .key("detail/inspector-body")
        .w_full()
        .px(24.0)
        .py(16.0)
        .gap(12.0);

    match &item.payload.content {
        ItemContent::Login(login) => {
            let mut cred_rows: Vec<El> = Vec::new();
            if let Some(username) = &login.username {
                cred_rows.push(plain_field_row("username", "username", username, None, k));
            }
            if let Some(password) = &login.password {
                cred_rows.push(secret_field_row(
                    "password",
                    "password",
                    password.expose_secret(),
                    unlocked.revealed_fields.contains("password"),
                    unlocked.selected_password_strength,
                    k,
                    ext,
                ));
            }
            for (idx, uri) in login.uris.iter().enumerate() {
                let slug = format!("uri-{idx}");
                let label = if idx == 0 { "website" } else { "uri" };
                let has_passkey_badge = idx == 0 && !login.passkeys.is_empty();
                cred_rows.push(uri_field_row(
                    &slug,
                    label,
                    &uri.uri,
                    has_passkey_badge,
                    k,
                    ext,
                ));
            }
            if !cred_rows.is_empty() {
                stack = stack.child(build_divided_card(
                    "detail/credentials-card",
                    None,
                    cred_rows,
                    k,
                    ext,
                ));
            }
            if let Some(totp) = &login.totp {
                stack = stack.child(crate::views::totp_well::view(unlocked, totp, k, ext, layer));
            }
            if !login.passkeys.is_empty() {
                stack = stack.child(passkeys_card(&login.passkeys, k, ext));
            }
        }
        ItemContent::SecureNote(note) => {
            let rows = vec![secret_field_row(
                "note-body",
                "note",
                note.body.expose_secret(),
                unlocked.revealed_fields.contains("note-body"),
                None,
                k,
                ext,
            )];
            stack = stack.child(build_divided_card(
                "detail/credentials-card",
                None,
                rows,
                k,
                ext,
            ));
        }
        ItemContent::Card(card) => {
            let mut rows: Vec<El> = Vec::new();
            if let Some(holder) = &card.cardholder_name {
                rows.push(plain_field_row("cardholder", "cardholder", holder, None, k));
            }
            if let Some(number) = &card.number {
                rows.push(secret_field_row(
                    "card-number",
                    "card number",
                    number.expose_secret(),
                    unlocked.revealed_fields.contains("card-number"),
                    None,
                    k,
                    ext,
                ));
            }
            if let (Some(m), Some(y)) = (card.exp_month, card.exp_year) {
                let expiry = format!("{m:02} / {y}");
                rows.push(plain_field_row(
                    "card-expiry",
                    "expiration",
                    &expiry,
                    None,
                    k,
                ));
            }
            if let Some(cvv) = &card.security_code {
                rows.push(secret_field_row(
                    "card-cvv",
                    "security code",
                    cvv.expose_secret(),
                    unlocked.revealed_fields.contains("card-cvv"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(pin) = &card.pin {
                rows.push(secret_field_row(
                    "card-pin",
                    "card pin",
                    pin.expose_secret(),
                    unlocked.revealed_fields.contains("card-pin"),
                    None,
                    k,
                    ext,
                ));
            }
            if !rows.is_empty() {
                stack = stack.child(build_divided_card(
                    "detail/credentials-card",
                    None,
                    rows,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::Identity(id) => {
            let mut rows: Vec<El> = Vec::new();
            if let Some(name) = id.full_name() {
                rows.push(plain_field_row("full-name", "full name", &name, None, k));
            }
            if let Some(email) = &id.email {
                rows.push(plain_field_row("email", "email", email, None, k));
            }
            if let Some(phone) = &id.phone {
                rows.push(plain_field_row("phone", "phone", phone, None, k));
            }
            if let Some(ssn) = &id.ssn {
                rows.push(secret_field_row(
                    "ssn",
                    "national id",
                    ssn.expose_secret(),
                    unlocked.revealed_fields.contains("ssn"),
                    None,
                    k,
                    ext,
                ));
            }
            if let Some(passport) = &id.passport_number {
                rows.push(secret_field_row(
                    "passport",
                    "passport",
                    passport.expose_secret(),
                    unlocked.revealed_fields.contains("passport"),
                    None,
                    k,
                    ext,
                ));
            }
            if !rows.is_empty() {
                stack = stack.child(build_divided_card(
                    "detail/credentials-card",
                    None,
                    rows,
                    k,
                    ext,
                ));
            }
        }
        ItemContent::SshKey(ssh) => {
            let mut rows = vec![
                plain_field_row(
                    "fingerprint",
                    "fingerprint",
                    &ssh.fingerprint,
                    Some(ext.secret_mono),
                    k,
                ),
                plain_field_row(
                    "public-key",
                    "public key",
                    &ssh.public_key,
                    Some(ext.secret_mono),
                    k,
                ),
                secret_field_row(
                    "private-key",
                    "private key",
                    ssh.private_key.expose_secret(),
                    unlocked.revealed_fields.contains("private-key"),
                    None,
                    k,
                    ext,
                ),
            ];
            if let Some(passphrase) = &ssh.passphrase {
                rows.push(secret_field_row(
                    "passphrase",
                    "passphrase",
                    passphrase.expose_secret(),
                    unlocked.revealed_fields.contains("passphrase"),
                    None,
                    k,
                    ext,
                ));
            }
            stack = stack.child(build_divided_card(
                "detail/credentials-card",
                None,
                rows,
                k,
                ext,
            ));
        }
        ItemContent::ApiCredential(api) => {
            let mut rows: Vec<El> = Vec::new();
            if let Some(service) = &api.service {
                rows.push(plain_field_row("service", "service", service, None, k));
            }
            if let Some(key_id) = &api.key_id {
                rows.push(plain_field_row(
                    "key-id",
                    "key id",
                    key_id,
                    Some(ext.secret_mono),
                    k,
                ));
            }
            rows.push(secret_field_row(
                "api-secret",
                "api secret",
                api.secret.expose_secret(),
                unlocked.revealed_fields.contains("api-secret"),
                None,
                k,
                ext,
            ));
            if let Some(secondary) = &api.secondary_secret {
                rows.push(secret_field_row(
                    "secondary-secret",
                    "secondary",
                    secondary.expose_secret(),
                    unlocked.revealed_fields.contains("secondary-secret"),
                    None,
                    k,
                    ext,
                ));
            }
            stack = stack.child(build_divided_card(
                "detail/credentials-card",
                None,
                rows,
                k,
                ext,
            ));
        }
        ItemContent::Passkey(pk) => {
            let mut rows = vec![plain_field_row(
                "rp-id",
                "relying party",
                &pk.passkey.rp_id,
                None,
                k,
            )];
            if let Some(user_name) = pk.passkey.user_name.as_deref() {
                rows.push(plain_field_row("user-name", "account", user_name, None, k));
            }
            let alg_label = passkey_alg_label(pk.passkey.algorithm);
            let alg_tone = if pk.passkey.algorithm.is_post_quantum() {
                PillTone::Accent
            } else {
                PillTone::Muted
            };
            rows.push(
                FieldRow::new(
                    "detail/field/passkey-alg",
                    "algorithm",
                    row()
                        .key("detail/field/passkey-alg/pill-wrap")
                        .w_full()
                        .items_center()
                        .child(status_pill(
                            "detail/field/passkey-alg/pill",
                            alg_label,
                            Some(&icons::raw::KEY_ROUND),
                            alg_tone,
                            k,
                            ext,
                        )),
                )
                .build(k),
            );
            stack = stack.child(build_divided_card(
                "detail/credentials-card",
                None,
                rows,
                k,
                ext,
            ));
        }
    }

    // Custom fields grouped inside a single FieldCard when present
    if !item.payload.custom_fields.is_empty() {
        let mut custom_rows = Vec::with_capacity(item.payload.custom_fields.len());
        for (idx, field) in item.payload.custom_fields.iter().enumerate() {
            let key_slug = format!("custom-{idx}");
            let row_el = match &field.value {
                CustomFieldValue::Text(val) => {
                    plain_field_row(&key_slug, &field.name, val, None, k)
                }
                CustomFieldValue::Hidden(sec) => secret_field_row(
                    &key_slug,
                    &field.name,
                    sec.expose_secret(),
                    unlocked.revealed_fields.contains(&key_slug),
                    None,
                    k,
                    ext,
                ),
                CustomFieldValue::Boolean(b) => plain_field_row(
                    &key_slug,
                    &field.name,
                    if *b { "Enabled" } else { "Disabled" },
                    None,
                    k,
                ),
                CustomFieldValue::Linked(target) => plain_field_row(
                    &key_slug,
                    &field.name,
                    &format!("Linked ({target:?})"),
                    None,
                    k,
                ),
            };
            custom_rows.push(row_el);
        }
        stack = stack.child(build_divided_card(
            "detail/custom-fields-card",
            Some("Custom Fields"),
            custom_rows,
            k,
            ext,
        ));
    }

    // Read-only selectable wrapped notes card in inspector mode (no TextArea until Edit is clicked).
    let notes_text = item
        .payload
        .notes
        .as_ref()
        .map(|s| s.expose_secret())
        .filter(|s| !s.is_empty());
    let notes_el = match notes_text {
        Some(body) => text(body)
            .key("detail/notes")
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .selectable(true)
            .wrap()
            .grow(1.0)
            .min_w(0.0)
            .w_full(),
        None => text("No notes")
            .key("detail/notes")
            .font(k.ty.ui)
            .color(k.c.text_faint)
            .selectable(true)
            .wrap()
            .grow(1.0)
            .min_w(0.0)
            .w_full(),
    };
    stack = stack.child(
        FieldCard::new("detail/notes-card")
            .child(FieldRow::new("detail/notes-row", "notes", notes_el).build(k))
            .build(k, ext),
    );

    // Sealed BlobRef attachments card + zero-disk preview modal
    stack = stack.child(crate::views::attachments::section_view(
        unlocked,
        &item.metadata.attachments,
        k,
        ext,
        layer,
    ));

    // Tags card (only when item has tags)
    if !item.metadata.tags.is_empty() {
        stack = stack.child(
            FieldCard::new("detail/tags-card")
                .child(
                    FieldRow::new(
                        "detail/tags-row",
                        "tags",
                        tag_chips_row("detail/tags", &item.metadata.tags, k),
                    )
                    .build(k),
                )
                .build(k, ext),
        );
    }

    // Quiet metadata timestamps footer line
    stack = stack.child(metadata_footer(item, k, ext));

    stack
}

fn editor_body(
    unlocked: &ZeroizingVaultState,
    _item: &VaultItem,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let draft = &unlocked.detail_draft;
    let form_card = FieldCard::new("detail/editor-card")
        .title("Edit Item")
        .gap(12.0)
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
                        .placeholder("Encrypted notes (Return inserts a newline)...")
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
        .build(k, ext);

    col()
        .key("detail/editor-body")
        .w_full()
        .px(24.0)
        .py(16.0)
        .gap(12.0)
        .child(form_card)
}

/// Assemble a recessed `FieldCard` whose child rows are separated by crisp `1 pt` hairlines.
fn build_divided_card(
    key: &str,
    title: Option<&str>,
    rows: Vec<El>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let divider_color = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };
    let mut children = Vec::with_capacity(rows.len().saturating_mul(2));
    for (idx, row_el) in rows.into_iter().enumerate() {
        if idx > 0 {
            children.push(
                el().key(format!("{key}/div-{idx}"))
                    .w_full()
                    .h(1.0)
                    .fill(divider_color)
                    .a11y_hidden(),
            );
        }
        children.push(row_el);
    }

    let mut card = FieldCard::new(key).gap(10.0);
    if let Some(heading) = title {
        card = card.title(heading);
    }
    card.children(children).build(k, ext)
}

fn plain_field_row(
    field_name: &str,
    label: &str,
    value: &str,
    font_override: Option<rune::TextStyle>,
    k: &Kit,
) -> El {
    let row_key = format!("detail/field/{field_name}");
    let copy_label = label.to_owned();
    let copy_val = value.to_owned();
    let value_font = font_override.unwrap_or(k.ty.ui);

    let value_el = text(value)
        .key(format!("{row_key}/text"))
        .font(value_font)
        .color(k.c.text_base)
        .selectable(true)
        .truncate()
        .grow(1.0)
        .min_w(0.0);

    let copy_btn = micro_action_button("Copy", format!("Copy {label}"), k, move |s, tx| {
        s.copy_secret_value(&copy_label, &copy_val, tx);
    })
    .key(format!("{row_key}/copy-btn"));

    FieldRow::new(row_key, label, value_el)
        .trailing(copy_btn)
        .build(k)
}

fn uri_field_row(
    field_name: &str,
    label: &str,
    uri: &str,
    has_passkey: bool,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let row_key = format!("detail/field/{field_name}");
    let copy_label = label.to_owned();
    let copy_uri = uri.to_owned();
    let open_uri = uri.to_owned();
    let can_open = is_http_or_https(uri);

    let mut value_row = row()
        .key(format!("{row_key}/content"))
        .w_full()
        .min_w(0.0)
        .grow(1.0)
        .items_center()
        .gap(8.0)
        .child(
            text(uri)
                .key(format!("{row_key}/text"))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .selectable(true)
                .truncate()
                .grow(1.0)
                .min_w(0.0),
        );

    if has_passkey {
        value_row = value_row.child(status_pill(
            format!("{row_key}/passkey-pill"),
            "passkey too",
            Some(&icons::raw::KEY_ROUND),
            PillTone::Success,
            k,
            ext,
        ));
    }

    let mut field = FieldRow::new(row_key.as_str(), label, value_row);
    if can_open {
        field = field.trailing(
            IconButton::new(&icons::raw::EXTERNAL_LINK)
                .variant(IconButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .label(format!("Open {uri}"))
                .help(format!("Open {uri} in default browser"))
                .press_on_return(true)
                .on_press(move |_s: &mut AppState, tx: &mut Tx| {
                    let _ = tx.open_url(&open_uri);
                })
                .build(k)
                .key(format!("{row_key}/open-btn")),
        );
    }

    field
        .trailing(
            micro_action_button("Copy", format!("Copy {label}"), k, move |s, tx| {
                s.copy_secret_value(&copy_label, &copy_uri, tx);
            })
            .key(format!("{row_key}/copy-btn")),
        )
        .build(k)
}

/// Concealed/revealed secret inspector row inside a `FieldCard` with character-class syntax
/// highlighting, optional 4-segment strength bar (WCAG 1.4.1 text-paired), reveal toggle, and
/// auto-clearing concealed clipboard copy.
fn secret_field_row(
    field_name: &str,
    label: &str,
    secret_plaintext: &str,
    revealed: bool,
    strength: Option<StrengthScore>,
    k: &Kit,
    ext: &BasePassExt,
) -> El {
    let row_key = format!("detail/field/{field_name}");
    let reveal_name = field_name.to_owned();
    let copy_label = label.to_owned();
    let copy_secret = secret_plaintext.to_owned();

    let secret_el = if revealed {
        let spans = build_password_spans(secret_plaintext, ext);
        rich(secret_plaintext, spans)
            .key(format!("{row_key}/text"))
            .font(ext.secret_mono)
            .color(ext.secret_alpha)
            .selectable(true)
            .wrap()
            .w_full()
    } else {
        text(CONCEALED_MASK)
            .key(format!("{row_key}/text"))
            .font(ext.secret_mono)
            .color(k.c.text_muted)
            .truncate()
            .w_full()
    };

    let mut value_stack = col()
        .key(format!("{row_key}/stack"))
        .w_full()
        .grow(1.0)
        .min_w(0.0)
        .gap(5.0)
        .child(secret_el);

    if let Some(score) = strength {
        value_stack = value_stack.child(password_strength_bar(
            &format!("{row_key}/strength"),
            score,
            k,
        ));
    }

    let reveal_btn = micro_action_button(
        if revealed { "Hide" } else { "Show" },
        if revealed {
            format!("Hide {label}")
        } else {
            format!("Reveal {label}")
        },
        k,
        move |s, _tx| s.toggle_reveal_field(&reveal_name),
    )
    .key(format!("{row_key}/reveal-btn"));

    let copy_btn = micro_action_button("Copy", format!("Copy {label}"), k, move |s, tx| {
        s.copy_secret_value(&copy_label, &copy_secret, tx);
    })
    .key(format!("{row_key}/copy-btn"));

    FieldRow::new(row_key, label, value_stack)
        .trailing(reveal_btn)
        .trailing(copy_btn)
        .build(k)
}

/// 4-segment inline password strength bar paired with a concise text label (WCAG 1.4.1).
fn password_strength_bar(key: &str, score: StrengthScore, k: &Kit) -> El {
    let (filled, color) = match score {
        StrengthScore::VeryStrong => (4, k.c.success.fg),
        StrengthScore::Strong => (3, k.c.success.fg),
        StrengthScore::Fair => (2, k.c.warning.fg),
        StrengthScore::Weak => (1, k.c.danger.fg),
        StrengthScore::VeryWeak => (1, k.c.danger.fg),
    };
    let track = if k.is_increased_contrast() {
        k.c.border_base
    } else {
        k.c.border_muted
    };

    let mut segments = row()
        .key(format!("{key}/segments"))
        .items_center()
        .gap(3.0)
        .a11y_hidden();
    for idx in 0..STRENGTH_SEGMENTS {
        segments = segments.child(
            el().key(format!("{key}/seg-{idx}"))
                .w(26.0)
                .h(3.0)
                .radius(1.5)
                .fill(if idx < filled { color } else { track }),
        );
    }

    row()
        .key(key)
        .items_center()
        .gap(8.0)
        .child(segments)
        .child(
            text(score.label())
                .key(format!("{key}/label"))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .nowrap(),
        )
}

fn passkeys_card(passkeys: &[StoredPasskey], k: &Kit, ext: &BasePassExt) -> El {
    let mut rows = Vec::with_capacity(passkeys.len());
    for (idx, pk) in passkeys.iter().enumerate() {
        let row_key = format!("detail/passkey/{idx}");
        let account = pk
            .user_name
            .as_deref()
            .or(pk.display_name.as_deref())
            .unwrap_or(pk.rp_id.as_str());
        let alg = passkey_alg_label(pk.algorithm);
        let tone = if pk.algorithm.is_post_quantum() {
            PillTone::Accent
        } else {
            PillTone::Muted
        };

        let val = col()
            .key(format!("{row_key}/copy"))
            .w_full()
            .grow(1.0)
            .min_w(0.0)
            .gap(2.0)
            .child(
                text(account)
                    .key(format!("{row_key}/account"))
                    .font(k.ty.ui)
                    .color(k.c.text_base)
                    .truncate()
                    .w_full(),
            )
            .child(
                text(pk.rp_id.as_str())
                    .key(format!("{row_key}/rp"))
                    .font(ext.item_subtitle)
                    .color(k.c.text_faint)
                    .truncate()
                    .w_full(),
            );

        let pill = status_pill(
            format!("{row_key}/alg"),
            alg,
            Some(&icons::raw::KEY_ROUND),
            tone,
            k,
            ext,
        );

        rows.push(
            FieldRow::new(row_key, "passkey", val)
                .trailing(pill)
                .build(k),
        );
    }

    build_divided_card("detail/passkeys-card", Some("Passkeys"), rows, k, ext)
}

fn metadata_footer(item: &VaultItem, k: &Kit, ext: &BasePassExt) -> El {
    let created = format_unix_date(item.metadata.created_at_ms);
    let updated = format_unix_date(item.metadata.updated_at_ms);
    let history_count = match &item.payload.content {
        ItemContent::Login(login) => login.password_history.len(),
        _ => 0,
    };

    let mut summary = String::with_capacity(96);
    summary.push_str("Created ");
    summary.push_str(&created);
    if updated != created {
        summary.push_str(" · Updated ");
        summary.push_str(&updated);
    }
    if history_count > 0 {
        summary.push_str(" · ");
        summary.push_str(&history_count.to_string());
        summary.push_str(if history_count == 1 {
            " previous password"
        } else {
            " password versions"
        });
    }
    summary.push_str(" · rev ");
    summary.push_str(&item.metadata.rev.to_string());

    text(summary)
        .key("detail/metadata-footer")
        .font(ext.item_subtitle)
        .color(k.c.text_faint)
        .wrap()
        .w_full()
        .px(4.0)
}

/// Compact bordered micro-button matching the mockup `.ico` row actions (`show` / `hide` / `copy`).
fn micro_action_button(
    label: &'static str,
    help: String,
    k: &Kit,
    on_press: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .help(help)
        .press_on_return(true)
        .on_press(on_press)
        .build(k)
        .radius(6.0)
}

#[inline]
fn is_http_or_https(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

fn passkey_alg_label(alg: PasskeyAlgorithm) -> String {
    match alg {
        PasskeyAlgorithm::Es256 => "ES256".to_owned(),
        PasskeyAlgorithm::EdDsa => "EdDSA".to_owned(),
        PasskeyAlgorithm::Ed25519 => "Ed25519".to_owned(),
        PasskeyAlgorithm::Es384 => "ES384".to_owned(),
        PasskeyAlgorithm::Es512 => "ES512".to_owned(),
        PasskeyAlgorithm::Rs256 => "RS256".to_owned(),
        PasskeyAlgorithm::MlDsa44 => "ML-DSA-44".to_owned(),
        PasskeyAlgorithm::MlDsa65 => "ML-DSA-65".to_owned(),
        PasskeyAlgorithm::MlDsa87 => "ML-DSA-87".to_owned(),
        PasskeyAlgorithm::Other(id) => format!("COSE({id})"),
    }
}

/// Format a Unix epoch millisecond timestamp as `"DD Mon YYYY"` (UTC) without external date crates.
fn format_unix_date(unix_ms: u64) -> String {
    let days = (unix_ms / 86_400_000) as i64;
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    let month = MONTH_NAMES[(m as usize).saturating_sub(1).min(11)];
    format!("{d} {month} {year}")
}
